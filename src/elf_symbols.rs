//! Static export inspection for small, section-bearing AArch64 shared libraries.
//! No relocation, symbol resolution across libraries, guest mapping, or execution.
//! Results are guest virtual addresses, *not* host-callable function pointers.

use crate::elf::{ElfKind, PF_X, inspect_elf64_aarch64};
use std::fmt;

const SHT_PROGBITS: u32 = 1;
const SHT_STRTAB: u32 = 3;
const SHT_NOBITS: u32 = 8;
const SHT_DYNSYM: u32 = 11;
const SHN_LORESERVE: u16 = 0xff00;
const SHN_XINDEX: u16 = 0xffff;
const MAX_SECTIONS: usize = 4096;
const MAX_SYMBOLS: usize = 65536;
const MAX_STRTAB: usize = 8 * 1024 * 1024;
const MAX_NAME: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Export {
    pub value: u64,
    /// ELF st_size, which can be zero. A complete first instruction is checked
    /// for file backing even when the producer did not record a function size.
    pub size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolError {
    Invalid(&'static str),
    NotFound,
    Ambiguous,
}

impl fmt::Display for SymbolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(reason) => write!(f, "invalid or unsupported ELF export: {reason}"),
            Self::NotFound => f.write_str("no matching exported function"),
            Self::Ambiguous => f.write_str("multiple matching exported functions"),
        }
    }
}
impl std::error::Error for SymbolError {}
use SymbolError::Invalid;

// Offsets below are constants inside an already bounds-checked fixed-size record.
fn u16at(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([b[i], b[i + 1]])
}
fn u32at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}
fn u64at(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes([
        b[i],
        b[i + 1],
        b[i + 2],
        b[i + 3],
        b[i + 4],
        b[i + 5],
        b[i + 6],
        b[i + 7],
    ])
}
fn span(b: &[u8], o: u64, n: u64) -> Result<&[u8], SymbolError> {
    let end = o.checked_add(n).ok_or(Invalid("file range overflow"))?;
    let i = usize::try_from(o).map_err(|_| Invalid("file offset exceeds host range"))?;
    let j = usize::try_from(end).map_err(|_| Invalid("file end exceeds host range"))?;
    b.get(i..j).ok_or(Invalid("file range outside input"))
}
fn section_data<'a>(b: &'a [u8], sh: &[u8]) -> Result<&'a [u8], SymbolError> {
    span(b, u64at(sh, 24), u64at(sh, 32))
}
fn strings<'a>(b: &'a [u8], sh: &[u8]) -> Result<&'a [u8], SymbolError> {
    if u32at(sh, 4) != SHT_STRTAB || u64at(sh, 32) > MAX_STRTAB as u64 {
        return Err(Invalid("expected bounded STRTAB"));
    }
    let s = section_data(b, sh)?;
    if s.first() != Some(&0) || s.last() != Some(&0) {
        return Err(Invalid("STRTAB not NUL bounded"));
    }
    Ok(s)
}

/// Find exactly one defined GLOBAL/WEAK, DEFAULT/PROTECTED STT_FUNC export.
/// Only little-endian AArch64 ET_DYN with ordinary section numbering and a
/// single dynamic symbol table is supported. Full stripped/sectionless ELF,
/// IFUNC and dynamic linker resolution (including symbol versions) are outside
/// this first-party fixture inspector. Distinct definitions never silently win.
pub fn find_export(bytes: &[u8], name: &str) -> Result<Export, SymbolError> {
    if name.is_empty() || name.len() > MAX_NAME || !name.is_ascii() || name.as_bytes().contains(&0)
    {
        return Err(Invalid("invalid lookup name"));
    }
    let image = inspect_elf64_aarch64(bytes).map_err(|e| Invalid(e.reason))?;
    if image.kind != ElfKind::SharedObject {
        return Err(Invalid("expected ET_DYN"));
    }
    let h = &bytes[..64]; // inspected by inspect_elf64_aarch64
    let count = usize::from(u16at(h, 60));
    let off = u64at(h, 40);
    if count == 0
        || count > MAX_SECTIONS
        || u16at(h, 58) != 64
        || off < 64
        || !off.is_multiple_of(8)
    {
        return Err(Invalid("invalid section table"));
    }
    let table = span(bytes, off, (count * 64) as u64)?.as_chunks::<64>().0;
    if table[0].iter().any(|&x| x != 0) {
        return Err(Invalid("extended numbering/null section unsupported"));
    }
    let shstr_i = usize::from(u16at(h, 62));
    let shstrings = if shstr_i == 0 {
        None
    } else {
        Some(strings(
            bytes,
            table
                .get(shstr_i)
                .ok_or(Invalid("section name table index"))?,
        )?)
    };
    let ph = u64at(h, 32); // program table range was checked by inspect_elf64_aarch64
    let mut occupied = Vec::with_capacity(count + 3);
    occupied.extend([
        (0, 64),
        (ph, ph + u64::from(u16at(h, 56)) * 56),
        (off, off + count as u64 * 64),
    ]);
    let mut dynamic = None;
    for (i, sh) in table.iter().enumerate().skip(1) {
        let ty = u32at(sh, 4);
        if ty == 0 {
            continue;
        } // inactive sections have uninterpreted fields
        if shstrings.map_or(u32at(sh, 0) != 0, |s| u32at(sh, 0) as usize >= s.len()) {
            return Err(Invalid("section name offset"));
        }
        let alignment = u64at(sh, 48);
        if alignment > 1
            && (!alignment.is_power_of_two() || !u64at(sh, 16).is_multiple_of(alignment))
        {
            return Err(Invalid("section alignment"));
        }
        let addr = u64at(sh, 16);
        let size = u64at(sh, 32);
        addr.checked_add(size)
            .ok_or(Invalid("section address overflow"))?;
        if ty != SHT_NOBITS {
            section_data(bytes, sh)?;
            let file = u64at(sh, 24);
            if size > 0 {
                occupied.push((file, file + size));
            }
        }
        if ty == 0x6fff_ffff {
            // SHT_GNU_versym; name alone does not choose a version
            return Err(Invalid("versioned dynamic symbols unsupported"));
        }
        if ty == SHT_DYNSYM && dynamic.replace(i).is_some() {
            return Err(Invalid("multiple dynamic symbol tables unsupported"));
        }
    }
    occupied.sort_unstable();
    if occupied.windows(2).any(|w| w[0].1 > w[1].0) {
        return Err(Invalid("overlapping section/header data"));
    }
    let ds = &table[dynamic.ok_or(SymbolError::NotFound)?];
    let strtab = strings(
        bytes,
        table
            .get(u32at(ds, 40) as usize)
            .ok_or(Invalid("DYNSYM string table index"))?,
    )?;
    let syms = section_data(bytes, ds)?;
    if u64at(ds, 56) != 24
        || syms.len() % 24 != 0
        || syms.is_empty()
        || syms.len() / 24 > MAX_SYMBOLS
    {
        return Err(Invalid("invalid dynamic symbol table dimensions"));
    }
    let syms = syms.as_chunks::<24>().0;
    let first_nonlocal = u32at(ds, 44) as usize;
    if first_nonlocal == 0 || first_nonlocal > syms.len() || syms[0].iter().any(|&v| v != 0) {
        return Err(Invalid("DYNSYM local prefix/null symbol"));
    }
    let mut found = None;
    for (i, sym) in syms.iter().enumerate().skip(1) {
        let off = u32at(sym, 0) as usize;
        let tail = strtab
            .get(off..)
            .filter(|t| !t.is_empty())
            .ok_or(Invalid("symbol name offset"))?;
        let bind = sym[4] >> 4;
        let ty = sym[4] & 15;
        let vis = sym[5] & 3;
        let shndx = u16at(sym, 6);
        if shndx == SHN_XINDEX {
            return Err(Invalid("extended symbol section index unsupported"));
        }
        if shndx < SHN_LORESERVE && usize::from(shndx) >= count {
            return Err(Invalid("symbol section index"));
        }
        if (i < first_nonlocal) != (bind == 0) {
            return Err(Invalid("DYNSYM local ordering"));
        }
        if !matches!(bind, 1 | 2)
            || ty != 2
            || !matches!(vis, 0 | 3)
            || shndx == 0
            || shndx >= SHN_LORESERVE
            || tail.get(name.len()) != Some(&0)
            || !tail.starts_with(name.as_bytes())
        {
            continue;
        }
        let def = &table[usize::from(shndx)];
        let flags = u64at(def, 8);
        if u32at(def, 4) != SHT_PROGBITS || flags & (6 | 0x400 | 0x800) != 6 {
            return Err(Invalid("function requires allocated executable PROGBITS"));
        }
        let value = u64at(sym, 8);
        let size = u64at(sym, 16);
        if !value.is_multiple_of(4) {
            return Err(Invalid("function not A64 aligned"));
        }
        // Require the first whole instruction even when st_size was omitted.
        let extent = size.max(4);
        let delta = value
            .checked_sub(u64at(def, 16))
            .ok_or(Invalid("function before defining section"))?;
        if delta.checked_add(extent).is_none_or(|e| e > u64at(def, 32)) {
            return Err(Invalid("function outside defining section"));
        }
        let file = u64at(def, 24)
            .checked_add(delta)
            .ok_or(Invalid("function file offset overflow"))?;
        if !image.load_segments.iter().any(|seg| {
            if seg.flags & PF_X == 0 {
                return false;
            }
            let Some(d) = value.checked_sub(seg.virtual_address) else {
                return false;
            };
            d.checked_add(extent).is_some_and(|e| e <= seg.file_size)
                && seg.file_offset.checked_add(d) == Some(file)
        }) {
            return Err(Invalid(
                "function not backed by corresponding executable PT_LOAD",
            ));
        }
        if found.replace(Export { value, size }).is_some() {
            return Err(SymbolError::Ambiguous);
        }
    }
    found.ok_or(SymbolError::NotFound)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The fixture is assembled by llvm-mc and linked by ld.lld. Addresses and
    // lengths in this baseline test were independently recorded with llvm-readelf.
    const SO: &[u8] = include_bytes!("../fixtures/jni/libnativefixture.so");
    const NAME: &str = "Java_com_example_nativefixture_Smoke_nativeAnswer";
    fn sh(b: &[u8], index: usize) -> usize {
        u64at(b, 40) as usize + index * 64
    }
    fn sym(b: &[u8]) -> usize {
        u64at(b, sh(b, 1) + 24) as usize + 24
    }
    fn patch<const N: usize>(b: &mut [u8], off: usize, data: [u8; N]) {
        b[off..off + N].copy_from_slice(&data);
    }
    fn invalid(b: &[u8]) {
        assert!(matches!(find_export(b, NAME), Err(SymbolError::Invalid(_))));
    }

    #[test]
    fn llvm_export_is_exact_and_file_backed() {
        assert_eq!(
            find_export(SO, NAME),
            Ok(Export {
                value: 0x10258,
                size: 8
            })
        );
        for name in [
            "Java",
            "nativeAnswer",
            "Java_com_example_nativefixture_Smoke_nativeAnswerI",
            "missing",
        ] {
            assert_eq!(find_export(SO, name), Err(SymbolError::NotFound));
        }
        for name in ["", "nātive", "foo\0bar"] {
            assert!(matches!(
                find_export(SO, name),
                Err(SymbolError::Invalid(_))
            ));
        }
    }
    #[test]
    fn requires_a_defined_visible_function() {
        let mut b = SO.to_vec();
        let s = sym(&b);
        b[s + 4] = 0x22;
        b[s + 5] = 3; // WEAK+PROTECTED is a valid export
        assert_eq!(
            find_export(&b, NAME),
            Ok(Export {
                value: 0x10258,
                size: 8
            })
        );
        b[s + 5] = 2;
        assert_eq!(find_export(&b, NAME), Err(SymbolError::NotFound));
        b[s + 5] = 0;
        b[s + 4] = 0x11;
        assert_eq!(find_export(&b, NAME), Err(SymbolError::NotFound));
        b[s + 4] = 0x12;
        patch(&mut b, s + 6, 0u16.to_le_bytes());
        assert_eq!(find_export(&b, NAME), Err(SymbolError::NotFound));
        patch(&mut b, s + 6, SHN_XINDEX.to_le_bytes());
        invalid(&b);
    }
    #[test]
    fn rejects_bad_tables_and_cost_limits() {
        let ds = sh(SO, 1);
        let s = sym(SO);
        let mut b = SO.to_vec();
        patch(&mut b, ds + 40, 0x10000u32.to_le_bytes());
        invalid(&b);
        b.copy_from_slice(SO);
        patch(&mut b, ds + 40, 4u32.to_le_bytes());
        invalid(&b); // text, not STRTAB
        b.copy_from_slice(SO);
        patch(&mut b, s, u32::MAX.to_le_bytes());
        invalid(&b);
        b.copy_from_slice(SO);
        patch(&mut b, 58, 56u16.to_le_bytes());
        invalid(&b);
        b.copy_from_slice(SO);
        patch(&mut b, 60, 4097u16.to_le_bytes());
        invalid(&b);
        b.copy_from_slice(SO);
        patch(&mut b, ds + 32, u64::MAX.to_le_bytes());
        invalid(&b);
        b.copy_from_slice(SO);
        patch(&mut b, ds + 56, 16u64.to_le_bytes());
        invalid(&b);
        invalid(&SO[..SO.len() - 1]);
        invalid(&SO[..24]);
        b.copy_from_slice(SO);
        patch(&mut b, 16, 2u16.to_le_bytes());
        invalid(&b);
    }
    #[test]
    fn rejects_non_file_backed_or_inconsistent_function() {
        let s = sym(SO);
        let text = sh(SO, 4);
        let mut b = SO.to_vec();
        patch(&mut b, s + 16, 12u64.to_le_bytes());
        invalid(&b);
        b.copy_from_slice(SO);
        patch(&mut b, s + 8, 0x10259u64.to_le_bytes());
        invalid(&b);
        b.copy_from_slice(SO);
        patch(&mut b, text + 4, SHT_NOBITS.to_le_bytes());
        invalid(&b);
        // Text keeps its guest address but points at unrelated bytes.
        b.copy_from_slice(SO);
        let off = b.len() as u64;
        b.extend_from_slice(&[0; 8]);
        patch(&mut b, text + 24, off.to_le_bytes());
        invalid(&b);
    }
    #[test]
    fn duplicate_dynamic_definition_is_not_resolved_by_order() {
        let ds = sh(SO, 1);
        let s = sym(SO);
        let hash = sh(SO, 2);
        let mut b = SO.to_vec();
        // Reuse the fixture's adjacent 24-byte hash payload as a third symbol;
        // the static reader does not use the dynamic loader's hash index.
        assert_eq!(u64at(&b, hash + 24) as usize, s + 24);
        assert_eq!(u64at(&b, hash + 32), 24);
        b[hash..hash + 64].fill(0);
        b.copy_within(s..s + 24, s + 24);
        patch(&mut b, ds + 32, 72u64.to_le_bytes());
        assert_eq!(find_export(&b, NAME), Err(SymbolError::Ambiguous));
    }
}
