//! Maps a deliberately narrow LLD-produced PIC fixture into guest-owned bytes.
//! This is NOT an Android dynamic linker. A nonzero page-aligned load bias
//! must also satisfy each PT_LOAD alignment. Section headers and one consistent
//! PT_DYNAMIC are required. No dependencies, relocations, imports, constructors,
//! executable stack, or code of any kind are run to establish the mapping.
//! For this fixture GNU_RELRO can seal a whole LOAD; partial RELRO is unsupported.

use crate::elf::{ElfError, ElfKind, LoadSegment, PF_R, PF_W, PF_X, inspect_elf64_aarch64};
use crate::guest_mem::{GuestMemory, MAX_MAPPED_BYTES, MAX_REGIONS, MemError, Perms};
use std::collections::BTreeMap;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MapError {
    Elf(ElfError),
    Unsupported(&'static str),
    Memory(MemError),
}
impl fmt::Display for MapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Elf(e) => e.fmt(f),
            Self::Unsupported(s) => f.write_str(s),
            Self::Memory(e) => e.fmt(f),
        }
    }
}
impl std::error::Error for MapError {}
impl From<MemError> for MapError {
    fn from(e: MemError) -> Self {
        Self::Memory(e)
    }
}
type R<T> = Result<T, MapError>;
use MapError::Unsupported as Bad;
fn u16a(b: &[u8], p: usize) -> u16 {
    u16::from_le_bytes(b[p..p + 2].try_into().unwrap())
}
fn u32a(b: &[u8], p: usize) -> u32 {
    u32::from_le_bytes(b[p..p + 4].try_into().unwrap())
}
fn u64a(b: &[u8], p: usize) -> u64 {
    u64::from_le_bytes(b[p..p + 8].try_into().unwrap())
}
fn plus(a: u64, b: u64) -> R<u64> {
    a.checked_add(b).ok_or(Bad("ELF range overflow"))
}
fn us(n: u64) -> R<usize> {
    usize::try_from(n).map_err(|_| Bad("size not representable"))
}
fn span(bytes: &[u8], off: u64, n: u64) -> R<&[u8]> {
    bytes
        .get(us(off)?..us(plus(off, n)?)?)
        .ok_or(Bad("metadata outside file"))
}
fn fileoff(loads: &[LoadSegment], va: u64, n: u64) -> R<u64> {
    for s in loads {
        if let Some(d) = va.checked_sub(s.virtual_address)
            && d < s.file_size
            && n <= s.file_size - d
            && s.flags & PF_R != 0
        {
            return plus(s.file_offset, d);
        }
    }
    Err(Bad("metadata is not in a readable file-backed load"))
}
fn cstr(table: &[u8], off: u64) -> R<&[u8]> {
    let tail = table.get(us(off)?..).ok_or(Bad("bad string index"))?;
    Ok(&tail[..tail
        .iter()
        .position(|&b| b == 0)
        .ok_or(Bad("unterminated string"))?])
}
fn unique<T>(slot: &mut Option<T>, v: T) -> R<()> {
    if slot.replace(v).is_some() {
        return Err(Bad("duplicate ELF metadata"));
    }
    Ok(())
}
const HASH: u64 = 4;
const GNU_HASH: u64 = 0x6fff_fef5;
const GNU_STACK: u32 = 0x6474e551;
const GNU_RELRO: u32 = 0x6474e552;
const MAX_SECTIONS: u16 = 256;
const MAX_SYMBOLS: usize = 1024;

pub fn map_jni_image(bytes: &[u8], base: u64) -> R<GuestMemory> {
    if base == 0 || !base.is_multiple_of(4096) {
        return Err(Bad("load bias must be nonzero and page aligned"));
    }
    let e = inspect_elf64_aarch64(bytes).map_err(MapError::Elf)?;
    if e.kind != ElfKind::SharedObject || e.entry != 0 {
        return Err(Bad("requires ET_DYN without program entry"));
    }
    let loads = &e.load_segments;
    if !loads
        .iter()
        .any(|s| s.flags & PF_X != 0 && s.file_size >= 4)
    {
        return Err(Bad("no guest code"));
    }
    if loads.len() > MAX_REGIONS {
        return Err(Bad("too many guest loads"));
    }
    let mut total = 0;
    for s in loads {
        if s.alignment > 1 && !base.is_multiple_of(s.alignment) {
            return Err(Bad("load bias violates segment alignment"));
        }
        plus(plus(base, s.virtual_address)?, s.memory_size)?;
        total = plus(total, s.memory_size)?;
    }
    if total > MAX_MAPPED_BYTES as u64 {
        return Err(Bad("guest memory budget exceeded"));
    }

    let mut dynamic = None;
    let mut relro = None;
    for p in span(bytes, u64a(bytes, 32), u64::from(u16a(bytes, 56)) * 56)?
        .as_chunks::<56>()
        .0
    {
        let ty = u32a(p, 0);
        let flags = u32a(p, 4);
        let (off, va, fs, ms) = (u64a(p, 8), u64a(p, 16), u64a(p, 32), u64a(p, 40));
        match ty {
            0 | 1 | 6 => (), // NULL, LOAD, PHDR (only LOAD contributes memory)
            2 => {
                if fs == 0
                    || fs != ms
                    || fs % 16 != 0
                    || fs > 64 * 16
                    || fileoff(loads, va, fs)? != off
                {
                    return Err(Bad("invalid PT_DYNAMIC"));
                }
                unique(&mut dynamic, (va, off, fs))?;
            }
            GNU_STACK if flags & PF_X == 0 && ms == 0 && fs == 0 => (),
            GNU_RELRO => {
                if flags != PF_R
                    || ms == 0
                    || !loads.iter().any(|s| {
                        s.flags == (PF_R | PF_W)
                            && s.virtual_address == va
                            && s.file_offset == off
                            && s.memory_size == ms
                            && s.file_size == fs
                    })
                {
                    return Err(Bad("only whole-load GNU_RELRO supported"));
                }
                unique(&mut relro, va)?;
            }
            _ => {
                return Err(Bad(
                    "unsupported program header (including interpreter/TLS)",
                ));
            }
        }
    }
    let (dynva, dynoff, dynsize) = dynamic.ok_or(Bad("missing PT_DYNAMIC"))?;
    let mut tags = BTreeMap::new();
    let mut ended = false;
    for d in span(bytes, dynoff, dynsize)?.as_chunks::<16>().0 {
        let (t, v) = (u64a(d, 0), u64a(d, 8));
        if t == 0 && v == 0 {
            ended = true;
            continue;
        }
        if ended || !matches!(t, HASH | 5 | 6 | 10 | 11 | 14 | GNU_HASH) {
            return Err(Bad(
                "unsupported dynamic tag (dependency, relocation or initialization)",
            ));
        }
        if tags.insert(t, v).is_some() {
            return Err(Bad("duplicate dynamic tag"));
        }
    }
    if !ended || tags.get(&11) != Some(&24) {
        return Err(Bad("bad dynamic terminator or symbol entry size"));
    }
    let n = u16a(bytes, 60);
    if u16a(bytes, 58) != 64 || n == 0 || n > MAX_SECTIONS {
        return Err(Bad("bounded ELF64 section table required"));
    }
    let sections = span(bytes, u64a(bytes, 40), u64::from(n) * 64)?;
    let section = |i: usize| -> R<&[u8]> {
        if i >= usize::from(n) {
            return Err(Bad("invalid section index"));
        }
        Ok(&sections[i * 64..(i + 1) * 64])
    };
    if section(0)?.iter().any(|&x| x != 0) {
        return Err(Bad("extended section numbering not supported"));
    }
    let mut sym = None;
    let mut ds = None;
    for s in sections.as_chunks::<64>().0 {
        let (ty, flags, addr, off, size) = (
            u32a(s, 4),
            u64a(s, 8),
            u64a(s, 16),
            u64a(s, 24),
            u64a(s, 32),
        );
        // SHT_NULL, PROGBITS, SYMTAB, STRTAB, HASH, DYNAMIC, NOBITS,
        // DYNSYM, GNU_HASH. All other section types (incl. relocations) fail.
        if !matches!(ty, 0 | 1 | 2 | 3 | 5 | 6 | 8 | 11 | 0x6fff_fff6)
            || flags & (0x400 | 0x800) != 0
        {
            return Err(Bad("unsupported section type/TLS/compression"));
        }
        if ty != 8 {
            span(bytes, off, size)?;
        }
        if ty != 8 && flags & 2 != 0 && size != 0 && fileoff(loads, addr, size)? != off {
            return Err(Bad("allocated section/file mapping inconsistent"));
        }
        if ty == 8 && flags & 2 != 0 && size != 0 {
            // NOBITS data must actually fall in the zero-filled suffix of one load.
            if !loads.iter().any(|l| {
                addr.checked_sub(l.virtual_address).is_some_and(|d| {
                    d >= l.file_size && d <= l.memory_size && size <= l.memory_size - d
                })
            }) {
                return Err(Bad("allocated NOBITS outside zero-filled load"));
            }
        }
        if ty == 11 {
            unique(&mut sym, s)?;
        }
        if ty == 6 {
            unique(&mut ds, s)?;
        }
    }
    let sym = sym.ok_or(Bad("missing SHT_DYNSYM"))?;
    let ds = ds.ok_or(Bad("missing SHT_DYNAMIC"))?;
    let stridx = u32a(sym, 40);
    let st = section(stridx as usize)?;
    if u32a(st, 4) != 3
        || u32a(ds, 40) != stridx
        || u64a(ds, 16) != dynva
        || u64a(ds, 24) != dynoff
        || u64a(ds, 32) != dynsize
        || u64a(ds, 56) != 16
        || u64a(sym, 56) != 24
        || tags.get(&6) != Some(&u64a(sym, 16))
        || tags.get(&5) != Some(&u64a(st, 16))
        || tags.get(&10) != Some(&u64a(st, 32))
        || [st, sym, ds].iter().any(|s| u64a(s, 8) & 2 == 0)
    {
        return Err(Bad("dynamic and section tables disagree"));
    }
    let strings = span(bytes, u64a(st, 24), u64a(st, 32))?;
    if strings.first() != Some(&0) || strings.last() != Some(&0) || strings.len() > 65536 {
        return Err(Bad("invalid/big dynstr"));
    }
    if let Some(&v) = tags.get(&14) {
        cstr(strings, v)?;
    }
    for tag in [HASH, GNU_HASH] {
        if let Some(&v) = tags.get(&tag) {
            fileoff(loads, v, if tag == HASH { 8 } else { 16 })?;
        }
    }
    let syms = span(bytes, u64a(sym, 24), u64a(sym, 32))?;
    if syms.len() % 24 != 0
        || !(48..=MAX_SYMBOLS * 24).contains(&syms.len())
        || syms[..24].iter().any(|&v| v != 0)
    {
        return Err(Bad("invalid dynamic symbol table"));
    }
    for entry in syms[24..].as_chunks::<24>().0 {
        let idx = u16a(entry, 6);
        if idx == 0 || usize::from(idx) >= usize::from(n) || !matches!(entry[4] & 15, 0..=2) {
            return Err(Bad("undefined, special, TLS or IFUNC symbol unsupported"));
        }
        cstr(strings, u32a(entry, 0).into())?;
    }
    let mut memory = GuestMemory::new();
    for s in loads.iter().filter(|s| s.memory_size > 0) {
        let perm = Perms::from_flags(
            s.flags & PF_R != 0,
            s.flags & PF_W != 0 && Some(s.virtual_address) != relro,
            s.flags & PF_X != 0,
        )?;
        memory.map(
            plus(base, s.virtual_address)?,
            us(s.memory_size)?,
            perm,
            span(bytes, s.file_offset, s.file_size)?,
        )?;
    }
    Ok(memory)
}

#[cfg(test)]
mod tests {
    use super::*;
    const SO: &[u8] = include_bytes!("../fixtures/jni/libnativefixture.so");
    const BASE: u64 = 0x4000_0000;
    fn ph(b: &[u8], ty: u32) -> usize {
        let a = u64a(b, 32) as usize;
        (0..usize::from(u16a(b, 56)))
            .map(|i| a + i * 56)
            .find(|&p| u32a(b, p) == ty)
            .unwrap()
    }
    fn sh(b: &[u8], ty: u32) -> usize {
        let a = u64a(b, 40) as usize;
        (0..usize::from(u16a(b, 60)))
            .map(|i| a + i * 64)
            .find(|&s| u32a(b, s + 4) == ty)
            .unwrap()
    }
    fn set64(b: &mut [u8], p: usize, v: u64) {
        b[p..p + 8].copy_from_slice(&v.to_le_bytes())
    }
    fn set32(b: &mut [u8], p: usize, v: u32) {
        b[p..p + 4].copy_from_slice(&v.to_le_bytes())
    }
    #[test]
    fn checked_in_lld_fixture_maps_at_two_biases_and_seals_relro() {
        for base in [BASE, BASE + 0x10_0000] {
            let mut mem = map_jni_image(SO, base).unwrap();
            let image = inspect_elf64_aarch64(SO).unwrap();
            let code = image
                .load_segments
                .iter()
                .find(|s| s.flags & PF_X != 0)
                .unwrap();
            let pc = base + code.virtual_address;
            assert_eq!(mem.fetch_u32(pc).unwrap(), 0x11001440); // add w0,w2,#5
            assert_eq!(mem.fetch_u32(pc + 4).unwrap(), 0xd65f03c0);
            assert!(mem.write(pc, &[0]).is_err());
            let r = ph(SO, GNU_RELRO);
            let addr = base + u64a(SO, r + 16);
            let file = u64a(SO, r + 32);
            let len = u64a(SO, r + 40);
            assert!(len > file);
            let mut zero = vec![0xff; (len - file) as usize];
            mem.read(addr + file, &mut zero).unwrap();
            assert!(zero.iter().all(|v| *v == 0));
            assert!(mem.write(addr, &[0]).is_err());
            assert!(mem.fetch_u32(addr).is_err());
            assert!(mem.read(pc + 8, &mut [0]).is_err());
        }
    }
    #[test]
    fn unsupported_image_bias_and_memory_budget() {
        for base in [0, 1, BASE + 4096, 0xffff_ffff_ffff_0000] {
            assert!(map_jni_image(SO, base).is_err());
        }
        let mut b = SO.to_vec();
        b[16] = 2;
        assert!(map_jni_image(&b, BASE).is_err());
        let mut b = SO.to_vec();
        let p = ph(&b, 1);
        let last_rw = (0..usize::from(u16a(&b, 56)))
            .map(|i| u64a(&b, 32) as usize + i * 56)
            .find(|&k| u32a(&b, k) == 1 && u32a(&b, k + 4) == (PF_R | PF_W))
            .unwrap();
        set64(&mut b, last_rw + 40, MAX_MAPPED_BYTES as u64 + 1);
        assert!(map_jni_image(&b, BASE).is_err());
        let mut b = SO.to_vec();
        set32(&mut b, p + 4, PF_R | PF_W | PF_X);
        assert!(map_jni_image(&b, BASE).is_err());
    }
    #[test]
    fn unsealed_data_suffix_is_writable_but_not_executable() {
        let mut b = SO.to_vec();
        let r = ph(&b, GNU_RELRO);
        let zero_at = BASE + u64a(&b, r + 16) + u64a(&b, r + 32);
        set32(&mut b, r, 0); // Fixture variant without GNU_RELRO.
        let mut m = map_jni_image(&b, BASE).unwrap();
        assert_eq!(m.read_u32(zero_at).unwrap(), 0);
        m.write_u32(zero_at, 37).unwrap();
        assert_eq!(m.read_u32(zero_at).unwrap(), 37);
        assert!(m.fetch_u32(zero_at).is_err());
    }
    #[test]
    fn rejects_linker_work_even_if_other_headers_would_map() {
        let p = ph(SO, 2);
        let d = u64a(SO, p + 8) as usize;
        for tag in [
            1,
            2,
            7,
            8,
            9,
            12,
            13,
            17,
            18,
            19,
            22,
            23,
            25,
            26,
            32,
            35,
            36,
            37,
            0x6000_000f,
            0x6fff_fff9,
        ] {
            let mut b = SO.to_vec();
            set64(&mut b, d, tag);
            assert!(map_jni_image(&b, BASE).is_err(), "tag {tag:#x}");
        }
        for ty in [3, 7] {
            let mut b = SO.to_vec();
            let p = ph(&b, GNU_STACK);
            set32(&mut b, p, ty);
            assert!(map_jni_image(&b, BASE).is_err(), "ph {ty}");
        }
    }
    #[test]
    fn requires_consistent_metadata_and_defined_ordinary_symbols() {
        let s = sh(SO, 11);
        let o = u64a(SO, s + 24) as usize + 24;
        for typ in [6, 10] {
            let mut b = SO.to_vec();
            b[o + 4] = (b[o + 4] & 0xf0) | typ;
            assert!(map_jni_image(&b, BASE).is_err());
        }
        let mut b = SO.to_vec();
        b[o + 6..o + 8].fill(0);
        assert!(map_jni_image(&b, BASE).is_err());
        let mut b = SO.to_vec();
        set64(&mut b, s + 16, 0);
        assert!(map_jni_image(&b, BASE).is_err());
        let mut b = SO.to_vec();
        let d = ph(&b, 2);
        set64(&mut b, d + 8, 1);
        assert!(map_jni_image(&b, BASE).is_err());
        for end in [0, 1, 63, 400, SO.len() - 1] {
            assert!(map_jni_image(&SO[..end], BASE).is_err());
        }
    }
}
