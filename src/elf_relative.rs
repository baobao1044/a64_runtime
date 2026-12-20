//! Plans explicit-addend, symbol-free AArch64 RELATIVE relocations. This is
//! intentionally not a linker: no guest/host memory is modified, no symbol
//! resolution, constructors or dependencies are run, no Android packed relocs.
//! r_offset is an image VA (not a file offset); the result holds guest VAs only.
use crate::elf::{ElfError, ElfKind, LoadSegment, PF_R, PF_W, PF_X, inspect_elf64_aarch64};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelativeWrite {
    pub addr: u64,
    pub value: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelativeError {
    Elf(ElfError),
    Unsupported(&'static str),
}
impl fmt::Display for RelativeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Elf(e) => e.fmt(f),
            Self::Unsupported(s) => f.write_str(s),
        }
    }
}
impl std::error::Error for RelativeError {}
use RelativeError::Unsupported as Bad;
type R<T> = Result<T, RelativeError>;
const RELATIVE: u64 = 1027;
const RELACOUNT: u64 = 0x6fff_fff9;
const GNU_HASH: u64 = 0x6fff_fef5;
const MAX_RELAS: u64 = 4096;
const MAX_TAGS: u64 = 64;
const GNU_STACK: u32 = 0x6474_e551;
const GNU_RELRO: u32 = 0x6474_e552;
fn add(a: u64, b: u64) -> R<u64> {
    a.checked_add(b)
        .ok_or(Bad("guest address or file range overflow"))
}
// These helpers are only used on whole, prevalidated fixed-width records.
fn w16(b: &[u8], p: usize) -> u16 {
    u16::from_le_bytes(b[p..p + 2].try_into().unwrap())
}
fn w32(b: &[u8], p: usize) -> u32 {
    u32::from_le_bytes(b[p..p + 4].try_into().unwrap())
}
fn w64(b: &[u8], p: usize) -> u64 {
    u64::from_le_bytes(b[p..p + 8].try_into().unwrap())
}
fn us(x: u64) -> R<usize> {
    usize::try_from(x).map_err(|_| Bad("offset not representable"))
}
fn region(bytes: &[u8], a: u64, n: u64) -> R<&[u8]> {
    bytes
        .get(us(a)?..us(add(a, n)?)?)
        .ok_or(Bad("file range outside image"))
}
fn fileoff(loads: &[LoadSegment], va: u64, n: u64) -> R<u64> {
    for s in loads {
        if let Some(d) = va.checked_sub(s.virtual_address)
            && s.flags & PF_R != 0
            && d < s.file_size
            && n <= s.file_size - d
        {
            return add(s.file_offset, d);
        }
    }
    Err(Bad("metadata is not in one readable file-backed LOAD"))
}
fn overlaps(a: u64, an: u64, b: u64, bn: u64) -> R<bool> {
    Ok(an != 0 && bn != 0 && a < add(b, bn)? && b < add(a, an)?)
}

/// Narrow phase-1 policy: nonzero page/load-aligned bias, precisely one
/// PT_DYNAMIC and one nonempty bounded RELA table. Missing or different
/// relocation formats are not this planner's input; section headers are not
/// authoritative. Returns r_offset+B -> B+signed_addend, in table order.
/// Addends need not be pointer-aligned (e.g., an address inside a string).
pub fn plan_relative(bytes: &[u8], base: u64) -> R<Vec<RelativeWrite>> {
    let image = inspect_elf64_aarch64(bytes).map_err(RelativeError::Elf)?;
    if image.kind != ElfKind::SharedObject || image.entry != 0 {
        return Err(Bad("requires ET_DYN shared library without entry point"));
    }
    if base == 0 || !base.is_multiple_of(4096) {
        return Err(Bad("load bias must be nonzero and page aligned"));
    }
    let loads = &image.load_segments;
    for s in loads {
        if s.alignment > 1 && !base.is_multiple_of(s.alignment) {
            return Err(Bad("load bias violates PT_LOAD alignment"));
        }
        add(add(base, s.virtual_address)?, s.memory_size)?;
    }
    let phoff = w64(bytes, 32);
    let phsize = u64::from(w16(bytes, 56)) * 56;
    let mut dynseg = None;
    for p in region(bytes, phoff, phsize)?.as_chunks::<56>().0 {
        let (flags, off, va, fs, ms) = (w32(p, 4), w64(p, 8), w64(p, 16), w64(p, 32), w64(p, 40));
        match w32(p, 0) {
            0 | 1 | 6 => {}
            2 => {
                if fs == 0
                    || fs != ms
                    || fs > MAX_TAGS * 16
                    || fs % 16 != 0
                    || va % 8 != 0
                    || flags & PF_R == 0
                    || flags & !(PF_R | PF_W) != 0
                    || fileoff(loads, va, fs)? != off
                {
                    return Err(Bad("invalid PT_DYNAMIC"));
                }
                if dynseg.replace((va, off, fs)).is_some() {
                    return Err(Bad("multiple dynamic segments"));
                }
            }
            GNU_STACK if flags & PF_X == 0 && fs == 0 && ms == 0 => {}
            // Relocation planning uses original LOAD permissions (i.e., prior
            // to RELRO). This planner neither maps memory nor seals permissions.
            GNU_RELRO if flags == PF_R => {}
            _ => return Err(Bad("unsupported program header (interpreter/TLS/etc.)")),
        }
    }
    let (dva, doff, dsize) = dynseg.ok_or(Bad("missing PT_DYNAMIC"))?;
    let mut tags = BTreeMap::new();
    for (i, d) in region(bytes, doff, dsize)?
        .as_chunks::<16>()
        .0
        .iter()
        .enumerate()
    {
        let (tag, v) = (w64(d, 0), w64(d, 8));
        // Only one terminal NULL (no tag can be smuggled past it). Linkers
        // with spare NULL slots are deliberately outside this fixture profile.
        if (tag == 0) != (i + 1 == (dsize / 16) as usize) || tag == 0 && v != 0 {
            return Err(Bad(
                "missing, early, repeated or nonzero dynamic terminator",
            ));
        }
        if tag == 0 {
            continue;
        }
        if !matches!(
            tag,
            4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 14 | GNU_HASH | RELACOUNT
        ) {
            return Err(Bad(
                "unsupported dynamic tag (dependency/other relocation/init/TLS/etc.)",
            ));
        }
        if tags.insert(tag, v).is_some() {
            return Err(Bad("duplicate dynamic tag"));
        }
    }
    let get = |k| {
        tags.get(&k)
            .copied()
            .ok_or(Bad("missing required dynamic tag"))
    };
    let (rva, rsize, rent) = (get(7)?, get(8)?, get(9)?);
    if rent != 24
        || !rva.is_multiple_of(8)
        || rsize == 0
        || !rsize.is_multiple_of(24)
        || rsize / 24 > MAX_RELAS
        || tags.get(&RELACOUNT).is_some_and(|n| *n > rsize / 24)
    {
        return Err(Bad("unsupported RELA table shape or count"));
    }
    let roff = fileoff(loads, rva, rsize)?;
    if overlaps(dva, dsize, rva, rsize)?
        || overlaps(doff, dsize, roff, rsize)?
        || overlaps(roff, rsize, phoff, phsize)?
        || overlaps(roff, rsize, 0, 64)?
        || overlaps(doff, dsize, phoff, phsize)?
        || overlaps(doff, dsize, 0, 64)?
    {
        return Err(Bad("overlapping ELF metadata"));
    }
    // Symbol/string/hash advertisements are inert here: we never perform
    // lookup or trust the symbol counts. Their advertised starts are checked.
    if tags.contains_key(&5) || tags.contains_key(&10) || tags.contains_key(&14) {
        let (va, n) = (get(5)?, get(10)?);
        if n == 0 {
            return Err(Bad("empty dynamic string table"));
        }
        let off = fileoff(loads, va, n)?;
        if let Some(i) = tags.get(&14) {
            let ss = region(bytes, off, n)?
                .get(us(*i)?..)
                .ok_or(Bad("bad SONAME index"))?;
            if !ss.contains(&0) {
                return Err(Bad("unterminated SONAME"));
            }
        }
    }
    if tags.contains_key(&6) || tags.contains_key(&11) {
        if get(11)? != 24 {
            return Err(Bad("unsupported symbol entry size"));
        }
        fileoff(loads, get(6)?, 24)?;
    }
    if let Some(&va) = tags.get(&4) {
        fileoff(loads, va, 8)?;
    }
    if let Some(&va) = tags.get(&GNU_HASH) {
        fileoff(loads, va, 16)?;
    }
    let mut out = Vec::with_capacity(us(rsize / 24)?);
    let mut seen = BTreeSet::new();
    for rel in region(bytes, roff, rsize)?.as_chunks::<24>().0 {
        let (va, info, addend) = (w64(rel, 0), w64(rel, 8), w64(rel, 16) as i64);
        // Comparing the entire r_info includes checking the symbol index == 0.
        if info != RELATIVE {
            return Err(Bad("requires symbol-free R_AARCH64_RELATIVE"));
        }
        if !va.is_multiple_of(8) || !seen.insert(va) {
            return Err(Bad("unaligned or repeated destination"));
        }
        let load = loads
            .iter()
            .find(|s| {
                va.checked_sub(s.virtual_address)
                    .is_some_and(|d| d < s.memory_size && s.memory_size - d >= 8)
            })
            .ok_or(Bad("destination not wholly in one mapped LOAD"))?;
        if load.flags & PF_W == 0 || load.flags & PF_X != 0 {
            return Err(Bad("destination requires nonexecutable writable load"));
        }
        if overlaps(va, 8, dva, dsize)? || overlaps(va, 8, rva, rsize)? {
            return Err(Bad("relocation would overwrite its metadata"));
        }
        // Reject overlap with metadata even through a file-backed alias. BSS
        // destinations have no file offset and are valid.
        let delta = va - load.virtual_address;
        if delta < load.file_size {
            let n = (load.file_size - delta).min(8);
            let off = add(load.file_offset, delta)?;
            if overlaps(off, n, 0, 64)?
                || overlaps(off, n, phoff, phsize)?
                || overlaps(off, n, roff, rsize)?
                || overlaps(off, n, doff, dsize)?
            {
                return Err(Bad("destination overlaps file-backed ELF metadata"));
            }
        }
        let value = base
            .checked_add_signed(addend)
            .ok_or(Bad("signed relative addend overflow"))?;
        out.push(RelativeWrite {
            addr: add(base, va)?,
            value,
        });
    }
    Ok(out)
}
#[cfg(test)]
mod tests {
    use super::*;
    const ELF: &[u8] = include_bytes!("../fixtures/relative/librelative.so");
    const BASE: u64 = 0x4000_0000;
    fn put(b: &mut [u8], off: usize, v: u64) {
        b[off..off + 8].copy_from_slice(&v.to_le_bytes())
    }
    fn check(b: &[u8]) -> bool {
        plan_relative(b, BASE).is_err()
    }
    fn ph(b: &[u8], ty: u32) -> usize {
        let p = w64(b, 32) as usize;
        (p..p + w16(b, 56) as usize * 56)
            .step_by(56)
            .find(|&x| w32(b, x) == ty)
            .unwrap()
    }
    fn tag(b: &[u8], t: u64) -> usize {
        let p = ph(b, 2);
        let o = w64(b, p + 8) as usize;
        (o..o + w64(b, p + 32) as usize)
            .step_by(16)
            .find(|&x| w64(b, x) == t)
            .unwrap()
    }
    fn set_tag(b: &mut [u8], k: u64, v: u64) {
        let p = tag(b, k);
        put(b, p + 8, v)
    }
    fn data_load(b: &[u8]) -> usize {
        let p = w64(b, 32) as usize;
        (p..p + w16(b, 56) as usize * 56)
            .step_by(56)
            .find(|&x| w32(b, x) == 1 && w32(b, x + 4) & PF_W != 0)
            .unwrap()
    }
    #[test]
    fn genuine_lld_fixture_at_two_biases() {
        for b in [BASE, 0x4010_0000] {
            assert_eq!(
                plan_relative(ELF, b).unwrap(),
                [RelativeWrite {
                    addr: b + 0x20228,
                    value: b + 0x218
                }]
            );
        }
        assert_eq!(&ELF[0x218..0x220], b"RelaMark");
    }
    #[test]
    fn signed_negative_and_byte_granular_addends() {
        for delta in [-123i64, 0, 717] {
            let mut b = ELF.to_vec();
            put(&mut b, 0x210, delta as u64);
            assert_eq!(
                plan_relative(&b, BASE).unwrap()[0].value,
                BASE.checked_add_signed(delta).unwrap()
            );
        }
        let mut b = ELF.to_vec();
        put(&mut b, 0x210, i64::MIN as u64);
        assert!(check(&b));
        put(&mut b, 0x210, i64::MAX as u64);
        assert!(plan_relative(&b, 0x9000_0000_0000_0000).is_err());
    }
    #[test]
    fn refuses_symbol_rel_and_other_formats() {
        for info in [0, (1u64 << 32) | 1027, 1026, 1032] {
            let mut b = ELF.to_vec();
            put(&mut b, 0x208, info);
            assert!(check(&b));
        }
        for k in [1, 2, 12, 13, 17, 23, 25, 34, 35, 36, 37, 0x6000_0011] {
            let mut b = ELF.to_vec();
            let p = tag(&b, RELACOUNT);
            put(&mut b, p, k);
            assert!(check(&b));
        }
        let mut b = ELF.to_vec();
        let p = ph(&b, GNU_STACK);
        b[p..p + 4].copy_from_slice(&7u32.to_le_bytes());
        assert!(check(&b));
    }
    #[test]
    fn checks_tag_uniqueness_and_single_terminator() {
        for k in [0, 7, 0xdead] {
            let mut b = ELF.to_vec();
            let p = tag(&b, RELACOUNT);
            put(&mut b, p, k);
            assert!(check(&b));
        }
        let mut b = ELF.to_vec();
        let p = tag(&b, 0);
        put(&mut b, p + 8, 1);
        assert!(check(&b));
        let mut b = ELF.to_vec();
        let p = tag(&b, 0);
        put(&mut b, p, 7);
        assert!(check(&b));
    }
    #[test]
    fn bounds_rela_and_dynamic_reads() {
        for (k, v) in [
            (7, 0x201),
            (7, 0x202d8),
            (7, u64::MAX),
            (8, 0),
            (8, 23),
            (8, 24 * (MAX_RELAS + 1)),
            (9, 8),
            (RELACOUNT, 2),
        ] {
            let mut b = ELF.to_vec();
            set_tag(&mut b, k, v);
            assert!(check(&b));
        }
        for (field, v) in [(8, 0x231), (16, 0x20231), (32, 15), (40, 0)] {
            let mut b = ELF.to_vec();
            let p = ph(&b, 2);
            put(&mut b, p + field, v);
            assert!(check(&b));
        }
        let mut b = ELF.to_vec();
        set_tag(&mut b, 7, 0x20230);
        assert!(check(&b));
    }
    #[test]
    fn rejects_misaligned_nonwritable_unmapped_or_metadata_targets() {
        for va in [
            0x20229,
            0x218,
            0x10220,
            0x202e0,
            0x20230,
            0x200,
            u64::MAX - 7,
        ] {
            let mut b = ELF.to_vec();
            put(&mut b, 0x200, va);
            assert!(check(&b), "{va:#x}");
        }
        let mut b = ELF.to_vec();
        let p = data_load(&b);
        let fs = w64(&b, p + 32);
        put(&mut b, p + 40, fs + 4);
        put(&mut b, 0x200, 0x202e0);
        assert!(check(&b));
        // A complete eight-byte BSS slot, however, has no disk data to consult.
        put(&mut b, p + 40, fs + 8);
        assert_eq!(plan_relative(&b, BASE).unwrap()[0].addr, BASE + 0x202e0);
    }
    #[test]
    fn duplicate_and_late_invalid_rows_fail_as_one_plan() {
        let mut b = ELF.to_vec();
        let p = data_load(&b);
        let end = w64(&b, p + 32);
        let va = w64(&b, p + 16) + end;
        let off = (w64(&b, p + 8) + end) as usize;
        put(&mut b, p + 32, end + 48);
        put(&mut b, p + 40, end + 64);
        let first = b[0x200..0x218].to_vec();
        b[off..off + 24].copy_from_slice(&first);
        b[off + 24..off + 48].copy_from_slice(&first);
        set_tag(&mut b, 7, va);
        set_tag(&mut b, 8, 48);
        set_tag(&mut b, RELACOUNT, 2);
        assert!(check(&b));
        put(&mut b, off + 24, va + 48);
        assert_eq!(plan_relative(&b, BASE).unwrap().len(), 2);
        put(&mut b, off + 32, 0);
        assert!(check(&b));
    }
    #[test]
    fn table_does_not_come_from_a_section_header_or_zero_fill() {
        let mut b = ELF.to_vec();
        b[40..48].fill(0);
        b[58..64].fill(0);
        assert_eq!(plan_relative(&b, BASE), plan_relative(ELF, BASE));
        let p = data_load(&b);
        let end = w64(&b, p + 40);
        put(&mut b, p + 40, end + 24);
        set_tag(&mut b, 7, 0x202e0);
        assert!(check(&b));
    }
    #[test]
    fn reject_invalid_base_shape_and_short_prefixes() {
        for v in [0, 1, BASE + 4096, !65535_u64] {
            assert!(plan_relative(ELF, v).is_err())
        }
        // Only the header, program table, and LOAD data are needed, not debug sections.
        for n in 0..0x2e0 {
            assert!(check(&ELF[..n]), "{n}");
        }
        assert!(plan_relative(&ELF[..0x2e0], BASE).is_ok());
    }
}
