//! Bounded inspection of little-endian AArch64 load layouts. This is not a loader.
//! Program data is never mapped, copied, relocated or executed. Section headers,
//! dynamic-linker requirements and Android ABI compatibility are not interpreted.

use std::fmt;

pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;
const MAX_PHDRS: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfKind {
    Executable,
    SharedObject,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadSegment {
    pub file_offset: u64,
    pub virtual_address: u64,
    pub file_size: u64,
    pub memory_size: u64,
    pub alignment: u64,
    pub flags: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfImage {
    pub kind: ElfKind,
    /// Zero conventionally means there is no entry point.
    pub entry: u64,
    pub load_segments: Vec<LoadSegment>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElfError {
    pub reason: &'static str,
}

impl fmt::Display for ElfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason)
    }
}
impl std::error::Error for ElfError {}
fn err(reason: &'static str) -> ElfError {
    ElfError { reason }
}

// Callers always pass a complete fixed-size record. Offsets here are constants.
fn u16_at(b: &[u8], p: usize) -> u16 {
    u16::from_le_bytes([b[p], b[p + 1]])
}
fn u32_at(b: &[u8], p: usize) -> u32 {
    u32::from_le_bytes([b[p], b[p + 1], b[p + 2], b[p + 3]])
}
fn u64_at(b: &[u8], p: usize) -> u64 {
    u64::from_le_bytes([
        b[p],
        b[p + 1],
        b[p + 2],
        b[p + 3],
        b[p + 4],
        b[p + 5],
        b[p + 6],
        b[p + 7],
    ])
}

/// Inspects ET_EXEC and ET_DYN headers. Policy: no extended program-header
/// numbering, overlapping nonempty load ranges, or writable/executable loads.
/// A nonzero entry must address a complete file-backed A64 instruction.
/// Zero is accepted as an absent entry and must not be executed by callers.
pub fn inspect_elf64_aarch64(bytes: &[u8]) -> Result<ElfImage, ElfError> {
    let h = bytes.get(..64).ok_or(err("truncated ELF header"))?;
    if &h[..4] != b"\x7fELF" {
        return Err(err("bad ELF magic"));
    }
    if h[4] != 2 || h[5] != 1 {
        return Err(err("requires ELF64 little-endian"));
    }
    if h[6] != 1 || u32_at(h, 20) != 1 {
        return Err(err("unsupported ELF version"));
    }
    let kind = match u16_at(h, 16) {
        2 => ElfKind::Executable,
        3 => ElfKind::SharedObject,
        _ => return Err(err("requires ET_EXEC or ET_DYN")),
    };
    if u16_at(h, 18) != 183 {
        return Err(err("requires EM_AARCH64"));
    }
    if u32_at(h, 48) != 0 {
        return Err(err("unsupported AArch64 ELF flags"));
    }
    if u16_at(h, 52) != 64 || u16_at(h, 54) != 56 {
        return Err(err("invalid ELF header sizes"));
    }
    let count = usize::from(u16_at(h, 56));
    if count == 0 || count > MAX_PHDRS {
        return Err(err("unsupported program header count"));
    }
    let phoff = usize::try_from(u64_at(h, 32)).map_err(|_| err("program table out of range"))?;
    if phoff < 64 {
        return Err(err("program table overlaps ELF header"));
    }
    let phend = phoff
        .checked_add(count * 56)
        .ok_or(err("program table overflow"))?;
    let table = bytes
        .get(phoff..phend)
        .ok_or(err("truncated program table"))?;
    let entry = u64_at(h, 24);
    if entry & 3 != 0 {
        return Err(err("entry is not A64 aligned"));
    }
    let mut loads = Vec::new();
    let mut previous_start = None;
    let mut previous_nonempty_end = 0;
    let mut entry_is_backed = entry == 0;
    for p in table.as_chunks::<56>().0 {
        if u32_at(p, 0) != 1 {
            continue;
        }
        let s = LoadSegment {
            flags: u32_at(p, 4),
            file_offset: u64_at(p, 8),
            virtual_address: u64_at(p, 16),
            file_size: u64_at(p, 32),
            memory_size: u64_at(p, 40),
            alignment: u64_at(p, 48),
        };
        if s.flags & !(PF_R | PF_W | PF_X) != 0 {
            return Err(err("unknown load flags"));
        }
        if s.flags & (PF_W | PF_X) == (PF_W | PF_X) {
            return Err(err("writable/executable load unsupported"));
        }
        if s.file_size > s.memory_size {
            return Err(err("load file size exceeds memory size"));
        }
        let file_end = s
            .file_offset
            .checked_add(s.file_size)
            .ok_or(err("load file range overflow"))?;
        if file_end > bytes.len() as u64 {
            return Err(err("truncated load data"));
        }
        let mem_end = s
            .virtual_address
            .checked_add(s.memory_size)
            .ok_or(err("load address overflow"))?;
        if s.alignment > 1
            && (!s.alignment.is_power_of_two()
                || s.virtual_address % s.alignment != s.file_offset % s.alignment)
        {
            return Err(err("bad load alignment"));
        }
        if previous_start.is_some_and(|prev| s.virtual_address < prev) {
            return Err(err("unsorted load segments"));
        }
        previous_start = Some(s.virtual_address);
        if s.memory_size != 0 {
            if s.virtual_address < previous_nonempty_end {
                return Err(err("overlapping load segments"));
            }
            previous_nonempty_end = mem_end;
        }
        if s.flags & PF_X != 0
            && entry >= s.virtual_address
            && s.file_size
                .checked_sub(4)
                .is_some_and(|max| entry - s.virtual_address <= max)
        {
            entry_is_backed = true;
        }
        loads.push(s);
    }
    if !loads.iter().any(|s| s.memory_size != 0) {
        return Err(err("no nonempty load segments"));
    }
    if !entry_is_backed {
        return Err(err("entry not in file-backed executable load"));
    }
    Ok(ElfImage {
        kind,
        entry,
        load_segments: loads,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn put(b: &mut [u8], off: usize, src: &[u8]) {
        b[off..off + src.len()].copy_from_slice(src);
    }
    fn fixture() -> Vec<u8> {
        let mut b = vec![0u8; 0x104];
        put(&mut b, 0, b"\x7fELF\x02\x01\x01");
        put(&mut b, 16, &2u16.to_le_bytes());
        put(&mut b, 18, &183u16.to_le_bytes());
        put(&mut b, 20, &1u32.to_le_bytes());
        put(&mut b, 24, &0x40100u64.to_le_bytes());
        put(&mut b, 32, &64u64.to_le_bytes());
        put(&mut b, 52, &64u16.to_le_bytes());
        put(&mut b, 54, &56u16.to_le_bytes());
        put(&mut b, 56, &1u16.to_le_bytes());
        put(&mut b, 64, &1u32.to_le_bytes());
        put(&mut b, 68, &5u32.to_le_bytes());
        put(&mut b, 72, &256u64.to_le_bytes());
        put(&mut b, 80, &0x40100u64.to_le_bytes());
        put(&mut b, 96, &4u64.to_le_bytes());
        put(&mut b, 104, &8u64.to_le_bytes());
        put(&mut b, 112, &4096u64.to_le_bytes());
        put(&mut b, 256, &[0xc0, 0x03, 0x5f, 0xd6]);
        b
    }
    #[test]
    fn inspects_exec() {
        let e = inspect_elf64_aarch64(&fixture()).unwrap();
        assert_eq!(
            (e.kind, e.entry, e.load_segments.len()),
            (ElfKind::Executable, 0x40100, 1)
        );
        let s = &e.load_segments[0];
        assert_eq!(
            (s.file_offset, s.file_size, s.memory_size, s.flags),
            (256, 4, 8, PF_R | PF_X)
        );
    }
    #[test]
    fn inspects_shared_object_without_entry() {
        let mut b = fixture();
        put(&mut b, 16, &3u16.to_le_bytes());
        put(&mut b, 24, &0u64.to_le_bytes());
        assert_eq!(
            inspect_elf64_aarch64(&b).unwrap().kind,
            ElfKind::SharedObject
        );
    }
    #[test]
    fn every_truncated_prefix_fails() {
        let b = fixture();
        for len in 0..b.len() {
            assert!(inspect_elf64_aarch64(&b[..len]).is_err(), "{len}");
        }
    }
    #[test]
    fn rejects_bad_metadata() {
        for (off, val) in [
            (0, 0),
            (4, 1),
            (5, 2),
            (6, 0),
            (16, 1),
            (18, 62),
            (20, 2),
            (48, 1),
            (52, 63),
            (54, 55),
            (56, 0),
            (64, 0),
            (68, 7),
            (68, 8),
        ] {
            let mut b = fixture();
            b[off] = val;
            assert!(inspect_elf64_aarch64(&b).is_err(), "offset {off}");
        }
    }
    #[test]
    fn rejects_overflows_sizes_alignment_and_noncode_entry() {
        for (off, val) in [
            (32, u64::MAX),
            (72, u64::MAX),
            (80, u64::MAX - 3),
            (96, 9),
            (112, 3),
            (80, 0x40104),
            (24, 0x40102),
            (24, 0x40104),
            (24, 0x50000),
        ] {
            let mut b = fixture();
            put(&mut b, off, &val.to_le_bytes());
            assert!(
                inspect_elf64_aarch64(&b).is_err(),
                "offset {off} value {val}"
            );
        }
    }
    #[test]
    fn rejects_overlapping_loads() {
        let mut b = fixture();
        b.copy_within(64..120, 120);
        put(&mut b, 56, &2u16.to_le_bytes());
        assert_eq!(
            inspect_elf64_aarch64(&b).unwrap_err().reason,
            "overlapping load segments"
        );
    }
    #[test]
    fn maximum_bss_is_only_metadata() {
        let mut b = fixture();
        put(&mut b, 104, &(1u64 << 40).to_le_bytes());
        assert_eq!(
            inspect_elf64_aarch64(&b).unwrap().load_segments[0].memory_size,
            1u64 << 40
        );
    }
    #[test]
    fn valid_exec_entry_may_start_after_segment_base() {
        let mut b = fixture();
        b.extend_from_slice(&[0xc0, 3, 0x5f, 0xd6]);
        put(&mut b, 96, &8u64.to_le_bytes());
        put(&mut b, 24, &0x40104u64.to_le_bytes());
        assert!(inspect_elf64_aarch64(&b).is_ok());
    }
}
