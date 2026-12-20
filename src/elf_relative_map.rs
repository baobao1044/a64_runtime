//! Maps the narrow RELA profile from `elf_relative` into owned guest bytes.
//! No host pointers, host loader, constructors, or guest execution. Permissions
//! are final from the instant a segment enters the private address space. The
//! caller gets nothing unless the complete image maps successfully.

use crate::elf::{LoadSegment, PF_R, PF_W, PF_X, inspect_elf64_aarch64};
use crate::elf_relative::{RelativeError, RelativeWrite, plan_relative};
use crate::guest_mem::{GuestMemory, MAX_MAPPED_BYTES, MAX_REGIONS, MemError, Perms};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelativeMapError {
    Plan(RelativeError),
    Memory(MemError),
    Unsupported(&'static str),
}
impl fmt::Display for RelativeMapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plan(e) => e.fmt(f),
            Self::Memory(e) => e.fmt(f),
            Self::Unsupported(s) => f.write_str(s),
        }
    }
}
impl std::error::Error for RelativeMapError {}
impl From<MemError> for RelativeMapError {
    fn from(e: MemError) -> Self {
        Self::Memory(e)
    }
}
use RelativeMapError::Unsupported as Bad;
type R<T> = Result<T, RelativeMapError>;

const PAGE: u64 = 4096;
const GNU_RELRO: u32 = 0x6474_e552;

fn add(a: u64, b: u64) -> R<u64> {
    a.checked_add(b).ok_or(Bad("address or size overflow"))
}
fn us(v: u64) -> R<usize> {
    usize::try_from(v).map_err(|_| Bad("offset too large"))
}
fn span(b: &[u8], off: u64, size: u64) -> R<&[u8]> {
    b.get(us(off)?..us(add(off, size)?)?)
        .ok_or(Bad("invalid file span"))
}
// Called only with complete checked ELF header or phdr records.
fn w16(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes(b[i..i + 2].try_into().unwrap())
}
fn w32(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}
fn w64(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}

/// For now a PT_GNU_RELRO must exactly describe one whole readable/writable
/// LOAD. No second nonempty LOAD may touch a page sealed by that header.
/// Reject partial ranges and ambiguous layouts rather than publish them RW.
fn whole_relro(bytes: &[u8], loads: &[LoadSegment]) -> R<Option<u64>> {
    let h = span(bytes, 0, 64)?;
    let table = span(bytes, w64(h, 32), u64::from(w16(h, 56)) * 56)?;
    let mut seal = None;
    for p in table.as_chunks::<56>().0 {
        if w32(p, 0) != GNU_RELRO {
            continue;
        }
        let (va, off, fs, ms) = (w64(p, 16), w64(p, 8), w64(p, 32), w64(p, 40));
        if w32(p, 4) != PF_R || ms == 0 || seal.replace(va).is_some() {
            return Err(Bad("invalid or repeated GNU_RELRO"));
        }
        if !loads.iter().any(|s| {
            s.flags == (PF_R | PF_W)
                && s.virtual_address == va
                && s.file_offset == off
                && s.file_size == fs
                && s.memory_size == ms
        }) {
            return Err(Bad("GNU_RELRO must cover a whole writable LOAD"));
        }
        let first = va / PAGE;
        let last = add(va, ms - 1)? / PAGE;
        for s in loads
            .iter()
            .filter(|s| s.memory_size != 0 && s.virtual_address != va)
        {
            let other_last = add(s.virtual_address, s.memory_size - 1)? / PAGE;
            if s.virtual_address / PAGE <= last && other_last >= first {
                return Err(Bad("another LOAD shares a GNU_RELRO page"));
            }
        }
    }
    Ok(seal)
}

fn check_budget_and_pages(loads: &[LoadSegment]) -> R<()> {
    let mut bytes = 0u64;
    let mut count = 0usize;
    // Sorted nonempty LOADs cannot overlap in bytes (ELF inspector).
    // On a shared boundary page retain all prior touching LOAD flags, so a
    // small intervening R-only LOAD cannot hide a W/X conflict.
    let mut previous_page: Option<(u64, u32)> = None;
    for s in loads.iter().filter(|s| s.memory_size != 0) {
        count += 1;
        bytes = add(bytes, s.memory_size)?;
        if count > MAX_REGIONS {
            return Err(MemError::RegionLimit.into());
        }
        if bytes > MAX_MAPPED_BYTES as u64 {
            return Err(MemError::MemoryLimit.into());
        }
        let first = s.virtual_address / PAGE;
        let last = add(s.virtual_address, s.memory_size - 1)? / PAGE;
        let flags = match previous_page {
            Some((p, prior)) if p == first => prior | s.flags,
            _ => s.flags,
        };
        if flags & (PF_W | PF_X) == (PF_W | PF_X) {
            return Err(Bad("writable and executable LOADs share a guest page"));
        }
        previous_page = Some((last, if last == first { flags } else { s.flags }));
    }
    Ok(())
}

/// Load one bounded, symbol-free ET_DYN image at its guest load bias.
/// Only explicit R_AARCH64_RELATIVE is handled. The caller never observes
/// unpatched bytes or a temporarily writable RELRO area. Ordinary data LOADs
/// without RELRO remain writable; non-LOAD gaps remain unmapped.
pub fn map_relative_image(bytes: &[u8], base: u64) -> R<GuestMemory> {
    let image =
        inspect_elf64_aarch64(bytes).map_err(|e| RelativeMapError::Plan(RelativeError::Elf(e)))?;
    let loads = &image.load_segments;
    check_budget_and_pages(loads)?;
    let seal = whole_relro(bytes, loads)?;
    let mut plan = plan_relative(bytes, base).map_err(RelativeMapError::Plan)?;
    plan.sort_unstable_by_key(|w| w.addr);
    let mut remaining = plan.as_slice();
    let mut memory = GuestMemory::new();
    for s in loads.iter().filter(|s| s.memory_size != 0) {
        let va = add(base, s.virtual_address)?;
        let end = add(va, s.memory_size)?;
        let count = remaining.partition_point(|w| w.addr < end);
        let (here, rest) = remaining.split_at(count);
        remaining = rest;
        let perms = Perms::from_flags(
            s.flags & PF_R != 0,
            s.flags & PF_W != 0 && seal != Some(s.virtual_address),
            s.flags & PF_X != 0,
        )?;
        let file = span(bytes, s.file_offset, s.file_size)?;
        // Map unchanged LOADs directly. Only allocate an intermediate copy for
        // a LOAD with writes, and only as far as the last initialized byte.
        if let Some(last) = here.last() {
            if s.flags & PF_W == 0 || s.flags & PF_X != 0 {
                return Err(Bad("nonwritable or executable relocation destination"));
            }
            let delta =
                |w: &RelativeWrite| w.addr.checked_sub(va).ok_or(Bad("relocation in load gap"));
            let initialized = add(delta(last)?, 8)?.max(s.file_size);
            if initialized > s.memory_size {
                return Err(Bad("relocation crosses LOAD end"));
            }
            let len = us(initialized)?;
            let mut staged = Vec::new();
            staged
                .try_reserve_exact(len)
                .map_err(|_| MemError::AllocationFailed)?;
            staged.extend_from_slice(file);
            staged.resize(len, 0);
            for w in here {
                let offset = us(delta(w)?)?;
                let dst = staged
                    .get_mut(offset..)
                    .and_then(|b| b.get_mut(..8))
                    .ok_or(Bad("relocation outside staged LOAD"))?;
                dst.copy_from_slice(&w.value.to_le_bytes());
            }
            memory.map(va, us(s.memory_size)?, perms, &staged)?;
        } else {
            memory.map(va, us(s.memory_size)?, perms, file)?;
        }
    }
    if !remaining.is_empty() {
        return Err(Bad("relocation beyond all LOADs"));
    }
    Ok(memory)
}

#[cfg(test)]
mod tests {
    use super::*;
    const FIX: &[u8] = include_bytes!("../fixtures/relative/librelative.so");
    const BASE: u64 = 0x4000_0000;
    // The owned default binary intentionally has no RELRO. Replace a non-load
    // header with one describing the data LOAD so we can exercise sealing.
    fn with_relro() -> (Vec<u8>, usize) {
        let mut b = FIX.to_vec();
        let start = w64(&b, 32) as usize;
        let n = w16(&b, 56) as usize;
        let headers: Vec<usize> = (0..n).map(|i| start + i * 56).collect();
        let from = *headers
            .iter()
            .find(|&&p| w32(&b, p) == 1 && w32(&b, p + 4) == (PF_R | PF_W))
            .unwrap();
        let to = *headers
            .iter()
            .find(|&&p| matches!(w32(&b, p), 0 | 6 | 0x6474_e551))
            .unwrap();
        b.copy_within(from..from + 56, to);
        b[to..to + 4].copy_from_slice(&GNU_RELRO.to_le_bytes());
        b[to + 4..to + 8].copy_from_slice(&PF_R.to_le_bytes());
        (b, to)
    }
    #[test]
    fn target_is_patched_before_whole_relro_is_sealed() {
        let (b, _) = with_relro();
        let mut m = map_relative_image(&b, BASE).unwrap();
        let slot = BASE + 0x20228;
        assert_eq!(m.read_u64(slot), Ok(BASE + 0x218));
        assert!(matches!(
            m.write_u64(slot, 0),
            Err(MemError::PermissionDenied { .. })
        ));
        assert_eq!(m.read_u64(slot), Ok(BASE + 0x218));
    }
    #[test]
    fn partial_or_zero_relro_rejected_instead_of_ignored() {
        let (b, p) = with_relro();
        for size in [0u64, 8] {
            let mut bad = b.clone();
            bad[p + 32..p + 40].copy_from_slice(&size.to_le_bytes());
            bad[p + 40..p + 48].copy_from_slice(&size.to_le_bytes());
            assert!(map_relative_image(&bad, BASE).is_err());
        }
    }
    fn load(va: u64, len: u64, flags: u32) -> LoadSegment {
        LoadSegment {
            file_offset: 0,
            virtual_address: va,
            file_size: 0,
            memory_size: len,
            alignment: 1,
            flags,
        }
    }
    #[test]
    fn boundary_page_accumulates_even_across_intervening_readonly_load() {
        let parts = [
            load(0x1000, 4, PF_W | PF_R),
            load(0x1100, 4, PF_R),
            load(0x1200, 4, PF_X | PF_R),
        ];
        assert!(check_budget_and_pages(&parts).is_err());
        let parts = [
            load(0x1000, 4096, PF_W | PF_R),
            load(0x2000, 4, PF_X | PF_R),
        ];
        assert!(check_budget_and_pages(&parts).is_ok());
    }
    #[test]
    fn check_total_budget_before_any_segment_allocation() {
        let parts = [
            load(0, MAX_MAPPED_BYTES as u64, PF_R),
            load(MAX_MAPPED_BYTES as u64, 1, PF_R),
        ];
        assert_eq!(
            check_budget_and_pages(&parts),
            Err(RelativeMapError::Memory(MemError::MemoryLimit))
        );
    }
}
