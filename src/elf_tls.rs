//! Read-only plan for an owned, static AArch64 Variant I local-exec TLS
//! template. No thread, address space, relocation, DTV or Bionic TCB is
//! created here. The initialized prefix is borrowed from the ELF file.

use crate::elf::{ElfError, ElfKind, LoadSegment, PF_R, PF_W, inspect_elf64_aarch64};
use crate::elf_exec::{ElfRunError, static_tls_metadata};
use std::fmt;

const MAX_FILE: usize = 1024 * 1024;
const MAX_TLS: u64 = 4096;
const PT_TLS: u32 = 7;
const TCB_BYTES: u64 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticTlsTemplate<'a> {
    pub entry: u64,
    pub template: &'a [u8],
    /// Entire TLS data extent; bytes after the template must start at zero.
    pub mem_len: usize,
    /// PT_TLS alignment for the source layout and the guest thread pointer.
    pub alignment: u64,
    /// Guest byte distance from TP to the beginning of this TLS data.
    pub tp_offset: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaticTlsError {
    Elf(ElfError),
    Unsupported(&'static str),
    Metadata(ElfRunError),
}
impl fmt::Display for StaticTlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Elf(error) => error.fmt(f),
            Self::Unsupported(reason) => write!(f, "unsupported static TLS profile: {reason}"),
            Self::Metadata(error) => error.fmt(f),
        }
    }
}
impl std::error::Error for StaticTlsError {}
use StaticTlsError::Unsupported as Bad;
type R<T> = Result<T, StaticTlsError>;

fn add(a: u64, b: u64) -> R<u64> {
    a.checked_add(b).ok_or(Bad("address or range overflow"))
}
fn host_size(n: u64) -> R<usize> {
    usize::try_from(n).map_err(|_| Bad("range exceeds host size"))
}
fn span(b: &[u8], off: u64, len: u64) -> R<&[u8]> {
    b.get(host_size(off)?..host_size(add(off, len)?)?)
        .ok_or(Bad("file span outside image"))
}
// Called on a complete ELF header or fixed-width program header.
fn w16(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes(b[i..i + 2].try_into().unwrap())
}
fn w32(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}
fn w64(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}

#[derive(Clone, Copy)]
struct DeclaredTls {
    off: u64,
    va: u64,
    file_len: u64,
    mem_len: u64,
    alignment: u64,
}
impl DeclaredTls {
    fn read(p: &[u8]) -> R<Self> {
        let t = Self {
            off: w64(p, 8),
            va: w64(p, 16),
            file_len: w64(p, 32),
            mem_len: w64(p, 40),
            alignment: w64(p, 48),
        };
        if w32(p, 4) != PF_R {
            return Err(Bad("expected read-only PT_TLS header"));
        }
        if t.file_len == 0 || t.file_len > t.mem_len || t.mem_len > MAX_TLS {
            return Err(Bad("invalid or oversized PT_TLS extents"));
        }
        if !t.alignment.is_power_of_two()
            || t.alignment > MAX_TLS
            || !t.va.is_multiple_of(t.alignment)
            || !t.off.is_multiple_of(t.alignment)
        {
            return Err(Bad("unsupported PT_TLS alignment/congruence"));
        }
        add(t.va, t.mem_len)?;
        add(t.off, t.file_len)?;
        Ok(t)
    }
    fn load_index(self, loads: &[LoadSegment]) -> R<usize> {
        let mut containing = None;
        for (i, l) in loads.iter().enumerate() {
            if let Some(delta) = self.va.checked_sub(l.virtual_address)
                && matches!(l.flags, PF_R | DATA_RW)
                && delta <= l.file_size
                && self.file_len <= l.file_size - delta
                && delta <= l.memory_size
                && self.mem_len <= l.memory_size - delta
                && add(l.file_offset, delta)? == self.off
                && containing.replace(i).is_some()
            {
                return Err(Bad("multiple matching PT_LOAD templates"));
            }
        }
        containing.ok_or(Bad("PT_TLS needs one readable non-executable PT_LOAD with matching file and full memory ranges"))
    }
}
const DATA_RW: u32 = PF_R | PF_W;

fn overlaps(a: u64, n: u64, b: u64, m: u64) -> R<bool> {
    Ok(n != 0 && m != 0 && a < add(b, m)? && b < add(a, n)?)
}

/// Read the initialized TLS template from a supported static ET_EXEC image.
/// For this profile p_vaddr and p_offset must already be aligned to p_align.
/// That reduces the AArch64 SysV Variant I displacement to align_up(16,A).
/// The consumer must allocate guest-only space, zero the suffix, and separately
/// verify the code's final local-exec addressing and execution bounds.
pub fn inspect_static_tls(bytes: &[u8]) -> R<StaticTlsTemplate<'_>> {
    if bytes.len() > MAX_FILE {
        return Err(Bad("input exceeds fixture limit"));
    }
    let image = inspect_elf64_aarch64(bytes).map_err(StaticTlsError::Elf)?;
    if image.kind != ElfKind::Executable || image.entry == 0 {
        return Err(Bad("expected static ET_EXEC with nonzero entry"));
    }
    let h = &bytes[..64];
    let phoff = w64(h, 32);
    let ph_len = u64::from(w16(h, 56)) * 56;
    let mut declared = None;
    for p in span(bytes, phoff, ph_len)?.as_chunks::<56>().0 {
        if w32(p, 0) == PT_TLS && declared.replace(DeclaredTls::read(p)?).is_some() {
            return Err(Bad("multiple PT_TLS headers"));
        }
    }
    let t = declared.ok_or(Bad("PT_TLS missing"))?;
    let containing = t.load_index(&image.load_segments)?;
    let template = span(bytes, t.off, t.file_len)?;
    if overlaps(t.off, t.file_len, 0, 64)?
        || overlaps(t.off, t.file_len, phoff, ph_len)?
        || overlaps(t.off, t.file_len, w64(h, 40), u64::from(w16(h, 60)) * 64)?
    {
        return Err(Bad("PT_TLS template aliases ELF headers"));
    }
    for (i, load) in image.load_segments.iter().enumerate() {
        if i != containing && overlaps(t.off, t.file_len, load.file_offset, load.file_size)? {
            return Err(Bad("PT_TLS template aliases another PT_LOAD's file data"));
        }
    }
    static_tls_metadata(bytes).map_err(StaticTlsError::Metadata)?;

    // GNU/Linux AArch64 SysV Variant I: start with a 16-byte conceptual TCB,
    // then pad so the template is congruent to p_vaddr modulo p_align. We
    // deliberately accept only p_vaddr % p_align == 0. No real TCB is built.
    let mask = t.alignment - 1;
    let tp_offset = add(TCB_BYTES, mask)? & !mask;
    add(tp_offset, t.mem_len)?;
    Ok(StaticTlsTemplate {
        entry: image.entry,
        template,
        mem_len: host_size(t.mem_len)?,
        alignment: t.alignment,
        tp_offset,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const A: &[u8] = include_bytes!("../fixtures/arm_pt_tls/tls42.elf");
    const B: &[u8] = include_bytes!("../fixtures/arm_pt_tls/tls99.elf");
    const TLS: usize = 64 + 2 * 56;
    fn change(bytes: &mut [u8], offset: usize, word: u64) {
        bytes[offset..offset + 8].copy_from_slice(&word.to_le_bytes());
    }

    #[test]
    fn real_elf_template_and_bss_extent_are_separate() {
        for (bytes, value) in [(A, 42u32), (B, 99u32)] {
            let plan = inspect_static_tls(bytes).unwrap();
            assert_eq!(
                (plan.entry, plan.mem_len, plan.alignment, plan.tp_offset),
                (0x430000, 20, 32, 32)
            );
            assert_eq!(plan.template, &value.to_le_bytes());
            assert_eq!(plan.template.as_ptr(), bytes[0x2000..].as_ptr());
        }
    }

    #[test]
    fn rejects_invalid_extent_aliases_alignment_and_old_no_tls_profile() {
        let plain = include_bytes!("../fixtures/arm_tls/tls-read.elf");
        assert!(inspect_static_tls(plain).is_err());
        for (field, value) in [
            (8, 0),         // ELF header alias
            (8, 0x1000),    // RX bytes alias
            (8, 0x2001),    // incongruent file offset
            (16, 0x430000), // RX guest VA instead of TLS data LOAD
            (16, u64::MAX - 31),
            (32, 0),    // initial profile requires a file prefix
            (32, 5),    // longer than the backing LOAD's file prefix
            (40, 4097), // oversized virtual template
            (40, 21),   // longer than full memory in the backing LOAD
            (48, 0),
            (48, 24),
            (48, 8192),
        ] {
            let mut b = A.to_vec();
            change(&mut b, TLS + field, value);
            assert!(
                inspect_static_tls(&b).is_err(),
                "field {field}, value {value}"
            );
        }
        let mut b = A.to_vec();
        b[TLS + 4..TLS + 8].copy_from_slice(&5u32.to_le_bytes());
        assert!(inspect_static_tls(&b).is_err());
    }

    #[test]
    fn duplicate_tls_and_disallowed_runtime_metadata_fail() {
        let mut duplicate = A.to_vec();
        duplicate.copy_within(TLS..TLS + 56, TLS + 56);
        duplicate[56..58].copy_from_slice(&4u16.to_le_bytes());
        assert!(matches!(
            inspect_static_tls(&duplicate),
            Err(Bad("multiple PT_TLS headers"))
        ));

        let mut unsupported = A.to_vec();
        // A valid extra declaration is not needed for an unsupported header to fail.
        unsupported[TLS + 56..TLS + 60].copy_from_slice(&2u32.to_le_bytes());
        unsupported[56..58].copy_from_slice(&4u16.to_le_bytes());
        assert!(matches!(
            inspect_static_tls(&unsupported),
            Err(StaticTlsError::Metadata(_))
        ));
    }
}
