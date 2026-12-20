//! Small, deterministic C-ABI memory primitive for owned guest fixtures.
//! Every address is a guest integer; no host pointer or native libc is used.
//! This module does not dispatch imports, enter guest code, or model syscalls.

use crate::guest_mem::{GuestMemory, MemError};
use std::fmt;

pub const MAX_MEMCPY_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestCAbiError {
    CopyLimit { count: u64 },
    AddressOverflow,
    Overlap,
    Memory(MemError),
}
impl fmt::Display for GuestCAbiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CopyLimit { count } => write!(
                f,
                "guest memcpy count {count} exceeds fixture limit {MAX_MEMCPY_BYTES}",
            ),
            Self::AddressOverflow => f.write_str("guest memcpy range overflows its address space"),
            Self::Overlap => f.write_str("guest memcpy source and destination overlap"),
            Self::Memory(e) => e.fmt(f),
        }
    }
}
impl std::error::Error for GuestCAbiError {}

// An explicit, testable subset of the C library contract: zero bytes is a
// guest no-op (including at unmapped addresses); nonzero copies require
// readable/writable, non-overlapping checked ranges. This is not memmove.

/// Copy at most 4,096 bytes between disjoint guest ranges and return the
/// original, full-width guest destination. On error neither range is changed.
pub fn guest_memcpy(
    memory: &mut GuestMemory,
    dst: u64,
    src: u64,
    count: u64,
) -> Result<u64, GuestCAbiError> {
    use GuestCAbiError::{AddressOverflow, CopyLimit, Memory, Overlap};
    if count == 0 {
        return Ok(dst);
    }
    if count > MAX_MEMCPY_BYTES as u64 {
        return Err(CopyLimit { count });
    }
    let src_end = src.checked_add(count).ok_or(AddressOverflow)?;
    let dst_end = dst.checked_add(count).ok_or(AddressOverflow)?;
    if src < dst_end && dst < src_end {
        return Err(Overlap);
    }
    // Fixed scratch capacity, never derived from an unbounded guest request.
    // GuestMemory::read rejects incomplete/unreadable ranges before filling
    // scratch; GuestMemory::write checks every byte before committing any.
    let mut scratch = [0u8; MAX_MEMCPY_BYTES];
    let bytes = &mut scratch[..count as usize];
    memory.read(src, bytes).map_err(Memory)?;
    memory.write(dst, bytes).map_err(Memory)?;
    Ok(dst)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest_mem::{Access, Perms};

    const SRC: u64 = 0x1_0000_0ffc;
    const DST: u64 = 0x2_0000_0ffc;
    const DATA: [u8; 6] = [0xff, 0, 1, 0x80, 0, 0x5a];
    fn bytes<const N: usize>(mem: &GuestMemory, addr: u64) -> [u8; N] {
        let mut out = [0; N];
        mem.read(addr, &mut out).unwrap();
        out
    }

    #[test]
    fn copies_binary_across_two_pages_and_keeps_guards_and_full_return_pointer() {
        let mut mem = GuestMemory::new();
        mem.map(SRC, 4, Perms::READ, &DATA[..4]).unwrap();
        mem.map(SRC + 4, 2, Perms::READ, &DATA[4..]).unwrap();
        mem.map(DST - 1, 5, Perms::READ_WRITE, &[0xcc; 5]).unwrap();
        mem.map(DST + 4, 3, Perms::READ_WRITE, &[0xcc; 3]).unwrap();
        assert_eq!(guest_memcpy(&mut mem, DST, SRC, 6), Ok(DST));
        assert_eq!(bytes::<6>(&mem, SRC), DATA);
        assert_eq!(
            bytes::<8>(&mem, DST - 1),
            [0xcc, 0xff, 0, 1, 0x80, 0, 0x5a, 0xcc]
        );
    }

    #[test]
    fn zero_count_does_not_validate_or_touch_addresses_or_map_memory() {
        let mut mem = GuestMemory::new();
        assert_eq!(guest_memcpy(&mut mem, u64::MAX, u64::MAX, 0), Ok(u64::MAX));
        assert_eq!((mem.region_count(), mem.mapped_bytes()), (0, 0));
    }

    #[test]
    fn cap_allows_exact_limit_and_checks_overflow_before_memory_access() {
        let mut mem = GuestMemory::new();
        let data = [0x3c; MAX_MEMCPY_BYTES];
        mem.map(0x1000, MAX_MEMCPY_BYTES, Perms::READ, &data)
            .unwrap();
        mem.map(0x2000, MAX_MEMCPY_BYTES, Perms::READ_WRITE, &[])
            .unwrap();
        assert_eq!(
            guest_memcpy(&mut mem, 0x2000, 0x1000, MAX_MEMCPY_BYTES as u64),
            Ok(0x2000)
        );
        assert_eq!(bytes::<MAX_MEMCPY_BYTES>(&mem, 0x2000), data);
        let count = MAX_MEMCPY_BYTES as u64 + 1;
        assert_eq!(
            guest_memcpy(&mut mem, u64::MAX, 0, count),
            Err(GuestCAbiError::CopyLimit { count })
        );
        assert_eq!(
            guest_memcpy(&mut mem, 0x2000, u64::MAX - 1, 2),
            Err(GuestCAbiError::AddressOverflow)
        );
        assert_eq!(
            guest_memcpy(&mut mem, u64::MAX - 1, 0x1000, 2),
            Err(GuestCAbiError::AddressOverflow)
        );
        assert_eq!(bytes::<MAX_MEMCPY_BYTES>(&mem, 0x2000), data);
    }

    #[test]
    fn overlap_is_refused_in_both_directions_but_adjacency_is_legal() {
        let mut mem = GuestMemory::new();
        mem.map(0x1000, 8, Perms::READ_WRITE, b"abcdefgh").unwrap();
        for (dst, src) in [(0x1000, 0x1000), (0x1002, 0x1000), (0x1000, 0x1002)] {
            assert_eq!(
                guest_memcpy(&mut mem, dst, src, 4),
                Err(GuestCAbiError::Overlap)
            );
            assert_eq!(bytes::<8>(&mem, 0x1000), *b"abcdefgh");
        }
        assert_eq!(guest_memcpy(&mut mem, 0x1004, 0x1000, 4), Ok(0x1004));
        assert_eq!(bytes::<8>(&mem, 0x1000), *b"abcdabcd");
    }

    #[test]
    fn inaccessible_source_tail_leaves_whole_destination_unchanged() {
        let mut mem = GuestMemory::new();
        mem.map(SRC, 4, Perms::READ, &DATA[..4]).unwrap();
        mem.map(SRC + 4, 2, Perms::WRITE, &DATA[4..]).unwrap();
        mem.map(DST, 6, Perms::READ_WRITE, &[0xcc; 6]).unwrap();
        assert_eq!(
            guest_memcpy(&mut mem, DST, SRC, 6),
            Err(GuestCAbiError::Memory(MemError::PermissionDenied {
                address: SRC + 4,
                access: Access::Read,
            })),
        );
        assert_eq!(bytes::<6>(&mem, DST), [0xcc; 6]);
    }

    #[test]
    fn denied_and_unmapped_destination_tails_never_change_the_writable_prefix() {
        for map_tail in [false, true] {
            let mut mem = GuestMemory::new();
            mem.map(SRC, 6, Perms::READ, &DATA).unwrap();
            mem.map(DST, 4, Perms::READ_WRITE, &[0xcc; 4]).unwrap();
            let error = if map_tail {
                mem.map(DST + 4, 2, Perms::READ, &[0xcc; 2]).unwrap();
                MemError::PermissionDenied {
                    address: DST + 4,
                    access: Access::Write,
                }
            } else {
                MemError::Unmapped { address: DST + 4 }
            };
            assert_eq!(
                guest_memcpy(&mut mem, DST, SRC, 6),
                Err(GuestCAbiError::Memory(error))
            );
            assert_eq!(bytes::<4>(&mem, DST), [0xcc; 4]);
            if map_tail {
                assert_eq!(bytes::<2>(&mem, DST + 4), [0xcc; 2]);
            }
            assert_eq!(bytes::<6>(&mem, SRC), DATA);
        }
    }

    #[test]
    fn equal_addresses_in_fresh_guest_spaces_do_not_alias() {
        let make = |value| {
            let mut mem = GuestMemory::new();
            mem.map(SRC, 4, Perms::READ, &[value; 4]).unwrap();
            mem.map(DST, 4, Perms::READ_WRITE, &[0xcc; 4]).unwrap();
            mem
        };
        let mut a = make(0x11);
        let mut b = make(0x22);
        assert_eq!(guest_memcpy(&mut a, DST, SRC, 4), Ok(DST));
        assert_eq!(bytes::<4>(&b, DST), [0xcc; 4]);
        assert_eq!(guest_memcpy(&mut b, DST, SRC, 4), Ok(DST));
        assert_eq!(bytes::<4>(&a, DST), [0x11; 4]);
        assert_eq!(bytes::<4>(&b, DST), [0x22; 4]);
    }
}
