//! Bounded AArch64 guest address space. Guest addresses are integers, never host pointers.
//! Mappings are half-open; the exclusive end must fit in u64. The highest representable
//! byte address is therefore deliberately left unmappable. Memory is held in ordinary
//! byte vectors (including RX guest mappings); nothing here executes bytes on the host.
//! Data accesses may be unaligned. Instruction fetches are 4 bytes and must be 4-aligned.
//! Adjacent mappings may be crossed if the requested access is permitted by each.
//! Empty reads/writes are no-ops, even at unmapped addresses.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_CODE_GEN: AtomicU64 = AtomicU64::new(1);

fn next_code_gen() -> u64 {
    NEXT_CODE_GEN.fetch_add(1, Ordering::Relaxed)
}

/// Caps apply to each address space, independent of the numerical guest addresses.
/// Set to 256 MiB so large real-world AArch64 shared objects (e.g. ~123 MiB VA span) fit
/// within a bounded address space while retaining strict W^X and overflow checks.
pub const MAX_MAPPED_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_REGIONS: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Access {
    Read,
    Write,
    Execute,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemError {
    EmptyRegion,
    AddressOverflow,
    InitializerTooLong,
    WriteExecuteConflict,
    Overlap,
    NotExactRegion { base: u64, len: usize },
    RegionLimit,
    MemoryLimit,
    AllocationFailed,
    Unmapped { address: u64 },
    PermissionDenied { address: u64, access: Access },
    UnalignedFetch { address: u64 },
}

impl fmt::Display for MemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyRegion => f.write_str("cannot map a zero-length region"),
            Self::AddressOverflow => f.write_str("guest address range overflows u64"),
            Self::InitializerTooLong => f.write_str("initializer exceeds mapping"),
            Self::WriteExecuteConflict => {
                f.write_str("guest mapping cannot be writable and executable")
            }
            Self::Overlap => f.write_str("overlapping guest mappings"),
            Self::NotExactRegion { base, len } => {
                write!(f, "no exact guest mapping at {base:#x} with length {len}")
            }
            Self::RegionLimit => f.write_str("guest region count limit exceeded"),
            Self::MemoryLimit => f.write_str("mapped guest memory limit exceeded"),
            Self::AllocationFailed => f.write_str("could not allocate guest backing storage"),
            Self::Unmapped { address } => write!(f, "unmapped guest address {address:#x}"),
            Self::PermissionDenied { address, access } => {
                write!(f, "guest {access:?} denied at {address:#x}")
            }
            Self::UnalignedFetch { address } => {
                write!(f, "unaligned AArch64 fetch at {address:#x}")
            }
        }
    }
}

impl std::error::Error for MemError {}

/// Fields are private so W+X cannot be constructed by callers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Perms(u8);

impl Perms {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1);
    pub const WRITE: Self = Self(2);
    pub const READ_WRITE: Self = Self(3);
    pub const EXECUTE: Self = Self(4);
    pub const READ_EXECUTE: Self = Self(5);

    pub fn from_flags(read: bool, write: bool, execute: bool) -> Result<Self, MemError> {
        if write && execute {
            return Err(MemError::WriteExecuteConflict);
        }
        Ok(Self(
            u8::from(read) | (u8::from(write) << 1) | (u8::from(execute) << 2),
        ))
    }

    fn allows(self, access: Access) -> bool {
        self.0
            & match access {
                Access::Read => 1,
                Access::Write => 2,
                Access::Execute => 4,
            }
            != 0
    }
}

#[derive(Debug)]
struct Region {
    base: u64,
    end: u64,
    perms: Perms,
    bytes: Vec<u8>,
}

#[derive(Debug)]
pub struct GuestMemory {
    regions: Vec<Region>, // ascending base, disjoint, never empty regions
    mapped: usize,
    code_gen: u64,
}

impl Default for GuestMemory {
    fn default() -> Self {
        Self {
            regions: Vec::new(),
            mapped: 0,
            code_gen: next_code_gen(),
        }
    }
}

fn end_after(base: u64, len: usize) -> Result<u64, MemError> {
    let len = u64::try_from(len).map_err(|_| MemError::AddressOverflow)?;
    base.checked_add(len).ok_or(MemError::AddressOverflow)
}

impl GuestMemory {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn mapped_bytes(&self) -> usize {
        self.mapped
    }
    pub fn region_count(&self) -> usize {
        self.regions.len()
    }
    /// Incremented whenever an executable guest mapping is added or removed.
    pub fn code_generation(&self) -> u64 {
        self.code_gen
    }

    /// Initialize the mapping before applying guest permissions. The uninitialized
    /// suffix is always zero, including for read-only and executable mappings.
    pub fn map(
        &mut self,
        base: u64,
        len: usize,
        perms: Perms,
        initial: &[u8],
    ) -> Result<(), MemError> {
        if len == 0 {
            return Err(MemError::EmptyRegion);
        }
        let end = end_after(base, len)?;
        if initial.len() > len {
            return Err(MemError::InitializerTooLong);
        }
        if self.regions.len() >= MAX_REGIONS {
            return Err(MemError::RegionLimit);
        }
        let mapped = self
            .mapped
            .checked_add(len)
            .filter(|n| *n <= MAX_MAPPED_BYTES)
            .ok_or(MemError::MemoryLimit)?;
        let at = self.regions.partition_point(|r| r.base < base);
        if (at > 0 && self.regions[at - 1].end > base)
            || self.regions.get(at).is_some_and(|r| end > r.base)
        {
            return Err(MemError::Overlap);
        }

        self.regions
            .try_reserve(1)
            .map_err(|_| MemError::AllocationFailed)?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(len)
            .map_err(|_| MemError::AllocationFailed)?;
        bytes.extend_from_slice(initial);
        bytes.resize(len, 0);
        self.regions.insert(
            at,
            Region {
                base,
                end,
                perms,
                bytes,
            },
        );
        self.mapped = mapped;
        if perms.allows(Access::Execute) {
            self.code_gen = next_code_gen();
        }
        Ok(())
    }

    /// Check whether a nonempty guest extent is entirely unmapped, regardless
    /// of the permissions of existing mappings. The bounds are half-open:
    /// adjacency is not overlap. This check does not reserve the range.
    pub(crate) fn ensure_unmapped(&self, base: u64, len: usize) -> Result<(), MemError> {
        if len == 0 {
            return Err(MemError::EmptyRegion);
        }
        let end = end_after(base, len)?;
        // Disjoint nonempty regions are sorted by both their bases and ends.
        let first = self.regions.partition_point(|r| r.end <= base);
        if self.regions.get(first).is_some_and(|r| r.base < end) {
            return Err(MemError::Overlap);
        }
        Ok(())
    }

    /// Remove exactly one existing mapping. No splitting, merging, or
    /// permission changes are performed. Every failing call leaves the
    /// address space unchanged. The internal owner must check provenance
    /// (e.g. its allocator's active region table) before invoking this.
    pub(crate) fn unmap_exact(&mut self, base: u64, len: usize) -> Result<(), MemError> {
        if len == 0 {
            return Err(MemError::EmptyRegion);
        }
        let end = end_after(base, len)?;
        let wrong_region = MemError::NotExactRegion { base, len };
        let at = self
            .regions
            .binary_search_by_key(&base, |r| r.base)
            .map_err(|_| wrong_region)?;
        if self.regions[at].end != end {
            return Err(wrong_region);
        }
        // The exact validated region accounts for len bytes in mapped, and
        // Vec::remove shifts only records: all other region bytes are retained.
        let removed = self.regions.remove(at);
        self.mapped -= len;
        if removed.perms.allows(Access::Execute) {
            self.code_gen = next_code_gen();
        }
        Ok(())
    }

    /// Return a mutable host slice view descriptor for a single READ_WRITE (non-execute)
    /// guest region containing `addr`. Callers must ensure no overlapping borrows exist.
    pub(crate) fn rw_region_at(&mut self, addr: u64) -> Option<(u64, u64, *mut u8)> {
        let i = self.regions.partition_point(|r| r.end <= addr);
        let r = self.regions.get_mut(i)?;
        if r.base <= addr
            && r.perms.allows(Access::Read)
            && r.perms.allows(Access::Write)
            && !r.perms.allows(Access::Execute)
        {
            Some((r.base, r.end - r.base, r.bytes.as_mut_ptr()))
        } else {
            None
        }
    }

    /// Validate the entire range without allocating; on success, return its first mapping.
    fn check(&self, addr: u64, len: usize, access: Access) -> Result<usize, MemError> {
        let end = end_after(addr, len)?;
        let first = self.regions.partition_point(|r| r.end <= addr);
        let mut i = first;
        let mut cursor = addr;
        while cursor < end {
            let r = self
                .regions
                .get(i)
                .filter(|r| r.base <= cursor)
                .ok_or(MemError::Unmapped { address: cursor })?;
            if !r.perms.allows(access) {
                return Err(MemError::PermissionDenied {
                    address: cursor,
                    access,
                });
            }
            cursor = end.min(r.end);
            i += 1;
        }
        Ok(first)
    }

    /// Preflight an output span before an operation maps temporary guest memory.
    pub(crate) fn ensure_writable(&self, addr: u64, len: usize) -> Result<(), MemError> {
        self.check(addr, len, Access::Write).map(|_| ())
    }

    fn copy_out(&self, addr: u64, out: &mut [u8], access: Access) -> Result<(), MemError> {
        let mut i = self.check(addr, out.len(), access)?;
        let mut cursor = addr;
        let mut dest = out;
        while !dest.is_empty() {
            let r = &self.regions[i];
            // Subtraction is in range and bounded by the checked mapping's Vec length.
            let start = (cursor - r.base) as usize;
            let count = dest.len().min(r.bytes.len() - start);
            let (chunk, tail) = dest.split_at_mut(count);
            chunk.copy_from_slice(&r.bytes[start..start + count]);
            dest = tail;
            cursor += count as u64;
            i += 1;
        }
        Ok(())
    }

    /// Leaves out unchanged if any byte is unreadable or unmapped.
    pub fn read(&self, addr: u64, out: &mut [u8]) -> Result<(), MemError> {
        self.copy_out(addr, out, Access::Read)
    }

    /// Validate all pages before copying: a rejected store never changes its prefix.
    pub fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), MemError> {
        let mut i = self.check(addr, data.len(), Access::Write)?;
        let mut cursor = addr;
        let mut src = data;
        while !src.is_empty() {
            let r = &mut self.regions[i];
            let start = (cursor - r.base) as usize;
            let count = src.len().min(r.bytes.len() - start);
            let (chunk, tail) = src.split_at(count);
            r.bytes[start..start + count].copy_from_slice(chunk);
            src = tail;
            cursor += count as u64;
            i += 1;
        }
        Ok(())
    }

    /// Fetch one 32-bit little-endian guest instruction. Execute, not read, is required.
    pub fn fetch_u32(&self, addr: u64) -> Result<u32, MemError> {
        if !addr.is_multiple_of(4) {
            return Err(MemError::UnalignedFetch { address: addr });
        }
        let mut b = [0; 4];
        self.copy_out(addr, &mut b, Access::Execute)?;
        Ok(u32::from_le_bytes(b))
    }

    pub fn read_u32(&self, addr: u64) -> Result<u32, MemError> {
        let mut b = [0; 4];
        self.read(addr, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    pub fn read_u64(&self, addr: u64) -> Result<u64, MemError> {
        let mut b = [0; 8];
        self.read(addr, &mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    pub fn write_u32(&mut self, addr: u64, v: u32) -> Result<(), MemError> {
        self.write(addr, &v.to_le_bytes())
    }
    pub fn write_u64(&mut self, addr: u64, v: u64) -> Result<(), MemError> {
        self.write(addr, &v.to_le_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unmapped_extent_checks_whole_range_and_exact_adjacency() {
        let mut m = GuestMemory::new();
        m.map(0x1020, 8, Perms::READ, b"neighbor").unwrap();
        m.map(0x1010, 8, Perms::NONE, &[]).unwrap();
        // Stop right before, start right after, or fill the exact hole.
        for (base, len) in [(0x1000, 0x10), (0x1018, 8), (0x1028, 4)] {
            assert_eq!(m.ensure_unmapped(base, len), Ok(()));
        }
        // Includes a region with NONE permissions; permission does not affect
        // occupancy, including when both candidate endpoints are unmapped.
        for (base, len) in [
            (0x1010, 8),
            (0x1012, 1),
            (0x100f, 10),
            (0x1017, 10),
            (0x1018, 9),
        ] {
            assert_eq!(m.ensure_unmapped(base, len), Err(MemError::Overlap));
        }
        assert_eq!((m.region_count(), m.mapped_bytes()), (2, 16));
        let mut out = [0; 8];
        m.read(0x1020, &mut out).unwrap();
        assert_eq!(&out, b"neighbor");
    }

    #[test]
    fn unmapped_extent_rejects_bad_bounds_and_does_not_reserve() {
        let mut m = GuestMemory::new();
        assert_eq!(m.ensure_unmapped(0, 0), Err(MemError::EmptyRegion));
        assert_eq!(
            m.ensure_unmapped(u64::MAX, 1),
            Err(MemError::AddressOverflow)
        );
        assert_eq!(m.ensure_unmapped(u64::MAX - 1, 1), Ok(()));
        assert_eq!((m.region_count(), m.mapped_bytes()), (0, 0));
        m.map(u64::MAX - 1, 1, Perms::NONE, &[]).unwrap();
        assert_eq!(m.ensure_unmapped(u64::MAX - 1, 1), Err(MemError::Overlap));
    }

    #[test]
    fn exact_unmap_reclaims_owned_region_and_preserves_neighbors() {
        let mut m = GuestMemory::new();
        m.map(0x1004, 4, Perms::READ_WRITE, b"efgh").unwrap();
        m.map(0x1008, 4, Perms::READ_EXECUTE, b"ijkl").unwrap();
        m.map(0x1000, 4, Perms::READ, b"abcd").unwrap();
        assert_eq!(m.unmap_exact(0x1004, 4), Ok(()));
        assert_eq!((m.region_count(), m.mapped_bytes()), (2, 8));
        assert_eq!(m.read_u32(0x1000), Ok(u32::from_le_bytes(*b"abcd")));
        assert_eq!(m.fetch_u32(0x1008), Ok(u32::from_le_bytes(*b"ijkl")));
        let gap = Err(MemError::Unmapped { address: 0x1004 });
        assert_eq!(m.read_u32(0x1004), gap);
        assert_eq!(m.fetch_u32(0x1004), gap);
        assert_eq!(m.write_u32(0x1004, 1), gap.map(|_| ()));
        let mut out = [0xaa; 12];
        assert_eq!(m.read(0x1000, &mut out), gap.map(|_| ()));
        assert_eq!(out, [0xaa; 12]);
        // Space accounting returns to its prior total after a *new* region,
        // which only keeps its own initializer and zero suffix.
        m.map(0x1004, 4, Perms::READ, b"z").unwrap();
        assert_eq!((m.region_count(), m.mapped_bytes()), (3, 12));
        assert_eq!(m.read_u32(0x1004), Ok(u32::from_le_bytes(*b"z\0\0\0")));
    }

    #[test]
    fn invalid_unmaps_never_split_join_or_touch_original_mappings() {
        let mut m = GuestMemory::new();
        m.map(0x1000, 4, Perms::READ_WRITE, b"abcd").unwrap();
        m.map(0x1004, 4, Perms::READ_WRITE, b"efgh").unwrap();
        for (base, len) in [
            (0x1000, 3),
            (0x1001, 3),
            (0x1000, 8),
            (0x0ffc, 8),
            (0x1008, 4),
        ] {
            assert_eq!(
                m.unmap_exact(base, len),
                Err(MemError::NotExactRegion { base, len })
            );
        }
        assert_eq!(m.unmap_exact(0x1000, 0), Err(MemError::EmptyRegion));
        assert_eq!(
            m.unmap_exact(u64::MAX - 1, 2),
            Err(MemError::AddressOverflow)
        );
        let mut all = [0u8; 8];
        m.read(0x1000, &mut all).unwrap();
        assert_eq!(all, *b"abcdefgh");
        assert_eq!((m.region_count(), m.mapped_bytes()), (2, 8));
    }

    #[test]
    fn exact_unmap_does_not_affect_another_guest_address_space() {
        let (mut a, mut b) = (GuestMemory::new(), GuestMemory::new());
        a.map(0x1000, 4, Perms::READ_WRITE, b"left").unwrap();
        b.map(0x1000, 4, Perms::READ_WRITE, b"rite").unwrap();
        assert_eq!(a.unmap_exact(0x1000, 4), Ok(()));
        assert_eq!(
            a.unmap_exact(0x1000, 4),
            Err(MemError::NotExactRegion {
                base: 0x1000,
                len: 4
            })
        );
        assert_eq!(a.mapped_bytes(), 0);
        assert_eq!(b.read_u32(0x1000), Ok(u32::from_le_bytes(*b"rite")));
        assert_eq!(b.mapped_bytes(), 4);
    }

    #[test]
    fn map_is_zero_filled_and_out_of_order_insertions_preserve_lookup() {
        let mut m = GuestMemory::new();
        m.map(0x20, 4, Perms::READ, &[6, 7]).unwrap();
        m.map(0x10, 4, Perms::READ, &[1, 2, 3, 4]).unwrap();
        assert_eq!(m.read_u32(0x10), Ok(0x04030201));
        assert_eq!(m.read_u32(0x20), Ok(0x0706));
        assert_eq!((m.region_count(), m.mapped_bytes()), (2, 8));
    }

    #[test]
    fn overlapping_new_mappings_leave_old_data_alone() {
        let mut m = GuestMemory::new();
        m.map(8, 4, Perms::READ, &[1; 4]).unwrap();
        for (base, len) in [(6, 3), (8, 1), (9, 2), (11, 4), (4, 16)] {
            assert_eq!(
                m.map(base, len, Perms::READ_WRITE, &[]),
                Err(MemError::Overlap)
            );
        }
        assert_eq!(m.read_u32(8), Ok(0x01010101));
        assert_eq!(m.mapped_bytes(), 4);
    }

    #[test]
    fn guest_wx_is_rejected_and_execute_only_fetch_is_not_a_read() {
        for read in [false, true] {
            assert_eq!(
                Perms::from_flags(read, true, true),
                Err(MemError::WriteExecuteConflict)
            );
        }
        let mut m = GuestMemory::new();
        m.map(0, 4, Perms::EXECUTE, &[0xc0, 0x03, 0x5f, 0xd6])
            .unwrap();
        assert_eq!(m.fetch_u32(0), Ok(0xd65f03c0)); // RET
        assert_eq!(
            m.read_u32(0),
            Err(MemError::PermissionDenied {
                address: 0,
                access: Access::Read
            })
        );
        assert_eq!(
            m.write_u32(0, 0),
            Err(MemError::PermissionDenied {
                address: 0,
                access: Access::Write
            })
        );
        m.map(4, 4, Perms::READ_WRITE, &[]).unwrap();
        assert_eq!(
            m.fetch_u32(4),
            Err(MemError::PermissionDenied {
                address: 4,
                access: Access::Execute
            })
        );
        assert_eq!(m.fetch_u32(1), Err(MemError::UnalignedFetch { address: 1 }));
    }

    #[test]
    fn unaligned_data_can_cross_three_distinct_regions() {
        let mut m = GuestMemory::new();
        for (base, len) in [(3, 2), (0, 3), (5, 4)] {
            m.map(base, len, Perms::READ_WRITE, &[]).unwrap();
        }
        m.write_u64(1, 0x8877665544332211).unwrap();
        assert_eq!(m.read_u32(3), Ok(0x66554433));
        assert_eq!(m.read_u64(1), Ok(0x8877665544332211));
        let mut bytes = [0; 9];
        m.read(0, &mut bytes).unwrap();
        assert_eq!(bytes, [0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
    }

    #[test]
    fn cross_region_late_faults_do_not_modify_either_buffer() {
        let mut m = GuestMemory::new();
        m.map(0, 3, Perms::READ_WRITE, &[1, 2, 3]).unwrap();
        m.map(3, 2, Perms::NONE, &[]).unwrap();
        assert_eq!(
            m.write(1, &[9, 9, 9]),
            Err(MemError::PermissionDenied {
                address: 3,
                access: Access::Write
            })
        );
        let mut prefix = [0; 3];
        m.read(0, &mut prefix).unwrap();
        assert_eq!(prefix, [1, 2, 3]);
        let mut out = [0xff; 3];
        assert_eq!(
            m.read(2, &mut out),
            Err(MemError::PermissionDenied {
                address: 3,
                access: Access::Read
            })
        );
        assert_eq!(out, [0xff; 3]);
    }

    #[test]
    fn fetch_checks_the_second_mapping_too() {
        let mut m = GuestMemory::new();
        m.map(0, 2, Perms::READ_EXECUTE, &[0xc0, 3]).unwrap();
        m.map(2, 2, Perms::EXECUTE, &[0x5f, 0xd6]).unwrap();
        assert_eq!(m.fetch_u32(0), Ok(0xd65f03c0));
        m.map(4, 1, Perms::EXECUTE, &[0]).unwrap();
        m.map(5, 3, Perms::READ, &[0; 3]).unwrap();
        assert_eq!(
            m.fetch_u32(4),
            Err(MemError::PermissionDenied {
                address: 5,
                access: Access::Execute
            })
        );
    }

    #[test]
    fn gap_reports_first_missing_byte_and_store_is_atomic() {
        let mut m = GuestMemory::new();
        m.map(10, 2, Perms::READ_WRITE, &[1, 2]).unwrap();
        m.map(13, 2, Perms::READ_WRITE, &[4, 5]).unwrap();
        assert_eq!(
            m.write(10, &[9; 5]),
            Err(MemError::Unmapped { address: 12 })
        );
        let mut out = [0; 2];
        m.read(10, &mut out).unwrap();
        assert_eq!(out, [1, 2]);
        assert_eq!(m.read(8, &mut out), Err(MemError::Unmapped { address: 8 }));
        assert_eq!(
            m.read(15, &mut out),
            Err(MemError::Unmapped { address: 15 })
        );
    }

    #[test]
    fn address_overflow_empty_operations_and_limits_are_explicit() {
        let mut m = GuestMemory::new();
        assert_eq!(
            m.map(u64::MAX, 1, Perms::READ, &[]),
            Err(MemError::AddressOverflow)
        );
        m.map(u64::MAX - 2, 2, Perms::READ_WRITE, &[7, 8]).unwrap();
        assert_eq!(
            m.write(u64::MAX - 1, &[1, 2]),
            Err(MemError::AddressOverflow)
        );
        assert_eq!(
            m.read(u64::MAX - 1, &mut [0; 3]),
            Err(MemError::AddressOverflow)
        );
        assert_eq!(m.fetch_u32(u64::MAX - 3), Err(MemError::AddressOverflow));
        assert_eq!(m.write(u64::MAX, &[]), Ok(()));
        assert_eq!(m.read(u64::MAX, &mut []), Ok(()));
        assert_eq!(m.map(0, 0, Perms::READ, &[]), Err(MemError::EmptyRegion));
        assert_eq!(
            m.map(0, 1, Perms::READ, &[1, 2]),
            Err(MemError::InitializerTooLong)
        );
        assert_eq!(
            m.map(0, MAX_MAPPED_BYTES, Perms::READ, &[]),
            Err(MemError::MemoryLimit)
        );
        let mut out = [0; 2];
        m.read(u64::MAX - 2, &mut out).unwrap();
        assert_eq!(out, [7, 8]);
    }

    #[test]
    fn metadata_limit_is_independent_of_backing_byte_limit() {
        let mut m = GuestMemory::new();
        for i in 0..MAX_REGIONS {
            m.map(i as u64, 1, Perms::READ, &[]).unwrap();
        }
        assert_eq!(
            m.map(MAX_REGIONS as u64, 1, Perms::READ, &[]),
            Err(MemError::RegionLimit)
        );
        assert_eq!(m.mapped_bytes(), MAX_REGIONS);
    }
}
