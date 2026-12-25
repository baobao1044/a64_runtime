//! Small per-session guest allocator. Anonymous RW guest allocations only;
//! no host pointers, host heap controls, permission upgrades, libc, or syscalls.
use crate::guest_mem::{GuestMemory, MemError, Perms};
use std::fmt;

pub const MAX_ALLOC_BYTES: u64 = 4096;
pub const MAX_LIVE_BYTES: u64 = 64 * 1024;
const MAX_BLOCKS: usize = 64;
const MAX_SPAN: u64 = 16 * 1024 * 1024;
const ALIGNMENT: u64 = 16;
const GUARD_BYTES: u64 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArenaError {
    InvalidArena,
    InvalidFree,
    Memory(MemError),
}
impl fmt::Display for ArenaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArena => f.write_str("invalid guest heap extent"),
            Self::InvalidFree => f.write_str("free requires an active allocation base"),
            Self::Memory(e) => e.fmt(f),
        }
    }
}
impl std::error::Error for ArenaError {}

#[derive(Debug)]
pub struct GuestArena {
    memory: GuestMemory,
    blocks: [Option<(u64, usize)>; MAX_BLOCKS],
    end: u64,
    next: u64,
    live: u64,
}

impl GuestArena {
    pub fn new(base: u64, span: u64) -> Result<Self, ArenaError> {
        Self::with_memory(GuestMemory::new(), base, span)
    }

    /// Adopt one address space, retaining exclusive ownership. The entire
    /// arena extent (including guard gaps) must be unmapped beforehand.
    pub fn with_memory(memory: GuestMemory, base: u64, span: u64) -> Result<Self, ArenaError> {
        if base == 0 || !base.is_multiple_of(ALIGNMENT) || !(32..=MAX_SPAN).contains(&span) {
            return Err(ArenaError::InvalidArena);
        }
        let end = base.checked_add(span).ok_or(ArenaError::InvalidArena)?;
        memory
            .ensure_unmapped(base, span as usize)
            .map_err(ArenaError::Memory)?;
        Ok(Self {
            memory,
            blocks: [None; MAX_BLOCKS],
            end,
            next: base,
            live: 0,
        })
    }

    /// Narrow fixture policy: zero/oversize/quota/VA exhaustion returns NULL.
    /// A successful allocation is zeroed, non-executable, and never reused.
    pub fn malloc(&mut self, n: u64) -> Result<u64, ArenaError> {
        if n == 0 || n > MAX_ALLOC_BYTES {
            return Ok(0);
        }
        let Some(new_live) = self.live.checked_add(n).filter(|&v| v <= MAX_LIVE_BYTES) else {
            return Ok(0);
        };
        let Some(slot) = self.blocks.iter().position(Option::is_none) else {
            return Ok(0);
        };
        let Some(next) = self
            .next
            .checked_add(n)
            .and_then(|end| end.checked_add(GUARD_BYTES + ALIGNMENT - 1))
            .map(|end| end & !(ALIGNMENT - 1))
            .filter(|&end| end <= self.end)
        else {
            return Ok(0);
        };
        let len = usize::try_from(n).map_err(|_| ArenaError::InvalidArena)?;
        let base = self.next;
        self.memory
            .map(base, len, Perms::READ_WRITE, &[])
            .map_err(ArenaError::Memory)?;
        self.blocks[slot] = Some((base, len));
        self.live = new_live;
        self.next = next;
        Ok(base)
    }

    /// NULL is a no-op; invalid/interior/stale addresses leave memory unchanged.
    pub fn free(&mut self, addr: u64) -> Result<(), ArenaError> {
        if addr == 0 {
            return Ok(());
        }
        let (slot, (_, len)) = self
            .blocks
            .iter()
            .copied()
            .enumerate()
            .find_map(|(i, entry)| {
                entry
                    .filter(|&(base, _)| base == addr)
                    .map(|entry| (i, entry))
            })
            .ok_or(ArenaError::InvalidFree)?;
        self.memory
            .unmap_exact(addr, len)
            .map_err(ArenaError::Memory)?;
        self.blocks[slot] = None;
        self.live -= len as u64;
        Ok(())
    }

    /// Trusted internal interpreter borrows; only the arena may map/unmap heap blocks.
    pub(crate) fn memory(&self) -> &GuestMemory {
        &self.memory
    }
    pub(crate) fn memory_mut(&mut self) -> &mut GuestMemory {
        &mut self.memory
    }
    pub fn read(&self, addr: u64, output: &mut [u8]) -> Result<(), MemError> {
        self.memory().read(addr, output)
    }
    pub fn write(&mut self, addr: u64, bytes: &[u8]) -> Result<(), MemError> {
        self.memory_mut().write(addr, bytes)
    }
    pub fn live_bytes(&self) -> u64 {
        self.live
    }
    pub fn allocated_count(&self) -> usize {
        self.blocks.iter().flatten().count()
    }
    pub fn block_size(&self, addr: u64) -> Option<usize> {
        self.blocks
            .iter()
            .flatten()
            .find(|&&(base, _)| base == addr)
            .map(|&(_, len)| len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x1_4000_0000;

    #[test]
    fn full_width_address_alignment_guards_and_release() {
        let mut arena = GuestArena::new(BASE, MAX_SPAN).unwrap();
        let a = arena.malloc(31).unwrap();
        let b = arena.malloc(2).unwrap();
        assert_eq!(a, BASE);
        assert_eq!(b % ALIGNMENT, 0);
        assert!(b - (a + 31) >= GUARD_BYTES);
        let mut zero = [7; 31];
        arena.read(a, &mut zero).unwrap();
        assert_eq!(zero, [0; 31]);
        assert!(arena.write(a + 30, &[1, 2]).is_err());
        arena.read(a, &mut zero).unwrap();
        assert_eq!(zero, [0; 31]);
        arena.write(b, b"OK").unwrap();
        assert_eq!(arena.free(b + 1), Err(ArenaError::InvalidFree));
        arena.free(a).unwrap();
        assert!(arena.read(a, &mut zero).is_err());
        assert_eq!(arena.free(a), Err(ArenaError::InvalidFree));
        let mut data = [0; 2];
        arena.read(b, &mut data).unwrap();
        assert_eq!(&data, b"OK");
        assert!(arena.malloc(1).unwrap() > b);
    }

    #[test]
    fn live_quota_and_fresh_guest_spaces_remain_separate() {
        let mut a = GuestArena::new(BASE, MAX_SPAN).unwrap();
        let mut b = GuestArena::new(BASE, MAX_SPAN).unwrap();
        assert_eq!(a.malloc(0).unwrap(), 0);
        assert_eq!(a.malloc(MAX_ALLOC_BYTES + 1).unwrap(), 0);
        assert_eq!(a.free(0), Ok(()));
        let a0 = a.malloc(MAX_ALLOC_BYTES).unwrap();
        let b0 = b.malloc(MAX_ALLOC_BYTES).unwrap();
        assert_eq!(a0, b0);
        a.write(a0, b"x").unwrap();
        let mut byte = [7];
        b.read(b0, &mut byte).unwrap();
        assert_eq!(byte, [0]);
        for _ in 1..(MAX_LIVE_BYTES / MAX_ALLOC_BYTES) {
            assert_ne!(a.malloc(MAX_ALLOC_BYTES).unwrap(), 0);
        }
        assert_eq!(a.live_bytes(), MAX_LIVE_BYTES);
        assert_eq!(a.malloc(1).unwrap(), 0);
        a.free(a0).unwrap();
        assert!(a.malloc(MAX_ALLOC_BYTES).unwrap() > a0);
        assert_eq!(b.allocated_count(), 1);
    }

    #[test]
    fn numeric_span_exhaustion_is_separate_from_live_quota() {
        let mut arena = GuestArena::new(BASE, 64).unwrap();
        assert_eq!(arena.malloc(16).unwrap(), BASE);
        assert_eq!(arena.malloc(16).unwrap(), BASE + 32);
        arena.free(BASE).unwrap();
        assert_eq!(arena.malloc(1).unwrap(), 0);
        assert!(GuestArena::new(0, 64).is_err());
        assert!(GuestArena::new(u64::MAX - 15, 64).is_err());
    }
}
