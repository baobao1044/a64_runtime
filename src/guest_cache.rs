//! Per-runtime O(1) hashed LRU of sealed, reusable native register blocks
//! backed by a pooled W^X RX slab arena.
//!
//! Keys are complete, ordered decoded instruction sequences (never just a PC or
//! a hash digest). Optional `(pc, code_gen)` fast-path indexing accelerates
//! repeated lookups while still validating exact instruction sequence matches.

use crate::guest_block::{self, BlockError, arena::CodeHandle, arena::RxArena};
use crate::guest_block_emit::emit_fast;
use crate::guest_cpu::CpuState;
use crate::guest_decode::{Instruction, Width};
use std::collections::HashMap;

pub const MAX_CACHE_ENTRIES: usize = 64;
pub const EXTENDED_MAX_CACHE_ENTRIES: usize = 4096;
pub const MAX_KEY_INSTRUCTIONS: usize = 64;
const ARENA_SLAB_BYTES: usize = 64 * 1024;
const ARENA_MAX_BYTES: usize = 16 * 1024 * 1024;

/// Saturating counters retained for the cache's lifetime, including after clear().
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheStats {
    /// Exact-key lookups found, whether or not that call could retire the block.
    pub hits: u64,
    /// All other requests, including invalid blocks and uncached executions.
    pub misses: u64,
    /// Entries displaced by successful insertion at capacity (not by clear).
    pub evictions: u64,
}

enum Bucket {
    One(usize),
    Many(Vec<usize>),
}

struct Entry {
    ops: Vec<Instruction>,
    hash: u64,
    code: CodeHandle,
    pc_gen: Option<(u64, u64)>,
    prev: Option<usize>,
    next: Option<usize>,
}

pub struct BlockCache {
    capacity: usize,
    // Arena-allocated slab storage shared across all cached blocks (no per-block VirtualAlloc).
    arena: RxArena,
    slots: Vec<Option<Entry>>,
    free: Vec<usize>,
    head: Option<usize>, // LRU
    tail: Option<usize>, // MRU
    live: usize,
    by_hash: HashMap<u64, Bucket>,
    by_pc_gen: HashMap<(u64, u64), usize>,
    stats: CacheStats,
}

#[inline]
fn hash_ops(ops: &[Instruction]) -> u64 {
    const K: u64 = 0x517c_c1b7_2722_0a95;
    let mut h = (ops.len() as u64).wrapping_mul(K);
    let mix = |h: &mut u64, v: u64| {
        *h = (*h ^ v).rotate_left(13).wrapping_mul(K);
    };
    for &op in ops {
        match op {
            Instruction::MovZ { width, rd, value } => {
                mix(
                    &mut h,
                    1 | ((width == Width::X64) as u64) << 8 | u64::from(rd) << 16,
                );
                mix(&mut h, value);
            }
            Instruction::AddSubImm {
                width,
                rd,
                rn,
                imm,
                sub,
                set_flags,
            } => {
                let tag = 2
                    | ((width == Width::X64) as u64) << 8
                    | ((sub as u64) << 9)
                    | ((set_flags as u64) << 10)
                    | (u64::from(rd) << 16)
                    | (u64::from(rn) << 24);
                mix(&mut h, tag);
                mix(&mut h, imm);
            }
            _ => mix(&mut h, 0xff),
        }
    }
    h
}

impl BlockCache {
    /// A capacity of zero disables retention, not execution. Large values are capped
    /// at `MAX_CACHE_ENTRIES` (64). Use `new_extended` for caches up to 4096 entries.
    pub fn new(capacity: usize) -> Self {
        Self::with_bound(capacity, MAX_CACHE_ENTRIES)
    }

    /// Extended cache allowing up to `EXTENDED_MAX_CACHE_ENTRIES` (4096) entries
    /// backed by the same pooled W^X RX slab allocator.
    pub fn new_extended(capacity: usize) -> Self {
        Self::with_bound(capacity, EXTENDED_MAX_CACHE_ENTRIES)
    }

    #[cfg(test)]
    fn with_arena_limit(capacity: usize, max_entries: usize, arena_max_bytes: usize) -> Self {
        Self {
            capacity: capacity.min(max_entries),
            arena: RxArena::new(ARENA_SLAB_BYTES, arena_max_bytes),
            slots: Vec::new(),
            free: Vec::new(),
            head: None,
            tail: None,
            live: 0,
            by_hash: HashMap::new(),
            by_pc_gen: HashMap::new(),
            stats: CacheStats::default(),
        }
    }

    fn with_bound(capacity: usize, max_entries: usize) -> Self {
        Self {
            capacity: capacity.min(max_entries),
            arena: RxArena::new(ARENA_SLAB_BYTES, ARENA_MAX_BYTES),
            slots: Vec::new(),
            free: Vec::new(),
            head: None,
            tail: None,
            live: 0,
            by_hash: HashMap::new(),
            by_pc_gen: HashMap::new(),
            stats: CacheStats::default(),
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }
    pub fn len(&self) -> usize {
        self.live
    }
    pub fn is_empty(&self) -> bool {
        self.live == 0
    }
    pub fn stats(&self) -> CacheStats {
        self.stats
    }
    pub fn slab_count(&self) -> usize {
        self.arena.slab_count()
    }
    pub fn arena_bytes(&self) -> usize {
        self.arena.allocated_bytes()
    }

    /// Drop cached native mappings without resetting cumulative statistics.
    pub fn clear(&mut self) {
        self.slots.clear();
        self.free.clear();
        self.head = None;
        self.tail = None;
        self.live = 0;
        self.by_hash.clear();
        self.by_pc_gen.clear();
        self.arena.reset();
    }

    fn hash_insert(&mut self, hash: u64, slot: usize) {
        match self.by_hash.get_mut(&hash) {
            None => {
                self.by_hash.insert(hash, Bucket::One(slot));
            }
            Some(bucket) => match bucket {
                Bucket::One(first) => {
                    let existing = *first;
                    *bucket = Bucket::Many(vec![existing, slot]);
                }
                Bucket::Many(list) => list.push(slot),
            },
        }
    }

    fn hash_remove(&mut self, hash: u64, slot: usize) {
        let mut collapse_to = None;
        let remove_key = match self.by_hash.get_mut(&hash) {
            None => false,
            Some(Bucket::One(first)) => *first == slot,
            Some(Bucket::Many(list)) => {
                if let Some(pos) = list.iter().position(|&s| s == slot) {
                    list.swap_remove(pos);
                }
                if list.len() == 1 {
                    collapse_to = Some(list[0]);
                    false
                } else {
                    list.is_empty()
                }
            }
        };
        if let Some(last) = collapse_to {
            self.by_hash.insert(hash, Bucket::One(last));
        } else if remove_key {
            self.by_hash.remove(&hash);
        }
    }

    fn hash_find(&self, hash: u64, ops: &[Instruction]) -> Option<usize> {
        match self.by_hash.get(&hash)? {
            Bucket::One(slot) => self.slots[*slot]
                .as_ref()
                .filter(|e| e.ops.as_slice() == ops)
                .map(|_| *slot),
            Bucket::Many(list) => list.iter().copied().find(|&slot| {
                self.slots[slot]
                    .as_ref()
                    .is_some_and(|e| e.ops.as_slice() == ops)
            }),
        }
    }

    fn unlink(&mut self, slot: usize) {
        let (prev, next) = {
            let e = self.slots[slot].as_mut().expect("live slot");
            let p = e.prev.take();
            let n = e.next.take();
            (p, n)
        };
        match prev {
            Some(p) => self.slots[p].as_mut().expect("prev live").next = next,
            None => self.head = next,
        }
        match next {
            Some(n) => self.slots[n].as_mut().expect("next live").prev = prev,
            None => self.tail = prev,
        }
    }

    fn push_tail(&mut self, slot: usize) {
        let old_tail = self.tail;
        let e = self.slots[slot].as_mut().expect("live slot");
        e.prev = old_tail;
        e.next = None;
        match old_tail {
            Some(t) => self.slots[t].as_mut().expect("tail live").next = Some(slot),
            None => self.head = Some(slot),
        }
        self.tail = Some(slot);
    }

    fn promote(&mut self, slot: usize) {
        if self.tail != Some(slot) {
            self.unlink(slot);
            self.push_tail(slot);
        }
    }

    fn evict_lru(&mut self) {
        let Some(victim) = self.head else { return };
        self.unlink(victim);
        if let Some(entry) = self.slots[victim].take() {
            self.hash_remove(entry.hash, victim);
            if let Some(key) = entry.pc_gen
                && self.by_pc_gen.get(&key) == Some(&victim)
            {
                self.by_pc_gen.remove(&key);
            }
            self.live -= 1;
            self.free.push(victim);
            self.stats.evictions = self.stats.evictions.saturating_add(1);
        }
    }

    fn run_hit(
        &mut self,
        slot: usize,
        count: usize,
        state: &mut CpuState,
        budget: u64,
    ) -> Result<usize, BlockError> {
        self.stats.hits = self.stats.hits.saturating_add(1);
        let next_pc = guest_block::preflight_pc(count, state, budget)?;
        let code = self.slots[slot].as_ref().expect("live slot").code;
        // SAFETY: `code` was emitted by `emit_fast` and sealed in `self.arena`.
        // `preflight_pc` already validated budget and PC overflow/alignment.
        unsafe { self.arena.call_bank(code, state.raw_regs_mut()) };
        state.set_pc(next_pc).map_err(BlockError::Pc)?;
        // Only a successful execution promotes a resident.
        self.promote(slot);
        Ok(count)
    }

    fn compact_arena(&mut self) -> Result<(), BlockError> {
        let mut fresh = RxArena::new(ARENA_SLAB_BYTES, ARENA_MAX_BYTES);
        let mut indices = Vec::with_capacity(self.live);
        let mut blobs = Vec::with_capacity(self.live);
        for (idx, slot) in self.slots.iter().enumerate() {
            if let Some(entry) = slot {
                let bytes =
                    emit_fast(&entry.ops).map_err(|e| BlockError::InvalidBlock(e.to_string()))?;
                indices.push(idx);
                blobs.push(bytes);
            }
        }
        let handles = fresh.alloc_batch_and_seal(&blobs)?;
        self.arena = fresh;
        for (idx, code) in indices.into_iter().zip(handles) {
            self.slots[idx].as_mut().expect("live slot").code = code;
        }
        Ok(())
    }

    /// Match by the entire instruction sequence, validating budget/PC on every
    /// use, including hits. Rejected inputs never create or evict entries.
    pub fn run(
        &mut self,
        ops: &[Instruction],
        state: &mut CpuState,
        budget: u64,
    ) -> Result<usize, BlockError> {
        self.run_inner(None, ops, state, budget)
    }

    /// Same exact-sequence semantics as `run`, plus an O(1) `(pc, code_gen)`
    /// fast-path lookup index. Callers pass the guest `pc` and current
    /// `GuestMemory::code_generation()`; exact instruction sequence equality is
    /// still checked on hit so stale keys can never run wrong code.
    pub fn run_keyed(
        &mut self,
        pc: u64,
        code_gen: u64,
        ops: &[Instruction],
        state: &mut CpuState,
        budget: u64,
    ) -> Result<usize, BlockError> {
        self.run_inner(Some((pc, code_gen)), ops, state, budget)
    }

    fn bind_pc_gen(&mut self, key: (u64, u64), slot: usize) {
        let cap = self.capacity.saturating_mul(4).max(64);
        if self.by_pc_gen.len() >= cap && !self.by_pc_gen.contains_key(&key) {
            self.by_pc_gen.clear();
        }
        self.by_pc_gen.insert(key, slot);
    }

    fn run_inner(
        &mut self,
        pc_gen: Option<(u64, u64)>,
        ops: &[Instruction],
        state: &mut CpuState,
        budget: u64,
    ) -> Result<usize, BlockError> {
        // Bound both lookup effort and retained key allocation. The uncached backend
        // enforces its own validation and limit; never clone an over-limit slice.
        let eligible = self.capacity != 0 && (1..=MAX_KEY_INSTRUCTIONS).contains(&ops.len());
        if eligible {
            // Fast path 1: (pc, code_gen) direct index.
            if let Some(key) = pc_gen
                && let Some(&slot) = self.by_pc_gen.get(&key)
                && self.slots[slot]
                    .as_ref()
                    .is_some_and(|e| e.ops.as_slice() == ops)
            {
                return self.run_hit(slot, ops.len(), state, budget);
            }
            // Fast path 2: MRU exact match without hashing.
            if let Some(mru) = self.tail
                && self.slots[mru]
                    .as_ref()
                    .is_some_and(|e| e.ops.as_slice() == ops)
            {
                if let Some(key) = pc_gen {
                    self.bind_pc_gen(key, mru);
                }
                return self.run_hit(mru, ops.len(), state, budget);
            }
            // Fast path 3: O(1) hash bucket lookup with exact slice verification.
            let hash = hash_ops(ops);
            if let Some(slot) = self.hash_find(hash, ops) {
                if let Some(key) = pc_gen {
                    self.bind_pc_gen(key, slot);
                }
                return self.run_hit(slot, ops.len(), state, budget);
            }
            return self.insert_and_run(pc_gen, ops, hash, state, budget);
        }

        self.stats.misses = self.stats.misses.saturating_add(1);
        guest_block::run(ops, state, budget)
    }

    fn insert_and_run(
        &mut self,
        pc_gen: Option<(u64, u64)>,
        ops: &[Instruction],
        hash: u64,
        state: &mut CpuState,
        budget: u64,
    ) -> Result<usize, BlockError> {
        self.stats.misses = self.stats.misses.saturating_add(1);
        // Preserve single-shot error order: validate encoding before budget/PC,
        // and reject budget/PC failures before allocating host executable memory.
        if (ops.len() as u64) > budget || state.pc().checked_add((ops.len() as u64) * 4).is_none() {
            return guest_block::run(ops, state, budget);
        }
        let bytes = emit_fast(ops).map_err(|e| BlockError::InvalidBlock(e.to_string()))?;
        let next_pc = guest_block::preflight_pc(ops.len(), state, budget)?;
        let code = match self.arena.alloc_and_seal(&bytes) {
            Ok(code) => code,
            Err(BlockError::Host {
                operation: "RxArena limit",
                ..
            }) => {
                // Reclaim space from evicted blocks, then retry once.
                self.compact_arena()?;
                self.arena.alloc_and_seal(&bytes)?
            }
            Err(e) => return Err(e),
        };
        // SAFETY: `code` was emitted by `emit_fast` and sealed in `self.arena`.
        unsafe { self.arena.call_bank(code, state.raw_regs_mut()) };
        state.set_pc(next_pc).map_err(BlockError::Pc)?;

        if self.live == self.capacity {
            self.evict_lru();
        }
        let entry = Entry {
            ops: ops.to_vec(),
            hash,
            code,
            pc_gen,
            prev: None,
            next: None,
        };
        let slot = match self.free.pop() {
            Some(idx) => {
                self.slots[idx] = Some(entry);
                idx
            }
            None => {
                let idx = self.slots.len();
                self.slots.push(Some(entry));
                idx
            }
        };
        self.push_tail(slot);
        self.hash_insert(hash, slot);
        if let Some(key) = pc_gen {
            self.bind_pc_gen(key, slot);
        }
        self.live += 1;
        Ok(ops.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn construction_is_bounded_and_allocates_no_entries() {
        let mut cache = BlockCache::new(usize::MAX);
        assert_eq!(cache.capacity(), 64);
        assert!(cache.is_empty());
        cache.clear();
        assert_eq!(cache.stats(), CacheStats::default());
    }

    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    mod win64 {
        use super::*;
        use crate::guest_cpu::{Reg, Reg31Role, Width as CpuWidth};
        use crate::guest_decode::Width;

        fn mov(value: u64) -> Instruction {
            Instruction::MovZ {
                width: Width::X64,
                rd: 0,
                value,
            }
        }
        fn x0(s: &CpuState) -> u64 {
            s.read(Reg::new(0, Reg31Role::Zero).unwrap(), CpuWidth::X64)
        }

        #[test]
        fn exact_sequence_not_pc_or_only_prefix() {
            let mut cache = BlockCache::new(4);
            let mut cpu = CpuState::default();
            let a = [mov(1), mov(2)];
            let b = [mov(1), mov(9)];
            for (pc, code, expected) in [(0x1000, &a, 2), (0x1000, &b, 9), (0x8000, &a, 2)] {
                cpu.set_pc(pc).unwrap();
                assert_eq!(cache.run(code, &mut cpu, 2), Ok(2));
                assert_eq!((x0(&cpu), cpu.pc()), (expected, pc + 8));
            }
            assert_eq!(
                cache.stats(),
                CacheStats {
                    hits: 1,
                    misses: 2,
                    evictions: 0
                }
            );
        }

        #[test]
        fn hit_promotes_and_clear_preserves_lifetime_counts() {
            let mut cache = BlockCache::new(2);
            let mut cpu = CpuState::default();
            for n in [1, 2, 1, 3, 1, 2] {
                assert_eq!(cache.run(&[mov(n)], &mut cpu, 1), Ok(1));
                assert_eq!(x0(&cpu), n);
            }
            assert_eq!(cache.len(), 2);
            let before = CacheStats {
                hits: 2,
                misses: 4,
                evictions: 2,
            };
            assert_eq!(cache.stats(), before);
            cache.clear();
            assert!(cache.is_empty());
            assert_eq!(cache.stats(), before);
            assert_eq!(cache.run(&[mov(1)], &mut cpu, 1), Ok(1));
            assert_eq!(cache.stats().misses, 5);
        }

        #[test]
        fn invalid_input_or_failed_budget_never_evicts_or_mutates_cpu() {
            let mut cache = BlockCache::new(1);
            let mut cpu = CpuState::default();
            cache.run(&[mov(7)], &mut cpu, 1).unwrap();
            let snapshot = cpu.clone();
            let invalid = [mov(8), Instruction::Ret { rn: 30 }];
            for _ in 0..2 {
                assert!(matches!(
                    cache.run(&invalid, &mut cpu, 2),
                    Err(BlockError::InvalidBlock(_))
                ));
            }
            // Budget is rechecked both on an exact hit and with a new valid block.
            for n in [7, 8] {
                assert!(matches!(
                    cache.run(&[mov(n)], &mut cpu, 0),
                    Err(BlockError::InsufficientBudget {
                        required: 1,
                        available: 0
                    })
                ));
            }
            assert_eq!(cpu, snapshot);
            assert_eq!(cache.run(&[mov(7)], &mut cpu, 1), Ok(1));
            assert_eq!(
                cache.stats(),
                CacheStats {
                    hits: 2,
                    misses: 4,
                    evictions: 0
                }
            );
            assert_eq!(cache.len(), 1);
        }

        #[test]
        fn length_boundary_and_zero_capacity_bypass_retention() {
            let mut off = BlockCache::new(0);
            let mut cache = BlockCache::new(1);
            let mut cpu = CpuState::default();
            for _ in 0..2 {
                assert_eq!(off.run(&[mov(3)], &mut cpu, 1), Ok(1));
            }
            assert!(off.is_empty());
            assert_eq!(off.stats().misses, 2);
            let at_limit = [mov(3); MAX_KEY_INSTRUCTIONS];
            let over_limit = [mov(4); MAX_KEY_INSTRUCTIONS + 1];
            for ops in [
                &at_limit[..],
                &over_limit[..],
                &over_limit[..],
                &at_limit[..],
            ] {
                assert_eq!(cache.run(ops, &mut cpu, ops.len() as u64), Ok(ops.len()));
            }
            assert_eq!(x0(&cpu), 3);
            assert_eq!(cache.len(), 1);
            assert_eq!(
                cache.stats(),
                CacheStats {
                    hits: 1,
                    misses: 3,
                    evictions: 0
                }
            );
        }

        #[test]
        fn emit_fast_matches_emit_across_edges_and_w32_zero_ext() {
            use crate::guest_block_emit::{emit, emit_fast};
            let cases: &[&[Instruction]] = &[
                &[
                    Instruction::MovZ {
                        width: Width::X64,
                        rd: 0,
                        value: 0xffff_0000_0000_0000,
                    },
                    Instruction::AddSubImm {
                        width: Width::W32,
                        rd: 1,
                        rn: 0,
                        imm: 0,
                        sub: false,
                        set_flags: false,
                    },
                    Instruction::AddSubImm {
                        width: Width::X64,
                        rd: 2,
                        rn: 1,
                        imm: 127,
                        sub: false,
                        set_flags: false,
                    },
                    Instruction::AddSubImm {
                        width: Width::X64,
                        rd: 2,
                        rn: 2,
                        imm: 128,
                        sub: true,
                        set_flags: false,
                    },
                    Instruction::AddSubImm {
                        width: Width::W32,
                        rd: 3,
                        rn: 2,
                        imm: 0xfff000,
                        sub: false,
                        set_flags: false,
                    },
                    Instruction::MovZ {
                        width: Width::X64,
                        rd: 4,
                        value: 0,
                    },
                    Instruction::MovZ {
                        width: Width::X64,
                        rd: 31,
                        value: 0,
                    },
                    Instruction::MovZ {
                        width: Width::X64,
                        rd: 5,
                        value: 0x1_0000_0000,
                    },
                    Instruction::AddSubImm {
                        width: Width::X64,
                        rd: 5,
                        rn: 5,
                        imm: 4095,
                        sub: true,
                        set_flags: false,
                    },
                ],
                &[mov(0), mov(42), mov(0xdead_0000)],
            ];
            for ops in cases {
                let mut slow = CpuState::default();
                let mut fast = CpuState::default();
                slow.set_pc(0x1000).unwrap();
                fast.set_pc(0x1000).unwrap();
                let slow_bytes = emit(ops).unwrap();
                let fast_bytes = emit_fast(ops).unwrap();
                let mut arena = RxArena::new(64 * 1024, 64 * 1024);
                let h_slow = arena.alloc_and_seal(&slow_bytes).unwrap();
                let h_fast = arena.alloc_and_seal(&fast_bytes).unwrap();
                // SAFETY: both handles came from `emit`/`emit_fast` and remain sealed in `arena`.
                unsafe {
                    arena.call_bank(h_slow, slow.raw_regs_mut());
                    arena.call_bank(h_fast, fast.raw_regs_mut());
                }
                assert_eq!(fast, slow);
            }
        }

        #[test]
        fn compact_arena_reclaims_evicted_blocks_and_preserves_live_entries() {
            // 1 slab = 64 KiB max. Churn > 64 KiB worth of distinct blocks so compact_arena fires.
            let mut cache = BlockCache::with_arena_limit(4, MAX_CACHE_ENTRIES, ARENA_SLAB_BYTES);
            let mut cpu = CpuState::default();
            for i in 0u64..400 {
                let mut block = [mov(i); MAX_KEY_INSTRUCTIONS];
                block[MAX_KEY_INSTRUCTIONS - 1] = Instruction::AddSubImm {
                    width: Width::X64,
                    rd: 0,
                    rn: 0,
                    imm: i & 0xfff,
                    sub: false,
                    set_flags: false,
                };
                assert_eq!(
                    cache.run_keyed(
                        0x1000 + i * 4,
                        1,
                        &block,
                        &mut cpu,
                        MAX_KEY_INSTRUCTIONS as u64
                    ),
                    Ok(MAX_KEY_INSTRUCTIONS)
                );
                assert_eq!(x0(&cpu), i + (i & 0xfff));
            }
            assert_eq!(cache.len(), 4);
            assert!(cache.stats().evictions > 390);
            // Live tail entries still execute accurately after compaction.
            for i in 396u64..400 {
                let mut block = [mov(i); MAX_KEY_INSTRUCTIONS];
                block[MAX_KEY_INSTRUCTIONS - 1] = Instruction::AddSubImm {
                    width: Width::X64,
                    rd: 0,
                    rn: 0,
                    imm: i & 0xfff,
                    sub: false,
                    set_flags: false,
                };
                assert_eq!(
                    cache.run_keyed(
                        0x1000 + i * 4,
                        1,
                        &block,
                        &mut cpu,
                        MAX_KEY_INSTRUCTIONS as u64
                    ),
                    Ok(MAX_KEY_INSTRUCTIONS)
                );
                assert_eq!(x0(&cpu), i + (i & 0xfff));
            }
        }
    }
}
