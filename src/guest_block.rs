//! Optional Win64 execution of a bounded, synthetic register-only straight-line block.
//! No fetch loop, guest memory, shared code cache or callable arbitrary byte buffer.
//! Budget is **all-or-nothing**: a caller wanting partial retirement can fall back to
//! the interpreter from the unchanged CPU. This path does not replace the interpreter.

use crate::guest_block_emit::emit;
use crate::guest_cpu::{CpuState, PcError, Reg, Reg31Role, Width};
use crate::guest_decode::Instruction;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockError {
    /// The complete block did not pass the restricted emitter's checks.
    InvalidBlock(String),
    InsufficientBudget {
        required: u64,
        available: u64,
    },
    Pc(PcError),
    UnsupportedHost,
    Host {
        operation: &'static str,
        os_code: Option<i32>,
    },
}

impl fmt::Display for BlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBlock(msg) => write!(f, "invalid register block: {msg}"),
            Self::InsufficientBudget {
                required,
                available,
            } => write!(
                f,
                "block requires {required} instructions, budget is {available}"
            ),
            Self::Pc(e) => write!(f, "cannot advance PC for block: {e:?}"),
            Self::UnsupportedHost => f.write_str("register-block JIT requires Win64 x86-64"),
            Self::Host { operation, os_code } => {
                write!(f, "{operation} failed (OS code: {os_code:?})")
            }
        }
    }
}

impl std::error::Error for BlockError {}

// Sealed lowering: callers can submit guest instructions, never host machine code.
struct Image {
    bytes: Vec<u8>,
    count: usize,
}

impl Image {
    fn lower(ops: &[Instruction]) -> Result<Self, BlockError> {
        let bytes = emit(ops).map_err(|e| BlockError::InvalidBlock(e.to_string()))?;
        Ok(Self {
            bytes,
            count: ops.len(),
        })
    }

    fn seal(self) -> Result<CompiledBlock, BlockError> {
        let page = host::Page::new(&self)?;
        Ok(CompiledBlock {
            page,
            count: self.count,
        })
    }
}

fn reg(i: usize) -> Reg {
    debug_assert!(i < 31);
    Reg::new(i as u8, Reg31Role::Zero).expect("index from 31-element register bank")
}

fn preflight(count: usize, state: &CpuState, budget: u64) -> Result<CpuState, BlockError> {
    // emit() bounds the number of instructions to 1..=256; PC delta cannot wrap.
    let required = count as u64;
    if required > budget {
        return Err(BlockError::InsufficientBudget {
            required,
            available: budget,
        });
    }
    let mut next = state.clone();
    next.advance_pc((required * 4) as i64)
        .map_err(BlockError::Pc)?;
    Ok(next)
}

pub(crate) fn preflight_pc(count: usize, state: &CpuState, budget: u64) -> Result<u64, BlockError> {
    let required = count as u64;
    if required > budget {
        return Err(BlockError::InsufficientBudget {
            required,
            available: budget,
        });
    }
    state
        .pc()
        .checked_add_signed((required * 4) as i64)
        .filter(|pc| pc & 3 == 0)
        .ok_or(BlockError::Pc(PcError::AddressOverflow))
}

/// Owned, reusable native implementation of one validated synthetic block.
/// Holds no guest CPU or instruction pointer. Dropping it releases its RX mapping.
/// Compilation does not cache this object or share its mapping with other blocks.
pub struct CompiledBlock {
    page: host::Page,
    count: usize,
}

impl fmt::Debug for CompiledBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompiledBlock")
            .field("instruction_count", &self.count)
            .finish_non_exhaustive()
    }
}

/// Validate and lower a restricted instruction sequence, then seal it for execution.
/// A valid block currently requires a Windows x86-64 host; invalid guest code is
/// rejected before any native memory is allocated on any host.
pub fn compile(ops: &[Instruction]) -> Result<CompiledBlock, BlockError> {
    Image::lower(ops)?.seal()
}

impl CompiledBlock {
    /// Run the *entire* compiled sequence at the supplied state's sequential PC.
    /// The budget and PC advance are checked before touching registers. SP and
    /// NZCV are preserved. No guest state is retained between calls.
    pub fn run(&self, state: &mut CpuState, budget: u64) -> Result<usize, BlockError> {
        let next = preflight(self.count, state, budget)?;
        Ok(self.retire(state, next))
    }

    fn retire(&self, state: &mut CpuState, mut next: CpuState) -> usize {
        let mut bank: [u64; 31] = std::array::from_fn(|i| state.read(reg(i), Width::X64));
        self.page.call(&mut bank);
        for (i, value) in bank.into_iter().enumerate() {
            next.write(reg(i), Width::X64, value);
        }
        *state = next;
        self.count
    }
}

/// One-shot API: validate, check budget and PC, then allocate and run. The
/// error order is preserved even on unsupported hosts. On error the CPU is unchanged.
pub fn run(ops: &[Instruction], state: &mut CpuState, budget: u64) -> Result<usize, BlockError> {
    let image = Image::lower(ops)?;
    let next = preflight(image.count, state, budget)?;
    Ok(image.seal()?.retire(state, next))
}

#[cfg(not(all(target_os = "windows", target_arch = "x86_64")))]
mod host {
    use super::{BlockError, Image};

    pub(super) enum Page {}
    impl Page {
        pub(super) fn new(image: &Image) -> Result<Self, BlockError> {
            let _ = &image.bytes;
            Err(BlockError::UnsupportedHost)
        }
        pub(super) fn call(&self, _: &mut [u64; 31]) {
            match *self {}
        }
    }
}

#[cfg(not(all(target_os = "windows", target_arch = "x86_64")))]
pub(crate) mod arena {
    use super::BlockError;

    #[derive(Clone, Copy)]
    pub(crate) struct CodeHandle;

    pub(crate) struct RxArena;

    impl RxArena {
        pub(crate) fn new(_slab_size: usize, _max_bytes: usize) -> Self {
            Self
        }
        pub(crate) fn alloc_and_seal(&mut self, _bytes: &[u8]) -> Result<CodeHandle, BlockError> {
            Err(BlockError::UnsupportedHost)
        }
        pub(crate) fn alloc_batch_and_seal(
            &mut self,
            _items: &[Vec<u8>],
        ) -> Result<Vec<CodeHandle>, BlockError> {
            Err(BlockError::UnsupportedHost)
        }
        pub(crate) fn reset(&mut self) {}
        pub(crate) fn slab_count(&self) -> usize {
            0
        }
        pub(crate) fn allocated_bytes(&self) -> usize {
            0
        }
        pub(crate) unsafe fn call_bank(&self, _handle: CodeHandle, _bank: &mut [u64; 31]) {}
    }
}

#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
mod host {
    use super::{BlockError, Image};
    use std::{
        ffi::c_void,
        ptr::{self, NonNull},
    };
    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    const MEM_RELEASE: u32 = 0x8000;
    const PAGE_READWRITE: u32 = 0x04;
    const PAGE_EXECUTE_READ: u32 = 0x20;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn VirtualAlloc(
            address: *mut c_void,
            size: usize,
            allocation: u32,
            protect: u32,
        ) -> *mut c_void;
        fn VirtualProtect(address: *mut c_void, size: usize, protect: u32, old: *mut u32) -> i32;
        fn VirtualFree(address: *mut c_void, size: usize, free_type: u32) -> i32;
        fn GetCurrentProcess() -> *mut c_void;
        fn FlushInstructionCache(process: *mut c_void, base: *const c_void, size: usize) -> i32;
    }

    fn error(operation: &'static str) -> BlockError {
        BlockError::Host {
            operation,
            os_code: std::io::Error::last_os_error().raw_os_error(),
        }
    }

    // NonNull, no Clone or Send/Sync impl. Every successful reservation has
    // precisely one owner, even if protection or instruction-cache flush fails.
    pub(super) struct Page(NonNull<c_void>);
    impl Drop for Page {
        fn drop(&mut self) {
            // SAFETY: sole owner of the base of this reservation; release requires size zero.
            unsafe { VirtualFree(self.0.as_ptr(), 0, MEM_RELEASE) };
        }
    }

    impl Page {
        pub(super) fn new(image: &Image) -> Result<Self, BlockError> {
            let len = image.bytes.len();
            debug_assert!(len > 0); // emitter always appends RET
            // SAFETY: OS selects disjoint private RW pages; no executable alias or shared cache.
            let ptr = unsafe {
                VirtualAlloc(
                    ptr::null_mut(),
                    len,
                    MEM_RESERVE | MEM_COMMIT,
                    PAGE_READWRITE,
                )
            };
            let page = Page(NonNull::new(ptr).ok_or_else(|| error("VirtualAlloc"))?);
            let base = page.0.as_ptr();
            // SAFETY: unique reservation is at least len bytes and disjoint from the live image.
            unsafe { ptr::copy_nonoverlapping(image.bytes.as_ptr(), base.cast::<u8>(), len) };
            let mut old = 0;
            // SAFETY: seal only this reservation; no write occurs after protection is changed.
            if unsafe { VirtualProtect(base, len, PAGE_EXECUTE_READ, &mut old) } == 0 {
                return Err(error("VirtualProtect"));
            }
            // SAFETY: the pseudo-handle names this process; mapping remains live and RX.
            if unsafe { FlushInstructionCache(GetCurrentProcess(), base, len) } == 0 {
                return Err(error("FlushInstructionCache"));
            }
            Ok(page)
        }

        pub(super) fn call(&self, bank: &mut [u64; 31]) {
            type Entry = unsafe extern "system" fn(*mut [u64; 31]);
            // SAFETY: successful Page::new seals only the restricted emitter's leaf.
            // Its ABI takes RCX=bank, touches only aligned slots 0..30, preserves all
            // nonvolatile registers, and returns via its fixed RET. User bytes may
            // appear only in validated immediate fields, never as host instructions.
            // The reference guarantees a fresh, exclusive, full-sized bank during
            // each call. Borrowing self keeps its RX mapping alive until we return.
            let entry: Entry = unsafe { std::mem::transmute(self.0.as_ptr()) };
            unsafe { entry(bank) };
        }
    }
}

/// Pooled W^X RX slab allocator shared by BlockCache and DbtEngine.
/// Pages are only ever PAGE_READWRITE (during write/patch) or PAGE_EXECUTE_READ
/// (during execution), never RWX. Single-threaded (!Send / !Sync via NonNull).
#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
pub(crate) mod arena {
    use super::BlockError;
    use std::{
        ffi::c_void,
        ptr::{self, NonNull},
    };

    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    const MEM_RELEASE: u32 = 0x8000;
    const PAGE_READWRITE: u32 = 0x04;
    const PAGE_EXECUTE_READ: u32 = 0x20;
    const ALIGN: usize = 16;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn VirtualAlloc(
            address: *mut c_void,
            size: usize,
            allocation: u32,
            protect: u32,
        ) -> *mut c_void;
        fn VirtualProtect(address: *mut c_void, size: usize, protect: u32, old: *mut u32) -> i32;
        fn VirtualFree(address: *mut c_void, size: usize, free_type: u32) -> i32;
        fn GetCurrentProcess() -> *mut c_void;
        fn FlushInstructionCache(process: *mut c_void, base: *const c_void, size: usize) -> i32;
    }

    fn os_err(operation: &'static str) -> BlockError {
        BlockError::Host {
            operation,
            os_code: std::io::Error::last_os_error().raw_os_error(),
        }
    }

    struct Slab {
        base: NonNull<c_void>,
        cap: usize,
        used: usize,
        is_rx: bool,
    }

    impl Drop for Slab {
        fn drop(&mut self) {
            // SAFETY: sole owner of this VirtualAlloc base; MEM_RELEASE requires size 0.
            unsafe { VirtualFree(self.base.as_ptr(), 0, MEM_RELEASE) };
        }
    }

    #[derive(Clone, Copy, Debug)]
    pub(crate) struct CodeHandle {
        pub(crate) slab: usize,
        pub(crate) offset: usize,
        pub(crate) ptr: NonNull<c_void>,
    }

    pub(crate) struct RxArena {
        slabs: Vec<Slab>,
        slab_size: usize,
        max_bytes: usize,
        total_bytes: usize,
    }

    impl RxArena {
        pub(crate) fn new(slab_size: usize, max_bytes: usize) -> Self {
            Self {
                slabs: Vec::new(),
                slab_size: slab_size.max(4096).next_multiple_of(4096),
                max_bytes,
                total_bytes: 0,
            }
        }

        pub(crate) fn slab_count(&self) -> usize {
            self.slabs.len()
        }

        pub(crate) fn allocated_bytes(&self) -> usize {
            self.total_bytes
        }

        fn ensure_slab(&mut self, needed: usize) -> Result<usize, BlockError> {
            if let Some(i) = self.slabs.iter().position(|s| {
                ((s.used + ALIGN - 1) & !(ALIGN - 1)).checked_add(needed) <= Some(s.cap)
            }) {
                return Ok(i);
            }
            let cap = needed
                .max(self.slab_size)
                .checked_next_multiple_of(65536)
                .ok_or(BlockError::Host {
                    operation: "RxArena size overflow",
                    os_code: None,
                })?;
            let next_total = self
                .total_bytes
                .checked_add(cap)
                .filter(|&n| n <= self.max_bytes)
                .ok_or(BlockError::Host {
                    operation: "RxArena limit",
                    os_code: None,
                })?;
            // SAFETY: OS allocates disjoint private RW memory; never RWX.
            let ptr = unsafe {
                VirtualAlloc(
                    ptr::null_mut(),
                    cap,
                    MEM_RESERVE | MEM_COMMIT,
                    PAGE_READWRITE,
                )
            };
            let base = NonNull::new(ptr).ok_or_else(|| os_err("VirtualAlloc"))?;
            self.slabs.push(Slab {
                base,
                cap,
                used: 0,
                is_rx: false,
            });
            self.total_bytes = next_total;
            Ok(self.slabs.len() - 1)
        }

        pub(crate) fn alloc_and_seal(&mut self, bytes: &[u8]) -> Result<CodeHandle, BlockError> {
            let len = bytes.len();
            if len == 0 {
                return Err(BlockError::InvalidBlock("empty code buffer".into()));
            }
            let idx = self.ensure_slab(len)?;
            let slab = &mut self.slabs[idx];
            let offset = (slab.used + ALIGN - 1) & !(ALIGN - 1);
            debug_assert!(offset + len <= slab.cap);
            let mut old = 0;
            if slab.is_rx {
                // SAFETY: exclusive &mut self ensures no live call runs in this slab.
                if unsafe { VirtualProtect(slab.base.as_ptr(), slab.cap, PAGE_READWRITE, &mut old) }
                    == 0
                {
                    return Err(os_err("VirtualProtect RW"));
                }
                slab.is_rx = false;
            }
            let dst = unsafe { slab.base.as_ptr().cast::<u8>().add(offset) };
            // SAFETY: dst..dst+len lies strictly inside the writable slab reservation.
            unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), dst, len) };
            // SAFETY: seal whole slab back to RX before returning any executable pointer.
            if unsafe { VirtualProtect(slab.base.as_ptr(), slab.cap, PAGE_EXECUTE_READ, &mut old) }
                == 0
            {
                return Err(os_err("VirtualProtect RX"));
            }
            slab.is_rx = true;
            // SAFETY: pseudo-handle for current process; flush newly published bytes.
            if unsafe { FlushInstructionCache(GetCurrentProcess(), dst.cast(), len) } == 0 {
                return Err(os_err("FlushInstructionCache"));
            }
            slab.used = offset + len;
            let ptr = NonNull::new(dst.cast()).expect("non-null slab interior");
            Ok(CodeHandle {
                slab: idx,
                offset,
                ptr,
            })
        }

        fn unprotect_slab(&mut self, idx: usize) -> Result<(), BlockError> {
            let slab = &mut self.slabs[idx];
            if slab.is_rx {
                let mut old = 0;
                // SAFETY: exclusive &mut self ensures no live call runs in this slab.
                if unsafe { VirtualProtect(slab.base.as_ptr(), slab.cap, PAGE_READWRITE, &mut old) }
                    == 0
                {
                    return Err(os_err("VirtualProtect RW"));
                }
                slab.is_rx = false;
            }
            Ok(())
        }

        fn seal_slab(
            &mut self,
            idx: usize,
            flush_offset: usize,
            flush_len: usize,
        ) -> Result<(), BlockError> {
            let slab = &mut self.slabs[idx];
            let mut old = 0;
            // SAFETY: seal whole slab back to RX before returning any executable pointer.
            if unsafe { VirtualProtect(slab.base.as_ptr(), slab.cap, PAGE_EXECUTE_READ, &mut old) }
                == 0
            {
                return Err(os_err("VirtualProtect RX"));
            }
            slab.is_rx = true;
            if flush_len > 0 {
                let flush_ptr = unsafe { slab.base.as_ptr().cast::<u8>().add(flush_offset) };
                // SAFETY: pseudo-handle for current process; flush newly published bytes.
                if unsafe {
                    FlushInstructionCache(GetCurrentProcess(), flush_ptr.cast(), flush_len)
                } == 0
                {
                    return Err(os_err("FlushInstructionCache"));
                }
            }
            Ok(())
        }

        /// Write multiple blocks while toggling each slab RW -> RX only once.
        pub(crate) fn alloc_batch_and_seal(
            &mut self,
            items: &[Vec<u8>],
        ) -> Result<Vec<CodeHandle>, BlockError> {
            let mut handles = Vec::with_capacity(items.len());
            let mut active: Option<(usize, usize)> = None; // (slab_idx, flush_start)
            let res = (|| {
                for bytes in items {
                    let len = bytes.len();
                    if len == 0 {
                        return Err(BlockError::InvalidBlock("empty code buffer".into()));
                    }
                    let idx = self.ensure_slab(len)?;
                    if let Some((prev, start)) = active
                        && prev != idx
                    {
                        active = None;
                        let end = self.slabs[prev].used;
                        self.seal_slab(prev, start, end.saturating_sub(start))?;
                    }
                    if active.is_none() {
                        self.unprotect_slab(idx)?;
                        active = Some((idx, self.slabs[idx].used));
                    }
                    let slab = &mut self.slabs[idx];
                    let offset = (slab.used + ALIGN - 1) & !(ALIGN - 1);
                    debug_assert!(offset + len <= slab.cap);
                    let dst = unsafe { slab.base.as_ptr().cast::<u8>().add(offset) };
                    // SAFETY: dst..dst+len lies strictly inside the writable slab reservation.
                    unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), dst, len) };
                    slab.used = offset + len;
                    let ptr = NonNull::new(dst.cast()).expect("non-null slab interior");
                    handles.push(CodeHandle {
                        slab: idx,
                        offset,
                        ptr,
                    });
                }
                Ok(())
            })();
            if let Some((prev, start)) = active {
                let end = self.slabs[prev].used;
                let seal_res = self.seal_slab(prev, start, end.saturating_sub(start));
                res?;
                seal_res?;
            } else {
                res?;
            }
            Ok(handles)
        }

        /// Temporarily mark a slab RW, invoke `patch` with its base pointer, then
        /// always restore RX and flush the patched instruction range.
        pub(crate) fn patch_slab(
            &mut self,
            idx: usize,
            flush_offset: usize,
            flush_len: usize,
            patch: impl FnOnce(*mut u8),
        ) -> Result<(), BlockError> {
            let slab = self.slabs.get_mut(idx).ok_or(BlockError::Host {
                operation: "invalid slab index",
                os_code: None,
            })?;
            if flush_offset
                .checked_add(flush_len)
                .is_none_or(|end| end > slab.cap)
            {
                return Err(BlockError::Host {
                    operation: "invalid slab patch range",
                    os_code: None,
                });
            }
            let mut old = 0;
            if slab.is_rx {
                // SAFETY: exclusive &mut self ensures no active execution in this slab.
                if unsafe { VirtualProtect(slab.base.as_ptr(), slab.cap, PAGE_READWRITE, &mut old) }
                    == 0
                {
                    return Err(os_err("VirtualProtect RW"));
                }
                slab.is_rx = false;
            }
            patch(slab.base.as_ptr().cast::<u8>());
            // SAFETY: restore RX before returning.
            if unsafe { VirtualProtect(slab.base.as_ptr(), slab.cap, PAGE_EXECUTE_READ, &mut old) }
                == 0
            {
                return Err(os_err("VirtualProtect RX"));
            }
            slab.is_rx = true;
            let flush_ptr = unsafe { slab.base.as_ptr().cast::<u8>().add(flush_offset) };
            // SAFETY: patched span lies strictly inside the slab.
            if unsafe { FlushInstructionCache(GetCurrentProcess(), flush_ptr.cast(), flush_len) }
                == 0
            {
                return Err(os_err("FlushInstructionCache"));
            }
            Ok(())
        }

        /// Reclaim all slab space while optionally retaining the first slab allocation.
        pub(crate) fn reset(&mut self) {
            if self.slabs.len() > 1 {
                self.slabs.truncate(1);
            }
            if let Some(first) = self.slabs.first_mut() {
                first.used = 0;
                self.total_bytes = first.cap;
            } else {
                self.total_bytes = 0;
            }
        }

        /// SAFETY: caller guarantees `handle` came from `self` (not since reset),
        /// points to a leaf emitted by `guest_block_emit::emit` / `emit_fast`,
        /// and `&self` keeps the slab live and RX for the full duration of the call.
        pub(crate) unsafe fn call_bank(&self, handle: CodeHandle, bank: &mut [u64; 31]) {
            debug_assert!(self.slabs.get(handle.slab).is_some_and(|s| s.is_rx));
            type Entry = unsafe extern "system" fn(*mut [u64; 31]);
            let entry: Entry = unsafe { std::mem::transmute(handle.ptr.as_ptr()) };
            unsafe { entry(bank) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest_cpu::Nzcv;
    use crate::guest_decode::decode;

    fn initial() -> CpuState {
        let mut cpu = CpuState::default();
        cpu.set_pc(0x1000).unwrap();
        cpu.nzcv = Nzcv {
            n: true,
            z: false,
            c: true,
            v: true,
        };
        cpu.write(
            Reg::new(31, Reg31Role::StackPointer).unwrap(),
            Width::X64,
            0x1008,
        );
        for i in 0..31 {
            cpu.write(reg(i), Width::X64, u64::MAX.wrapping_sub((i as u64) << 32));
        }
        cpu
    }

    #[test]
    fn rejection_is_atomic_even_with_valid_prefix() {
        let mut cpu = initial();
        let before = cpu.clone();
        let good = decode(0x91000400).unwrap(); // ADD X0,X0,#1
        let ret = decode(0xd65f03c0).unwrap();
        assert!(matches!(
            run(&[good, ret], &mut cpu, 1),
            Err(BlockError::InvalidBlock(_))
        ));
        assert_eq!(cpu, before);
        assert_eq!(
            run(&[good, good], &mut cpu, 1),
            Err(BlockError::InsufficientBudget {
                required: 2,
                available: 1
            })
        );
        assert_eq!(cpu, before);

        cpu.set_pc(u64::MAX - 7).unwrap();
        let before = cpu.clone();
        assert_eq!(
            run(&[good, good], &mut cpu, 2),
            Err(BlockError::Pc(PcError::AddressOverflow))
        );
        assert_eq!(cpu, before);
    }

    #[test]
    fn compile_rejects_invalid_prefix_or_length() {
        let add = decode(0x91000400).unwrap();
        let ret = decode(0xd65f03c0).unwrap();
        for ops in [&[][..], &[add, ret][..], &[add; 257][..]] {
            assert!(matches!(compile(ops), Err(BlockError::InvalidBlock(_))));
        }
    }

    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    #[test]
    fn reusable_block_is_atomic_and_matches_independent_cpus() {
        use crate::guest_machine::{StepOutcome, step};
        use crate::guest_mem::{GuestMemory, Perms};
        let words = [0x91000401u32, 0x1100043e]; // ADD X1,X0,#1; ADD W30,W1,#1
        let bytes: Vec<_> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let block = {
            let ops = words.map(|w| decode(w).unwrap());
            compile(&ops).unwrap()
        }; // executable must not borrow the guest instruction slice
        for (pc, val) in [(0x2000, 23), (0x5000, u64::MAX)] {
            let mut cpu = initial();
            cpu.set_pc(pc).unwrap();
            cpu.write(reg(0), Width::X64, val);
            let mut expected = cpu.clone();
            assert_eq!(
                block.run(&mut cpu, 1),
                Err(BlockError::InsufficientBudget {
                    required: 2,
                    available: 1
                })
            );
            assert_eq!(cpu, expected);
            let mut mem = GuestMemory::new();
            mem.map(pc, bytes.len(), Perms::READ_EXECUTE, &bytes)
                .unwrap();
            for _ in words {
                assert_eq!(step(&mut expected, &mut mem, 0), Ok(StepOutcome::Continue));
            }
            assert_eq!(block.run(&mut cpu, 2), Ok(2));
            assert_eq!(cpu, expected);
        }
        let mut overflow = initial();
        overflow.set_pc(u64::MAX - 7).unwrap();
        let before = overflow.clone();
        assert_eq!(
            block.run(&mut overflow, 0),
            Err(BlockError::InsufficientBudget {
                required: 2,
                available: 0
            })
        );
        assert_eq!(overflow, before);
        assert_eq!(
            block.run(&mut overflow, 2),
            Err(BlockError::Pc(PcError::AddressOverflow))
        );
        assert_eq!(overflow, before);
    }

    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    #[test]
    fn win64_matches_instruction_steps_for_full_state() {
        use crate::guest_machine::{StepOutcome, step};
        use crate::guest_mem::{GuestMemory, Perms};
        // One-op overflow, 32-bit zero extension, last-slot aliasing/dependencies,
        // discarded ZR write (still advances PC/charges fuel), shifted immediate.
        let cases: &[&[u32]] = &[
            &[0x91000400],
            &[0x11000401, 0x51000422, 0x91000443],
            &[0xd2fffffe, 0xd10007de, 0x110007c1],
            &[0xd280003f, 0x52bfffe5, 0x114004a6],
            &[0xd280003f; 256],
        ];
        for words in cases {
            let ops: Vec<_> = words.iter().copied().map(|w| decode(w).unwrap()).collect();
            let bytes: Vec<_> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
            let mut a = initial();
            let mut b = a.clone();
            let mut mem = GuestMemory::new();
            mem.map(a.pc(), bytes.len(), Perms::READ_EXECUTE, &bytes)
                .unwrap();
            for _ in *words {
                assert_eq!(step(&mut a, &mut mem, 0), Ok(StepOutcome::Continue));
            }
            assert_eq!(run(&ops, &mut b, words.len() as u64), Ok(words.len()));
            assert_eq!(a, b, "input {words:x?}");
        }
    }
}
