//! Private W^X execution wrapper for the closed arithmetic IR. No external bytes are accepted.
//! Executable pages are scoped to one call; guest "addresses" never reach this layer.

use crate::{Op, RunError};

/// Translate the supplied IR and run it on Win64, charging the budget in the emitted code.
/// Unsupported hosts do not allocate executable memory.
pub fn run(ops: &[Op], initial: u64, budget: u64) -> Result<u64, RunError> {
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        win64::run(ops, initial, budget)
    }
    #[cfg(not(all(target_os = "windows", target_arch = "x86_64")))]
    {
        let _ = (ops, initial, budget);
        Err(RunError::UnsupportedHost)
    }
}

#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
mod win64 {
    use super::{Op, RunError};
    use core::{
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

    struct Mapping(NonNull<c_void>);
    impl Drop for Mapping {
        fn drop(&mut self) {
            // SAFETY: self.0 is the base of the unique VirtualAlloc reservation.
            // MEM_RELEASE requires the original base address and a zero size.
            unsafe { VirtualFree(self.0.as_ptr(), 0, MEM_RELEASE) };
        }
    }

    pub(super) fn run(ops: &[Op], initial: u64, budget: u64) -> Result<u64, RunError> {
        // The emitter, not the caller, controls every instruction and branch target.
        let image = crate::emit::emit(ops)?;
        let len = image.len();
        if len == 0 {
            return Err(RunError::InvalidProgram);
        }
        // SAFETY: request a private, zero-initialized, non-executable reservation,
        // letting the OS choose a base. NonNull rejects the failure sentinel.
        let base = unsafe {
            VirtualAlloc(
                ptr::null_mut(),
                len,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
            )
        };
        let mapping = Mapping(NonNull::new(base).ok_or(RunError::NativeFailure)?);
        let base = mapping.0.as_ptr();
        // SAFETY: the new range is disjoint from the live Vec, contains at least
        // len writable bytes, and cannot be executed or accessed by other callers.
        unsafe { ptr::copy_nonoverlapping(image.as_ptr(), base.cast::<u8>(), len) };
        let mut old = 0;
        // SAFETY: every affected page belongs to our reservation. No writes
        // occur after sealing it, including on either error path.
        if unsafe { VirtualProtect(base, len, PAGE_EXECUTE_READ, &mut old) } == 0 {
            return Err(RunError::NativeFailure);
        }
        // SAFETY: the pseudo-handle denotes this process (no CloseHandle needed);
        // the OS requires an I-cache flush after publishing generated instructions.
        if unsafe { FlushInstructionCache(GetCurrentProcess(), base, len) } == 0 {
            return Err(RunError::NativeFailure);
        }
        // SAFETY: the trusted emitter's entry follows the Win64 ABI with three
        // arguments and a u32 status; its code must preserve nonvolatile registers,
        // accept only validated control flow, and budget each guest instruction.
        // The page is RX, flushed and live until after the call. 'out' is the
        // only caller-provided writable location and is valid for one full u64.
        type Entry = unsafe extern "system" fn(u64, u64, *mut u64) -> u32;
        let entry = unsafe { core::mem::transmute::<*mut c_void, Entry>(base) };
        let mut out = 0;
        let status = unsafe { entry(initial, budget, &mut out) };
        match status {
            0 => Ok(out),
            1 => Err(RunError::Budget),
            _ => Err(RunError::NativeFailure),
        }
    }
}

#[cfg(all(test, target_os = "windows", target_arch = "x86_64"))]
mod tests {
    use super::*;
    #[test]
    fn successive_calls_do_not_share_register_state() {
        assert_eq!(run(&[Op::Add(5), Op::Ret], 37, 2), Ok(42));
        assert_eq!(run(&[Op::Sub(1), Op::Ret], 0, 2), Ok(u64::MAX));
    }

    #[test]
    fn loop_terminates_or_stops_at_exact_budget() {
        let ops = [Op::Sub(1), Op::Cbnz(0), Op::Ret];
        assert_eq!(run(&ops, 3, 7), Ok(0));
        assert_eq!(run(&ops, 3, 6), Err(RunError::Budget));
        assert_eq!(run(&[Op::Ret], 9, 0), Err(RunError::Budget));
    }
}

#[cfg(all(test, not(all(target_os = "windows", target_arch = "x86_64"))))]
mod tests {
    #[test]
    fn unsupported_host_does_not_run_guest_code() {
        assert_eq!(
            super::run(&[crate::Op::Ret], 0, 1),
            Err(crate::RunError::UnsupportedHost)
        );
    }
}
