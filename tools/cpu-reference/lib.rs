//! Standalone library target for two fixed Linux x86-64 reference tests.

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
compile_error!("the standalone CPU-reference tests are supported on Linux x86-64 only");

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "../../src/guest_cpu.rs"]
pub mod guest_cpu;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "../../src/guest_decode.rs"]
pub mod guest_decode;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "../../src/guest_dbt.rs"]
pub mod guest_dbt;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "../../src/guest_machine.rs"]
pub mod guest_machine;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "../../src/guest_mem.rs"]
pub mod guest_mem;
