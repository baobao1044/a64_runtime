//! Integration tests for a project-authored, static AArch64 arithmetic fixture.
//! The bridge runs its entry kernel, not a guest OS process or an Android ABI.
use a64_runtime::{
    RunError,
    elf::{ElfKind, PF_R, PF_X, inspect_elf64_aarch64},
    elf_exec::{Backend, ElfRunError, run_entry},
};
use std::{fs, path::Path};

const BUDGET: u64 = 13; // MOVZ, five SUB/CBNZ pairs, ADD, RET.

fn fixture() -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/native/countdown.elf");
    fs::read(&path).unwrap_or_else(|e| panic!("read ELF fixture {}: {e}", path.display()))
}

#[test]
fn fixture_is_an_aarch64_exec_with_one_file_backed_rx_kernel() {
    let elf = fixture();
    let image = inspect_elf64_aarch64(&elf).expect("inspect countdown.elf");
    assert_eq!(image.kind, ElfKind::Executable);
    assert_eq!(image.entry, 0x400000);
    let [load] = image.load_segments.as_slice() else {
        panic!("expected one load, got {:?}", image.load_segments);
    };
    assert_eq!(load.flags, PF_R | PF_X);
    assert_eq!(load.virtual_address, image.entry);
    assert_eq!(
        (load.file_offset, load.file_size, load.memory_size),
        (4096, 20, 20)
    );
}

fn check_entry(backend: Backend) {
    let bytes = fixture();
    // At step 12 X0 already holds 42, but RET has not yet executed.
    for budget in [0, BUDGET - 1] {
        assert_eq!(
            run_entry(&bytes, 0, budget, backend),
            Err(ElfRunError::Run(RunError::Budget))
        );
    }
    for initial in [0, u64::MAX] {
        assert_eq!(run_entry(&bytes, initial, BUDGET, backend), Ok(42));
    }
}

#[test]
fn reference_returns_42_only_after_ret() {
    check_entry(Backend::Reference);
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn translated_win64_entry_returns_42_only_after_ret() {
    check_entry(Backend::Native);
}

#[test]
fn incomplete_elf_returns_an_inspection_error() {
    let bytes = fixture();
    for prefix in [32, 4096 + 19] {
        let input = &bytes[..prefix];
        assert!(inspect_elf64_aarch64(input).is_err());
        for backend in [Backend::Reference, Backend::Native] {
            assert!(matches!(
                run_entry(input, 0, BUDGET, backend),
                Err(ElfRunError::Elf(_))
            ));
        }
    }
}
