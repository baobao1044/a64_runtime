#![cfg(windows)]
use a64_runtime::signed_code::{SignedCodeError, run_signed_code};
use std::{path::Path, process::Command};

const BASE: &[u8] = include_bytes!("../fixtures/signed_code_splits/base.apk");
const FEATURE_42: &[u8] = include_bytes!("../fixtures/signed_code_splits/feature-42.apk");
const FEATURE_99: &[u8] = include_bytes!("../fixtures/signed_code_splits/feature-99.apk");
const UNRELATED: &[u8] = include_bytes!("../fixtures/signed_splits/split_A.apk");
const ENTRY: &str = "Lcom/example/cross/Entry;";
const HELPER: &str = "Lcom/example/cross/Helper;";

#[test]
fn switched_feature_only_changes_the_result_and_order_does_not() {
    for (parts, expected) in [
        ([BASE, FEATURE_42], 42),
        ([BASE, FEATURE_99], 99),
        ([FEATURE_42, BASE], 42),
    ] {
        let run = run_signed_code(&parts, ENTRY, "answer", 5).unwrap();
        assert_eq!(run.package, "com.example.cross");
        assert_eq!(run.result, expected);
    }
}

#[test]
fn fuel_entry_and_split_identity_have_separate_failures() {
    assert!(matches!(
        run_signed_code(&[BASE, FEATURE_42], ENTRY, "answer", 4),
        Err(SignedCodeError::Execution(_))
    ));
    assert!(matches!(
        run_signed_code(&[BASE, FEATURE_42], HELPER, "value", 1000),
        Err(SignedCodeError::EntryNotInBase)
    ));
    assert!(matches!(
        run_signed_code(&[BASE], ENTRY, "answer", 1000),
        Err(SignedCodeError::MissingFeature)
    ));
    assert!(matches!(
        run_signed_code(&[BASE, FEATURE_42, FEATURE_99], ENTRY, "answer", 1000),
        Err(SignedCodeError::Integrity(_))
    ));
    assert!(matches!(
        run_signed_code(&[BASE, UNRELATED], ENTRY, "answer", 1000),
        Err(SignedCodeError::Integrity(_))
    ));
}

#[test]
fn windows_cli_executes_verified_archives() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/signed_code_splits");
    let run = Command::new(env!("CARGO_BIN_EXE_a64_runtime"))
        .args(["apk-split-dex-verified", ENTRY, "answer"])
        .arg(dir.join("feature-99.apk"))
        .arg(dir.join("base.apk"))
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(String::from_utf8_lossy(&run.stdout).contains("package=com.example.cross result=99"));
}
