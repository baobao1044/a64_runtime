#![cfg(windows)]
use a64_runtime::verified_splits::{VerifySplitError, inspect_verified_set};
use std::{path::Path, process::Command};

const BASE: &[u8] = include_bytes!("../fixtures/signed_splits/base_A.apk");
const SAME: &[u8] = include_bytes!("../fixtures/signed_splits/split_A.apk");
const OTHER: &[u8] = include_bytes!("../fixtures/signed_splits/split_B.apk");
const UNSIGNED: &[u8] = include_bytes!("../fixtures/standard/standard-smoke.apk");

#[test]
fn common_signed_pair_is_verified_before_manifest_compare() {
    let forward = inspect_verified_set(&[BASE, SAME]).unwrap();
    let reverse = inspect_verified_set(&[SAME, BASE]).unwrap();
    assert_eq!(forward.metadata.package, reverse.metadata.package);
    assert_eq!(forward.metadata.base_index, 0);
    assert_eq!(reverse.metadata.base_index, 1);
    assert_eq!(forward.metadata.splits.len(), 1);
    assert_eq!(forward.signer_sha256, reverse.signer_sha256);
    assert_ne!(forward.signer_sha256, [0; 32]);
}

#[test]
fn valid_second_signer_is_not_accepted_into_first_signers_set() {
    assert!(matches!(
        inspect_verified_set(&[BASE, OTHER]),
        Err(VerifySplitError::SignerMismatch { index: 1 })
    ));
    assert!(matches!(
        inspect_verified_set(&[OTHER]),
        Err(VerifySplitError::Manifest(_))
    ));
}

#[test]
fn unsigned_and_changed_content_fail_closed() {
    assert!(matches!(
        inspect_verified_set(&[UNSIGNED]),
        Err(VerifySplitError::PartInvalid { index: 0, .. })
    ));
    let mut changed = BASE.to_vec();
    changed[40] ^= 1;
    assert!(matches!(
        inspect_verified_set(&[&changed, SAME]),
        Err(VerifySplitError::DigestMismatch { index: 0 })
    ));
}

#[test]
fn cli_reports_only_verified_inputs() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/signed_splits");
    let run = |split: &str| {
        Command::new(env!("CARGO_BIN_EXE_a64_runtime"))
            .arg("apk-splits-verified")
            .arg(dir.join("base_A.apk"))
            .arg(dir.join(split))
            .output()
            .unwrap()
    };
    let good = run("split_A.apk");
    assert!(
        good.status.success(),
        "{}",
        String::from_utf8_lossy(&good.stderr)
    );
    assert!(String::from_utf8_lossy(&good.stdout).contains("verified_v2_signer_sha256="));
    let bad = run("split_B.apk");
    assert!(!bad.status.success());
    assert!(bad.stdout.is_empty());
}
