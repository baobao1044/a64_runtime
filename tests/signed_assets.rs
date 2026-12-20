#![cfg(windows)]
use a64_runtime::signed_assets::{SignedAssetError, read_signed_asset};
use std::{borrow::Cow, path::Path, process::Command};

const BASE: &[u8] = include_bytes!("../fixtures/signed_asset_splits/base.apk");
const A: &[u8] = include_bytes!("../fixtures/signed_asset_splits/feature-A.apk");
const B: &[u8] = include_bytes!("../fixtures/signed_asset_splits/feature-B.apk");
const OTHER: &[u8] = include_bytes!("../fixtures/signed_code_splits/feature-42.apk");

#[test]
fn genuine_signed_assets_resolve_across_the_set() {
    for (parts, owner, expected) in [
        ([BASE, A], 1, b"Hello from verified split A".as_slice()),
        ([BASE, B], 1, b"Hello from verified split B".as_slice()),
        ([A, BASE], 0, b"Hello from verified split A".as_slice()),
    ] {
        let result = read_signed_asset(&parts, "hello.txt").unwrap();
        assert_eq!(result.owner_index, owner);
        assert_eq!(result.package, "com.example.assetsplit");
        assert!(matches!(&result.bytes, Cow::Owned(bytes) if bytes == expected));
    }
    let base = read_signed_asset(&[A, BASE], "base.txt").unwrap();
    assert_eq!(base.owner_index, 1);
    assert!(matches!(
        base.bytes,
        Cow::Borrowed(b"Hello from verified base")
    ));
}

#[test]
fn asset_loading_requires_verified_input_and_canonical_name() {
    assert!(matches!(
        read_signed_asset(&[BASE, OTHER], "hello.txt"),
        Err(SignedAssetError::Integrity(_))
    ));
    assert!(matches!(
        read_signed_asset(&[BASE, A], "../hello.txt"),
        Err(SignedAssetError::Asset { .. })
    ));
    assert!(matches!(
        read_signed_asset(&[BASE, A], "HELLO.txt"),
        Err(SignedAssetError::AssetNotFound)
    ));
}

#[test]
fn cli_reads_verified_compressed_asset_without_writing_files() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/signed_asset_splits");
    let output = Command::new(env!("CARGO_BIN_EXE_a64_runtime"))
        .args(["apk-split-asset-verified", "hello.txt"])
        .arg(dir.join("base.apk"))
        .arg(dir.join("feature-B.apk"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("Hello from verified split B"));
}
