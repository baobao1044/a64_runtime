//! CLI contract for first-party, unsigned, metadata-only APK parts.
//! An identity match is not signer verification, dependency selection or installation:
//! https://developer.android.com/reference/android/content/pm/PackageInstaller
//! Dispatch across separate APK archives is not exercised by these fixtures.
use a64_runtime::apk_inventory::inspect_inventory;
use std::{
    path::Path,
    process::{Command, Output},
};

fn run(files: &[&str]) -> Output {
    let exe = env!("CARGO_BIN_EXE_a64_runtime");
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/split");
    Command::new(exe)
        .arg("apk-splits")
        .args(files.iter().map(|name| base.join(name)))
        .output()
        .expect("launch actual CLI")
}

#[test]
fn subset_is_a_metadata_match_even_without_dex_or_native_payload() {
    for bytes in [
        include_bytes!("../fixtures/split/base.apk").as_slice(),
        include_bytes!("../fixtures/split/config.arm64_v8a.apk").as_slice(),
    ] {
        let archive = inspect_inventory(bytes).unwrap();
        assert!(archive.has_manifest);
        assert_eq!(archive.entry_count, 1);
        assert!(archive.dex_names.is_empty());
        assert_eq!(archive.native_library_count, 0);
    }
    // Deliberately omit the optional language split, and do not put the base first.
    let out = run(&["config.arm64_v8a.apk", "base.apk"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("package=com.example.splits version=Some(42) base=1"));
    assert!(stdout.contains(r#"("config.arm64_v8a", 0)"#));
    assert!(
        stdout.contains("signatures, installation and runtime compatibility not verified"),
        "an unsigned, data-only set must not be advertised as runnable: {stdout}"
    );
}

#[test]
fn invalid_sets_fail_at_cli_without_printing_a_partially_accepted_identity() {
    let cases: &[(&[&str], &str)] = &[
        (&["config.en.apk", "config.arm64_v8a.apk"], "MissingBase"),
        (
            &["config.en.apk", "base.apk", "base.apk"],
            "MultipleBases { first: 1, second: 2 }",
        ),
        (
            &["config.en.v43.apk", "base.apk"],
            "VersionMismatch { index: 0 }",
        ),
        (
            &[
                "config.en.apk",
                "config.arm64_v8a.apk",
                "base.apk",
                "config.en.apk",
            ],
            "DuplicateSplit { first: 0, second: 3 }",
        ),
    ];
    for (files, expected) in cases {
        let out = run(files);
        assert!(!out.status.success(), "{files:?}");
        assert!(out.stdout.is_empty(), "partial output: {:?}", out.stdout);
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(
            stderr.contains(expected),
            "expected {expected:?}, got {stderr:?}"
        );
    }
}
