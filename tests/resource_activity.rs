use a64_runtime::{apk, apk_label, ui_preview, verified_splits};
use std::path::{Path, PathBuf};
use std::process::Command;

const A: &[u8] = include_bytes!("../fixtures/resource_ui/resource-ui-A-v2.apk");
const B: &[u8] = include_bytes!("../fixtures/resource_ui/resource-ui-B-v2.apk");

#[test]
fn same_signer_manifest_and_dex_but_different_android_textview_output() {
    let signer = |data: &[u8]| {
        verified_splits::inspect_verified_set(&[data])
            .unwrap()
            .signer_sha256
    };
    assert_eq!(signer(A), signer(B));
    assert_eq!(
        apk::read_manifest(A).unwrap(),
        apk::read_manifest(B).unwrap()
    );
    assert_eq!(
        apk::read_classes_dex(A).unwrap(),
        apk::read_classes_dex(B).unwrap()
    );
    assert_ne!(
        apk::read_resource_table(A).unwrap(),
        apk::read_resource_table(B).unwrap()
    );
    for (apk, expected) in [(A, "Caf\u{e9} 42 \u{2600}"), (B, "Ch\u{e0}o 99 \u{2602}")] {
        let (id, label) = apk_label::read_application_label(apk).unwrap();
        assert_eq!(id, 0x7f01_0000);
        assert_eq!(label, "Ignore this independent entry");
        let out = ui_preview::render_apk(apk, 100).unwrap();
        assert_eq!(out.activity, "com.example.resourceui.MainActivity");
        assert_eq!(out.text, expected);
        assert!(out.svg.contains(&format!(">{expected}</text>")));
        assert!(!out.svg.contains(&label));
    }
}

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "a64-runtime-owned-preview-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        for leaf in ["expected.svg", "locally-mutated.apk", "must-not-exist.svg"] {
            let _ = std::fs::remove_file(self.0.join(leaf));
        }
        let _ = std::fs::remove_dir(&self.0);
    }
}
fn preview(input: &Path, output: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_a64_runtime"))
        .arg("apk-preview-verified")
        .arg(input)
        .arg(output)
        .output()
        .unwrap()
}

#[test]
fn verified_cli_displays_real_variant_b_and_refuses_unsigned_modified_and_overwrite() {
    let scratch = Scratch::new();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/resource_ui");
    let fresh = scratch.0.join("expected.svg");
    let input = root.join("resource-ui-B-v2.apk");
    let success = preview(&input, &fresh);
    assert!(success.status.success(), "{:?}", success.stderr);
    assert!(
        std::fs::read_to_string(&fresh)
            .unwrap()
            .contains(">Ch\u{e0}o 99 \u{2602}</text>")
    );
    std::fs::write(&fresh, b"retain user's output").unwrap();
    assert!(!preview(&input, &fresh).status.success());
    assert_eq!(std::fs::read(&fresh).unwrap(), b"retain user's output");
    let rejected = scratch.0.join("must-not-exist.svg");
    let unsigned = root.join("resource-ui-B.apk");
    let mut modified = B.to_vec();
    // Change a byte within the archive's signed content without touching the signing block.
    let at = modified
        .windows(8)
        .position(|w| w == b"dex\n035\0")
        .unwrap();
    modified[at + 32] ^= 1;
    let bad = scratch.0.join("locally-mutated.apk");
    std::fs::write(&bad, modified).unwrap();
    for src in [&unsigned, &bad] {
        let res = preview(src, &rejected);
        assert!(!res.status.success());
        assert!(String::from_utf8_lossy(&res.stderr).contains("signature verification"));
        assert!(!rejected.exists());
    }
}
