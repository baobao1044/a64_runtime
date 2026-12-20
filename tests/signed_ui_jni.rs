#![cfg(windows)]
use a64_runtime::signed_ui_jni;
use std::{fs, path::Path, process::Command};

const A: &[u8] = include_bytes!("../fixtures/signed_ui_jni/ui-jni-42.apk");
const B: &[u8] = include_bytes!("../fixtures/signed_ui_jni/ui-jni-99.apk");
const NO_LAUNCHER: &[u8] = include_bytes!("../fixtures/signed_jni_plt/jni-plt-42.apk");

#[test]
fn actual_main_activity_turns_its_own_native_result_into_text() {
    for (apk, expected) in [(A, "42"), (B, "99")] {
        let result = signed_ui_jni::render(apk, 28).unwrap();
        assert_eq!(result.activity, "com.example.nativefixture.MainActivity");
        assert_eq!(result.text, expected);
        assert!(result.svg.contains(&format!(">{expected}</text>")));
        assert_eq!(result.guest_steps, 28);
    }
}

#[test]
fn unsigned_or_clipped_lifecycle_does_not_publish_a_frame() {
    assert!(signed_ui_jni::render(A, 27).is_err());
    assert!(signed_ui_jni::render(NO_LAUNCHER, 28).is_err());
    let mut changed = A.to_vec();
    changed[40] ^= 1;
    let error = signed_ui_jni::render(&changed, 28).unwrap_err();
    assert!(error.starts_with("verified APK:"), "{error}");
}

#[test]
fn cli_renders_the_numeric_guest_result() {
    let dir = std::env::temp_dir().join(format!("a64-signed-ui-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("frame.svg");
    let apk = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/signed_ui_jni/ui-jni-99.apk");
    let run = Command::new(env!("CARGO_BIN_EXE_a64_runtime"))
        .arg("apk-ui-jni-verified")
        .arg(apk)
        .arg(&path)
        .output()
        .unwrap();
    let result = fs::read_to_string(&path);
    if path.is_file() {
        fs::remove_file(&path).unwrap();
    }
    fs::remove_dir(&dir).unwrap();
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(result.unwrap().contains(">99</text>"));
    assert!(String::from_utf8_lossy(&run.stdout).contains("guest_steps=28"));
}
