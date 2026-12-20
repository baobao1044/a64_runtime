#![cfg(windows)]
use a64_runtime::{
    activity_session::ClickOutcome, signed_click_jni::SignedClickJni, verified_splits,
};
use std::{path::Path, process::Command};

const A: &[u8] = include_bytes!("../fixtures/signed_click_jni/click-jni-42.apk");
const B: &[u8] = include_bytes!("../fixtures/signed_click_jni/click-jni-99.apk");
const WRONG: &[u8] = include_bytes!("../fixtures/signed_click_jni/click-jni-wrong-signer.apk");

#[test]
fn both_signed_variants_drive_ui_and_persistent_counter_through_real_jni() {
    for (apk, first, second) in [(A, "43", "44"), (B, "100", "101")] {
        let mut app = SignedClickJni::launch(apk, 11).unwrap();
        assert_eq!(app.startup_steps(), 11);
        assert_eq!(app.label(), "0");
        assert_eq!(app.committed_native_calls(), 0);
        assert_eq!(
            app.click(app.view() + 1, 0).unwrap(),
            ClickOutcome::WrongView
        );
        assert_eq!(app.committed_native_calls(), 0);
        assert_eq!(
            app.click(app.view(), 29).unwrap(),
            ClickOutcome::Published { guest_steps: 29 }
        );
        assert_eq!(app.label(), first);
        assert_eq!(app.committed_native_calls(), 1);
        app.pause();
        assert_eq!(
            app.click(app.view(), 0).unwrap(),
            ClickOutcome::DroppedPaused
        );
        assert_eq!(app.label(), first);
        assert_eq!(app.committed_native_calls(), 1);
        app.resume();
        assert_eq!(
            app.click(app.view(), 29).unwrap(),
            ClickOutcome::Published { guest_steps: 29 }
        );
        assert_eq!(app.label(), second);
        assert_eq!(app.committed_native_calls(), 2);
    }
}

#[test]
fn exhausted_fuel_at_several_stages_never_commits_partial_counter() {
    let mut app = SignedClickJni::launch(A, 11).unwrap();
    for fuel in [0, 5, 21, 22, 28] {
        assert!(
            app.click(app.view(), fuel).is_err(),
            "unexpected result at {fuel}"
        );
        assert_eq!(app.label(), "0");
        assert_eq!(app.committed_native_calls(), 0);
    }
    app.click(app.view(), 29).unwrap();
    assert_eq!(app.label(), "43");
    assert_eq!(app.committed_native_calls(), 1);
}

#[test]
fn cryptographically_valid_foreign_signer_still_cannot_run() {
    assert!(verified_splits::inspect_verified_set(&[WRONG]).is_ok());
    assert!(
        SignedClickJni::launch(WRONG, 11)
            .unwrap_err()
            .contains("signer not pinned")
    );
    let mut changed = A.to_vec();
    changed[40] ^= 1;
    assert!(
        SignedClickJni::launch(&changed, 11)
            .unwrap_err()
            .starts_with("verified APK")
    );
}

#[test]
fn cli_exercises_pinned_activity_and_provider() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/signed_click_jni/click-jni-99.apk");
    let output = Command::new(env!("CARGO_BIN_EXE_a64_runtime"))
        .arg("apk-click-jni-verified")
        .arg(path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("labels=0,0,100,100,101 native_calls=2")
    );
}
