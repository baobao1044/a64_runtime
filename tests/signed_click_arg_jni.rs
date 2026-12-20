#![cfg(windows)]
use a64_runtime::{activity_session::ClickOutcome, signed_click_arg_jni::SignedClickArgJni};
use std::{path::Path, process::Command};

const APK: &[u8] = include_bytes!("../fixtures/signed_click_arg_jni/click-arg-jni.apk");
const OLD: &[u8] = include_bytes!("../fixtures/signed_click_jni/click-jni-42.apk");

#[test]
fn same_signed_apk_and_provider_calculates_from_live_click_arguments() {
    let mut app = SignedClickArgJni::launch(APK, 11).unwrap();
    assert_eq!(app.startup_steps(), 11);
    assert_eq!(app.label(), "0");
    assert_eq!(app.last_argument(), None);
    assert_eq!(
        app.click(app.view() + 1, 0).unwrap(),
        ClickOutcome::WrongView
    );
    assert_eq!(app.committed_arguments(), 0);

    assert_eq!(
        app.click(app.view(), 26).unwrap(),
        ClickOutcome::Published { guest_steps: 26 }
    );
    assert_eq!(app.label(), "8");
    assert_eq!(app.last_argument(), Some(1));
    app.pause();
    assert_eq!(
        app.click(app.view(), 0).unwrap(),
        ClickOutcome::DroppedPaused
    );
    assert_eq!(app.label(), "8");
    app.resume();
    assert_eq!(
        app.click(app.view(), 26).unwrap(),
        ClickOutcome::Published { guest_steps: 26 }
    );
    assert_eq!(app.label(), "9");
    assert_eq!(app.last_argument(), Some(2));
    assert_eq!(app.committed_arguments(), 2);
}

#[test]
fn fuel_cut_after_native_return_and_label_update_does_not_commit() {
    let mut app = SignedClickArgJni::launch(APK, 11).unwrap();
    assert!(app.click(app.view(), 25).is_err());
    assert_eq!(app.label(), "0");
    assert_eq!(app.last_argument(), None);
    assert_eq!(app.committed_arguments(), 0);
    app.click(app.view(), 26).unwrap();
    assert_eq!(app.last_argument(), Some(1));
    assert_eq!(app.label(), "8");
    assert!(app.click(app.view(), 25).is_err());
    assert_eq!(app.last_argument(), Some(1));
    assert_eq!(app.label(), "8");
    app.click(app.view(), 26).unwrap();
    assert_eq!(app.last_argument(), Some(2));
    assert_eq!(app.label(), "9");
    assert_eq!(app.committed_arguments(), 2);
}

#[test]
fn old_profile_and_tampered_package_do_not_get_into_native_argument_path() {
    assert!(
        SignedClickArgJni::launch(OLD, 11)
            .unwrap_err()
            .contains("signer not pinned")
    );
    let mut changed = APK.to_vec();
    changed[40] ^= 1;
    assert!(
        SignedClickArgJni::launch(&changed, 11)
            .unwrap_err()
            .starts_with("verified APK:")
    );
}

#[test]
fn cli_proves_unchanged_apk_uses_two_distinct_arguments() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures/signed_click_arg_jni/click-arg-jni.apk");
    let result = Command::new(env!("CARGO_BIN_EXE_a64_runtime"))
        .arg("apk-click-arg-jni-verified")
        .arg(path)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(String::from_utf8_lossy(&result.stdout).contains("labels=0,0,8,8,9 arguments=1,2"));
}
