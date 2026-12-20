#![cfg(windows)]
use a64_runtime::{
    activity_session::ClickOutcome, signed_click::SignedClick,
    signed_click_general::SignedClickGeneral,
};
use std::{path::Path, process::Command};

const A: &[u8] = include_bytes!("../fixtures/signed_click_general/click-general-A.apk");
const B: &[u8] = include_bytes!("../fixtures/signed_click_general/click-general-B.apk");

#[test]
fn two_real_d8_branch_layouts_use_one_typed_ui_runner() {
    for apk in [A, B] {
        let mut app = SignedClickGeneral::launch(apk, 11).unwrap();
        assert_eq!(app.label(), "0");
        assert_eq!(app.startup_steps(), 11);
        let id = app.view();
        assert_eq!(app.click(id + 1, 9).unwrap(), ClickOutcome::WrongView);
        assert_eq!(app.label(), "0");
        assert!(app.click(id, 8).is_err());
        assert_eq!(app.label(), "0");
        assert_eq!(
            app.click(id, 9).unwrap(),
            ClickOutcome::Published { guest_steps: 9 }
        );
        assert_eq!(app.label(), "1");
        app.pause();
        assert_eq!(app.click(id, 9).unwrap(), ClickOutcome::DroppedPaused);
        assert_eq!(app.label(), "1");
        app.resume();
        assert_eq!(
            app.click(id, 9).unwrap(),
            ClickOutcome::Published { guest_steps: 9 }
        );
        assert_eq!(app.label(), "2");
    }
}

#[test]
fn new_runner_executes_a_second_layout_legacy_template_rejects() {
    assert!(SignedClick::launch(A, 11).is_ok());
    assert!(SignedClick::launch(B, 11).is_err());
    assert!(SignedClickGeneral::launch(A, 11).is_ok());
    assert!(SignedClickGeneral::launch(B, 11).is_ok());
    assert!(SignedClickGeneral::launch(B, 10).is_err());
    let mut changed = B.to_vec();
    changed[40] ^= 1;
    assert!(
        SignedClickGeneral::launch(&changed, 11)
            .unwrap_err()
            .starts_with("verified APK:")
    );
}

#[test]
fn cli_runs_second_verified_branch_layout() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures/signed_click_general/click-general-B.apk");
    let run = Command::new(env!("CARGO_BIN_EXE_a64_runtime"))
        .arg("apk-click-cfg-verified")
        .arg(fixture)
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(String::from_utf8_lossy(&run.stdout).contains("labels=0,0,1,1,2"));
}
