#![cfg(windows)]
use a64_runtime::{
    activity_session::{ClickOutcome, Life},
    signed_click::SignedClick,
};
use std::{path::Path, process::Command};

const APK: &[u8] = include_bytes!("../fixtures/signed_click/signed-click.apk");

#[test]
fn real_d8_click_updates_only_the_registered_active_view() {
    let mut app = SignedClick::launch(APK, 11).unwrap();
    assert_eq!(app.label(), "0");
    assert_eq!(app.startup_steps(), 11);
    let id = app.view();
    assert_eq!(app.click(id + 1, 9).unwrap(), ClickOutcome::WrongView);
    assert_eq!(app.label(), "0");
    assert_eq!(
        app.click(id, 9).unwrap(),
        ClickOutcome::Published { guest_steps: 9 }
    );
    assert_eq!(app.label(), "1");
    app.pause();
    assert_eq!(app.life(), Life::Paused);
    assert_eq!(app.click(id, 9).unwrap(), ClickOutcome::DroppedPaused);
    assert_eq!(app.label(), "1");
    app.resume();
    assert_eq!(
        app.click(id, 9).unwrap(),
        ClickOutcome::Published { guest_steps: 9 }
    );
    assert_eq!(app.label(), "2");
}

#[test]
fn failed_launch_and_click_cannot_publish_intermediate_text() {
    assert!(SignedClick::launch(APK, 10).is_err());
    let mut app = SignedClick::launch(APK, 11).unwrap();
    assert!(app.click(app.view(), 8).is_err());
    assert_eq!(app.label(), "0");
    assert_eq!(
        app.click(app.view(), 9).unwrap(),
        ClickOutcome::Published { guest_steps: 9 }
    );
    assert_eq!(app.label(), "1");
    let mut changed = APK.to_vec();
    changed[40] ^= 1;
    assert!(
        SignedClick::launch(&changed, 11)
            .unwrap_err()
            .starts_with("verified APK:")
    );
}

#[test]
fn cli_follows_the_same_activity_session() {
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/signed_click/signed-click.apk");
    let out = Command::new(env!("CARGO_BIN_EXE_a64_runtime"))
        .arg("apk-click-verified")
        .arg(fixture)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("labels=0,0,1,1,2"));
}

#[test]
fn session_protocol_keeps_one_guest_and_rejects_unbounded_input() {
    use std::io::Write;
    use std::process::Stdio;

    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/signed_click/signed-click.apk");
    let run = |input: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_a64_runtime"))
            .arg("apk-click-session-verified")
            .arg(&fixture)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        child.wait_with_output().unwrap()
    };
    let good = run(b"other\nclick\npause\nclick\nresume\nclick\nquit\n");
    assert!(
        good.status.success(),
        "{}",
        String::from_utf8_lossy(&good.stderr)
    );
    let output = String::from_utf8(good.stdout).unwrap();
    assert_eq!(
        output.lines().collect::<Vec<_>>(),
        [
            "label=0 outcome=initial",
            "label=0 outcome=wrong_view",
            "label=1 outcome=published",
            "label=1 outcome=paused",
            "label=1 outcome=dropped_paused",
            "label=1 outcome=resumed",
            "label=2 outcome=published",
        ]
    );
    let bad = run(b"01234567890123456789012345\n");
    assert!(!bad.status.success());
    assert_eq!(
        String::from_utf8(bad.stdout).unwrap().trim(),
        "label=0 outcome=initial"
    );
}
