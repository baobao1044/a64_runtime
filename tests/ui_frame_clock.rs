use std::process::{Command, Output};

fn run_ui(value: Option<&str>) -> Output {
    Command::new(env!("CARGO_BIN_EXE_a64_runtime"))
        .args([
            "apk-run-ui",
            "fixtures/portable_button/portable-button-taps-v2.apk",
            "4096",
            "--headless",
            "--advance-ms",
        ])
        .args(value)
        .output()
        .expect("launch apk-run-ui")
}

#[test]
fn advancing_one_frame_renders_the_button_without_a_tap() {
    let output = run_ui(Some("16"));
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(!stdout.contains("status=STOPPED"), "{stdout}");
    assert!(
        stdout
            .lines()
            .any(|line| line == "ui_text=\"0 · Chờ <tap>&\""),
        "{stdout}"
    );
    assert!(stdout.contains("headless=true"), "{stdout}");
}

fn assert_rejected(value: Option<&str>, diagnostic: &str) {
    let output = run_ui(value);
    assert!(!output.status.success(), "{value:?}: {output:?}");
    assert!(output.stdout.is_empty(), "{value:?}: {output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(diagnostic), "{value:?}: {stderr}");
}

#[test]
fn advance_ms_rejects_invalid_unsigned_milliseconds() {
    for value in ["abc", "-1", "1.5", "18446744073709551616"] {
        assert_rejected(Some(value), "ParseIntError");
    }
}

#[test]
fn advance_ms_requires_a_value() {
    assert_rejected(None, "missing --advance-ms");
}
