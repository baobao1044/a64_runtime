use a64_runtime::{
    ui_preview::{PreviewError, render_apk},
    ui_vm::UiError,
};
use std::{fs, path::Path, process::Command};

const MAIN: &[u8] = include_bytes!("../fixtures/d8_launcher/d8-launcher.apk");
const CONTROL: &[u8] = include_bytes!("../fixtures/d8_launcher/d8-launcher-control.apk");

#[test]
fn standard_compiler_activity_controls_the_preview() {
    for (apk, expected) in [
        (MAIN, "Hello from D8"),
        (CONTROL, "D8 control text differs"),
    ] {
        let result = render_apk(apk, 7).unwrap();
        assert_eq!(result.activity, "com.example.d8launcher.MainActivity");
        assert_eq!(result.text, expected);
        assert!(result.svg.contains(&format!(">{expected}</text>")));
    }
}

#[test]
fn d8_activity_cannot_report_a_frame_before_return() {
    assert!(matches!(
        render_apk(MAIN, 6),
        Err(PreviewError::Ui(UiError::Budget { .. }))
    ));
}

#[test]
fn cli_renders_a_real_d8_launcher() {
    let apk = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/d8_launcher/d8-launcher.apk");
    let dir = std::env::temp_dir().join(format!("a64-d8-preview-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("frame.svg");
    let run = Command::new(env!("CARGO_BIN_EXE_a64_runtime"))
        .arg("apk-preview")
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
    assert!(result.unwrap().contains(">Hello from D8</text>"));
}
