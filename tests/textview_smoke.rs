//! End-to-end on first-party, complete APK files via the public host preview API.
//! Successful SVG output is not a device screenshot or a general Android boot.
use a64_runtime::{
    ui_preview::{PreviewError, render_apk},
    ui_vm::UiError,
};

const TEXTVIEW: &[u8] = include_bytes!("../fixtures/textview/textview.apk");
const STATIC_METHOD: &[u8] = include_bytes!("../fixtures/smoke/smoke.apk");
const LIFECYCLE_ONLY: &[u8] = include_bytes!("../fixtures/launcher/launcher.apk");

#[test]
fn packaged_guest_on_create_sets_the_text_drawn_in_the_svg() {
    let view = render_apk(TEXTVIEW, 7).expect("preview the guest at exactly seven onCreate ops");
    assert_eq!(view.package, "com.example.textview");
    assert_eq!(view.activity, "com.example.textview.MainActivity");
    assert_eq!(view.text, "Hello from APK");
    assert!(view.svg.starts_with("<svg "));
    assert!(
        view.svg.contains(">Hello from APK</text>"),
        "text must be a visible SVG text node"
    );
    assert!(view.svg.trim_end().ends_with("</svg>"));
}

#[test]
fn no_frame_is_reported_if_guest_never_returns() {
    assert!(matches!(
        render_apk(TEXTVIEW, 6),
        Err(PreviewError::Ui(UiError::Budget { .. }))
    ));
    // Exhausting the previous call must not poison the independent launch.
    assert!(render_apk(TEXTVIEW, 7).is_ok());
}

#[test]
fn static_method_apk_has_no_launcher_to_preview() {
    assert!(matches!(
        render_apk(STATIC_METHOD, 64),
        Err(PreviewError::NoLauncher)
    ));
}

#[test]
fn valid_lifecycle_only_activity_does_not_invent_a_view() {
    assert!(matches!(
        render_apk(LIFECYCLE_ONLY, 64),
        Err(PreviewError::Dex(_))
    ));
}
