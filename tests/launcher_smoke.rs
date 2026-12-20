//! Public API exercise of two checked-in, unsigned APKs. This harness has no
//! Android OS or windows; returning from the guest code does not imply it drew UI.
use a64_runtime::{
    apk,
    lifecycle::{LaunchError, launch},
    manifest,
};

const LAUNCHER: &[u8] = include_bytes!("../fixtures/launcher/launcher.apk");
const NO_LAUNCHER: &[u8] = include_bytes!("../fixtures/smoke/smoke.apk");
const PACKAGE: &str = "com.example.launch";
const ACTIVITY: &str = "com.example.launch.MainActivity";

#[test]
fn actual_binary_manifest_resolves_relative_activity() {
    let xml = apk::extract_manifest(LAUNCHER).expect("extract packaged manifest");
    let info = manifest::inspect_manifest(xml).expect("read packaged binary AXML");
    assert_eq!(info.package, PACKAGE);
    assert_eq!(info.launcher.as_deref(), Some(ACTIVITY));
}

#[test]
fn launcher_fixture_returns_at_exact_per_method_budget() {
    // Each method executes one invoke and one return-void. This is a
    // per-method budget of two, not a shared budget or a count of code units.
    let report = launch(LAUNCHER, 2).expect("run both guest methods headlessly");
    assert_eq!(report.package, PACKAGE);
    assert_eq!(report.activity, ACTIVITY);
}

#[test]
fn running_out_of_fuel_does_not_report_a_successful_launch() {
    for insufficient in [0, 1] {
        assert!(matches!(
            launch(LAUNCHER, insufficient),
            Err(LaunchError::Constructor(_))
        ));
    }
    assert!(launch(LAUNCHER, 2).is_ok(), "fresh launch after failure");
}

#[test]
fn apk_without_a_launcher_is_not_a_launchable_app() {
    // The static-method smoke fixture contains real DEX but no Activity.
    assert!(matches!(
        launch(NO_LAUNCHER, 64),
        Err(LaunchError::NoLauncher)
    ));
}

#[test]
fn clipped_download_returns_an_archive_error() {
    for end in [0, 1, LAUNCHER.len() / 2, LAUNCHER.len() - 1] {
        assert!(
            matches!(
                launch(&LAUNCHER[..end], 2),
                Err(LaunchError::ManifestArchive(_))
            ),
            "accepted or misclassified a truncated APK ({end} bytes)"
        );
    }
}
