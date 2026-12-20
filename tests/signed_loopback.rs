#![cfg(windows)]
use a64_runtime::signed_loopback::{SignedLoopbackError, run};
use std::{path::Path, process::Command};

const ALLOWED: &[u8] = include_bytes!("../fixtures/signed_loopback/loopback-permitted.apk");
const DENIED: &[u8] = include_bytes!("../fixtures/signed_loopback/loopback-no-permission.apk");

#[test]
fn actual_dex_sends_a_byte_and_returns_the_peer_value() {
    for n in [42, 99] {
        let proof = run(ALLOWED, true, Some((n, 7)), 7, 14).unwrap();
        assert_eq!(proof.request, [37]);
        assert_eq!(proof.returned_byte, i32::from(n));
        assert_eq!(proof.replied_at_ms, 7);
        assert_eq!(proof.exchanges, 1);
        assert_eq!(proof.guest_steps, 14);
    }
}

#[test]
fn grant_manifest_budget_and_timeout_have_distinct_observable_effects() {
    for (apk, grant) in [(DENIED, true), (ALLOWED, false)] {
        assert!(matches!(
            run(apk, grant, Some((42, 7)), 7, 14),
            Err(SignedLoopbackError::Execution { exchanges: 0, detail }) if detail.contains("PermissionDenied")
        ));
    }
    assert!(matches!(
        run(ALLOWED, true, Some((42, 7)), 7, 13),
        Err(SignedLoopbackError::Execution { exchanges: 0, detail }) if detail.contains("Budget")
    ));
    for peer in [Some((42, 8)), None] {
        assert!(matches!(
            run(ALLOWED, true, peer, 7, 14),
            Err(SignedLoopbackError::Execution { exchanges: 1, detail }) if detail.contains("Timeout")
        ));
    }
    let mut edited = ALLOWED.to_vec();
    edited[40] ^= 1;
    assert!(matches!(
        run(&edited, true, Some((42,7)), 7, 14),
        Err(SignedLoopbackError::Input(detail)) if detail.starts_with("verified APK")
    ));
}

#[test]
fn windows_cli_reports_virtual_exchange() {
    let apk = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures/signed_loopback/loopback-permitted.apk");
    let out = Command::new(env!("CARGO_BIN_EXE_a64_runtime"))
        .arg("apk-loopback-verified")
        .arg(apk)
        .arg("99")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("request=37 response=99 guest_steps=14"));
    assert!(stdout.contains("no OS socket"));
}

#[test]
fn same_verified_dex_drives_only_our_real_tcp_loopback_peer() {
    use a64_runtime::signed_loopback::run_os;
    for n in [42, 99] {
        let proof = run_os(ALLOWED, true, n, 14).unwrap();
        assert_eq!(proof.request, [37]);
        assert_eq!(proof.returned_byte, i32::from(n));
        assert_eq!(proof.guest_steps, 14);
        assert_ne!(proof.private_port, 0);
    }
    for (apk, grant) in [(DENIED, true), (ALLOWED, false)] {
        assert!(
            run_os(apk, grant, 42, 14)
                .unwrap_err()
                .to_string()
                .contains("PermissionDenied")
        );
    }
    assert!(
        run_os(ALLOWED, true, 42, 13)
            .unwrap_err()
            .to_string()
            .contains("Budget")
    );
}

#[test]
fn tcp_cli_uses_own_private_loopback_only() {
    let apk = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures/signed_loopback/loopback-permitted.apk");
    let out = Command::new(env!("CARGO_BIN_EXE_a64_runtime"))
        .arg("apk-loopback-tcp-verified")
        .arg(apk)
        .arg("99")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("request=37 response=99 guest_steps=14 endpoint=127.0.0.1:"));
}
