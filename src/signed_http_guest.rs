//! One signed, owned D8 HTTP/1.0 fixture. No host supplied address or port.
use crate::{
    apk, apk_v2_digest, dex, http_guest_dex, http_guest_transport, manifest, verified_splits,
};

const SIGNER: [u8; 32] = [
    0x73, 0x6c, 0xb8, 0xdf, 0x17, 0x79, 0x88, 0x95, 0x85, 0x3c, 0xf0, 0xce, 0x64, 0xc6, 0x2a, 0x7b,
    0x4e, 0x4e, 0xbb, 0x50, 0x03, 0x0d, 0x12, 0xbe, 0xb3, 0x91, 0x4c, 0x8e, 0x79, 0x51, 0x53, 0x24,
];
const DEX: [u8; 32] = [
    0x9a, 0x7b, 0x93, 0x9d, 0xf9, 0x0b, 0x91, 0x13, 0x3d, 0x26, 0xa1, 0x9d, 0x3d, 0xff, 0x26, 0x70,
    0x3d, 0x9e, 0x00, 0x39, 0x49, 0x23, 0x5c, 0xbb, 0x76, 0xcc, 0x79, 0xce, 0x29, 0x4e, 0x01, 0xd8,
];
const PACKAGE: &str = "com.example.httpfixture";

#[derive(Debug, PartialEq, Eq)]
pub struct HttpProbeRun {
    pub marker: u8,
    pub guest_steps: u64,
    pub private_port: u16,
    pub request_bytes: usize,
}

pub fn run_owned_http(
    data: &[u8],
    explicit_grant: bool,
    test_reply: u8,
    budget: u64,
) -> Result<HttpProbeRun, String> {
    if !explicit_grant {
        return Err("explicit loopback grant required".into());
    }
    let verified = verified_splits::inspect_verified_set(&[data]).map_err(|e| e.to_string())?;
    if verified.metadata.package != PACKAGE || verified.signer_sha256 != SIGNER {
        return Err("untrusted HTTP fixture package or signer".into());
    }
    let manifest_view = apk::read_manifest(data).map_err(|e| format!("APK manifest: {e:?}"))?;
    if !manifest::declares_internet_permission(&manifest_view)
        .map_err(|e| format!("APK manifest permissions: {e:?}"))?
    {
        return Err("APK has no INTERNET declaration".into());
    }
    let dex_view = apk::read_classes_dex(data).map_err(|e| format!("APK DEX: {e:?}"))?;
    if apk_v2_digest::sha256(&dex_view).map_err(|e| format!("DEX digest: {e:?}"))? != DEX {
        return Err("unexpected HTTP fixture DEX".into());
    }
    let refs =
        dex::find_http_guest_references(&dex_view).map_err(|e| format!("DEX references: {e:?}"))?;
    let prepared =
        http_guest_dex::prepare(&refs, budget).map_err(|e| format!("DEX prepare: {e:?}"))?;
    let request_bytes = prepared.request().len();
    let wire = http_guest_transport::round_trip(true, prepared.request(), test_reply)
        .map_err(|e| format!("fixture wire: {e}"))?;
    let actual = prepared
        .finish(&wire.response)
        .map_err(|e| format!("DEX finish: {e:?}"))?;
    Ok(HttpProbeRun {
        marker: actual.marker,
        guest_steps: actual.guest_steps,
        private_port: wire.port,
        request_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &[u8] = include_bytes!("../fixtures/http_guest_vk/http-permitted.apk");
    const NO_PERMISSION: &[u8] = include_bytes!("../fixtures/http_guest_vk/http-no-permission.apk");

    #[test]
    #[cfg_attr(not(windows), ignore = "signed owned APK admission requires Windows CNG")]
    fn identical_signed_guest_reads_two_real_http_responses() {
        for marker in [42, 99] {
            let run = run_owned_http(GOOD, true, marker, 294).unwrap();
            assert_eq!(
                (run.marker, run.guest_steps, run.request_bytes),
                (marker, 294, 40)
            );
            assert_ne!(run.private_port, 0);
        }
    }

    #[test]
    fn missing_loopback_grant_is_rejected_before_package_admission() {
        assert_eq!(
            run_owned_http(GOOD, false, 42, 294).unwrap_err(),
            "explicit loopback grant required"
        );
    }

    #[test]
    #[cfg_attr(not(windows), ignore = "signed owned APK admission requires Windows CNG")]
    fn fails_before_transport_without_manifest_and_explicit_grant() {
        // The missing-grant rejection is tested separately on every host.
        assert!(
            run_owned_http(NO_PERMISSION, true, 42, 294)
                .unwrap_err()
                .contains("INTERNET")
        );
        assert!(
            run_owned_http(GOOD, true, 42, 293)
                .unwrap_err()
                .contains("DEX prepare")
        );
    }

    #[test]
    fn fails_unverifiable_apk_before_interpretation() {
        assert!(run_owned_http(&GOOD[..GOOD.len() - 1], true, 42, 294).is_err());
    }

    #[cfg(not(windows))]
    #[test]
    fn owned_http_is_refused_before_transport_without_cng() {
        let err = run_owned_http(GOOD, true, 42, 294).unwrap_err();
        assert!(
            err.starts_with("part 0: APK v2 signature:") && err.ends_with("UnsupportedPlatform"),
            "{err}"
        );
    }
}
