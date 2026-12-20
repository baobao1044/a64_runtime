//! The archives are signed by an ephemeral, project-owned test key. These tests
//! verify immutable bytes in memory. They never install an APK or execute DEX.
#![cfg(windows)]

use a64_runtime::{
    apk::read_classes_dex,
    apk_v3::{ApkV3Error, parse_v3_bundle},
    verified_v3::{SigningScheme, VerifyV3Error, verify_apk_v3, verify_apk_v3_pinned},
};
use std::borrow::Cow;

const V3: &[u8] = include_bytes!("../fixtures/signed_v3/v3-only.apk");
const DUAL: &[u8] = include_bytes!("../fixtures/signed_v3/v2-v3.apk");
const LEGACY: &[u8] = include_bytes!("../fixtures/signed_splits/base_A.apk");

// Independently computed by fixtures/signed_v3/verify.py and recorded
// in that fixture's provenance. The two archives share a signer and payload.
const SIGNER: [u8; 32] = [
    0xc5, 0x22, 0x85, 0x23, 0xc8, 0xd3, 0xa8, 0x54, 0x1f, 0x98, 0x6c, 0x5d, 0xa3, 0xdb, 0xbc, 0x7f,
    0x7e, 0x09, 0xe1, 0x59, 0x38, 0xf1, 0x58, 0x53, 0x0a, 0x32, 0x20, 0x42, 0xaa, 0xec, 0xc7, 0x1e,
];
const CONTENT: [u8; 32] = [
    0xa8, 0x79, 0xf2, 0x31, 0xdf, 0x11, 0xb4, 0x61, 0x60, 0x19, 0xac, 0xc9, 0x4e, 0x6c, 0xdb, 0x35,
    0xfe, 0xd0, 0x23, 0x9a, 0x0f, 0x1d, 0x5f, 0xe8, 0x39, 0xd7, 0x71, 0xd7, 0x0b, 0xf6, 0x9b, 0x1e,
];

#[test]
fn real_v3_only_and_dual_receipts_match_reference_on_two_supported_sdks() {
    for (bytes, dual) in [(V3, false), (DUAL, true)] {
        for sdk in [28, 34] {
            let receipt = verify_apk_v3_pinned(bytes, sdk, &SIGNER).unwrap();
            assert_eq!(receipt.signer_sha256, SIGNER);
            assert_eq!(receipt.content_sha256, CONTENT);
            assert_eq!((receipt.min_sdk, receipt.max_sdk), (24, i32::MAX as u32));
            assert_eq!(receipt.verified_v2_companion, dual);
        }
    }
}

#[test]
fn modern_route_rejects_pre28_even_when_signed_minimum_is_24() {
    for bytes in [V3, DUAL] {
        assert!(matches!(
            verify_apk_v3(bytes, 27),
            Err(VerifyV3Error::PlatformTooOld(27))
        ));
    }
}

#[test]
fn trusted_sdk_must_be_inside_the_authenticated_range() {
    for bytes in [V3, DUAL] {
        assert!(
            matches!(verify_apk_v3(bytes, u32::MAX), Err(VerifyV3Error::SdkOutsideSignerRange { modeled_sdk: u32::MAX, min_sdk: 24, max_sdk }) if max_sdk == i32::MAX as u32)
        );
    }
}

#[test]
fn legacy_only_fixture_is_not_upgraded_to_a_v3_receipt() {
    assert!(matches!(
        verify_apk_v3(LEGACY, 34),
        Err(VerifyV3Error::Structure(ApkV3Error::NoV3Block))
    ));
}

// Change exactly one byte inside the named fixture field. Assert the source
// field is unique to avoid drifting into unrelated bytes as fixtures evolve.
fn flip_midpoint(archive: &[u8], original_field: &[u8]) -> Vec<u8> {
    assert!(!original_field.is_empty());
    let mut matches = archive
        .windows(original_field.len())
        .enumerate()
        .filter(|(_, w)| *w == original_field);
    let offset = matches
        .next()
        .expect("selected field belongs to fixed fixture")
        .0;
    assert!(matches.next().is_none(), "fixture field is not unique");
    let mut copied = archive.to_vec();
    copied[offset + original_field.len() / 2] ^= 1;
    copied
}

#[test]
fn broken_modern_signature_denied_including_when_legacy_companion_is_intact() {
    for bytes in [V3, DUAL] {
        let wire = parse_v3_bundle(bytes).unwrap();
        let broken = flip_midpoint(bytes, wire.v3.material.signature);
        assert!(matches!(
            verify_apk_v3(&broken, 34),
            Err(VerifyV3Error::Signature {
                scheme: SigningScheme::V3,
                ..
            })
        ));
    }
}

#[test]
fn broken_companion_signature_is_not_ignored_when_modern_signature_is_intact() {
    let wire = parse_v3_bundle(DUAL).unwrap();
    let broken = flip_midpoint(DUAL, wire.legacy_v2.unwrap().signature);
    assert!(matches!(
        verify_apk_v3(&broken, 34),
        Err(VerifyV3Error::Signature {
            scheme: SigningScheme::V2,
            ..
        })
    ));
}

#[test]
fn tamper_in_stored_classes_dex_is_a_content_digest_error() {
    for bytes in [V3, DUAL] {
        let Cow::Borrowed(dex) = read_classes_dex(bytes).unwrap() else {
            panic!("owned fixture uses a stored DEX entry");
        };
        let broken = flip_midpoint(bytes, dex);
        let original = parse_v3_bundle(bytes).unwrap();
        assert_eq!(
            parse_v3_bundle(&broken).unwrap(),
            original,
            "tamper must leave signer records intact"
        );
        assert!(matches!(
            verify_apk_v3(&broken, 34),
            Err(VerifyV3Error::DigestMismatch {
                scheme: SigningScheme::V3
            })
        ));
    }
}

#[test]
fn valid_signature_is_not_authorization_for_a_different_signer_pin() {
    let mut wrong_pin = SIGNER;
    wrong_pin[31] ^= 1;
    for bytes in [V3, DUAL] {
        assert_eq!(verify_apk_v3(bytes, 34).unwrap().signer_sha256, SIGNER);
        assert!(matches!(
            verify_apk_v3_pinned(bytes, 34, &wrong_pin),
            Err(VerifyV3Error::WrongSigner)
        ));
    }
}
