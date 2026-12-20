//! Verifies one immutable APK under the narrow v3.0 RSA-2048/SHA-256 profile.
//! A successful unpinned result establishes integrity and identifies its signer,
//! not publisher trust, device compatibility, policy admission, or installation.
//! Companion v2 material is never a fallback.

use crate::{
    apk::{ApkError, validate_signed_zip_entries},
    apk_v2_crypto::{V2CryptoError, verify_rsa2048_pkcs1_sha256},
    apk_v2_digest::{DigestError, content_digest, sha256},
    apk_v3::{ApkV3Error, SignerMaterial, parse_v3_bundle},
};
use std::{error::Error, fmt};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningScheme {
    V3,
    V2,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyV3Error {
    PlatformTooOld(u32),
    Structure(ApkV3Error),
    Signature {
        scheme: SigningScheme,
        source: V2CryptoError,
    },
    SdkOutsideSignerRange {
        modeled_sdk: u32,
        min_sdk: u32,
        max_sdk: u32,
    },
    CompanionSignerMismatch,
    Digest(DigestError),
    DigestMismatch {
        scheme: SigningScheme,
    },
    ZipCoverage(ApkError),
    WrongSigner,
}

impl fmt::Display for VerifyV3Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PlatformTooOld(sdk) => {
                write!(f, "APK v3 requires modeled SDK 28 or newer, got {sdk}")
            }
            Self::Structure(e) => write!(f, "{e}"),
            Self::Signature { scheme, source } => {
                write!(f, "{scheme:?} signer verification failed: {source}")
            }
            Self::SdkOutsideSignerRange {
                modeled_sdk,
                min_sdk,
                max_sdk,
            } => write!(
                f,
                "modeled SDK {modeled_sdk} outside authenticated signer range {min_sdk}..={max_sdk}"
            ),
            Self::CompanionSignerMismatch => f.write_str("v2 and v3 signer certificates differ"),
            Self::Digest(e) => write!(f, "APK digest calculation: {e}"),
            Self::DigestMismatch { scheme } => write!(f, "{scheme:?} APK content digest mismatch"),
            Self::ZipCoverage(e) => write!(f, "authenticated ZIP coverage: {e}"),
            Self::WrongSigner => {
                f.write_str("authenticated signer differs from expected certificate fingerprint")
            }
        }
    }
}
impl Error for VerifyV3Error {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Structure(e) => Some(e),
            Self::Signature { source, .. } => Some(source),
            Self::Digest(e) => Some(e),
            Self::ZipCoverage(e) => Some(e),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedV3 {
    /// SHA-256 of the entire authenticated DER signer certificate.
    pub signer_sha256: [u8; 32],
    /// Scheme chunk-framed hash, not a hash of the entire APK file.
    pub content_sha256: [u8; 32],
    pub min_sdk: u32,
    pub max_sdk: u32,
    pub verified_v2_companion: bool,
}

fn verify_signature(
    material: &SignerMaterial<'_>,
    scheme: SigningScheme,
) -> Result<(), VerifyV3Error> {
    verify_rsa2048_pkcs1_sha256(
        material.signed_data,
        material.signature,
        material.cert_der,
        material.spki_der,
    )
    .map_err(|source| VerifyV3Error::Signature { scheme, source })
}

/// The modeled platform SDK must come from the caller, not the APK manifest.
/// Only the specific v3.0 and optional marked v2 signer profile supported by
/// the structural parser is accepted; every present signer is authenticated.
pub fn verify_apk_v3(apk: &[u8], modeled_sdk: u32) -> Result<VerifiedV3, VerifyV3Error> {
    if modeled_sdk < 28 {
        return Err(VerifyV3Error::PlatformTooOld(modeled_sdk));
    }
    let bundle = parse_v3_bundle(apk).map_err(VerifyV3Error::Structure)?;
    let signer = &bundle.v3;
    let material = &signer.material;
    verify_signature(material, SigningScheme::V3)?;
    if !(signer.min_sdk..=signer.max_sdk).contains(&modeled_sdk) {
        return Err(VerifyV3Error::SdkOutsideSignerRange {
            modeled_sdk,
            min_sdk: signer.min_sdk,
            max_sdk: signer.max_sdk,
        });
    }
    if let Some(v2) = &bundle.legacy_v2 {
        verify_signature(v2, SigningScheme::V2)?;
        // Both SPKIs have independently been matched to their respective certs.
        if material.cert_der != v2.cert_der {
            return Err(VerifyV3Error::CompanionSignerMismatch);
        }
    }
    let content_sha256 = content_digest(
        apk,
        bundle.signing_block_start,
        bundle.central_dir_start,
        bundle.eocd_start,
    )
    .map_err(VerifyV3Error::Digest)?;
    if material.expected_digest != &content_sha256 {
        return Err(VerifyV3Error::DigestMismatch {
            scheme: SigningScheme::V3,
        });
    }
    if let Some(v2) = &bundle.legacy_v2
        && v2.expected_digest != &content_sha256
    {
        return Err(VerifyV3Error::DigestMismatch {
            scheme: SigningScheme::V2,
        });
    }
    validate_signed_zip_entries(
        apk,
        bundle.signing_block_start,
        bundle.central_dir_start,
        bundle.eocd_start,
    )
    .map_err(VerifyV3Error::ZipCoverage)?;
    Ok(VerifiedV3 {
        signer_sha256: sha256(material.cert_der).map_err(VerifyV3Error::Digest)?,
        content_sha256,
        min_sdk: signer.min_sdk,
        max_sdk: signer.max_sdk,
        verified_v2_companion: bundle.legacy_v2.is_some(),
    })
}

/// Additionally compare the authenticated signer's DER fingerprint with an
/// independently supplied pin. An APK-derived pin is not a publisher policy.
pub fn verify_apk_v3_pinned(
    apk: &[u8],
    modeled_sdk: u32,
    expected_signer_sha256: &[u8; 32],
) -> Result<VerifiedV3, VerifyV3Error> {
    let receipt = verify_apk_v3(apk, modeled_sdk)?;
    if &receipt.signer_sha256 != expected_signer_sha256 {
        return Err(VerifyV3Error::WrongSigner);
    }
    Ok(receipt)
}
