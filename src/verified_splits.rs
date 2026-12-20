//! Verifies integrity and one common signer for a limited APK v2 split set.
//! It is not publisher trust, split installation, or signature lineage.
use crate::{apk, apk_v2, apk_v2_crypto, apk_v2_digest, split_set};
use std::{error::Error, fmt};

#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedSplitSet {
    pub metadata: split_set::SplitSet,
    pub signer_sha256: [u8; 32],
}

#[derive(Debug)]
pub enum VerifySplitError {
    PartCount(usize),
    PartInvalid { index: usize, detail: String },
    DigestMismatch { index: usize },
    SignerMismatch { index: usize },
    Manifest(split_set::SplitError),
}

impl fmt::Display for VerifySplitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PartCount(n) => write!(f, "expected 1 to 32 APK parts, received {n}"),
            Self::PartInvalid { index, detail } => write!(f, "part {index}: {detail}"),
            Self::DigestMismatch { index } => {
                write!(f, "part {index}: APK v2 content digest mismatch")
            }
            Self::SignerMismatch { index } => {
                write!(f, "part {index}: APK v2 signer not shared by all parts")
            }
            Self::Manifest(error) => error.fmt(f),
        }
    }
}

impl Error for VerifySplitError {}

/// Authenticate the exact immutable inputs before parsing their manifests.
pub fn inspect_verified_set(apks: &[&[u8]]) -> Result<VerifiedSplitSet, VerifySplitError> {
    if !(1..=32).contains(&apks.len()) {
        return Err(VerifySplitError::PartCount(apks.len()));
    }
    let mut first = None;
    for (index, data) in apks.iter().copied().enumerate() {
        let invalid = |detail: String| VerifySplitError::PartInvalid { index, detail };
        let parsed = apk_v2::parse_apk_v2(data).map_err(|e| invalid(format!("APK v2: {e:?}")))?;
        apk_v2_crypto::verify_rsa2048_pkcs1_sha256(
            parsed.signed_data,
            parsed.signature,
            parsed.cert_der,
            parsed.spki_der,
        )
        .map_err(|e| invalid(format!("APK v2 signature: {e:?}")))?;
        let actual = apk_v2_digest::content_digest(
            data,
            parsed.signing_block_start,
            parsed.central_dir_start,
            parsed.eocd_start,
        )
        .map_err(|e| invalid(format!("APK v2 digest: {e:?}")))?;
        if &actual != parsed.expected_digest {
            return Err(VerifySplitError::DigestMismatch { index });
        }
        apk::validate_signed_zip_entries(
            data,
            parsed.signing_block_start,
            parsed.central_dir_start,
            parsed.eocd_start,
        )
        .map_err(|e| invalid(format!("authenticated ZIP: {e:?}")))?;
        match first {
            Some(cert) if cert != parsed.cert_der => {
                return Err(VerifySplitError::SignerMismatch { index });
            }
            None => first = Some(parsed.cert_der),
            _ => {}
        }
    }
    let signer_sha256 =
        apk_v2_digest::sha256(first.expect("nonempty verified set")).map_err(|e| {
            VerifySplitError::PartInvalid {
                index: 0,
                detail: format!("signer digest: {e:?}"),
            }
        })?;
    let metadata = split_set::inspect_set(apks).map_err(VerifySplitError::Manifest)?;
    Ok(VerifiedSplitSet {
        metadata,
        signer_sha256,
    })
}
