//! A unique verified asset leaf across a signed split set. Not resources.arsc,
//! device-based selection, PackageManager installation, or an Android API.
use crate::{apk, verified_splits};
use std::{borrow::Cow, error::Error, fmt};

#[derive(Debug)]
pub struct SignedAsset<'a> {
    pub package: String,
    pub owner_index: usize,
    pub bytes: Cow<'a, [u8]>,
}

#[derive(Debug)]
pub enum SignedAssetError {
    Integrity(verified_splits::VerifySplitError),
    Asset { index: usize, cause: apk::ApkError },
    DuplicateAsset { first: usize, second: usize },
    AssetNotFound,
}
impl Error for SignedAssetError {}
impl fmt::Display for SignedAssetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Integrity(e) => e.fmt(f),
            Self::Asset { index, cause } => write!(f, "part {index}: {cause}"),
            Self::DuplicateAsset { first, second } => {
                write!(f, "asset is defined by parts {first} and {second}")
            }
            Self::AssetNotFound => f.write_str("asset not found in signed APK set"),
        }
    }
}

/// All APKs are authenticated before loading any asset. No selection by ZIP
/// order, filename, or caller order when a leaf has multiple owners.
pub fn read_signed_asset<'a>(
    apks: &[&'a [u8]],
    name: &str,
) -> Result<SignedAsset<'a>, SignedAssetError> {
    let verified =
        verified_splits::inspect_verified_set(apks).map_err(SignedAssetError::Integrity)?;
    let mut found = None;
    for (index, data) in apks.iter().copied().enumerate() {
        let asset = apk::read_small_asset(data, name)
            .map_err(|cause| SignedAssetError::Asset { index, cause })?;
        if let Some(bytes) = asset {
            if let Some((first, _)) = found.as_ref() {
                return Err(SignedAssetError::DuplicateAsset {
                    first: *first,
                    second: index,
                });
            }
            found = Some((index, bytes));
        }
    }
    let (owner_index, bytes) = found.ok_or(SignedAssetError::AssetNotFound)?;
    Ok(SignedAsset {
        package: verified.metadata.package,
        owner_index,
        bytes,
    })
}
