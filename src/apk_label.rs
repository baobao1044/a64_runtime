//! Look up the default, resource-backed application label in a single APK.
//! This inspects package metadata; it neither authenticates nor runs the app.

use crate::{apk, arsc_label, manifest};
use std::{error::Error, fmt};

/// Identifies the operation that failed and preserves its original diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApkLabelError {
    ReadManifest(apk::ApkError),
    LabelReference(manifest::ManifestError),
    ReadTable(apk::ApkError),
    Resolve {
        id: u32,
        cause: arsc_label::ArscLabelError,
    },
}

impl fmt::Display for ApkLabelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReadManifest(e) => write!(f, "reading AndroidManifest.xml: {e}"),
            Self::LabelReference(e) => write!(f, "reading application android:label: {e}"),
            Self::ReadTable(e) => write!(f, "reading resources.arsc: {e}"),
            Self::Resolve { id, cause } => write!(f, "resolving android:label {id:#010x}: {cause}"),
        }
    }
}

impl Error for ApkLabelError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(match self {
            Self::ReadManifest(e) | Self::ReadTable(e) => e,
            Self::LabelReference(e) => e,
            Self::Resolve { cause, .. } => cause,
        })
    }
}

/// Returns the binary manifest's typed resource ID and the default string at
/// that ID in this APK's root resource table. Only the bounded table profile
/// supported by [`arsc_label::resolve_string`] is accepted. Missing labels,
/// literal text and unsupported tables are errors, never guessed names.
pub fn read_application_label(apk: &[u8]) -> Result<(u32, String), ApkLabelError> {
    let id = {
        let xml = apk::read_manifest(apk).map_err(ApkLabelError::ReadManifest)?;
        manifest::application_label_reference(&xml).map_err(ApkLabelError::LabelReference)?
    };
    let table = apk::read_resource_table(apk).map_err(ApkLabelError::ReadTable)?;
    let label = arsc_label::resolve_string(table, id)
        .map_err(|cause| ApkLabelError::Resolve { id, cause })?;
    Ok((id, label))
}
