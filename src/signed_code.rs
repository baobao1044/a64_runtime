//! Narrow proof: verify a common APK v2 signer, then call DEX across verified
//! archives. No package install, release-publisher trust, or split selection.
use crate::{classpath::DexSet, linked_dex, verified_splits};
use std::{error::Error, fmt};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCodeResult {
    pub package: String,
    pub result: i32,
}

#[derive(Debug)]
pub enum SignedCodeError {
    Integrity(verified_splits::VerifySplitError),
    ClassPath(String),
    MissingFeature,
    EntryNotInBase,
    Execution(String),
}

impl fmt::Display for SignedCodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Integrity(e) => e.fmt(f),
            Self::ClassPath(e) => write!(f, "signed classpath: {e}"),
            Self::MissingFeature => {
                f.write_str("signed code gate requires at least one feature APK")
            }
            Self::EntryNotInBase => f.write_str("entry class must be defined by the base APK"),
            Self::Execution(e) => write!(f, "signed split DEX: {e}"),
        }
    }
}
impl Error for SignedCodeError {}

pub fn run_signed_code(
    apks: &[&[u8]],
    class: &str,
    method: &str,
    budget: u64,
) -> Result<SignedCodeResult, SignedCodeError> {
    let verified =
        verified_splits::inspect_verified_set(apks).map_err(SignedCodeError::Integrity)?;
    let meta = verified.metadata;
    if meta.splits.is_empty() {
        return Err(SignedCodeError::MissingFeature);
    }
    let base = apks[meta.base_index];
    let mut ordered = vec![base];
    ordered.extend(meta.splits.iter().map(|(_, index)| apks[*index]));
    let set = DexSet::load_archives(&ordered)
        .map_err(|e| SignedCodeError::ClassPath(format!("{e:?}")))?;
    // The sorted aggregate's ordinals are stable across filename and input order.
    // Before execution, require the base itself to define the entry started here.
    if crate::classpath::find_unit(base, class).is_err() {
        return Err(SignedCodeError::EntryNotInBase);
    }
    let result = linked_dex::run_linked_static_i32(&set, class, method, budget)
        .map_err(|e| SignedCodeError::Execution(format!("{e:?}")))?;
    Ok(SignedCodeResult {
        package: meta.package,
        result,
    })
}
