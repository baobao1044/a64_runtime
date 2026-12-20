//! Read-only comparison of bounded APK manifest declarations. This does not
//! verify signatures, completeness of a distribution, resource dependencies,
//! installation validity, or whether the declared package can run.

use crate::apk::{ApkError, read_manifest};
use crate::manifest::{ManifestError, PackageIdentity, inspect_identity};
use std::{error::Error, fmt};

/// The observed identity in one input set. Indices refer to the caller's order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitSet {
    pub package: String,
    pub version_code: Option<u32>,
    pub base_index: usize,
    /// (Declared split name, input index), sorted by name, case-sensitive.
    pub splits: Vec<(String, usize)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SplitError {
    PartCount(usize),
    Archive { index: usize, cause: ApkError },
    Manifest { index: usize, cause: ManifestError },
    MissingBase,
    MultipleBases { first: usize, second: usize },
    PackageMismatch { index: usize },
    MissingVersion { index: usize },
    VersionMismatch { index: usize },
    DuplicateSplit { first: usize, second: usize },
}

impl fmt::Display for SplitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PartCount(n) => write!(f, "expected 1 to 32 APK parts, received {n}"),
            Self::Archive { index, cause } => write!(f, "part {index}: {cause}"),
            Self::Manifest { index, cause } => write!(f, "part {index} manifest: {cause}"),
            Self::MissingBase => f.write_str("no part declares a base APK"),
            Self::MultipleBases { first, second } => {
                write!(f, "parts {first} and {second} both declare a base APK")
            }
            Self::PackageMismatch { index } => {
                write!(f, "part {index} does not match the base package")
            }
            Self::MissingVersion { index } => write!(
                f,
                "part {index} lacks a versionCode required for a multi-part set"
            ),
            Self::VersionMismatch { index } => {
                write!(f, "part {index} does not match the base versionCode")
            }
            Self::DuplicateSplit { first, second } => {
                write!(f, "parts {first} and {second} have the same split name")
            }
        }
    }
}

impl Error for SplitError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Archive { cause, .. } => Some(cause),
            Self::Manifest { cause, .. } => Some(cause),
            _ => None,
        }
    }
}

/// Inspect only declared package/split/version. A single unversioned base is
/// allowed; in a multi-part set, every part must explicitly declare the same
/// version. No data is extracted to disk; split names are never filesystem paths.
pub fn inspect_set(apks: &[&[u8]]) -> Result<SplitSet, SplitError> {
    if !(1..=32).contains(&apks.len()) {
        return Err(SplitError::PartCount(apks.len()));
    }
    let mut parts = Vec::with_capacity(apks.len());
    for (index, apk) in apks.iter().enumerate() {
        let manifest = read_manifest(apk).map_err(|cause| SplitError::Archive { index, cause })?;
        // inspect_identity validates every component of a split identifier.
        let part =
            inspect_identity(&manifest).map_err(|cause| SplitError::Manifest { index, cause })?;
        parts.push(part);
    }
    compare_parts(parts)
}

/// Input identities come exclusively from the bounded binary manifest parser.
fn compare_parts(parts: Vec<PackageIdentity>) -> Result<SplitSet, SplitError> {
    let mut bases = parts.iter().enumerate().filter(|(_, p)| p.split.is_none());
    let (base_index, base) = bases.next().ok_or(SplitError::MissingBase)?;
    if let Some((second, _)) = bases.next() {
        return Err(SplitError::MultipleBases {
            first: base_index,
            second,
        });
    }
    let multi = parts.len() > 1;
    let package = base.package.clone();
    let version_code = base.version_code;
    if multi && version_code.is_none() {
        return Err(SplitError::MissingVersion { index: base_index });
    }
    let mut splits = Vec::with_capacity(parts.len() - 1);
    for (index, part) in parts.into_iter().enumerate() {
        if part.package != package {
            return Err(SplitError::PackageMismatch { index });
        }
        if multi && part.version_code.is_none() {
            return Err(SplitError::MissingVersion { index });
        }
        if part.version_code != version_code {
            return Err(SplitError::VersionMismatch { index });
        }
        if let Some(name) = part.split {
            splits.push((name, index));
        }
    }
    // Tuple ordering puts equal names in input order, so duplicate diagnostics
    // also name their indices deterministically.
    splits.sort_unstable();
    for pair in splits.windows(2) {
        if pair[0].0 == pair[1].0 {
            return Err(SplitError::DuplicateSplit {
                first: pair[0].1,
                second: pair[1].1,
            });
        }
    }
    Ok(SplitSet {
        package,
        version_code,
        base_index,
        splits,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const SMOKE: &[u8] = include_bytes!("../fixtures/smoke/smoke.apk");

    fn id(split: Option<&str>, version_code: Option<u32>) -> PackageIdentity {
        PackageIdentity {
            package: "com.example.fixture".into(),
            split: split.map(str::to_owned),
            version_code,
        }
    }

    #[test]
    fn actual_owned_base_can_be_unversioned_without_implying_zero() {
        assert_eq!(
            inspect_set(&[SMOKE]).unwrap(),
            SplitSet {
                package: "com.example.smoke".into(),
                version_code: None,
                base_index: 0,
                splits: vec![],
            }
        );
    }

    #[test]
    fn count_is_validated_before_reading_and_32_is_inclusive() {
        assert_eq!(inspect_set(&[]), Err(SplitError::PartCount(0)));
        assert_eq!(
            inspect_set(&[b"".as_slice(); 33]),
            Err(SplitError::PartCount(33))
        );
        assert_eq!(
            inspect_set(&[SMOKE; 32]),
            Err(SplitError::MultipleBases {
                first: 0,
                second: 1
            })
        );
    }

    #[test]
    fn rejected_input_identifies_the_archive() {
        assert!(matches!(
            inspect_set(&[SMOKE, b""]),
            Err(SplitError::Archive { index: 1, .. })
        ));
    }

    #[test]
    fn sorted_split_names_retain_original_indices_and_zero_is_a_version() {
        let parts = vec![
            id(Some("config.zh"), Some(0)),
            id(None, Some(0)),
            id(Some("config.arm64_v8a"), Some(0)),
        ];
        assert_eq!(
            compare_parts(parts).unwrap(),
            SplitSet {
                package: "com.example.fixture".into(),
                version_code: Some(0),
                base_index: 1,
                splits: vec![("config.arm64_v8a".into(), 2), ("config.zh".into(), 0)],
            }
        );
    }

    #[test]
    fn multiple_or_absent_bases_are_rejected_even_when_parts_are_identical() {
        let base = id(None, Some(1));
        let split = id(Some("config.en"), Some(1));
        assert_eq!(
            compare_parts(vec![split.clone()]),
            Err(SplitError::MissingBase)
        );
        assert_eq!(
            compare_parts(vec![split, base.clone(), base]),
            Err(SplitError::MultipleBases {
                first: 1,
                second: 2
            })
        );
    }

    #[test]
    fn duplicate_split_names_fail_even_if_nonadjacent_in_input() {
        let split = id(Some("config.xxhdpi"), Some(1));
        assert_eq!(
            compare_parts(vec![
                split.clone(),
                id(None, Some(1)),
                id(Some("config.vi"), Some(1)),
                split
            ]),
            Err(SplitError::DuplicateSplit {
                first: 0,
                second: 3
            })
        );
    }

    #[test]
    fn every_part_must_match_base_package_and_version() {
        let mut split = id(Some("config.en"), Some(42));
        split.package = "com.example.other".into();
        assert_eq!(
            compare_parts(vec![split, id(None, Some(42))]),
            Err(SplitError::PackageMismatch { index: 0 })
        );
        assert_eq!(
            compare_parts(vec![id(None, Some(0)), id(Some("config.vi"), Some(1))]),
            Err(SplitError::VersionMismatch { index: 1 })
        );
    }

    #[test]
    fn multi_part_never_accepts_an_unknown_version() {
        for (base_version, split_version, first_unknown) in
            [(None, None, 1), (Some(0), None, 0), (None, Some(0), 1)]
        {
            assert_eq!(
                compare_parts(vec![
                    id(Some("config.vi"), split_version),
                    id(None, base_version)
                ]),
                Err(SplitError::MissingVersion {
                    index: first_unknown
                })
            );
        }
    }
}

#[cfg(test)]
mod owned_split_apk_tests {
    use super::*;

    // Generated by fixtures/split/build_fixture.py; the input filenames do not
    // reach inspect_set: only each archive's binary manifest supplies identity.
    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("fixtures/split")
                .join(name),
        )
        .expect("missing owned split APK fixture")
    }

    #[test]
    fn three_actual_apks_work_in_every_order_and_metadata_stays_identical() {
        let base = fixture("base.apk");
        let arm = fixture("config.arm64_v8a.apk");
        let en = fixture("config.en.apk");
        let files = [base.as_slice(), arm.as_slice(), en.as_slice()];
        for order in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let pos = |source| order.iter().position(|&i| i == source).unwrap();
            let input = order.map(|i| files[i]);
            assert_eq!(
                inspect_set(&input).unwrap(),
                SplitSet {
                    package: "com.example.splits".into(),
                    version_code: Some(42),
                    base_index: pos(0),
                    splits: vec![
                        ("config.arm64_v8a".into(), pos(1)),
                        ("config.en".into(), pos(2))
                    ],
                }
            );
        }
    }

    #[test]
    fn actual_inconsistent_or_incomplete_inputs_are_rejected() {
        let base = fixture("base.apk");
        let arm = fixture("config.arm64_v8a.apk");
        let en43 = fixture("config.en.v43.apk");
        assert_eq!(
            inspect_set(&[&arm, &base, &en43]),
            Err(SplitError::VersionMismatch { index: 2 })
        );
        assert_eq!(
            inspect_set(&[&arm, &base, &arm]),
            Err(SplitError::DuplicateSplit {
                first: 0,
                second: 2
            })
        );
        assert_eq!(inspect_set(&[&arm]), Err(SplitError::MissingBase));
        assert_eq!(
            inspect_set(&[&base, &base]),
            Err(SplitError::MultipleBases {
                first: 0,
                second: 1
            })
        );
    }
}
