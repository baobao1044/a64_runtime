//! Structural parser for one real APK v3.0 signer and, optionally, one
//! matching-profile v2 companion with a signed requirement for v3. Does not
//! authenticate bytes, select an SDK, compare signers, or assert trust.
//! Format: <https://source.android.com/docs/security/features/apksigning/v3>.

use crate::apk_v2::{
    ApkV2Error, algorithm_payload, der_envelope, eocd, len_field, locate_signing_block, single,
    take, u32_at, u64_at,
};
use std::fmt;

const APK_MAX: usize = 512 * 1024 * 1024;
const SIGNED_DATA_MAX: usize = 64 * 1024;
const CERT_MAX: usize = 16 * 1024;
const SPKI_MAX: usize = 512;
const RSA_SIGNATURE_BYTES: usize = 256;
const V2_ID: u32 = 0x7109_871a;
const V3_ID: u32 = 0xf053_68c0;
const ZERO_PAD_ID: u32 = 0x4272_6577;
const STRIPPING_PROTECTION_ID: u32 = 0xbeef_f00d;
const V3_VERSION: u32 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApkV3Error {
    Shared(ApkV2Error),
    Limit(&'static str),
    Format(&'static str),
    NoV3Block,
    DuplicateBlock(u32),
    UnsupportedBlock(u32),
    InvalidSdkRange,
    SdkRangeMismatch,
    UnsupportedV3Attributes,
    MissingOrInvalidV2V3Marker,
}

impl fmt::Display for ApkV3Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Shared(error) => write!(f, "APK v3 structural field: {error}"),
            _ => write!(f, "APK v3 structure: {self:?}"),
        }
    }
}
impl std::error::Error for ApkV3Error {}
impl From<ApkV2Error> for ApkV3Error {
    fn from(value: ApkV2Error) -> Self {
        Self::Shared(value)
    }
}

type R<T> = Result<T, ApkV3Error>;
use ApkV3Error::{Format, Limit};

/// Borrowed, unverified wire material. Exactly one algorithm record was
/// accepted in each list: RSA PKCS#1 v1.5 + SHA-256 (0x0103). This assures
/// matching algorithm IDs, not signature validity or actual RSA key size.
#[derive(Debug, PartialEq, Eq)]
pub struct SignerMaterial<'a> {
    pub signed_data: &'a [u8],
    pub signature: &'a [u8],
    pub cert_der: &'a [u8],
    pub spki_der: &'a [u8],
    pub expected_digest: &'a [u8; 32],
}

/// Both copies of the parsed inclusive SDK range agree. These are still
/// untrusted fields until the caller authenticates this signer's signed data.
#[derive(Debug, PartialEq, Eq)]
pub struct V3Signer<'a> {
    pub material: SignerMaterial<'a>,
    pub min_sdk: u32,
    pub max_sdk: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ParsedV3Bundle<'a> {
    pub signing_block_start: usize,
    pub central_dir_start: usize,
    pub eocd_start: usize,
    pub v3: V3Signer<'a>,
    /// Some means one require-v3 v2 companion was structurally present;
    /// the caller still must verify it and compare its identity and digest.
    pub legacy_v2: Option<SignerMaterial<'a>>,
}

/// Parse a narrowly supported v3.0 bundle using the same checked ZIP/block
/// boundaries as the v2 parser. Exactly one v3 pair is mandatory. Unknown
/// signing-block entries (including v3.1/v3.2), nonempty v3 attributes,
/// duplicate pairs and malformed v2 companions fail closed. No fallback.
pub fn parse_v3_bundle(apk: &[u8]) -> R<ParsedV3Bundle<'_>> {
    if apk.len() > APK_MAX {
        return Err(Limit("APK size"));
    }
    let (eocd_start, central_dir_start) = eocd(apk)?;
    let (signing_block_start, pairs) = locate_signing_block(apk, central_dir_start)?;
    let (v3, v2) = select_pairs(pairs)?;
    Ok(ParsedV3Bundle {
        signing_block_start,
        central_dir_start,
        eocd_start,
        v3: parse_v3_signer(v3)?,
        legacy_v2: v2.map(parse_marked_v2_signer).transpose()?,
    })
}

fn select_pairs(mut pairs: &[u8]) -> R<(&[u8], Option<&[u8]>)> {
    let mut v3 = None;
    let mut v2 = None;
    let mut pad = false;
    while !pairs.is_empty() {
        let len = usize::try_from(u64_at(take(&mut pairs, 8)?, 0)?)
            .map_err(|_| Limit("signing block pair size"))?;
        let pair = take(&mut pairs, len)?;
        let id = u32_at(pair, 0)?;
        let value = &pair[4..];
        match id {
            V3_ID if v3.is_none() => v3 = Some(value),
            V2_ID if v2.is_none() => v2 = Some(value),
            ZERO_PAD_ID if !pad => {
                if value.iter().any(|&b| b != 0) {
                    return Err(Format("invalid zero-padding pair"));
                }
                pad = true;
            }
            V3_ID | V2_ID | ZERO_PAD_ID => return Err(ApkV3Error::DuplicateBlock(id)),
            _ => return Err(ApkV3Error::UnsupportedBlock(id)),
        }
    }
    Ok((v3.ok_or(ApkV3Error::NoV3Block)?, v2))
}

fn one_signer(block: &[u8]) -> R<&[u8]> {
    Ok(single(
        single(block, "one signer sequence required")?,
        "one signer required",
    )?)
}

fn signed_data<'a>(signer: &mut &'a [u8]) -> R<&'a [u8]> {
    let data = len_field(signer)?;
    if data.len() > SIGNED_DATA_MAX {
        return Err(Limit("signed data size"));
    }
    Ok(data)
}

fn signature_and_key<'a>(signer: &mut &'a [u8]) -> R<(&'a [u8], &'a [u8])> {
    let signature = algorithm_payload(len_field(signer)?, "one signature required")?;
    if signature.len() != RSA_SIGNATURE_BYTES {
        return Err(Format("expected one 256-byte RSA signature"));
    }
    let spki_der = len_field(signer)?;
    if !signer.is_empty() {
        return Err(Format("trailing signer data"));
    }
    der_envelope(spki_der, SPKI_MAX)?;
    Ok((signature, spki_der))
}

fn digest_and_cert<'a>(data: &mut &'a [u8]) -> R<(&'a [u8; 32], &'a [u8])> {
    let expected_digest = algorithm_payload(len_field(data)?, "one digest required")?
        .try_into()
        .map_err(|_| Format("expected SHA-256 digest size"))?;
    let cert_der = single(len_field(data)?, "one certificate required")?;
    der_envelope(cert_der, CERT_MAX)?;
    Ok((expected_digest, cert_der))
}

fn sdk_range(cursor: &mut &[u8]) -> R<(u32, u32)> {
    let min = u32_at(take(cursor, 4)?, 0)?;
    let max = u32_at(take(cursor, 4)?, 0)?;
    // The encoded signer range (often beginning below API 28) is not
    // the platform feature floor. A verifier must enforce SDK >= 28.
    if min == 0 || max < min || max > i32::MAX as u32 {
        return Err(ApkV3Error::InvalidSdkRange);
    }
    Ok((min, max))
}

fn parse_v3_signer(block: &[u8]) -> R<V3Signer<'_>> {
    let mut signer = one_signer(block)?;
    let signed_data = signed_data(&mut signer)?;
    let (min_sdk, max_sdk) = sdk_range(&mut signer)?;
    let (signature, spki_der) = signature_and_key(&mut signer)?;
    let mut data = signed_data;
    let (expected_digest, cert_der) = digest_and_cert(&mut data)?;
    if sdk_range(&mut data)? != (min_sdk, max_sdk) {
        return Err(ApkV3Error::SdkRangeMismatch);
    }
    if !len_field(&mut data)?.is_empty() {
        return Err(ApkV3Error::UnsupportedV3Attributes);
    }
    if !data.is_empty() {
        return Err(Format("unexpected v3 signed-data tail"));
    }
    Ok(V3Signer {
        material: SignerMaterial {
            signed_data,
            signature,
            cert_der,
            spki_der,
            expected_digest,
        },
        min_sdk,
        max_sdk,
    })
}

fn parse_marked_v2_signer(block: &[u8]) -> R<SignerMaterial<'_>> {
    let mut signer = one_signer(block)?;
    let signed_data = signed_data(&mut signer)?;
    let (signature, spki_der) = signature_and_key(&mut signer)?;
    let mut data = signed_data;
    let (expected_digest, cert_der) = digest_and_cert(&mut data)?;
    let attr = single(
        len_field(&mut data)?,
        "one v2 stripping-protection attribute required",
    )
    .map_err(|_| ApkV3Error::MissingOrInvalidV2V3Marker)?;
    if attr.len() != 8
        || u32_at(attr, 0)? != STRIPPING_PROTECTION_ID
        || u32_at(attr, 4)? != V3_VERSION
    {
        return Err(ApkV3Error::MissingOrInvalidV2V3Marker);
    }
    // AOSP apksig's optional length-prefixed empty final field is part of
    // v2 signed_data; it is not removed or made permissible in v3.
    if !data.is_empty() && data != [0; 4] {
        return Err(Format("unexpected v2 signed-data tail"));
    }
    Ok(SignerMaterial {
        signed_data,
        signature,
        cert_der,
        spki_der,
        expected_digest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // These synthetic signer records never leave the structural parser;
    // their test-only DER envelopes/signature cannot authenticate anything.
    const DER_SHELL: &[u8] = b"\x30\x03\x02\x01\x01";
    const HASH: [u8; 32] = [0x42; 32];
    const SIG: [u8; 256] = [0x33; 256];
    const RSA_ID: u32 = 0x0103;

    fn append_len(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend((bytes.len() as u32).to_le_bytes());
        out.extend(bytes);
    }

    fn len(bytes: &[u8]) -> Vec<u8> {
        let mut result = Vec::new();
        append_len(&mut result, bytes);
        result
    }

    fn add_algo_list(out: &mut Vec<u8>, algo: u32, bytes: &[u8]) {
        let mut record = algo.to_le_bytes().to_vec();
        append_len(&mut record, bytes);
        append_len(out, &len(&record));
    }

    fn signer_block(
        inner_sdk: Option<(u32, u32)>,
        outer_sdk: Option<(u32, u32)>,
        attrs: &[u8],
        extra: &[u8],
        sig_algorithm: u32,
    ) -> Vec<u8> {
        let mut signed = Vec::new();
        add_algo_list(&mut signed, RSA_ID, &HASH);
        append_len(&mut signed, &len(DER_SHELL));
        if let Some((min, max)) = inner_sdk {
            signed.extend(min.to_le_bytes());
            signed.extend(max.to_le_bytes());
        }
        append_len(&mut signed, attrs);
        signed.extend(extra);
        let mut signer = len(&signed);
        if let Some((min, max)) = outer_sdk {
            signer.extend(min.to_le_bytes());
            signer.extend(max.to_le_bytes());
        }
        add_algo_list(&mut signer, sig_algorithm, &SIG);
        append_len(&mut signer, DER_SHELL);
        len(&len(&signer))
    }

    #[test]
    fn rejects_unbound_sdk_ranges_and_unrecognized_v3_algorithm_or_attributes() {
        let sdk = Some((28, 34));
        let good = signer_block(sdk, sdk, &[], &[], RSA_ID);
        let parsed = parse_v3_signer(&good).unwrap();
        assert_eq!((parsed.min_sdk, parsed.max_sdk), (28, 34));
        assert_eq!(parsed.material.expected_digest, &HASH);
        assert_eq!(parsed.material.signature, &SIG);
        assert_eq!(
            parse_v3_signer(&signer_block(sdk, Some((29, 34)), &[], &[], RSA_ID)),
            Err(ApkV3Error::SdkRangeMismatch)
        );
        for invalid in [Some((0, 34)), Some((34, 33)), Some((28, u32::MAX))] {
            assert_eq!(
                parse_v3_signer(&signer_block(invalid, invalid, &[], &[], RSA_ID)),
                Err(ApkV3Error::InvalidSdkRange)
            );
        }
        assert_eq!(
            parse_v3_signer(&signer_block(sdk, sdk, &[1], &[], RSA_ID)),
            Err(ApkV3Error::UnsupportedV3Attributes)
        );
        assert_eq!(
            parse_v3_signer(&signer_block(sdk, sdk, &[], &[0; 4], RSA_ID)),
            Err(ApkV3Error::Format("unexpected v3 signed-data tail"))
        );
        assert_eq!(
            parse_v3_signer(&signer_block(sdk, sdk, &[], &[], 0x0101)),
            Err(ApkV3Error::Shared(ApkV2Error::UnsupportedAlgorithm(0x0101)))
        );
    }

    #[test]
    fn v2_companion_requires_one_exact_marker_in_its_signed_bytes() {
        let mut marker = STRIPPING_PROTECTION_ID.to_le_bytes().to_vec();
        marker.extend(V3_VERSION.to_le_bytes());
        let attrs = len(&marker);
        let block = signer_block(None, None, &attrs, &[0; 4], RSA_ID);
        let signer = parse_marked_v2_signer(&block).unwrap();
        assert!(signer.signed_data.ends_with(&[0; 4]));
        assert_eq!(signer.expected_digest, &HASH);
        marker[4] = 2;
        let duplicate = [attrs.as_slice(), attrs.as_slice()].concat();
        for bad in [&[][..], &len(&marker), &duplicate] {
            let block = signer_block(None, None, bad, &[], RSA_ID);
            assert_eq!(
                parse_marked_v2_signer(&block),
                Err(ApkV3Error::MissingOrInvalidV2V3Marker)
            );
        }
    }

    #[test]
    fn strict_pair_inventory_rejects_unknown_duplicate_and_bad_padding() {
        fn pair(id: u32, body: &[u8]) -> Vec<u8> {
            let mut out = ((4 + body.len()) as u64).to_le_bytes().to_vec();
            out.extend(id.to_le_bytes());
            out.extend(body);
            out
        }
        let modern = pair(V3_ID, b"v3");
        let legacy = pair(V2_ID, b"v2");
        let pad = pair(ZERO_PAD_ID, &[0; 4]);
        let bundle = [legacy.as_slice(), pad.as_slice(), modern.as_slice()].concat();
        assert_eq!(select_pairs(&bundle), Ok((&b"v3"[..], Some(&b"v2"[..]))));
        for code in [V3_ID, V2_ID, ZERO_PAD_ID] {
            let duplicate = [bundle.as_slice(), &pair(code, &[])].concat();
            assert_eq!(
                select_pairs(&duplicate),
                Err(ApkV3Error::DuplicateBlock(code))
            );
        }
        for unknown in [0x1b93_ad61, 0x70e1_c89f, 0x1234_abcd] {
            let unsupported = [modern.as_slice(), &pair(unknown, &[])].concat();
            assert_eq!(
                select_pairs(&unsupported),
                Err(ApkV3Error::UnsupportedBlock(unknown))
            );
        }
        let bad_pad = [modern.as_slice(), &pair(ZERO_PAD_ID, &[1])].concat();
        assert_eq!(
            select_pairs(&bad_pad),
            Err(ApkV3Error::Format("invalid zero-padding pair"))
        );
    }

    #[test]
    fn official_owned_v3_only_and_dual_material_agree_with_provenance() {
        let v3_only = include_bytes!("../fixtures/signed_v3/v3-only.apk");
        let dual = include_bytes!("../fixtures/signed_v3/v2-v3.apk");
        let modern = parse_v3_bundle(v3_only).unwrap();
        let modern_and_legacy = parse_v3_bundle(dual).unwrap();
        assert!(modern.legacy_v2.is_none());
        let companion = modern_and_legacy.legacy_v2.as_ref().unwrap();
        for package in [&modern, &modern_and_legacy] {
            assert!(package.signing_block_start < package.central_dir_start);
            assert!(package.central_dir_start < package.eocd_start);
            // Google apksig's encoded signer min can predate the independent
            // platform feature floor; this is not an applicability verdict.
            assert_eq!(
                (package.v3.min_sdk, package.v3.max_sdk),
                (24, i32::MAX as u32)
            );
            assert_eq!(package.v3.material.signature.len(), 256);
            assert_eq!(package.v3.material.cert_der, companion.cert_der);
            assert_eq!(package.v3.material.spki_der, companion.spki_der);
            assert_eq!(
                package.v3.material.expected_digest,
                companion.expected_digest
            );
        }
        assert!(companion.signed_data.ends_with(&[0; 4]));
        assert!(matches!(
            crate::apk_v2::parse_apk_v2(dual),
            Err(ApkV2Error::UnsupportedBlock(V3_ID))
        ));
    }

    #[test]
    fn v3_route_does_not_fall_back_to_owned_v2_only_package() {
        let v2_only = include_bytes!("../fixtures/signed_splits/base_A.apk");
        assert_eq!(parse_v3_bundle(v2_only), Err(ApkV3Error::NoV3Block));
    }
}
