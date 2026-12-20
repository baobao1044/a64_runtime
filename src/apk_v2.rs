//! Structural parser for a deliberately narrow, classic-ZIP APK v2 profile.
//! https://source.android.com/docs/security/features/apksigning/v2
//! Parsing does NOT authenticate the cert, SPKI, content digest, signature or ZIP
//! member ranges. Only a subsequent verifier may assert authenticity.

use std::fmt;

const APK_MAX: usize = 256 * 1024 * 1024;
const BLOCK_MAX: usize = 1024 * 1024;
const SIGNED_DATA_MAX: usize = 64 * 1024;
const CERT_MAX: usize = 16 * 1024;
const SPKI_MAX: usize = 4 * 1024;
const MAGIC: &[u8; 16] = b"APK Sig Block 42";
const V2_ID: u32 = 0x7109_871a;
const ZERO_PAD_ID: u32 = 0x4272_6577;
const RSA_PKCS1_SHA256: u32 = 0x0103;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApkV2Error {
    Limit(&'static str),
    Format(&'static str),
    Unsupported(&'static str),
    UnsupportedBlock(u32),
    UnsupportedAlgorithm(u32),
    NoSigningBlock,
    NoV2Block,
}

impl fmt::Display for ApkV2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "APK v2 structure: {self:?}")
    }
}

impl std::error::Error for ApkV2Error {}

/// Borrowed, untrusted fields from the original slice; none is a trust verdict.
/// `signed_data` contains the exact bytes covered by RSA, excluding its u32
/// length prefix and including any recognized AOSP reserved empty field.
/// The DER fields have checked top-level envelopes only.
#[derive(Debug, PartialEq, Eq)]
pub struct ParsedApkV2<'a> {
    pub signing_block_start: usize,
    pub central_dir_start: usize,
    pub eocd_start: usize,
    pub signed_data: &'a [u8],
    pub signature: &'a [u8],
    pub cert_der: &'a [u8],
    pub spki_der: &'a [u8],
    pub expected_digest: &'a [u8; 32],
}

type R<T> = Result<T, ApkV2Error>;
use ApkV2Error::{Format, Limit, Unsupported};

fn array<const N: usize>(b: &[u8], off: usize) -> R<&[u8; N]> {
    b.get(off..)
        .and_then(|s| s.first_chunk())
        .ok_or(Format("truncated fixed field"))
}

fn u16_at(b: &[u8], off: usize) -> R<u16> {
    Ok(u16::from_le_bytes(*array(b, off)?))
}

pub(crate) fn u32_at(b: &[u8], off: usize) -> R<u32> {
    Ok(u32::from_le_bytes(*array(b, off)?))
}

pub(crate) fn u64_at(b: &[u8], off: usize) -> R<u64> {
    Ok(u64::from_le_bytes(*array(b, off)?))
}

pub(crate) fn take<'a>(cursor: &mut &'a [u8], n: usize) -> R<&'a [u8]> {
    let (field, rest) = cursor
        .split_at_checked(n)
        .ok_or(Format("length exceeds containing field"))?;
    *cursor = rest;
    Ok(field)
}

pub(crate) fn len_field<'a>(cursor: &mut &'a [u8]) -> R<&'a [u8]> {
    let len = usize::try_from(u32_at(take(cursor, 4)?, 0)?)
        .map_err(|_| Format("32-bit length does not fit host"))?;
    take(cursor, len)
}

pub(crate) fn single<'a>(b: &'a [u8], label: &'static str) -> R<&'a [u8]> {
    let mut cursor = b;
    let field = len_field(&mut cursor)?;
    if !cursor.is_empty() || field.is_empty() {
        return Err(Unsupported(label));
    }
    Ok(field)
}

pub(crate) fn eocd(apk: &[u8]) -> R<(usize, usize)> {
    // Only consider candidates whose comment length lands at EOF. The scan
    // examines at most 65,536 offsets and rejects ambiguous interpretations.
    let last = apk.len().checked_sub(22).ok_or(Format("missing EOCD"))?;
    let mut candidates = (last.saturating_sub(u16::MAX as usize)..=last).filter(|&p| {
        apk[p..p + 4] == *b"PK\x05\x06"
            && u16_at(apk, p + 20).is_ok_and(|n| usize::from(n) == last - p)
    });
    let off = candidates.next().ok_or(Format("missing EOCD"))?;
    if candidates.next().is_some() {
        return Err(Format("ambiguous EOCD"));
    }
    if off >= 20 && &apk[off - 20..off - 16] == b"PK\x06\x07" {
        return Err(Unsupported("ZIP64 locator"));
    }
    let e = &apk[off..];
    let entries = u16_at(e, 10)?;
    if u16_at(e, 4)? != 0 || u16_at(e, 6)? != 0 || u16_at(e, 8)? != entries {
        return Err(Unsupported("multi-disk ZIP"));
    }
    let size = u32_at(e, 12)?;
    let start = u32_at(e, 16)?;
    if entries == u16::MAX || size == u32::MAX || start == u32::MAX {
        return Err(Unsupported("ZIP64 EOCD"));
    }
    let size = usize::try_from(size).map_err(|_| Format("ZIP directory size"))?;
    let start = usize::try_from(start).map_err(|_| Format("ZIP directory offset"))?;
    if entries == 0 || size < usize::from(entries) * 46 || start.checked_add(size) != Some(off) {
        return Err(Format("ZIP central directory bounds"));
    }
    if array::<4>(apk, start)? != b"PK\x01\x02" {
        return Err(Format("missing central directory record"));
    }
    Ok((off, start))
}

pub(crate) fn locate_signing_block(apk: &[u8], cd: usize) -> R<(usize, &[u8])> {
    let footer = cd.checked_sub(24).ok_or(ApkV2Error::NoSigningBlock)?;
    if array::<16>(apk, footer + 8)? != MAGIC {
        return Err(ApkV2Error::NoSigningBlock);
    }
    let size64 = u64_at(apk, footer)?;
    let total = usize::try_from(size64)
        .ok()
        .and_then(|n| n.checked_add(8))
        .ok_or(Limit("signing block size"))?;
    if total > BLOCK_MAX {
        return Err(Limit("signing block size"));
    }
    if total < 32 {
        return Err(Format("signing block is smaller than header and footer"));
    }
    let start = cd.checked_sub(total).ok_or(Format("signing block start"))?;
    if u64_at(apk, start)? != size64 {
        return Err(Format("signing block size fields differ"));
    }
    Ok((start, &apk[start + 8..footer]))
}

fn v2_block(apk: &[u8], cd: usize) -> R<(usize, &[u8])> {
    let (start, mut fields) = locate_signing_block(apk, cd)?;
    let (mut seen_pad, mut v2) = (false, None);
    while !fields.is_empty() {
        let len = usize::try_from(u64_at(take(&mut fields, 8)?, 0)?)
            .map_err(|_| Format("pair size does not fit host"))?;
        let pair = take(&mut fields, len)?;
        let id = u32_at(pair, 0)?;
        let payload = &pair[4..];
        match id {
            V2_ID if v2.is_none() => v2 = Some(payload),
            V2_ID => return Err(Format("multiple v2 blocks")),
            ZERO_PAD_ID if !seen_pad && payload.iter().all(|&x| x == 0) => seen_pad = true,
            ZERO_PAD_ID => return Err(Format("invalid or duplicate signing block padding")),
            _ => return Err(ApkV2Error::UnsupportedBlock(id)),
        }
    }
    Ok((start, v2.ok_or(ApkV2Error::NoV2Block)?))
}

pub(crate) fn der_envelope(bytes: &[u8], limit: usize) -> R<()> {
    if bytes.len() > limit {
        return Err(Limit("certificate or public-key size"));
    }
    if bytes.first() != Some(&0x30) {
        return Err(Format("expected DER SEQUENCE"));
    }
    let &first = bytes.get(1).ok_or(Format("missing DER length"))?;
    let (header, body) = if first < 0x80 {
        (2, usize::from(first))
    } else {
        let n = usize::from(first & 0x7f);
        // Given the limits above, more than two length bytes cannot be needed.
        if !(1..=2).contains(&n) {
            return Err(Format("invalid DER length form"));
        }
        let raw = bytes.get(2..2 + n).ok_or(Format("truncated DER length"))?;
        let len = raw
            .iter()
            .fold(0usize, |acc, &x| (acc << 8) | usize::from(x));
        if raw[0] == 0 || len < 0x80 {
            return Err(Format("nonminimal DER length"));
        }
        (2 + n, len)
    };
    if body == 0 || header + body != bytes.len() {
        return Err(Format("wrong DER SEQUENCE length"));
    }
    Ok(())
}

pub(crate) fn algorithm_payload<'a>(b: &'a [u8], label: &'static str) -> R<&'a [u8]> {
    let mut item = single(b, label)?;
    let algorithm = u32_at(take(&mut item, 4)?, 0)?;
    if algorithm != RSA_PKCS1_SHA256 {
        return Err(ApkV2Error::UnsupportedAlgorithm(algorithm));
    }
    let payload = len_field(&mut item)?;
    if !item.is_empty() {
        return Err(Format("trailing algorithm record data"));
    }
    Ok(payload)
}

/// Parse only classic, single-disk ZIP and exactly one v2 signer, certificate,
/// signature and digest. The algorithm is RSASSA-PKCS1-v1.5 / SHA-256 (0x0103);
/// signature lengths are bounded to RSA-2048 or RSA-4096 sizes. No JAR/v3
/// fallback, extra signer records, signed attributes, or unknown APK block IDs.
/// ZIP member ranges still need validating against `signing_block_start`.
pub fn parse_apk_v2(apk: &[u8]) -> R<ParsedApkV2<'_>> {
    if apk.len() > APK_MAX {
        return Err(Limit("APK size"));
    }
    let (eocd_start, central_dir_start) = eocd(apk)?;
    let (signing_block_start, block) = v2_block(apk, central_dir_start)?;
    let mut signer = single(
        single(block, "one signer sequence required")?,
        "one signer required",
    )?;
    let signed_data = len_field(&mut signer)?;
    if signed_data.len() > SIGNED_DATA_MAX {
        return Err(Limit("signed data size"));
    }
    let signature = algorithm_payload(len_field(&mut signer)?, "one signature required")?;
    if !matches!(signature.len(), 256 | 512) {
        return Err(Unsupported("RSA signature size"));
    }
    let spki_der = len_field(&mut signer)?;
    if !signer.is_empty() {
        return Err(Format("trailing signer data"));
    }
    der_envelope(spki_der, SPKI_MAX)?;

    let mut data = signed_data;
    let digest = algorithm_payload(len_field(&mut data)?, "one digest required")?;
    let expected_digest = digest
        .try_into()
        .map_err(|_| Format("SHA-256 digest size"))?;
    let cert_der = single(len_field(&mut data)?, "one certificate required")?;
    der_envelope(cert_der, CERT_MAX)?;
    if !len_field(&mut data)?.is_empty() {
        return Err(Unsupported("signed attributes"));
    }
    // In addition to the three published fields, AOSP V2SchemeSigner appends
    // one length-prefixed empty field. Do not remove it from the signed bytes.
    // https://android.googlesource.com/platform/tools/apksig/+/master/src/main/java/com/android/apksig/internal/apk/v2/V2SchemeSigner.java
    if !data.is_empty() && data != [0; 4] {
        return Err(Format("unexpected signed-data tail"));
    }
    Ok(ParsedApkV2 {
        signing_block_start,
        central_dir_start,
        eocd_start,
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

    const UNSIGNED: &[u8] = include_bytes!("../fixtures/split/base.apk");
    // Deliberately fake DER wrappers and signature: structure alone is not trust.
    const DER_SHELL: &[u8] = b"\x30\x03\x02\x01\x01";
    const SHA: &[u8; 32] = &[0xcc; 32];
    const SIGNATURE: &[u8; 256] = &[0x55; 256];

    fn prefixed(b: &[u8]) -> Vec<u8> {
        [(b.len() as u32).to_le_bytes().as_slice(), b].concat()
    }

    fn algorithm(id: u32, b: &[u8]) -> Vec<u8> {
        prefixed(&[id.to_le_bytes().as_slice(), &prefixed(b)].concat())
    }

    fn fake_signed_data(digest: &[u8], certs: &[u8], attrs: &[u8], tail: &[u8]) -> Vec<u8> {
        [
            prefixed(digest).as_slice(),
            &prefixed(certs),
            &prefixed(attrs),
            tail,
        ]
        .concat()
    }

    fn fake_signer(data: &[u8], signatures: &[u8], spki: &[u8]) -> Vec<u8> {
        [prefixed(data), prefixed(signatures), prefixed(spki)].concat()
    }

    fn ordinary_data(tail: &[u8]) -> Vec<u8> {
        fake_signed_data(
            &algorithm(RSA_PKCS1_SHA256, SHA),
            &prefixed(DER_SHELL),
            &[],
            tail,
        )
    }

    fn v2_entry(data: &[u8], signature_id: u32, signature: &[u8]) -> Vec<u8> {
        prefixed(&prefixed(&fake_signer(
            data,
            &algorithm(signature_id, signature),
            DER_SHELL,
        )))
    }

    fn assemble(pairs: &[(u32, &[u8])]) -> Vec<u8> {
        let old_eocd = UNSIGNED.len() - 22;
        let old_cd = u32_at(UNSIGNED, old_eocd + 16).unwrap() as usize;
        let mut output = UNSIGNED[..old_cd].to_vec();
        let size = 24
            + pairs
                .iter()
                .map(|(_, val)| 12 + val.len() as u64)
                .sum::<u64>();
        output.extend_from_slice(&size.to_le_bytes());
        for (id, val) in pairs {
            output.extend_from_slice(&(4 + val.len() as u64).to_le_bytes());
            output.extend_from_slice(&id.to_le_bytes());
            output.extend_from_slice(val);
        }
        output.extend_from_slice(&size.to_le_bytes());
        output.extend_from_slice(MAGIC);
        let central = output.len() as u32;
        output.extend_from_slice(&UNSIGNED[old_cd..]);
        let len = output.len();
        output[len - 6..len - 2].copy_from_slice(&central.to_le_bytes());
        output
    }

    fn normal() -> Vec<u8> {
        assemble(&[(
            V2_ID,
            &v2_entry(&ordinary_data(&[]), RSA_PKCS1_SHA256, SIGNATURE),
        )])
    }

    #[test]
    fn extracts_borrowed_fields_and_exact_aosp_signed_bytes() {
        for tail in [b"".as_slice(), &[0; 4]] {
            let signed = ordinary_data(tail);
            let v2 = v2_entry(&signed, RSA_PKCS1_SHA256, SIGNATURE);
            let apk = assemble(&[(ZERO_PAD_ID, &[0; 16]), (V2_ID, &v2)]);
            let p = parse_apk_v2(&apk).unwrap();
            assert_eq!(
                p.signing_block_start,
                u32_at(UNSIGNED, UNSIGNED.len() - 6).unwrap() as usize
            );
            assert_eq!(
                &apk[p.central_dir_start..p.central_dir_start + 4],
                b"PK\x01\x02"
            );
            assert_eq!(p.eocd_start, apk.len() - 22);
            assert_eq!(p.signed_data, signed);
            assert_eq!(p.expected_digest, SHA);
            assert_eq!(p.cert_der, DER_SHELL);
            assert_eq!(p.spki_der, DER_SHELL);
            assert_eq!(p.signature, SIGNATURE);
            let signed_ptr = p.signed_data.as_ptr() as usize;
            assert!(
                (apk.as_ptr() as usize..apk.as_ptr() as usize + apk.len()).contains(&signed_ptr)
            );
        }
    }

    #[test]
    fn unsigned_missing_and_wrong_scheme_fail_without_fallback() {
        assert_eq!(parse_apk_v2(UNSIGNED), Err(ApkV2Error::NoSigningBlock));
        let apk = assemble(&[(ZERO_PAD_ID, &[0; 4])]);
        assert_eq!(parse_apk_v2(&apk), Err(ApkV2Error::NoV2Block));
        let apk = assemble(&[(0xf053_68c0, &[])]);
        assert_eq!(
            parse_apk_v2(&apk),
            Err(ApkV2Error::UnsupportedBlock(0xf053_68c0))
        );
    }

    #[test]
    fn duplicate_pairs_and_nonzero_padding_rejected() {
        let entry = v2_entry(&ordinary_data(&[]), RSA_PKCS1_SHA256, SIGNATURE);
        let apk = assemble(&[(V2_ID, &entry), (V2_ID, &entry)]);
        assert_eq!(parse_apk_v2(&apk), Err(Format("multiple v2 blocks")));
        for pairs in [
            vec![(ZERO_PAD_ID, [1].as_slice()), (V2_ID, &entry)],
            vec![
                (ZERO_PAD_ID, [0].as_slice()),
                (ZERO_PAD_ID, &[]),
                (V2_ID, &entry),
            ],
        ] {
            let apk = assemble(&pairs);
            assert_eq!(
                parse_apk_v2(&apk),
                Err(Format("invalid or duplicate signing block padding"))
            );
        }
    }

    #[test]
    fn unsupported_signature_or_digest_algorithm_rejected() {
        let unsupported = 0x0104;
        let sig = v2_entry(&ordinary_data(&[]), unsupported, SIGNATURE);
        let data = fake_signed_data(&algorithm(unsupported, SHA), &prefixed(DER_SHELL), &[], &[]);
        let digest = v2_entry(&data, RSA_PKCS1_SHA256, SIGNATURE);
        for entry in [sig, digest] {
            let apk = assemble(&[(V2_ID, &entry)]);
            assert_eq!(
                parse_apk_v2(&apk),
                Err(ApkV2Error::UnsupportedAlgorithm(unsupported))
            );
        }
    }

    #[test]
    fn reject_unmodeled_fields_and_wrong_payload_sizes() {
        let digests = algorithm(RSA_PKCS1_SHA256, SHA);
        let certs = prefixed(DER_SHELL);
        for (signed, expected) in [
            (
                fake_signed_data(&digests, &certs, &[0; 4], &[]),
                Unsupported("signed attributes"),
            ),
            (
                ordinary_data(&[0; 8]),
                Format("unexpected signed-data tail"),
            ),
            (
                fake_signed_data(&digests, &[certs.as_slice(), &certs].concat(), &[], &[]),
                Unsupported("one certificate required"),
            ),
            (
                fake_signed_data(&algorithm(RSA_PKCS1_SHA256, &SHA[..31]), &certs, &[], &[]),
                Format("SHA-256 digest size"),
            ),
            (
                fake_signed_data(&digests, &prefixed(b"\x30\x81\x03\x02\x01\x01"), &[], &[]),
                Format("nonminimal DER length"),
            ),
        ] {
            let entry = v2_entry(&signed, RSA_PKCS1_SHA256, SIGNATURE);
            assert_eq!(parse_apk_v2(&assemble(&[(V2_ID, &entry)])), Err(expected));
        }
        let entry = v2_entry(&ordinary_data(&[]), RSA_PKCS1_SHA256, &[0; 255]);
        assert_eq!(
            parse_apk_v2(&assemble(&[(V2_ID, &entry)])),
            Err(Unsupported("RSA signature size"))
        );
    }

    #[test]
    fn rejects_additional_signers_and_signature_records() {
        let data = ordinary_data(&[]);
        let signature = algorithm(RSA_PKCS1_SHA256, SIGNATURE);
        let s = prefixed(&fake_signer(&data, &signature, DER_SHELL));
        let two_signers = prefixed(&[s.as_slice(), &s].concat());
        assert_eq!(
            parse_apk_v2(&assemble(&[(V2_ID, &two_signers)])),
            Err(Unsupported("one signer required"))
        );
        let two_sigs = prefixed(&prefixed(&fake_signer(
            &data,
            &[signature.as_slice(), &signature].concat(),
            DER_SHELL,
        )));
        assert_eq!(
            parse_apk_v2(&assemble(&[(V2_ID, &two_sigs)])),
            Err(Unsupported("one signature required"))
        );
    }

    #[test]
    fn malformed_outer_sizes_and_truncated_inputs_fail() {
        let apk = normal();
        let p = parse_apk_v2(&apk).unwrap();
        for (off, value, expected) in [
            (
                p.signing_block_start,
                0,
                Format("signing block size fields differ"),
            ),
            (
                p.central_dir_start - 24,
                u64::MAX,
                Limit("signing block size"),
            ),
            (
                p.signing_block_start + 8,
                u64::MAX,
                Format("length exceeds containing field"),
            ),
        ] {
            let mut bad = apk.clone();
            bad[off..off + 8].copy_from_slice(&value.to_le_bytes());
            assert_eq!(parse_apk_v2(&bad), Err(expected));
        }
        for n in 0..apk.len() {
            assert!(parse_apk_v2(&apk[..n]).is_err(), "truncated at {n}");
        }
        let mut extra = apk;
        extra.push(0);
        assert_eq!(parse_apk_v2(&extra), Err(Format("missing EOCD")));
    }
}
