//! APK v2 signer primitive for one algorithm (0x0103): RSA-2048,
//! RSASSA-PKCS1-v1_5, SHA-256. Authenticates only the supplied signed_data
//! with the matching embedded certificate/SPKI. No CA chain, key trust,
//! signing-block extraction, APK content digest, or signing state here.

use std::fmt;

const MAX_SIGNED_DATA: usize = 16 * 1024 * 1024;
const MAX_CERT: usize = 64 * 1024;
const MAX_SPKI: usize = 512;
const RSA_BYTES: usize = 256;

// DER CONTENTS of rsaEncryption OBJECT IDENTIFIER (1.2.840.113549.1.1.1).
const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V2CryptoError {
    InvalidInput(&'static str),
    Der(&'static str),
    KeyMismatch,
    UnsupportedPlatform,
    InvalidCertificate,
    InvalidSignature,
    Digest(crate::apk_v2_digest::DigestError),
    System {
        operation: &'static str,
        status: i32,
    },
}
impl fmt::Display for V2CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(e) => write!(f, "invalid APK v2 RSA input: {e}"),
            Self::Der(e) => write!(f, "unsupported/malformed APK v2 signer DER: {e}"),
            Self::KeyMismatch => f.write_str("signer SPKI differs from certificate SPKI"),
            Self::UnsupportedPlatform => f.write_str("APK v2 RSA verifier requires Windows CNG"),
            Self::InvalidCertificate => f.write_str("Windows CryptoAPI rejected the certificate"),
            Self::InvalidSignature => {
                f.write_str("APK v2 signed-data signature verification failed")
            }
            Self::Digest(error) => error.fmt(f),
            Self::System { operation, status } => {
                write!(f, "Windows CNG {operation} failed: {status:#010x}")
            }
        }
    }
}
impl std::error::Error for V2CryptoError {}
type R<T> = Result<T, V2CryptoError>;
use V2CryptoError::Der;

struct Tlv<'a> {
    full: &'a [u8],
    value: &'a [u8],
}

/// Length parsing is canonical DER and bounded; TLV tags at each visited slot
/// are explicit. CryptoAPI parses the certificate's deeper ASN.1 structures.
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn one(input: &'a [u8], tag: u8) -> R<Tlv<'a>> {
        let mut r = Self(input);
        let field = r.take(tag)?;
        r.finish()?;
        Ok(field)
    }
    fn take(&mut self, tag: u8) -> R<Tlv<'a>> {
        let b = self.0;
        if b.first() != Some(&tag) {
            return Err(Der("unexpected tag"));
        }
        let byte = *b.get(1).ok_or(Der("truncated length"))?;
        let (head, len) = if byte < 128 {
            (2usize, usize::from(byte))
        } else {
            let count = usize::from(byte & 0x7f);
            if !(1..=3).contains(&count) {
                return Err(Der("indefinite or oversized length"));
            }
            let part = b.get(2..2 + count).ok_or(Der("truncated long length"))?;
            if part[0] == 0 {
                return Err(Der("leading zero in length"));
            }
            let len = part.iter().fold(0usize, |n, &x| (n << 8) | usize::from(x));
            if len < 128 {
                return Err(Der("nonminimal long length"));
            }
            (2 + count, len)
        };
        let end = head.checked_add(len).ok_or(Der("length overflow"))?;
        let full = b.get(..end).ok_or(Der("truncated value"))?;
        self.0 = &b[end..];
        Ok(Tlv {
            full,
            value: &full[head..],
        })
    }
    fn peek(&self) -> Option<u8> {
        self.0.first().copied()
    }
    fn finish(&self) -> R<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Der("trailing DER bytes"))
        }
    }
}

fn positive_integer(value: &[u8]) -> R<&[u8]> {
    match value {
        // The sign pad is mandatory when the high bit is set.
        [0, first, ..] if *first >= 128 => Ok(&value[1..]),
        [first, ..] if (1..128).contains(first) => Ok(value),
        _ => Err(Der("noncanonical or non-positive integer")),
    }
}

fn certificate_spki(input: &[u8]) -> R<&[u8]> {
    let outer = Reader::one(input, 0x30)?;
    let mut r = Reader(outer.value);
    let tbs = r.take(0x30)?;
    let algorithm = r.take(0x30)?;
    let sig = r.take(3)?;
    if sig.value.len() < 2 || sig.value[0] != 0 {
        return Err(Der("invalid certificate signature BIT STRING"));
    }
    r.finish()?;

    let mut fields = Reader(tbs.value);
    let mut version = 0;
    if fields.peek() == Some(0xa0) {
        let explicit = fields.take(0xa0)?;
        let v = Reader::one(explicit.value, 2)?;
        version = match v.value {
            [n @ 1..=2] => *n,
            _ => return Err(Der("unknown/noncanonical X.509 version")),
        };
    }
    let serial = positive_integer(fields.take(2)?.value)?;
    if serial.len() > 20 {
        return Err(Der("serial number exceeds narrow certificate profile"));
    }
    if fields.take(0x30)?.full != algorithm.full {
        return Err(Der("certificate signature algorithm identifiers differ"));
    }
    fields.take(0x30)?; // issuer
    fields.take(0x30)?; // validity
    fields.take(0x30)?; // subject
    let key = fields.take(0x30)?;
    // Do not accidentally treat an arbitrary sequence after subject as SPKI.
    // The only possible trailing TBSCertificate slots are the optional tagged
    // issuer/subject unique IDs (implicitly encoded) and extensions.
    for tag in [0x81, 0x82, 0xa3] {
        if fields.peek() == Some(tag) {
            if version == 0 || (tag == 0xa3 && version != 2) {
                return Err(Der("optional field not valid in certificate version"));
            }
            fields.take(tag)?;
        }
    }
    fields.finish()?;
    Ok(key.full)
}

struct Key<'a> {
    modulus: &'a [u8],
    exponent: &'a [u8],
}
fn rsa2048(spki: &[u8]) -> R<Key<'_>> {
    let mut seq = Reader(Reader::one(spki, 0x30)?.value);
    let mut alg = Reader(seq.take(0x30)?.value);
    if alg.take(6)?.value != RSA_ENCRYPTION || !alg.take(5)?.value.is_empty() {
        return Err(Der("expected rsaEncryption OID with NULL parameters"));
    }
    alg.finish()?;
    let bits = seq.take(3)?.value;
    seq.finish()?;
    let [0, rsa @ ..] = bits else {
        return Err(Der("RSA public key BIT STRING must be byte-aligned"));
    };
    let mut key = Reader(Reader::one(rsa, 0x30)?.value);
    let modulus = positive_integer(key.take(2)?.value)?;
    if modulus.len() != RSA_BYTES || modulus[0] < 128 || modulus[RSA_BYTES - 1] & 1 == 0 {
        return Err(Der("expected odd 2048-bit RSA modulus"));
    }
    let exponent = positive_integer(key.take(2)?.value)?;
    key.finish()?;
    if exponent.len() > 4
        || (exponent.len() == 1 && exponent[0] < 3)
        || exponent[exponent.len() - 1] & 1 == 0
    {
        return Err(Der("expected odd RSA exponent 3..2^32-1"));
    }
    Ok(Key { modulus, exponent })
}

fn material<'a>(
    signed_data: &[u8],
    signature: &[u8],
    cert_der: &[u8],
    spki_der: &'a [u8],
) -> R<Key<'a>> {
    use V2CryptoError::InvalidInput;
    if signed_data.is_empty() || signed_data.len() > MAX_SIGNED_DATA {
        return Err(InvalidInput("signed-data size out of profile"));
    }
    if signature.len() != RSA_BYTES {
        return Err(InvalidInput("a 2048-bit signature must be 256 bytes"));
    }
    if cert_der.is_empty()
        || cert_der.len() > MAX_CERT
        || spki_der.is_empty()
        || spki_der.len() > MAX_SPKI
    {
        return Err(InvalidInput("certificate/SPKI size out of profile"));
    }
    // Equality compares the entire original DER TLV, not a reconstructed key,
    // key fingerprint prefix, hash thereof, or parsed parameters alone.
    if certificate_spki(cert_der)? != spki_der {
        return Err(V2CryptoError::KeyMismatch);
    }
    rsa2048(spki_der)
}

/// Verify a single APK v2 signature (algorithm 0x0103) over the exact
/// signed-data bytes. Uses only Windows CryptoAPI/CNG, and does not verify
/// certificate trust, expiry, APK content integrity or signer ownership.
pub fn verify_rsa2048_pkcs1_sha256(
    signed_data: &[u8],
    signature: &[u8],
    cert_der: &[u8],
    spki_der: &[u8],
) -> R<()> {
    let key = material(signed_data, signature, cert_der, spki_der)?;
    #[cfg(windows)]
    {
        win::verify(signed_data, signature, cert_der, key)
    }
    #[cfg(not(windows))]
    {
        // Inspect the same bounded DER shape, but never accept a signature
        // without invoking a platform cryptographic verifier.
        let _ = (key.modulus, key.exponent);
        Err(V2CryptoError::UnsupportedPlatform)
    }
}

#[cfg(windows)]
mod win {
    use super::{Key, R, V2CryptoError};
    use crate::apk_v2_digest::sha256;
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};

    type Handle = *mut c_void;
    const X509_ASN_ENCODING: u32 = 1;
    const RSA_PUBLIC_MAGIC: u32 = 0x3141_5352; // BCRYPT_RSAPUBLIC_MAGIC, "RSA1"
    const BCRYPT_PAD_PKCS1: u32 = 0x2;
    const STATUS_INVALID_SIGNATURE: i32 = 0xc000_a000u32 as i32;
    const SHA256: [u16; 7] = [83, 72, 65, 50, 53, 54, 0];
    const RSA: [u16; 4] = [82, 83, 65, 0];
    const RSA_PUBLIC_BLOB: [u16; 14] = [82, 83, 65, 80, 85, 66, 76, 73, 67, 66, 76, 79, 66, 0];

    #[repr(C)]
    struct Pkcs1PaddingInfo {
        alg_id: *const u16,
    }

    #[link(name = "crypt32")]
    unsafe extern "system" {
        fn CertCreateCertificateContext(enc: u32, der: *const u8, len: u32) -> *const c_void;
        fn CertFreeCertificateContext(context: *const c_void) -> i32;
    }

    #[link(name = "bcrypt")]
    unsafe extern "system" {
        fn BCryptOpenAlgorithmProvider(
            handle: *mut Handle,
            algorithm: *const u16,
            implementation: *const u16,
            flags: u32,
        ) -> i32;
        fn BCryptCloseAlgorithmProvider(handle: Handle, flags: u32) -> i32;
        fn BCryptImportKeyPair(
            algorithm: Handle,
            import_key: Handle,
            blob_type: *const u16,
            key: *mut Handle,
            input: *const u8,
            input_len: u32,
            flags: u32,
        ) -> i32;
        fn BCryptDestroyKey(key: Handle) -> i32;
        fn BCryptVerifySignature(
            key: Handle,
            padding: *const Pkcs1PaddingInfo,
            digest: *const u8,
            digest_len: u32,
            sig: *const u8,
            sig_len: u32,
            flags: u32,
        ) -> i32;
    }

    fn success(operation: &'static str, status: i32) -> R<()> {
        if status == 0 {
            Ok(())
        } else {
            Err(V2CryptoError::System { operation, status })
        }
    }

    struct Algorithm(Handle);
    impl Algorithm {
        fn open(alg: &[u16]) -> R<Self> {
            let mut out = null_mut();
            // SAFETY: alg is a NUL-terminated Windows constant, out is writable,
            // and NULL selects the registered system implementation.
            let status = unsafe { BCryptOpenAlgorithmProvider(&mut out, alg.as_ptr(), null(), 0) };
            success("open algorithm", status)?;
            if out.is_null() {
                return Err(V2CryptoError::System {
                    operation: "open algorithm returned NULL",
                    status,
                });
            }
            Ok(Self(out))
        }
    }
    impl Drop for Algorithm {
        fn drop(&mut self) {
            // SAFETY: sole owner of the open native algorithm handle.
            unsafe { BCryptCloseAlgorithmProvider(self.0, 0) };
        }
    }
    struct NativeKey(Handle);
    impl NativeKey {
        fn import(algorithm: &Algorithm, blob: &[u8]) -> R<Self> {
            let mut out = null_mut();
            // SAFETY: live RSA handle, fixed NUL-terminated identifier, and
            // correctly bounded read-only public-only blob. No import key.
            let status = unsafe {
                BCryptImportKeyPair(
                    algorithm.0,
                    null_mut(),
                    RSA_PUBLIC_BLOB.as_ptr(),
                    &mut out,
                    blob.as_ptr(),
                    blob.len() as u32,
                    0,
                )
            };
            success("import RSA public key", status)?;
            if out.is_null() {
                return Err(V2CryptoError::System {
                    operation: "import key returned NULL",
                    status,
                });
            }
            Ok(Self(out))
        }
    }
    impl Drop for NativeKey {
        fn drop(&mut self) {
            // SAFETY: sole owner of the imported key, dropped before algorithm.
            unsafe { BCryptDestroyKey(self.0) };
        }
    }

    pub(super) fn verify(
        signed_data: &[u8],
        signature: &[u8],
        cert_der: &[u8],
        key: Key<'_>,
    ) -> R<()> {
        // SAFETY: DER and its bounded length remain valid throughout the call.
        // The context isn't persisted, no certificate store is opened.
        let context = unsafe {
            CertCreateCertificateContext(
                X509_ASN_ENCODING,
                cert_der.as_ptr(),
                cert_der.len() as u32,
            )
        };
        if context.is_null() {
            return Err(V2CryptoError::InvalidCertificate);
        }
        // SAFETY: sole live context returned above; not read by Rust.
        unsafe { CertFreeCertificateContext(context) };

        let digest = sha256(signed_data).map_err(V2CryptoError::Digest)?;

        let mut blob = Vec::with_capacity(24 + key.exponent.len() + key.modulus.len());
        for v in [
            RSA_PUBLIC_MAGIC,
            2048,
            key.exponent.len() as u32,
            key.modulus.len() as u32,
            0,
            0,
        ] {
            blob.extend_from_slice(&v.to_le_bytes());
        }
        // BCRYPT_RSAKEY_BLOB header is native LE; key integers are unsigned BE.
        blob.extend_from_slice(key.exponent);
        blob.extend_from_slice(key.modulus);
        let rsa = Algorithm::open(&RSA)?;
        let native_key = NativeKey::import(&rsa, &blob)?;
        let padding = Pkcs1PaddingInfo {
            alg_id: SHA256.as_ptr(),
        };
        // SAFETY: live RSA key (declared after its algorithm handle), CNG
        // PKCS1 parameters, SHA256 digest and an exact RSA-2048 signature.
        let status = unsafe {
            BCryptVerifySignature(
                native_key.0,
                &padding,
                digest.as_ptr(),
                digest.len() as u32,
                signature.as_ptr(),
                signature.len() as u32,
                BCRYPT_PAD_PKCS1,
            )
        };
        if status == STATUS_INVALID_SIGNATURE {
            return Err(V2CryptoError::InvalidSignature);
        }
        success("verify RSA PKCS1 signature", status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tlv(tag: u8, bytes: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match bytes.len() {
            0..=127 => out.push(bytes.len() as u8),
            128..=255 => out.extend([0x81, bytes.len() as u8]),
            256..=65535 => {
                out.push(0x82);
                out.extend((bytes.len() as u16).to_be_bytes());
            }
            _ => panic!("not a fixture"),
        }
        out.extend(bytes);
        out
    }
    fn spki(exp: &[u8], mod_len: usize, odd: bool) -> Vec<u8> {
        // Shape-only key, not used for cryptographic signature tests.
        let mut n = vec![0x87; mod_len + 1];
        n[0] = 0;
        n[mod_len] = if odd { 0x87 } else { 0x88 };
        let rsa = tlv(0x30, &[tlv(2, &n), tlv(2, exp)].concat());
        let alg = tlv(0x30, &[tlv(6, RSA_ENCRYPTION), tlv(5, &[])].concat());
        tlv(0x30, &[alg, tlv(3, &[vec![0], rsa].concat())].concat())
    }
    fn cert_with_spki(key: &[u8]) -> Vec<u8> {
        // Shape-only envelope for extraction; not a signed certificate.
        let algorithm = tlv(0x30, &[]);
        let empty_seq = algorithm.as_slice();
        let tbs = tlv(
            0x30,
            &[&[2, 1, 1], empty_seq, empty_seq, empty_seq, empty_seq, key].concat(),
        );
        tlv(0x30, &[tbs.as_slice(), empty_seq, &[3, 2, 0, 1]].concat())
    }

    #[test]
    fn strict_embedded_der_spki_comparison_and_bounds() {
        let spki = spki(&[1, 0, 1], RSA_BYTES, true);
        let cert = cert_with_spki(&spki);
        assert_eq!(certificate_spki(&cert).unwrap(), spki);
        let key = material(b"message", &[0; RSA_BYTES], &cert, &spki).unwrap();
        assert_eq!(key.exponent, &[1, 0, 1]);
        let mut changed = spki.clone();
        let last = changed.len() - 1;
        changed[last] ^= 2;
        assert!(matches!(
            material(b"message", &[0; RSA_BYTES], &cert, &changed),
            Err(V2CryptoError::KeyMismatch)
        ));
        for end in 0..cert.len() {
            assert!(certificate_spki(&cert[..end]).is_err());
        }
        assert!(certificate_spki(&[cert, vec![0]].concat()).is_err());
        assert!(matches!(
            material(b"message", &[0; RSA_BYTES - 1], &[], &[]),
            Err(V2CryptoError::InvalidInput(_))
        ));
    }

    #[test]
    fn refuses_nonminimal_der_and_wrong_rsa_shapes() {
        for bad in [
            &[4, 0x80, 0, 0][..], // indefinite
            &[4, 0x81, 1, 0],     // unnecessary long form
            &[4, 0x82, 0, 1, 0],  // nonminimal length digits
        ] {
            assert!(Reader::one(bad, 4).is_err());
        }
        for (exp, mod_len, odd) in [
            (&[1][..], 256, true),
            (&[4], 256, true),
            (&[0, 3], 256, true),
            (&[3], 255, true),
            (&[3], 256, false),
            (&[3], 257, true),
            (&[1, 0, 0, 0, 1], 256, true),
        ] {
            assert!(
                rsa2048(&spki(exp, mod_len, odd)).is_err(),
                "{exp:?} {mod_len} {odd}"
            );
        }
    }
}
