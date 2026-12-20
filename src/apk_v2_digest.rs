//! APK Signature Scheme v2 chunked SHA-256 content digest, not signer verification.
//! Format: <https://source.android.com/docs/security/features/apksigning/v2>.
//! Cryptography is delegated to Windows CNG; other hosts fail closed.

use std::fmt;

const CHUNK: usize = 1 << 20;
const EOCD_MIN: usize = 22;
const EOCD_MAX: usize = EOCD_MIN + u16::MAX as usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestError {
    InvalidLayout(&'static str),
    TooManyChunks,
    AllocationFailed,
    UnsupportedHost,
    Crypto(i32),
    InvalidCryptoHandle,
}

impl fmt::Display for DigestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLayout(reason) => write!(f, "invalid APK digest layout: {reason}"),
            Self::TooManyChunks => f.write_str("too many chunks for the APK v2 SHA-256 digest"),
            Self::AllocationFailed => f.write_str("could not allocate the temporary APK EOCD"),
            Self::UnsupportedHost => f.write_str("APK SHA-256 requires Windows CNG"),
            Self::Crypto(status) => write!(f, "Windows CNG SHA-256 error {:#010x}", *status as u32),
            Self::InvalidCryptoHandle => {
                f.write_str("Windows CNG returned an empty SHA-256 handle")
            }
        }
    }
}
impl std::error::Error for DigestError {}

/// Compute the v2 chunked SHA-256 content digest from caller-supplied block, ZIP
/// Central Directory and EOCD positions. Validate their ranges and EOCD metadata;
/// validation of the signing block itself and the signer's trust is separate.
pub fn content_digest(
    apk: &[u8],
    signing_block_start: usize,
    central_dir_start: usize,
    eocd_start: usize,
) -> Result<[u8; 32], DigestError> {
    use DigestError::InvalidLayout as Invalid;
    if signing_block_start >= central_dir_start || central_dir_start > eocd_start {
        return Err(Invalid("sections are out of order"));
    }
    let before_block = apk
        .get(..signing_block_start)
        .ok_or(Invalid("missing ZIP data"))?;
    let central = apk
        .get(central_dir_start..eocd_start)
        .ok_or(Invalid("missing central directory"))?;
    let source_eocd = apk.get(eocd_start..).ok_or(Invalid("missing EOCD"))?;
    if !(EOCD_MIN..=EOCD_MAX).contains(&source_eocd.len()) || &source_eocd[..4] != b"PK\x05\x06" {
        return Err(Invalid("invalid EOCD size or signature"));
    }
    let u16_at = |at| u16::from_le_bytes(source_eocd[at..at + 2].try_into().unwrap());
    let u32_at = |at| u32::from_le_bytes(source_eocd[at..at + 4].try_into().unwrap());
    if EOCD_MIN + usize::from(u16_at(20)) != source_eocd.len() {
        return Err(Invalid("EOCD comment length does not reach end of APK"));
    }
    if source_eocd[4..8] != [0; 4] || u16_at(8) != u16_at(10) {
        return Err(Invalid("multidisk ZIP EOCD is not supported"));
    }
    let stored_central_start = u32_at(16);
    let stored_central_len = u32_at(12);
    if stored_central_start == u32::MAX || stored_central_len == u32::MAX {
        return Err(Invalid("ZIP64 EOCD is not supported"));
    }
    if usize::try_from(stored_central_start).ok() != Some(central_dir_start)
        || usize::try_from(stored_central_len).ok() != Some(central.len())
    {
        return Err(Invalid(
            "EOCD central directory does not match supplied range",
        ));
    }

    let rewritten_offset = u32::try_from(signing_block_start)
        .map_err(|_| Invalid("signing block offset does not fit in EOCD"))?;
    let mut eocd = Vec::new();
    eocd.try_reserve_exact(source_eocd.len())
        .map_err(|_| DigestError::AllocationFailed)?;
    eocd.extend_from_slice(source_eocd);
    eocd[16..20].copy_from_slice(&rewritten_offset.to_le_bytes());
    let sections = [before_block, central, eocd.as_slice()];
    let count = sections
        .iter()
        .try_fold(0usize, |total, part| {
            total.checked_add(part.len().div_ceil(CHUNK))
        })
        .and_then(|count| u32::try_from(count).ok())
        .ok_or(DigestError::TooManyChunks)?;
    platform::digest_sections(sections, count)
}

/// Plain SHA-256 for a subject-public-key or certificate digest, not a signature.
pub fn sha256(input: &[u8]) -> Result<[u8; 32], DigestError> {
    platform::sha256(input)
}

#[cfg(windows)]
mod platform {
    use super::{CHUNK, DigestError};
    use std::{ffi::c_void, ptr};

    type Handle = *mut c_void;
    const SHA256: [u16; 7] = [83, 72, 65, 50, 53, 54, 0]; // null-terminated UTF-16

    // Windows bcrypt.h signatures. BCryptHashData's input buffer is read only.
    #[link(name = "bcrypt")]
    unsafe extern "system" {
        fn BCryptOpenAlgorithmProvider(
            out: *mut Handle,
            id: *const u16,
            provider: *const u16,
            flags: u32,
        ) -> i32;
        fn BCryptCloseAlgorithmProvider(provider: Handle, flags: u32) -> i32;
        fn BCryptCreateHash(
            provider: Handle,
            out: *mut Handle,
            object: *mut u8,
            object_len: u32,
            secret: *mut u8,
            secret_len: u32,
            flags: u32,
        ) -> i32;
        fn BCryptHashData(hash: Handle, data: *const u8, len: u32, flags: u32) -> i32;
        fn BCryptFinishHash(hash: Handle, out: *mut u8, len: u32, flags: u32) -> i32;
        fn BCryptDestroyHash(hash: Handle) -> i32;
    }

    fn check(status: i32) -> Result<(), DigestError> {
        if status < 0 {
            Err(DigestError::Crypto(status))
        } else {
            Ok(())
        }
    }

    struct Provider(Handle);
    impl Provider {
        fn open() -> Result<Self, DigestError> {
            let mut handle = ptr::null_mut();
            // SAFETY: Windows writes to one initialized output slot; the ID is
            // a null-terminated constant, and NULL selects the system provider.
            check(unsafe {
                BCryptOpenAlgorithmProvider(&mut handle, SHA256.as_ptr(), ptr::null(), 0)
            })?;
            if handle.is_null() {
                return Err(DigestError::InvalidCryptoHandle);
            }
            Ok(Self(handle))
        }

        fn hash(&self) -> Result<Hash<'_>, DigestError> {
            let mut handle = ptr::null_mut();
            // SAFETY: provider stays alive through the returned borrow. NULL/0
            // makes CNG own the object storage and specifies no HMAC secret.
            check(unsafe {
                BCryptCreateHash(
                    self.0,
                    &mut handle,
                    ptr::null_mut(),
                    0,
                    ptr::null_mut(),
                    0,
                    0,
                )
            })?;
            if handle.is_null() {
                return Err(DigestError::InvalidCryptoHandle);
            }
            Ok(Hash {
                handle,
                _provider: self,
            })
        }
    }

    impl Drop for Provider {
        fn drop(&mut self) {
            // SAFETY: unique provider handle, and all borrowing hashes dropped.
            unsafe { BCryptCloseAlgorithmProvider(self.0, 0) };
        }
    }

    struct Hash<'a> {
        handle: Handle,
        _provider: &'a Provider,
    }
    impl Hash<'_> {
        fn update(&mut self, input: &[u8]) -> Result<(), DigestError> {
            // BCryptHashData uses a 32-bit length. Supply every byte and never
            // truncate the count even when called on arbitrary slices.
            for part in input.chunks(u32::MAX as usize) {
                // SAFETY: part lives through the call and its exact length fits.
                check(unsafe { BCryptHashData(self.handle, part.as_ptr(), part.len() as u32, 0) })?;
            }
            Ok(())
        }

        fn finish(self) -> Result<[u8; 32], DigestError> {
            let mut result = [0u8; 32];
            // SAFETY: SHA-256 always writes a digest of exactly 32 bytes into
            // writable storage; handle destruction is still done by Drop.
            check(unsafe { BCryptFinishHash(self.handle, result.as_mut_ptr(), 32, 0) })?;
            Ok(result)
        }
    }
    impl Drop for Hash<'_> {
        fn drop(&mut self) {
            // SAFETY: only this owner can destroy the CNG hash handle.
            unsafe { BCryptDestroyHash(self.handle) };
        }
    }

    pub(super) fn sha256(input: &[u8]) -> Result<[u8; 32], DigestError> {
        let provider = Provider::open()?;
        let mut hash = provider.hash()?;
        hash.update(input)?;
        hash.finish()
    }

    pub(super) fn digest_sections(
        sections: [&[u8]; 3],
        count: u32,
    ) -> Result<[u8; 32], DigestError> {
        let provider = Provider::open()?;
        let mut digest = provider.hash()?;
        let mut header = [0x5a, 0, 0, 0, 0];
        header[1..].copy_from_slice(&count.to_le_bytes());
        digest.update(&header)?;
        header[0] = 0xa5;
        // Each section starts a new chunk, even if its predecessor did not
        // fill the last chunk. Emit only nonempty chunks in file order.
        for section in sections {
            for bytes in section.chunks(CHUNK) {
                header[1..].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
                let mut chunk_digest = provider.hash()?;
                chunk_digest.update(&header)?;
                chunk_digest.update(bytes)?;
                digest.update(&chunk_digest.finish()?)?;
            }
        }
        digest.finish()
    }
}

#[cfg(not(windows))]
mod platform {
    use super::DigestError;

    pub(super) fn sha256(_: &[u8]) -> Result<[u8; 32], DigestError> {
        Err(DigestError::UnsupportedHost)
    }
    pub(super) fn digest_sections(_: [&[u8]; 3], _: u32) -> Result<[u8; 32], DigestError> {
        Err(DigestError::UnsupportedHost)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apk(prefix: &[u8], central: &[u8], comment: &[u8]) -> (Vec<u8>, usize, usize, usize) {
        let mut bytes = prefix.to_vec();
        let block_start = bytes.len();
        bytes.extend_from_slice(b"block");
        let central_start = bytes.len();
        bytes.extend_from_slice(central);
        let eocd_start = bytes.len();
        let mut eocd = [0; EOCD_MIN];
        eocd[..4].copy_from_slice(b"PK\x05\x06");
        eocd[12..16].copy_from_slice(&(central.len() as u32).to_le_bytes());
        eocd[16..20].copy_from_slice(&(central_start as u32).to_le_bytes());
        eocd[20..22].copy_from_slice(&(comment.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&eocd);
        bytes.extend_from_slice(comment);
        (bytes, block_start, central_start, eocd_start)
    }

    #[test]
    fn validates_bounds_and_eocd_metadata_before_hashing() {
        let (mut bytes, b, c, e) = apk(b"abcd", b"dir", b"note");
        for (input, b, c, e) in [
            (&bytes[..], c, c, e),
            (&bytes[..], b, e + 1, e),
            (&bytes[..], b, c, usize::MAX),
            (&bytes[..e + 21], b, c, e),
            (&bytes[..bytes.len() - 1], b, c, e),
            (&bytes[..], b, c + 1, e),
        ] {
            assert!(matches!(
                content_digest(input, b, c, e),
                Err(DigestError::InvalidLayout(_))
            ));
        }
        bytes[e + 4] = 1;
        assert!(matches!(
            content_digest(&bytes, b, c, e),
            Err(DigestError::InvalidLayout(_))
        ));
    }

    #[cfg(windows)]
    fn hex(digest: [u8; 32]) -> String {
        use std::fmt::Write;
        let mut result = String::new();
        for byte in digest {
            write!(result, "{byte:02x}").unwrap();
        }
        result
    }

    #[cfg(windows)]
    #[test]
    fn cng_and_three_framed_chunks_match_python_hashlib() {
        assert_eq!(
            hex(sha256(b"abc").unwrap()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let (mut bytes, b, c, e) = apk(b"abcd", b"dir", b"note");
        let baseline = content_digest(&bytes, b, c, e).unwrap();
        assert_eq!(
            hex(baseline),
            "f4d757eba78386216819e9ef3e506f8f3cf0007244ee1e0ee73fbde62a7ddecd"
        );
        assert_eq!(&bytes[e + 16..e + 20], &(c as u32).to_le_bytes());
        let last = bytes.len() - 1;
        bytes[last] ^= 1; // The EOCD comment is part of the protected input.
        assert_ne!(content_digest(&bytes, b, c, e).unwrap(), baseline);
    }

    #[cfg(windows)]
    #[test]
    fn chunks_restart_at_each_section_and_empty_sections_add_no_chunks() {
        let (bytes, b, c, e) = apk(&vec![0x3c; CHUNK + 7], &vec![0x75; CHUNK + 1], b"tail");
        assert_eq!(
            hex(content_digest(&bytes, b, c, e).unwrap()),
            "dc2fb4b1a48f9af03d996bde558e4515fb1f3b1ba887dbc947ee24c9bfc38ff7"
        );
        let (bytes, b, c, e) = apk(b"", b"", b"");
        assert_eq!(
            hex(content_digest(&bytes, b, c, e).unwrap()),
            "1b7a58dd2f2a7279b8d3d09ef468deec7b8415864361601fe38ed4f84edbed3c"
        );
    }
}
