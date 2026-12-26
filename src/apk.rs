//! Small, bounded reader for single-DEX smoke APKs. No filesystem extraction,
//! or signature/authenticity check. STORE remains zero-copy; `read_*` can also
//! inflate a bounded member. Unrelated DEFLATE members are not inflated
//! or CRC-checked; structural validation applies to the entire archive.
use std::{borrow::Cow, collections::BTreeSet, error::Error, fmt};

const MAX_APK: usize = 512 << 20;
const MAX_TARGET: usize = crate::deflate::MAX_INFLATED;
const MAX_SMALL_ASSET: usize = 64 * 1024;
const MAX_RES_XML: usize = 1_048_576;
const MAX_RES_XML_PATH: usize = 512;
const MAX_RESOURCE_TABLE: usize = 64 * 1024 * 1024;
const RESOURCE_TABLE: &[u8] = b"resources.arsc";
const MAX_JNI_PLT_LIBRARY: usize = 1024 * 1024;
const JNI_PLT_CONSUMER: &[u8] = b"lib/arm64-v8a/libconsumer.so";
const JNI_PLT_PROVIDER: &[u8] = b"lib/arm64-v8a/libprovider.so";
const MAX_ASSET_LEAF: usize = 255;
const MAX_MEMBERS: usize = 32_768;
const MAX_NAME: usize = 4096;
const LOCAL: u32 = 0x0403_4b50;
const CENTRAL: u32 = 0x0201_4b50;
const EOCD: u32 = 0x0605_4b50;
const DESCRIPTOR: u32 = 0x0807_4b50;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApkError(pub &'static str);
impl fmt::Display for ApkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl Error for ApkError {}
type R<T> = Result<T, ApkError>;
fn take(b: &[u8], p: usize, n: usize) -> R<&[u8]> {
    let end = p.checked_add(n).ok_or(ApkError("offset overflow"))?;
    b.get(p..end).ok_or(ApkError("truncated ZIP structure"))
}
fn u16le(b: &[u8], p: usize) -> R<u16> {
    Ok(u16::from_le_bytes(take(b, p, 2)?.try_into().unwrap()))
}
fn u32le(b: &[u8], p: usize) -> R<u32> {
    Ok(u32::from_le_bytes(take(b, p, 4)?.try_into().unwrap()))
}
const fn crc_tables() -> [[u32; 256]; 8] {
    let mut t = [[0; 256]; 8];
    let mut i = 0;
    while i < 256 {
        let mut v = i as u32;
        let mut j = 0;
        while j < 8 {
            v = (v >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(v & 1));
            j += 1;
        }
        t[0][i] = v;
        i += 1;
    }
    // Each successive slice accounts for one more trailing zero byte.
    let mut slice = 1;
    while slice < 8 {
        i = 0;
        while i < 256 {
            let v = t[slice - 1][i];
            t[slice][i] = (v >> 8) ^ t[0][v as u8 as usize];
            i += 1;
        }
        slice += 1;
    }
    t
}
fn crc32(b: &[u8]) -> u32 {
    static T: [[u32; 256]; 8] = crc_tables();
    let (blocks, tail) = b.as_chunks::<8>();
    let mut crc = !0u32;
    for &[a, b, c, d, e, f, g, h] in blocks {
        let [a, b, c, d] = (crc ^ u32::from_le_bytes([a, b, c, d])).to_le_bytes();
        crc = T[7][a as usize]
            ^ T[6][b as usize]
            ^ T[5][c as usize]
            ^ T[4][d as usize]
            ^ T[3][e as usize]
            ^ T[2][f as usize]
            ^ T[1][g as usize]
            ^ T[0][h as usize];
    }
    for &x in tail {
        crc = (crc >> 8) ^ T[0][(crc as u8 ^ x) as usize];
    }
    !crc
}
fn extras(mut b: &[u8]) -> R<()> {
    while !b.is_empty() {
        let id = u16le(b, 0)?;
        let n = u16le(b, 2)? as usize;
        if matches!(id, 0x0001 | 0x0017 | 0x9901) {
            return Err(ApkError("ZIP64 or encryption extra unsupported"));
        }
        take(b, 4, n)?;
        b = &b[4 + n..];
    }
    Ok(())
}
/// Older AAPT2 ZIP writers sometimes encode 4-byte table alignment as up
/// to three bare zero bytes, not a TLV. Admit only that whole local field
/// shape for a root, stored resource table; it cannot name any feature,
/// change size, bypass CRC, or cover bytes beyond the validated local record.
pub(crate) fn is_zipalign_local_padding(
    name: &[u8],
    method: u16,
    flags: u16,
    central_extra_len: usize,
    extra: &[u8],
    unpadded_payload_offset: usize,
) -> bool {
    if method != 0 || flags & 8 != 0 || central_extra_len != 0 || extra.is_empty() {
        return false;
    }
    if !extra.iter().all(|&b| b == 0) {
        return false;
    }
    let aligns: &[usize] = if name.ends_with(b".so") {
        &[16384, 4096, 4]
    } else {
        &[4]
    };
    aligns
        .iter()
        .any(|&align| extra.len() == (align - unpadded_payload_offset % align) % align)
}

#[cfg(test)]
pub(crate) fn is_aapt2_table_local_padding(
    name: &[u8],
    method: u16,
    flags: u16,
    central_extra_len: usize,
    extra: &[u8],
    unpadded_payload_offset: usize,
) -> bool {
    name == RESOURCE_TABLE
        && method == 0
        && flags & 8 == 0
        && central_extra_len == 0
        && (1..=3).contains(&extra.len())
        && extra.iter().all(|&b| b == 0)
        && extra.len() == (4 - unpadded_payload_offset % 4) % 4
}

fn member_name(name: &[u8]) -> R<()> {
    // Reject Windows drive-letter prefixes while permitting ':' inside non-extracted
    // metadata entries (e.g. Gradle/Kotlin META-INF/*.kotlin_module).
    let drive_prefix = name.len() >= 2 && name[0].is_ascii_alphabetic() && name[1] == b':';
    if name.is_empty()
        || name.len() > MAX_NAME
        || drive_prefix
        || name.iter().any(|&c| c < 32 || c == 127 || c == b'\\')
    {
        return Err(ApkError("unsafe member name"));
    }
    let path = name.strip_suffix(b"/").unwrap_or(name);
    if path
        .split(|v| *v == b'/')
        .any(|s| s.is_empty() || s == b"." || s == b"..")
    {
        return Err(ApkError("ambiguous member path"));
    }
    Ok(())
}
fn seq_end(b: &[u8]) -> R<usize> {
    let last = b
        .len()
        .checked_sub(22)
        .ok_or(ApkError("missing ZIP end record"))?;
    let mut found = None;
    for i in (last.saturating_sub(65535)..=last).rev() {
        if b[i..i + 4] == EOCD.to_le_bytes() && i + 22 + u16le(b, i + 20)? as usize == b.len() {
            if found.is_some() {
                return Err(ApkError("ambiguous ZIP end record"));
            }
            found = Some(i);
        }
    }
    found.ok_or(ApkError("missing ZIP end record"))
}
fn desc_len(b: &[u8], crc: u32, packed: u32, plain: u32) -> R<usize> {
    let matches =
        |p| u32le(b, p) == Ok(crc) && u32le(b, p + 4) == Ok(packed) && u32le(b, p + 8) == Ok(plain);
    let short = matches(0);
    let long = u32le(b, 0) == Ok(DESCRIPTOR) && matches(4);
    match (short, long) {
        (true, false) => Ok(12),
        (false, true) => Ok(16),
        _ => Err(ApkError("invalid or ambiguous data descriptor")),
    }
}
/// Return a borrow of the CRC-checked, uncompressed root classes.dex.
/// Accepts a bounded subset of classic single-disk ZIP. Gaps before the
/// central directory (e.g. an APK signing block) are neither read nor trusted.
pub fn extract_classes_dex(apk: &[u8]) -> R<&[u8]> {
    extract_stored_root(
        apk,
        b"classes.dex",
        "root classes.dex not found",
        "classes.dex must be stored, nonempty, <=64 MiB",
    )
}

/// Return the root AndroidManifest.xml as borrowed, CRC-checked raw bytes.
/// This ZIP layer does not parse the Android binary XML payload.
pub fn extract_manifest(apk: &[u8]) -> Result<&[u8], ApkError> {
    extract_stored_root(
        apk,
        b"AndroidManifest.xml",
        "root AndroidManifest.xml not found",
        "AndroidManifest.xml must be stored, nonempty, <=64 MiB",
    )
}

/// Read a nonempty root classes.dex (STORE or raw DEFLATE). The CRC is checked
/// on the uncompressed bytes, not on the compressed stream.
pub fn read_classes_dex(apk: &[u8]) -> Result<Cow<'_, [u8]>, ApkError> {
    read_root(apk, b"classes.dex", "root classes.dex not found")
}

/// Read one canonical root DEX member by ordinal (1 = classes.dex).
/// This selects one member; it does not require a contiguous multidex set.
pub fn read_dex_member(apk: &[u8], ordinal: u32) -> Result<Cow<'_, [u8]>, ApkError> {
    match ordinal {
        1 => read_classes_dex(apk),
        2..=256 => {
            let name = format!("classes{ordinal}.dex");
            read_root(apk, name.as_bytes(), "numbered root DEX member not found")
        }
        _ => Err(ApkError("DEX ordinal must be in 1..=256")),
    }
}

/// As `read_classes_dex`, but selects only the exact root AndroidManifest.xml.
pub fn read_manifest(apk: &[u8]) -> Result<Cow<'_, [u8]>, ApkError> {
    read_root(
        apk,
        b"AndroidManifest.xml",
        "root AndroidManifest.xml not found",
    )
}

/// Borrow the exact ZIP-root resource table, CRC checked and never inflated.
/// This narrow fixture profile requires STORE without a data descriptor,
/// a 4-byte aligned payload and a nonempty size up to 4 MiB. This does not
/// parse or authenticate ARSC bytes.
pub fn read_resource_table(apk: &[u8]) -> R<&[u8]> {
    read_optional_resource_table(apk)?.ok_or(ApkError("root resources.arsc not found"))
}

/// A valid APK may contain no exact root resources.arsc at all (e.g. a
/// literal-only Activity). Wrong method, alignment, CRC and malformed
/// archives are errors even on the optional path; None means only absence.
pub(crate) fn read_optional_resource_table(apk: &[u8]) -> R<Option<&[u8]>> {
    match scan_zip(
        apk,
        None,
        Some(RootQuery {
            target: RESOURCE_TABLE,
            missing: None,
            mode: ReadMode::ResourceTable,
        }),
    )? {
        None => Ok(None),
        Some(RootMember::Stored(table)) => Ok(Some(table)),
        Some(RootMember::Deflated { .. }) => Err(ApkError("expected stored resources.arsc")),
    }
}

/// Read the exact assets/name member, with no case folding or path lookups.
/// The supplied leaf uses ASCII letters, digits, '.', '_' or '-' only and
/// cannot be "." or "..". At most 64 KiB can be decoded, including empty
/// assets. A valid ZIP with no exact member gives None; structural errors
/// and checksum/DEFLATE failures in a selected asset are not reported as
/// absence. As for other readers, unrelated DEFLATE payloads are not decoded.
/// No host filesystem extraction, signature verification, or trust check.
pub fn read_small_asset<'a>(apk: &'a [u8], name: &str) -> R<Option<Cow<'a, [u8]>>> {
    if name.is_empty()
        || name.len() > MAX_ASSET_LEAF
        || matches!(name, "." | "..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ApkError("invalid small asset leaf name"));
    }
    let target = format!("assets/{name}");
    scan_zip(
        apk,
        None,
        Some(RootQuery {
            target: target.as_bytes(),
            missing: None,
            mode: ReadMode::SmallAsset,
        }),
    )?
    .map(decode_member)
    .transpose()
}

/// Read an exact `res/.../*.xml` member (STORE or raw DEFLATE) with strict path
/// validation and bounded plain (`1..=1 MiB`) and compressed (`<=16 MiB`) sizes.
/// Returns a zero-copy borrow for STORE or a CRC-checked inflated buffer.
pub fn read_res_xml<'a>(apk: &'a [u8], path: &str) -> R<Cow<'a, [u8]>> {
    if !path.starts_with("res/")
        || !path.ends_with(".xml")
        || path.len() > MAX_RES_XML_PATH
        || path.contains('\\')
        || !path.is_ascii()
        || path.bytes().any(|b| b < 32 || b == 127)
        || path
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
    {
        return Err(ApkError("invalid layout XML resource path"));
    }
    decode_member(find_root(
        apk,
        path.as_bytes(),
        "layout XML resource not found",
        ReadMode::ResXml,
    )?)
}

/// Read an exact `res/...` member (STORE or raw DEFLATE) with strict path
/// validation and bounded plain (`1..=8 MiB`) and compressed (`<=16 MiB`) sizes.
/// Returns a zero-copy borrow for STORE or a CRC-checked inflated buffer.
pub fn read_res_entry<'a>(apk: &'a [u8], path: &str) -> R<Cow<'a, [u8]>> {
    if !path.starts_with("res/")
        || path.len() > MAX_RES_XML_PATH
        || path.contains('\\')
        || !path.is_ascii()
        || path.bytes().any(|b| b < 32 || b == 127)
        || path
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
    {
        return Err(ApkError("invalid resource entry path"));
    }
    decode_member(find_root(
        apk,
        path.as_bytes(),
        "resource entry not found",
        ReadMode::ResEntry,
    )?)
}

#[derive(Clone, Copy)]
enum ReadMode {
    StoredOnly(&'static str),
    AllowDeflate,
    SmallAsset,
    ResXml,
    ResEntry,
    JniPltLibrary,
    ResourceTable,
}

#[derive(Clone, Copy)]
struct RootQuery<'a> {
    target: &'a [u8],
    missing: Option<&'static str>,
    mode: ReadMode,
}

enum RootMember<'a> {
    Stored(&'a [u8]),
    Deflated {
        data: &'a [u8],
        plain_len: usize,
        crc: u32,
    },
}

fn read_root<'a>(apk: &'a [u8], target: &[u8], missing: &'static str) -> R<Cow<'a, [u8]>> {
    decode_member(find_root(apk, target, missing, ReadMode::AllowDeflate)?)
}

fn decode_member(member: RootMember<'_>) -> R<Cow<'_, [u8]>> {
    match member {
        RootMember::Stored(data) => Ok(Cow::Borrowed(data)),
        RootMember::Deflated {
            data,
            plain_len,
            crc,
        } => {
            let out = crate::deflate::inflate_raw(data, plain_len)
                .map_err(|_| ApkError("invalid DEFLATE stream or length"))?;
            if out.len() != plain_len {
                return Err(ApkError("invalid DEFLATE stream or length"));
            }
            if crc32(&out) != crc {
                return Err(ApkError("deflated member CRC-32 mismatch"));
            }
            Ok(Cow::Owned(out))
        }
    }
}

fn extract_stored_root<'a>(
    apk: &'a [u8],
    target: &[u8],
    missing: &'static str,
    invalid: &'static str,
) -> R<&'a [u8]> {
    match find_root(apk, target, missing, ReadMode::StoredOnly(invalid))? {
        RootMember::Stored(data) => Ok(data),
        RootMember::Deflated { .. } => Err(ApkError(invalid)),
    }
}

fn find_root<'a>(
    apk: &'a [u8],
    target: &[u8],
    missing: &'static str,
    mode: ReadMode,
) -> R<RootMember<'a>> {
    scan_zip(
        apk,
        None,
        Some(RootQuery {
            target,
            missing: Some(missing),
            mode,
        }),
    )?
    .ok_or(ApkError(missing))
}

/// Require every ZIP member's complete local record to lie in the
/// independently authenticated prefix ending at signing_block_start.
/// The verified central directory and EOCD starts must agree exactly with
/// what the regular ZIP reader selects. The regular reader rejects ambiguous
/// EOCD candidates. Supported classic descriptors must fit below the bound.
/// This only checks coverage. It does not locate or verify a signing block,
/// authenticate the central directory, or establish signer trust. The caller
/// must obtain the bound by verifying the *same* immutable APK bytes.
pub fn validate_signed_zip_entries(
    apk: &[u8],
    signing_block_start: usize,
    central_dir_start: usize,
    eocd_start: usize,
) -> R<()> {
    scan_zip(
        apk,
        Some(VerifiedZipOffsets {
            signing_block_start,
            central_dir_start,
            eocd_start,
        }),
        None,
    )?;
    Ok(())
}

struct VerifiedZipOffsets {
    signing_block_start: usize,
    central_dir_start: usize,
    eocd_start: usize,
}

fn scan_zip<'a>(
    apk: &'a [u8],
    verified: Option<VerifiedZipOffsets>,
    root: Option<RootQuery<'_>>,
) -> R<Option<RootMember<'a>>> {
    if apk.len() > MAX_APK {
        return Err(ApkError("APK exceeds 256 MiB limit"));
    }
    let ep = seq_end(apk)?;
    let e = &apk[ep..];
    let n = u16le(e, 10)? as usize;
    if u16le(e, 4)? != 0
        || u16le(e, 6)? != 0
        || u16le(e, 8)? as usize != n
        || n == 0
        || n > MAX_MEMBERS
    {
        return Err(ApkError("unsupported disk or entry count"));
    }
    let cstart = u32le(e, 16)? as usize;
    let csize = u32le(e, 12)? as usize;
    if cstart.checked_add(csize) != Some(ep) {
        return Err(ApkError("central directory boundary mismatch"));
    }
    let directory = &apk[cstart..ep];
    let local_end = if let Some(offsets) = verified {
        if offsets.central_dir_start != cstart || offsets.eocd_start != ep {
            return Err(ApkError("verified ZIP directory or EOCD boundary mismatch"));
        }
        if offsets.signing_block_start == 0 || offsets.signing_block_start >= cstart {
            return Err(ApkError("invalid authenticated ZIP prefix boundary"));
        }
        offsets.signing_block_start
    } else {
        cstart
    };
    // Slice before parsing any local record, so even names, extra data and
    // descriptor lookahead cannot read into bytes excluded by verification.
    let locals = &apk[..local_end];
    let mode = root.map_or(ReadMode::AllowDeflate, |query| query.mode);
    let mut names = BTreeSet::new();
    let mut ranges = Vec::with_capacity(n);
    let mut stored = Vec::new();
    let mut result = None;
    let mut pos = 0;
    for _ in 0..n {
        let c = directory
            .get(pos..)
            .ok_or(ApkError("bad directory position"))?;
        if u32le(c, 0)? != CENTRAL || u16le(c, 34)? != 0 {
            return Err(ApkError("invalid central member or disk"));
        }
        let version = u16le(c, 6)?;
        let flags = u16le(c, 8)?;
        let method = u16le(c, 10)?;
        let crc = u32le(c, 16)?;
        let pack = u32le(c, 20)?;
        let size = u32le(c, 24)?;
        let nl = u16le(c, 28)? as usize;
        let el = u16le(c, 30)? as usize;
        let cl = u16le(c, 32)? as usize;
        let lo = u32le(c, 42)? as usize;
        // UTF-8, data descriptors and DEFLATE speed bits only.
        let allow = 0x808 | if method == 8 { 6 } else { 0 };
        if !matches!(method, 0 | 8) {
            return Err(ApkError(match mode {
                ReadMode::StoredOnly(_) => "unsupported ZIP features or sizes",
                ReadMode::AllowDeflate
                | ReadMode::SmallAsset
                | ReadMode::ResXml
                | ReadMode::ResEntry
                | ReadMode::JniPltLibrary
                | ReadMode::ResourceTable => {
                    "unsupported ZIP method (only STORE and DEFLATE supported)"
                }
            }));
        }
        if version > 20
            || flags & !allow != 0
            || pack == u32::MAX
            || size == u32::MAX
            || (method == 0 && pack != size)
        {
            return Err(ApkError("unsupported ZIP features or sizes"));
        }
        let name = take(c, 46, nl)?;
        member_name(name)?;
        if flags & 0x800 != 0 && std::str::from_utf8(name).is_err() {
            return Err(ApkError("invalid UTF-8 name"));
        }
        if !names.insert(name) {
            return Err(ApkError("duplicate member"));
        }
        extras(take(c, 46 + nl, el)?)?;
        take(c, 46 + nl + el, cl)?;
        pos += 46 + nl + el + cl;
        let l = locals
            .get(lo..)
            .ok_or(ApkError("local header offset outside data area"))?;
        if u32le(l, 0)? != LOCAL
            || u16le(l, 4)? != version
            || u16le(l, 6)? != flags
            || u16le(l, 8)? != method
            || u32le(l, 10)? != u32le(c, 12)?
        {
            return Err(ApkError("local and central header disagree"));
        }
        let lnl = u16le(l, 26)? as usize;
        let lel = u16le(l, 28)? as usize;
        if take(l, 30, lnl)? != name {
            return Err(ApkError("local member name mismatch"));
        }
        let extra = take(l, 30 + lnl, lel)?;
        let unpadded = lo
            .checked_add(30 + lnl)
            .ok_or(ApkError("local payload offset overflow"))?;
        if !is_zipalign_local_padding(name, method, flags, el, extra, unpadded) {
            extras(extra)?;
        }
        let dd = flags & 8 != 0;
        for (off, v) in [(14, crc), (18, pack), (22, size)] {
            let observed = u32le(l, off)?;
            if observed != v && !(dd && observed == 0) {
                return Err(ApkError("local checksum or sizes disagree"));
            }
        }
        // Reject advertised sizes before slicing the payload, and before any
        // attempt to reserve the advertised amount of host memory.
        let selected = root.is_some_and(|query| name == query.target);
        if selected {
            match mode {
                ReadMode::AllowDeflate => {
                    if size == 0 || size as usize > MAX_TARGET {
                        return Err(ApkError("root member must be nonempty and <=256 MiB"));
                    }
                    if method == 8 && (pack == 0 || pack as usize > crate::deflate::MAX_COMPRESSED)
                    {
                        return Err(ApkError(
                            "root DEFLATE input must be nonempty and <=128 MiB",
                        ));
                    }
                }
                ReadMode::SmallAsset => {
                    if size as usize > MAX_SMALL_ASSET {
                        return Err(ApkError("small asset exceeds 64 KiB"));
                    }
                    if method == 8 && (pack == 0 || pack as usize > crate::deflate::MAX_COMPRESSED)
                    {
                        return Err(ApkError(
                            "asset DEFLATE input must be nonempty and <=128 MiB",
                        ));
                    }
                }
                ReadMode::ResXml => {
                    if size == 0 || size as usize > MAX_RES_XML {
                        return Err(ApkError("layout XML resource must be nonempty and <=1 MiB"));
                    }
                    if method == 8 && (pack == 0 || pack as usize > crate::deflate::MAX_COMPRESSED)
                    {
                        return Err(ApkError(
                            "layout XML DEFLATE input must be nonempty and <=128 MiB",
                        ));
                    }
                }
                ReadMode::ResEntry => {
                    const MAX_RES_ENTRY: usize = 8 * 1024 * 1024;
                    if size == 0 || size as usize > MAX_RES_ENTRY {
                        return Err(ApkError("resource entry must be nonempty and <=8 MiB"));
                    }
                    if method == 8 && (pack == 0 || pack as usize > crate::deflate::MAX_COMPRESSED)
                    {
                        return Err(ApkError(
                            "resource entry DEFLATE input must be nonempty and <=128 MiB",
                        ));
                    }
                }
                ReadMode::JniPltLibrary => {
                    if size == 0 || size as usize > MAX_JNI_PLT_LIBRARY {
                        return Err(ApkError("JNI PLT library must be nonempty and <=1 MiB"));
                    }
                    if method == 8 && (pack == 0 || pack as usize > crate::deflate::MAX_COMPRESSED)
                    {
                        return Err(ApkError(
                            "JNI PLT DEFLATE input must be nonempty and <=128 MiB",
                        ));
                    }
                }
                ReadMode::ResourceTable => {
                    if method != 0 || dd || size == 0 || size as usize > MAX_RESOURCE_TABLE {
                        return Err(ApkError(
                            "resources.arsc must be stored, nonempty and <=64 MiB",
                        ));
                    }
                    let start = unpadded
                        .checked_add(lel)
                        .ok_or(ApkError("resources.arsc payload offset overflow"))?;
                    if !start.is_multiple_of(4) {
                        return Err(ApkError("resources.arsc payload is not 4-byte aligned"));
                    }
                }
                ReadMode::StoredOnly(_) => {}
            }
        }
        let data_off = 30 + lnl + lel;
        let data = take(l, data_off, pack as usize)?;
        let end = data_off + data.len();
        let des = if dd {
            desc_len(&l[end..], crc, pack, size)?
        } else {
            0
        };
        let local_record_end = lo
            .checked_add(end)
            .and_then(|v| v.checked_add(des))
            .filter(|&v| v <= local_end)
            .ok_or(ApkError("local record extends beyond ZIP data area"))?;
        ranges.push((lo, local_record_end));
        if method == 0 {
            stored.push((data, crc));
        }
        if selected {
            let plain_len = size as usize;
            if let ReadMode::StoredOnly(invalid) = mode {
                // Keep the older borrowed API's rejection behavior and diagnostics.
                if method != 0 || data.is_empty() || data.len() > MAX_TARGET {
                    return Err(ApkError(invalid));
                }
            }
            result = Some(if method == 0 {
                RootMember::Stored(data)
            } else {
                RootMember::Deflated {
                    data,
                    plain_len,
                    crc,
                }
            });
        }
    }
    if pos != directory.len() {
        return Err(ApkError("unexpected central directory records"));
    }
    ranges.sort_unstable();
    if ranges.windows(2).any(|w| w[0].1 > w[1].0) {
        return Err(ApkError("overlapping member spans"));
    }
    if let Some(missing) = root.and_then(|query| query.missing)
        && result.is_none()
    {
        return Err(ApkError(missing));
    }
    for (data, expected) in stored {
        if crc32(data) != expected {
            return Err(ApkError("stored member CRC-32 mismatch"));
        }
    }
    Ok(result)
}

/// Read the exact native library member used by the owned JNI smoke fixture.
pub(crate) fn read_exact_jni_fixture<'a>(
    apk: &'a [u8],
    path: &[u8],
) -> Result<Cow<'a, [u8]>, ApkError> {
    if path != b"lib/arm64-v8a/libnativefixture.so" {
        return Err(ApkError("unsupported JNI fixture member"));
    }
    read_root(apk, path, "JNI fixture library not found")
}

pub(crate) type JniPltLibraries<'a> = (Cow<'a, [u8]>, Cow<'a, [u8]>);

/// Read only the two fixed ARM64 JNI+PLT fixture libraries (consumer first).
/// The shared ZIP scanner rejects duplicates and checks integrity of the bytes
/// it returns. This helper does not authenticate the archive or load ELF code.
pub(crate) fn read_jni_plt_libraries(apk: &[u8]) -> R<JniPltLibraries<'_>> {
    let read =
        |target, missing| decode_member(find_root(apk, target, missing, ReadMode::JniPltLibrary)?);
    let consumer = read(JNI_PLT_CONSUMER, "ARM64 JNI PLT consumer library not found")?;
    let provider = read(JNI_PLT_PROVIDER, "ARM64 JNI PLT provider library not found")?;
    Ok((consumer, provider))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn w16(b: &mut [u8], p: usize, x: u16) {
        b[p..p + 2].copy_from_slice(&x.to_le_bytes());
    }
    fn w32(b: &mut [u8], p: usize, x: u32) {
        b[p..p + 4].copy_from_slice(&x.to_le_bytes());
    }
    struct Fixture {
        b: Vec<u8>,
        local: Vec<usize>,
        directory: Vec<usize>,
        end: usize,
    }
    fn make(entries: &[(&[u8], &[u8], u16)], desc: Option<bool>) -> Fixture {
        let mut b = vec![];
        let mut central = vec![];
        let mut local = vec![];
        let mut directory = vec![];
        for &(name, data, method) in entries {
            let p = b.len();
            local.push(p);
            let crc = crc32(data);
            let n = data.len() as u32;
            let flags = if desc.is_some() { 8 } else { 0 };
            let mut l = [0; 30];
            w32(&mut l, 0, LOCAL);
            w16(&mut l, 4, 20);
            w16(&mut l, 6, flags);
            w16(&mut l, 8, method);
            w16(&mut l, 26, name.len() as u16);
            if desc.is_none() {
                w32(&mut l, 14, crc);
                w32(&mut l, 18, n);
                w32(&mut l, 22, n);
            }
            b.extend(l);
            b.extend(name);
            b.extend(data);
            if let Some(signed) = desc {
                if signed {
                    b.extend(DESCRIPTOR.to_le_bytes());
                }
                for val in [crc, n, n] {
                    b.extend(val.to_le_bytes());
                }
            }
            let mut c = [0; 46];
            w32(&mut c, 0, CENTRAL);
            w16(&mut c, 4, 20);
            w16(&mut c, 6, 20);
            w16(&mut c, 8, flags);
            w16(&mut c, 10, method);
            w32(&mut c, 16, crc);
            w32(&mut c, 20, n);
            w32(&mut c, 24, n);
            w16(&mut c, 28, name.len() as u16);
            w32(&mut c, 42, p as u32);
            directory.push(central.len());
            central.extend(c);
            central.extend(name);
        }
        let ds = b.len();
        for x in &mut directory {
            *x += ds;
        }
        let cs = central.len();
        b.extend(central);
        let end = b.len();
        let mut e = [0; 22];
        w32(&mut e, 0, EOCD);
        w16(&mut e, 8, entries.len() as u16);
        w16(&mut e, 10, entries.len() as u16);
        w32(&mut e, 12, cs as u32);
        w32(&mut e, 16, ds as u32);
        b.extend(e);
        Fixture {
            b,
            local,
            directory,
            end,
        }
    }
    const AAPT2_LABEL_A: &[u8] = include_bytes!("../fixtures/arsc_label/label-A.apk");
    const AAPT2_LABEL_B: &[u8] = include_bytes!("../fixtures/arsc_label/label-B.apk");

    #[test]
    fn aapt2_table_padding_is_local_exact_and_only_to_alignment() {
        let acceptable =
            |b: &[u8], off| is_aapt2_table_local_padding(RESOURCE_TABLE, 0, 0, 0, b, off);
        assert!(acceptable(&[0], 575));
        assert!(acceptable(&[0, 0], 574));
        assert!(acceptable(&[0; 3], 573));
        assert!(!acceptable(&[1], 575));
        assert!(!acceptable(&[0], 576));
        assert!(!acceptable(&[0; 3], 575));
        assert!(!acceptable(&[0; 4], 576));
        assert!(!is_aapt2_table_local_padding(
            b"assets/resources.arsc",
            0,
            0,
            0,
            &[0],
            575
        ));
        assert!(!is_aapt2_table_local_padding(
            RESOURCE_TABLE,
            8,
            0,
            0,
            &[0],
            575
        ));
        assert!(!is_aapt2_table_local_padding(
            RESOURCE_TABLE,
            0,
            8,
            0,
            &[0],
            575
        ));
        assert!(!is_aapt2_table_local_padding(
            RESOURCE_TABLE,
            0,
            0,
            1,
            &[0],
            575
        ));
        // No short padding exception was added to general/central TLV parsing.
        for b in [&[0][..], &[0; 2], &[0; 3]] {
            assert!(extras(b).is_err());
        }
    }

    #[test]
    fn zipalign_local_padding_accepts_4b_and_so_page_alignment_only() {
        assert!(is_zipalign_local_padding(
            b"res/-B.png",
            0,
            0,
            0,
            &[0; 3],
            9643113
        ));
        assert!(is_zipalign_local_padding(
            b"lib/arm64-v8a/libfoo.so",
            0,
            0,
            0,
            &[0; 1218],
            8207166
        ));
        assert!(is_zipalign_local_padding(
            b"lib/arm64-v8a/libfoo.so",
            0,
            0,
            0,
            &[0; 100],
            3996
        ));
        assert!(!is_zipalign_local_padding(
            b"res/-B.png",
            0,
            0,
            0,
            &[0; 4],
            9643115
        ));
        assert!(!is_zipalign_local_padding(
            b"res/-B.png",
            0,
            0,
            0,
            &[1],
            575
        ));
        assert!(!is_zipalign_local_padding(
            b"res/-B.png",
            8,
            0,
            0,
            &[0],
            575
        ));
        assert!(!is_zipalign_local_padding(
            b"res/-B.png",
            0,
            8,
            0,
            &[0],
            575
        ));
        assert!(!is_zipalign_local_padding(
            b"res/-B.png",
            0,
            0,
            1,
            &[0],
            575
        ));
    }

    #[test]
    fn real_aapt2_member_remains_covered_and_crc_checked() {
        for apk in [AAPT2_LABEL_A, AAPT2_LABEL_B] {
            assert_eq!(apk[575], 0); // original bare 1-byte AAPT2 local extra
            let manifest = read_manifest(apk).unwrap();
            assert_eq!(&manifest[..4], &[3, 0, 8, 0]);
            let table = read_resource_table(apk).unwrap();
            assert_eq!(table, &apk[576..1212]);
            assert_eq!(table.as_ptr(), apk[576..].as_ptr());
            let mut bad = apk.to_vec();
            bad[575] = 1;
            assert!(read_resource_table(&bad).is_err());
            let mut bad = apk.to_vec();
            bad[576] ^= 1;
            assert_eq!(
                read_resource_table(&bad),
                Err(ApkError("stored member CRC-32 mismatch"))
            );

            // Opaque padding stands in for a separately verified signing gap.
            // No real signer/crypto claim: this checks record coverage only.
            let mut candidate = apk.to_vec();
            candidate.splice(1212..1212, [0x87; 32]);
            let eocd = candidate.len() - 22;
            w32(&mut candidate, eocd + 16, 1244);
            assert_eq!(
                validate_signed_zip_entries(&candidate, 1212, 1244, eocd),
                Ok(())
            );
            assert!(validate_signed_zip_entries(&candidate, 1211, 1244, eocd).is_err());
            assert!(validate_signed_zip_entries(&candidate, 575, 1244, eocd).is_err());
        }
        assert_ne!(
            read_resource_table(AAPT2_LABEL_A),
            read_resource_table(AAPT2_LABEL_B)
        );
    }

    #[test]
    fn resource_table_profile_never_inflates_or_reads_an_asset_substitute() {
        let deflated = encoded(RESOURCE_TABLE, PACKED, PLAIN_SIZE, PLAIN_CRC, None);
        let with_descriptor = make(&[(RESOURCE_TABLE, b"x", 0)], Some(false));
        let empty = make(&[(RESOURCE_TABLE, b"", 0)], None);
        for archive in [deflated, with_descriptor, empty] {
            assert_eq!(
                read_resource_table(&archive.b),
                Err(ApkError(
                    "resources.arsc must be stored, nonempty and <=64 MiB"
                ))
            );
        }
        let unrelated = make(&[(b"assets/resources.arsc", b"not a table", 0)], None);
        assert_eq!(
            read_resource_table(&unrelated.b),
            Err(ApkError("root resources.arsc not found"))
        );
        let unaligned = make(&[(b"prefix", b"x", 0), (RESOURCE_TABLE, b"x", 0)], None);
        assert_eq!(
            read_resource_table(&unaligned.b),
            Err(ApkError("resources.arsc payload is not 4-byte aligned"))
        );
    }

    fn basic() -> Fixture {
        make(
            &[
                (b"AndroidManifest.xml", b"x", 0),
                (b"classes.dex", b"abc", 0),
            ],
            None,
        )
    }
    // RFC 1951 fixed-Huffman stream from Python zlib (wbits=-15), plus its
    // independently computed *uncompressed* checksum (not crc32 of PACKED).
    const PACKED: &[u8] = &[
        0x73, 0x2f, 0x4d, 0x2d, 0x2e, 0x51, 0x28, 0x4e, 0xac, 0x2c, 0x56, 0xc8, 0x48, 0xcd, 0xc9,
        0xc9, 0x57, 0x54, 0x70, 0x1f, 0x16, 0x22, 0x00,
    ];
    const PLAIN_CRC: u32 = 0x87d7bb17;
    const PLAIN_SIZE: u32 = 216;
    fn encoded(
        name: &[u8],
        packed: &[u8],
        plain_len: u32,
        crc: u32,
        desc: Option<bool>,
    ) -> Fixture {
        let mut f = make(&[(name, packed, 8)], desc);
        match desc {
            None => {
                w32(&mut f.b, f.local[0] + 14, crc);
                w32(&mut f.b, f.local[0] + 22, plain_len);
            }
            Some(signed) => {
                let d = f.local[0] + 30 + name.len() + packed.len() + if signed { 4 } else { 0 };
                w32(&mut f.b, d, crc);
                w32(&mut f.b, d + 8, plain_len);
            }
        }
        w32(&mut f.b, f.directory[0] + 16, crc);
        w32(&mut f.b, f.directory[0] + 24, plain_len);
        f
    }
    // Add opaque first-party test data after the last local header starts;
    // fix the central directory's position without changing local references.
    fn insert_before_directory(f: &mut Fixture, at: usize, bytes: &[u8]) {
        let prior_start = f.directory[0];
        assert!(at <= prior_start && f.local.iter().all(|&v| v < at));
        f.b.splice(at..at, bytes.iter().copied());
        f.directory.iter_mut().for_each(|v| *v += bytes.len());
        f.end += bytes.len();
        w32(&mut f.b, f.end + 16, (prior_start + bytes.len()) as u32);
    }

    fn opaque_test_gap(f: &mut Fixture) -> usize {
        let bound = f.directory[0];
        insert_before_directory(f, bound, b"opaque test gap, not a signature");
        bound
    }

    fn validate_fixture_coverage(f: &Fixture, block_start: usize) -> R<()> {
        validate_signed_zip_entries(&f.b, block_start, f.directory[0], f.end)
    }

    #[test]
    fn signed_zip_coverage_requires_matching_verified_directory_and_eocd() {
        let mut f = basic();
        let bound = opaque_test_gap(&mut f);
        let directory = f.directory[0];
        assert_eq!(validate_fixture_coverage(&f, bound), Ok(()));
        for (cd, end) in [(directory + 1, f.end), (directory, f.end + 1)] {
            assert_eq!(
                validate_signed_zip_entries(&f.b, bound, cd, end),
                Err(ApkError("verified ZIP directory or EOCD boundary mismatch"))
            );
        }
    }

    #[test]
    fn signed_zip_coverage_accepts_complete_store_and_deflate_descriptors() {
        for descriptor in [None, Some(false), Some(true)] {
            let cases = [
                make(&[(b"classes.dex", b"abc", 0)], descriptor),
                encoded(b"classes.dex", PACKED, PLAIN_SIZE, PLAIN_CRC, descriptor),
            ];
            for mut f in cases {
                let bound = opaque_test_gap(&mut f);
                assert_eq!(validate_fixture_coverage(&f, bound), Ok(()));
                assert!(read_classes_dex(&f.b).is_ok());
                assert!(validate_fixture_coverage(&f, bound - 1).is_err());
                for invalid in [0, f.directory[0], f.directory[0] + 1, usize::MAX] {
                    assert_eq!(
                        validate_fixture_coverage(&f, invalid),
                        Err(ApkError("invalid authenticated ZIP prefix boundary"))
                    );
                }
            }
        }
    }

    #[test]
    fn signed_zip_coverage_bounds_every_component_of_even_unselected_members() {
        let name = b"assets/chunk.bin";
        let mut f = make(&[(b"classes.dex", b"abc", 0), (name, b"xyz", 0)], None);
        let last = f.local[1];
        let name_end = last + 30 + name.len();
        let extra = [0x34, 0x12, 2, 0, 0xaa, 0x55];
        insert_before_directory(&mut f, name_end, &extra);
        w16(&mut f.b, last + 28, extra.len() as u16);
        let bound = opaque_test_gap(&mut f);
        assert_eq!(validate_fixture_coverage(&f, bound), Ok(()));
        for cut in [
            last - 1,                   // local header starts beyond the prefix
            last + 29,                  // final byte of the fixed local header
            name_end - 1,               // member name
            name_end + extra.len() - 1, // extra field
            bound - 1,                  // payload
        ] {
            assert!(validate_fixture_coverage(&f, cut).is_err(), "cut={cut}");
        }
        assert_eq!(extract_classes_dex(&f.b).unwrap(), b"abc");
    }

    #[test]
    fn signed_zip_coverage_preserves_zip64_and_descriptor_rejections() {
        let mut f = make(&[(b"classes.dex", b"abc", 0)], Some(true));
        let bound = opaque_test_gap(&mut f);
        f.b[bound - 1] ^= 1;
        assert_eq!(
            validate_fixture_coverage(&f, bound),
            Err(ApkError("invalid or ambiguous data descriptor"))
        );
        let mut f = basic();
        let extra_at = f.local[1] + 30 + b"classes.dex".len();
        insert_before_directory(&mut f, extra_at, &[1, 0, 0, 0]);
        w16(&mut f.b, f.local[1] + 28, 4);
        let bound = opaque_test_gap(&mut f);
        assert_eq!(
            validate_fixture_coverage(&f, bound),
            Err(ApkError("ZIP64 or encryption extra unsupported"))
        );
    }

    #[test]
    fn jni_plt_reads_only_exact_arm64_consumer_and_provider() {
        let expected_consumer = include_bytes!("../fixtures/arm_function_import/libconsumer.so");
        let mut f = make(
            &[
                (b"lib/x86_64/libconsumer.so", b"other ABI", 0),
                (JNI_PLT_CONSUMER, expected_consumer, 0),
                (JNI_PLT_PROVIDER, PACKED, 8),
            ],
            None,
        );
        // Add the independent deflated output size and CRC prior to decoding.
        let local = f.local[2];
        let central = f.directory[2];
        w32(&mut f.b, local + 14, PLAIN_CRC);
        w32(&mut f.b, local + 22, PLAIN_SIZE);
        w32(&mut f.b, central + 16, PLAIN_CRC);
        w32(&mut f.b, central + 24, PLAIN_SIZE);
        let (consumer, provider) = read_jni_plt_libraries(&f.b).unwrap();
        assert!(matches!(consumer, Cow::Borrowed(_)));
        assert!(matches!(provider, Cow::Owned(_)));
        assert_eq!(consumer.as_ref(), expected_consumer);
        assert_eq!(provider.as_ref(), b"Guest says hello! ".repeat(12));
        assert!(read_exact_jni_fixture(&f.b, JNI_PLT_CONSUMER).is_err());
        assert!(read_exact_jni_fixture(&f.b, JNI_PLT_PROVIDER).is_err());
    }

    #[test]
    fn jni_plt_rejects_missing_duplicate_empty_and_oversized_libraries() {
        let missing_consumer = make(
            &[
                (b"lib/x86_64/libconsumer.so", b"other ABI", 0),
                (JNI_PLT_PROVIDER, b"provider", 0),
            ],
            None,
        );
        assert_eq!(
            read_jni_plt_libraries(&missing_consumer.b),
            Err(ApkError("ARM64 JNI PLT consumer library not found"))
        );
        let missing_provider = make(&[(JNI_PLT_CONSUMER, b"consumer", 0)], None);
        assert_eq!(
            read_jni_plt_libraries(&missing_provider.b),
            Err(ApkError("ARM64 JNI PLT provider library not found"))
        );
        let duplicate = make(
            &[
                (JNI_PLT_CONSUMER, b"consumer", 0),
                (JNI_PLT_PROVIDER, b"provider", 0),
                (JNI_PLT_PROVIDER, b"duplicate", 0),
            ],
            None,
        );
        assert_eq!(
            read_jni_plt_libraries(&duplicate.b),
            Err(ApkError("duplicate member"))
        );
        let empty = make(
            &[
                (JNI_PLT_CONSUMER, b"consumer", 0),
                (JNI_PLT_PROVIDER, b"", 0),
            ],
            None,
        );
        let too_large = encoded(
            JNI_PLT_CONSUMER,
            PACKED,
            (MAX_JNI_PLT_LIBRARY + 1) as u32,
            PLAIN_CRC,
            None,
        );
        for fixture in [empty, too_large] {
            assert_eq!(
                read_jni_plt_libraries(&fixture.b),
                Err(ApkError("JNI PLT library must be nonempty and <=1 MiB"))
            );
        }
    }

    #[test]
    fn small_asset_selects_only_exact_and_returns_a_borrow() {
        let f = make(
            &[
                (b"panel.v1_test-id", b"root", 0),
                (b"assets/nested/panel.v1_test-id", b"nested", 0),
                (b"assets/Panel.v1_test-id", b"capitalized", 0),
                (b"assets/panel.v1_test-id", b"chosen", 0),
                (b"assets/empty", b"", 0),
            ],
            None,
        );
        let selected = read_small_asset(&f.b, "panel.v1_test-id").unwrap().unwrap();
        assert!(matches!(selected, Cow::Borrowed(b"chosen")));
        let offset = f.local[3] + 30 + b"assets/panel.v1_test-id".len();
        assert_eq!(selected.as_ptr(), f.b[offset..].as_ptr());
        assert!(matches!(
            read_small_asset(&f.b, "empty"),
            Ok(Some(Cow::Borrowed(b"")))
        ));
        assert_eq!(read_small_asset(&f.b, "PANEL.v1_test-id"), Ok(None));
        assert_eq!(read_small_asset(&f.b, "absent"), Ok(None));
    }

    #[test]
    fn small_asset_limits_plain_size_before_inflating_and_checks_crc() {
        let boundary = vec![b'x'; MAX_SMALL_ASSET];
        let accepted = make(&[(b"assets/x.bin", &boundary, 0)], None);
        assert_eq!(
            read_small_asset(&accepted.b, "x.bin")
                .unwrap()
                .unwrap()
                .len(),
            MAX_SMALL_ASSET
        );
        for declared in [MAX_SMALL_ASSET + 1, MAX_TARGET] {
            let oversized = encoded(
                b"assets/x.bin",
                PACKED,
                declared as u32,
                PLAIN_CRC,
                Some(true),
            );
            assert_eq!(
                read_small_asset(&oversized.b, "x.bin"),
                Err(ApkError("small asset exceeds 64 KiB"))
            );
        }
        let good = encoded(b"assets/x.bin", PACKED, PLAIN_SIZE, PLAIN_CRC, Some(true));
        let selected = read_small_asset(&good.b, "x.bin").unwrap().unwrap();
        assert!(matches!(selected, Cow::Owned(_)));
        assert_eq!(selected.as_ref(), b"Guest says hello! ".repeat(12));

        let bad_crc = encoded(b"assets/x.bin", PACKED, PLAIN_SIZE, PLAIN_CRC ^ 1, None);
        assert_eq!(
            read_small_asset(&bad_crc.b, "x.bin"),
            Err(ApkError("deflated member CRC-32 mismatch"))
        );
        let bad_size = encoded(b"assets/x.bin", PACKED, PLAIN_SIZE - 1, PLAIN_CRC, None);
        assert!(read_small_asset(&bad_size.b, "x.bin").is_err());
        let empty = encoded(b"assets/empty", &[0x03, 0x00], 0, 0, None);
        assert!(matches!(
            read_small_asset(&empty.b, "empty"),
            Ok(Some(Cow::Owned(out))) if out.is_empty()
        ));
    }

    #[test]
    fn small_asset_rejects_unsafe_names_duplicates_and_malformed_missing_archives() {
        let mut f = make(&[(b"assets/file.txt", b"sample", 0)], None);
        let long_name = "a".repeat(MAX_ASSET_LEAF + 1);
        for bad in [
            "",
            "..",
            ".",
            "a/b",
            "assets/file.txt",
            "a\\b",
            "C:file.txt",
            "\0",
            "café",
            &long_name,
        ] {
            assert_eq!(
                read_small_asset(&f.b, bad),
                Err(ApkError("invalid small asset leaf name"))
            );
        }
        let duplicate = make(
            &[(b"assets/file.txt", b"a", 0), (b"assets/file.txt", b"b", 0)],
            None,
        );
        for name in ["file.txt", "absent"] {
            assert_eq!(
                read_small_asset(&duplicate.b, name),
                Err(ApkError("duplicate member"))
            );
        }
        f.b[f.local[0] + 30 + b"assets/file.txt".len()] ^= 1;
        assert_eq!(
            read_small_asset(&f.b, "absent"),
            Err(ApkError("stored member CRC-32 mismatch"))
        );
        assert!(read_small_asset(&[], "absent").is_err());
    }

    #[test]
    fn multidex_selects_exact_numbered_root_independent_of_order() {
        let f = make(
            &[
                (b"classes10.dex", b"ten", 0),
                (b"classes.dex", b"one", 0),
                (b"classes256.dex", b"last", 0),
                (b"classes2.dex", b"two", 0),
            ],
            None,
        );
        for (ordinal, expected) in [(1, &b"one"[..]), (2, b"two"), (10, b"ten"), (256, b"last")] {
            let got = read_dex_member(&f.b, ordinal).unwrap();
            assert!(matches!(got, Cow::Borrowed(_)));
            assert_eq!(got.as_ref(), expected);
        }
        assert!(read_dex_member(&f.b, 9).is_err());
        for ordinal in [0, 257, u32::MAX] {
            assert_eq!(
                read_dex_member(&f.b, ordinal),
                Err(ApkError("DEX ordinal must be in 1..=256"))
            );
        }
    }

    #[test]
    fn multidex_never_substitutes_noncanonical_or_nested_names() {
        let f = make(
            &[
                (b"classes1.dex", b"one", 0),
                (b"classes02.dex", b"leading zero", 0),
                (b"Classes2.dex", b"wrong case", 0),
                (b"assets/classes2.dex", b"nested", 0),
            ],
            None,
        );
        assert_eq!(
            read_dex_member(&f.b, 1),
            Err(ApkError("root classes.dex not found"))
        );
        assert_eq!(
            read_dex_member(&f.b, 2),
            Err(ApkError("numbered root DEX member not found"))
        );
    }

    #[test]
    fn multidex_inflates_numbered_member_and_checks_plaintext_crc() {
        let f = encoded(b"classes2.dex", PACKED, PLAIN_SIZE, PLAIN_CRC, Some(true));
        let got = read_dex_member(&f.b, 2).unwrap();
        assert!(matches!(got, Cow::Owned(_)));
        assert_eq!(got.as_ref(), b"Guest says hello! ".repeat(12));
        let bad = encoded(
            b"classes2.dex",
            PACKED,
            PLAIN_SIZE,
            PLAIN_CRC ^ 1,
            Some(true),
        );
        assert_eq!(
            read_dex_member(&bad.b, 2),
            Err(ApkError("deflated member CRC-32 mismatch"))
        );
    }

    #[test]
    fn cow_store_borrows_and_checks_crc() {
        let mut f = basic();
        let get = read_classes_dex(&f.b).unwrap();
        assert!(matches!(get, Cow::Borrowed(_)));
        assert_eq!(get.as_ptr(), extract_classes_dex(&f.b).unwrap().as_ptr());
        assert!(matches!(read_manifest(&f.b).unwrap(), Cow::Borrowed(_)));
        let pos = f.local[0] + 30 + b"AndroidManifest.xml".len();
        f.b[pos] ^= 1;
        assert_eq!(
            read_classes_dex(&f.b),
            Err(ApkError("stored member CRC-32 mismatch"))
        );
    }
    #[test]
    fn deflate_selected_roots_are_owned_and_validate_descriptors() {
        let expected = b"Guest says hello! ".repeat(12);
        for desc in [None, Some(false), Some(true)] {
            for name in [b"classes.dex".as_slice(), b"AndroidManifest.xml".as_slice()] {
                let f = encoded(name, PACKED, PLAIN_SIZE, PLAIN_CRC, desc);
                let actual = if name == b"classes.dex" {
                    assert!(extract_classes_dex(&f.b).is_err());
                    read_classes_dex(&f.b)
                } else {
                    assert!(extract_manifest(&f.b).is_err());
                    read_manifest(&f.b)
                }
                .unwrap();
                assert!(matches!(actual, Cow::Owned(_)));
                assert_eq!(actual.as_ref(), expected.as_slice());
            }
        }
    }
    #[test]
    fn deflate_rejects_bad_stream_output_length_checksum_and_caps() {
        for (bytes, n, crc, err) in [
            (
                PACKED,
                PLAIN_SIZE,
                crc32(PACKED),
                "deflated member CRC-32 mismatch",
            ),
            (
                PACKED,
                PLAIN_SIZE - 1,
                PLAIN_CRC,
                "invalid DEFLATE stream or length",
            ),
            (
                PACKED,
                PLAIN_SIZE + 1,
                PLAIN_CRC,
                "invalid DEFLATE stream or length",
            ),
            (
                &PACKED[..PACKED.len() - 1],
                PLAIN_SIZE,
                PLAIN_CRC,
                "invalid DEFLATE stream or length",
            ),
            (
                PACKED,
                MAX_TARGET as u32 + 1,
                PLAIN_CRC,
                "root member must be nonempty and <=256 MiB",
            ),
            (
                PACKED,
                0,
                PLAIN_CRC,
                "root member must be nonempty and <=256 MiB",
            ),
        ] {
            let f = encoded(b"classes.dex", bytes, n, crc, None);
            assert_eq!(read_classes_dex(&f.b), Err(ApkError(err)));
        }
        let mut f = encoded(b"classes.dex", PACKED, PLAIN_SIZE, PLAIN_CRC, None);
        let oversized = crate::deflate::MAX_COMPRESSED as u32 + 1;
        w32(&mut f.b, f.local[0] + 18, oversized);
        w32(&mut f.b, f.directory[0] + 20, oversized);
        assert_eq!(
            read_classes_dex(&f.b),
            Err(ApkError(
                "root DEFLATE input must be nonempty and <=128 MiB"
            ))
        );
    }
    #[test]
    fn unsupported_methods_and_header_disagreement_rejected_before_inflate() {
        let mut f = encoded(b"classes.dex", PACKED, PLAIN_SIZE, PLAIN_CRC, None);
        w16(&mut f.b, f.local[0] + 8, 0);
        assert_eq!(
            read_classes_dex(&f.b),
            Err(ApkError("local and central header disagree"))
        );
        w16(&mut f.b, f.local[0] + 8, 12);
        w16(&mut f.b, f.directory[0] + 10, 12);
        assert_eq!(
            read_classes_dex(&f.b),
            Err(ApkError(
                "unsupported ZIP method (only STORE and DEFLATE supported)"
            ))
        );
    }
    #[test]
    fn compressed_textview_apk_matches_stored_dex_and_binary_manifest() {
        let compressed = include_bytes!("../fixtures/compressed/textview-deflate.apk");
        let original = include_bytes!("../fixtures/textview/textview.apk");
        let dex = read_classes_dex(compressed).unwrap();
        let manifest = read_manifest(compressed).unwrap();
        assert!(matches!(dex, Cow::Owned(_)));
        assert!(matches!(manifest, Cow::Owned(_)));
        assert_eq!(dex.as_ref(), extract_classes_dex(original).unwrap());
        assert_eq!(manifest.as_ref(), extract_manifest(original).unwrap());
    }
    #[test]
    fn ordinary_zero_copy_and_comment() {
        let mut f = basic();
        w16(&mut f.b, f.end + 20, 4);
        f.b.extend(b"note");
        let got = extract_classes_dex(&f.b).unwrap();
        assert_eq!(got, b"abc");
        assert_eq!(got.as_ptr(), f.b[f.local[1] + 41..].as_ptr());
    }
    #[test]
    fn manifest_requires_exact_stored_root_and_crc() {
        let mut f = basic();
        let payload = f.local[0] + 30 + b"AndroidManifest.xml".len();
        let manifest = extract_manifest(&f.b).unwrap();
        assert_eq!(manifest, b"x");
        assert_eq!(manifest.as_ptr(), f.b[payload..].as_ptr());
        f.b[payload] ^= 1;
        assert_eq!(
            extract_manifest(&f.b),
            Err(ApkError("stored member CRC-32 mismatch"))
        );
        for &name in &[&b"sub/AndroidManifest.xml"[..], &b"androidmanifest.xml"[..]] {
            assert!(extract_manifest(&make(&[(name, b"x", 0)], None).b).is_err());
        }
        for (data, method) in [(&b""[..], 0), (&b"x"[..], 8)] {
            assert!(
                extract_manifest(&make(&[(b"AndroidManifest.xml", data, method)], None).b).is_err()
            );
        }
    }
    #[test]
    fn crc_reference_and_integrity() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        let bytes: Vec<u8> = (0..=255).collect();
        let mut reference = !0u32;
        assert_eq!(crc32(&[]), 0);
        for (i, &byte) in bytes.iter().enumerate() {
            reference ^= byte as u32;
            for _ in 0..8 {
                reference = (reference >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(reference & 1));
            }
            assert_eq!(crc32(&bytes[..=i]), !reference, "byte {i}");
        }
        for member in 0..=1 {
            let mut f = basic();
            let nl = u16le(&f.b, f.local[member] + 26).unwrap() as usize;
            f.b[f.local[member] + 30 + nl] ^= 1;
            assert!(extract_classes_dex(&f.b).is_err());
        }
    }
    #[test]
    fn descriptor_forms_and_corruption() {
        for signed in [false, true] {
            let mut f = make(&[(b"classes.dex", b"abc", 0)], Some(signed));
            assert_eq!(extract_classes_dex(&f.b).unwrap(), b"abc");
            f.b[f.directory[0] - 1] ^= 1;
            assert!(extract_classes_dex(&f.b).is_err());
        }
    }
    #[test]
    fn both_headers_must_agree() {
        for off in [4, 6, 8, 10, 14, 18, 22, 26, 28, 30] {
            let mut f = basic();
            f.b[f.local[1] + off] ^= 1;
            assert!(extract_classes_dex(&f.b).is_err(), "{off}");
        }
        let mut f = basic();
        w32(&mut f.b, f.directory[0] + 42, u32::MAX);
        assert!(extract_classes_dex(&f.b).is_err());
    }
    #[test]
    fn flags_paths_duplicate_methods_and_missing() {
        for bad in [
            &b"../x"[..],
            b"/x",
            b"a//b",
            b"a/./b",
            b"C:x",
            b"a\\b",
            b"x\0z",
            b"classes.dex",
        ] {
            assert!(
                extract_classes_dex(&make(&[(b"classes.dex", b"a", 0), (bad, b"b", 0)], None).b)
                    .is_err()
            );
        }
        assert!(extract_classes_dex(&make(&[(b"sub/classes.dex", b"a", 0)], None).b).is_err());
        assert!(extract_classes_dex(&make(&[(b"classes.dex", b"", 0)], None).b).is_err());
        assert!(extract_classes_dex(&make(&[(b"classes.dex", b"a", 8)], None).b).is_err());
        let mut f = basic();
        w16(&mut f.b, f.local[1] + 6, 1);
        w16(&mut f.b, f.directory[1] + 8, 1);
        assert!(extract_classes_dex(&f.b).is_err());
    }
    #[test]
    fn truncation_multidisk_and_zip64() {
        let f = basic();
        for i in 0..f.b.len() {
            assert!(extract_classes_dex(&f.b[..i]).is_err(), "{i}");
        }
        let mut f = basic();
        w16(&mut f.b, f.end + 6, 1);
        assert!(extract_classes_dex(&f.b).is_err());
        let mut f = basic();
        w32(&mut f.b, f.directory[1] + 24, u32::MAX);
        assert!(extract_classes_dex(&f.b).is_err());
        assert!(extras(&[1, 0, 0, 0]).is_err());
        assert!(extras(&[0, 0, 2, 0, 0]).is_err());
    }
    #[test]
    fn overlapping_members_rejected_even_when_metadata_matches() {
        let mut f = make(&[(b"x", b"z", 0), (b"classes.dex", b"abc", 0)], None);
        let start = f.local[0] + 31;
        let end = f.directory[0];
        let n = (end - start) as u32;
        let crc = crc32(&f.b[start..end]);
        w32(&mut f.b, 14, crc);
        w32(&mut f.b, 18, n);
        w32(&mut f.b, 22, n);
        w32(&mut f.b, f.directory[0] + 16, crc);
        w32(&mut f.b, f.directory[0] + 20, n);
        w32(&mut f.b, f.directory[0] + 24, n);
        assert_eq!(
            extract_classes_dex(&f.b),
            Err(ApkError("overlapping member spans"))
        );
        let bound = opaque_test_gap(&mut f);
        assert_eq!(
            validate_fixture_coverage(&f, bound),
            Err(ApkError("overlapping member spans"))
        );
    }

    #[test]
    fn res_xml_reads_stored_and_deflated_and_rejects_bad_paths_and_bounds() {
        let stored = make(&[(b"res/layout/main.xml", b"axml-bytes", 0)], None);
        let got = read_res_xml(&stored.b, "res/layout/main.xml").unwrap();
        assert!(matches!(got, Cow::Borrowed(b"axml-bytes")));
        assert_eq!(
            read_res_xml(&stored.b, "res/layout/missing.xml"),
            Err(ApkError("layout XML resource not found"))
        );

        let deflated = encoded(
            b"res/layout-v21/main.xml",
            PACKED,
            PLAIN_SIZE,
            PLAIN_CRC,
            None,
        );
        let got_def = read_res_xml(&deflated.b, "res/layout-v21/main.xml").unwrap();
        assert!(matches!(got_def, Cow::Owned(_)));
        assert_eq!(got_def.as_ref(), b"Guest says hello! ".repeat(12));

        let bad_crc = encoded(
            b"res/layout/main.xml",
            PACKED,
            PLAIN_SIZE,
            PLAIN_CRC ^ 1,
            None,
        );
        assert_eq!(
            read_res_xml(&bad_crc.b, "res/layout/main.xml"),
            Err(ApkError("deflated member CRC-32 mismatch"))
        );

        let too_long = format!("res/layout/{}.xml", "a".repeat(MAX_RES_XML_PATH));
        for bad in [
            "",
            "AndroidManifest.xml",
            "res/layout/main.png",
            "res/../AndroidManifest.xml",
            "res/./main.xml",
            "res//main.xml",
            "res/layout\\main.xml",
            "res/layout/caf\u{e9}.xml",
            "res/layout/bad\0.xml",
            &too_long,
        ] {
            assert_eq!(
                read_res_xml(&stored.b, bad),
                Err(ApkError("invalid layout XML resource path")),
                "path={bad:?}"
            );
        }

        let empty = make(&[(b"res/layout/empty.xml", b"", 0)], None);
        assert_eq!(
            read_res_xml(&empty.b, "res/layout/empty.xml"),
            Err(ApkError("layout XML resource must be nonempty and <=1 MiB"))
        );
        let oversized = encoded(
            b"res/layout/big.xml",
            PACKED,
            (MAX_RES_XML + 1) as u32,
            PLAIN_CRC,
            None,
        );
        assert_eq!(
            read_res_xml(&oversized.b, "res/layout/big.xml"),
            Err(ApkError("layout XML resource must be nonempty and <=1 MiB"))
        );
        let mut bad_comp = encoded(b"res/layout/big.xml", PACKED, PLAIN_SIZE, PLAIN_CRC, None);
        let over_comp = crate::deflate::MAX_COMPRESSED as u32 + 1;
        w32(&mut bad_comp.b, bad_comp.local[0] + 18, over_comp);
        w32(&mut bad_comp.b, bad_comp.directory[0] + 20, over_comp);
        assert_eq!(
            read_res_xml(&bad_comp.b, "res/layout/big.xml"),
            Err(ApkError(
                "layout XML DEFLATE input must be nonempty and <=128 MiB"
            ))
        );
    }
}
