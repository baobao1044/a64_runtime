//! Bounded, read-only inventory of a classic ZIP/APK. Does not decompress, authenticate,
//! parse the manifest, load native code, or imply that the listed bytecode can run.
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

const MAX_ENTRIES: usize = 32_768;
const MAX_DIR_SIZE: usize = 64 << 20;
const MAX_NAME: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ApkInventory {
    pub entry_count: usize,
    pub has_manifest: bool,
    /// Canonical top-level classes.dex, classes2.dex, ... in ordinal order.
    pub dex_names: Vec<String>,
    /// Observed ABI directory labels, not a claim the runtime supports those ABIs.
    pub native_abis: Vec<String>,
    pub native_library_count: usize,
    pub compressed_entry_count: usize,
    pub has_compressed_entries: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InventoryError {
    Invalid(&'static str),
    Limit(&'static str),
    Zip64Unsupported,
    MultiDiskUnsupported,
}
impl fmt::Display for InventoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(why) => write!(f, "invalid APK/ZIP inventory: {why}"),
            Self::Limit(why) => write!(f, "APK/ZIP inventory limit: {why}"),
            Self::Zip64Unsupported => f.write_str("ZIP64 inventory is unsupported"),
            Self::MultiDiskUnsupported => f.write_str("multidisk ZIP inventory is unsupported"),
        }
    }
}
impl std::error::Error for InventoryError {}

type R<T> = Result<T, InventoryError>;
use InventoryError::Invalid;
fn take(b: &[u8], at: usize, n: usize) -> R<&[u8]> {
    b.get(at..at.checked_add(n).ok_or(Invalid("offset overflow"))?)
        .ok_or(Invalid("truncated record"))
}
fn u16at(b: &[u8], p: usize) -> R<u16> {
    Ok(u16::from_le_bytes(take(b, p, 2)?.try_into().unwrap()))
}
fn u32at(b: &[u8], p: usize) -> R<u32> {
    Ok(u32::from_le_bytes(take(b, p, 4)?.try_into().unwrap()))
}
fn extras(mut b: &[u8]) -> R<()> {
    while !b.is_empty() {
        let kind = u16at(b, 0)?;
        if kind == 1 {
            return Err(InventoryError::Zip64Unsupported);
        }
        let n = u16at(b, 2)? as usize;
        take(b, 4, n)?;
        b = &b[4 + n..];
    }
    Ok(())
}
fn dex_number(name: &str) -> Option<u32> {
    if name == "classes.dex" {
        return Some(1);
    }
    let n = name.strip_prefix("classes")?.strip_suffix(".dex")?;
    if n.starts_with('0') || !n.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    n.parse::<u32>().ok().filter(|i| *i >= 2)
}
fn native(name: &str) -> Option<&str> {
    let (abi, file) = name.strip_prefix("lib/")?.split_once('/')?;
    let stem = file.strip_suffix(".so")?;
    if abi.is_empty()
        || !abi
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        || stem.is_empty()
        || stem.starts_with('.')
        || file.contains(['/', '\\'])
        || file.chars().any(char::is_control)
    {
        return None;
    }
    Some(abi)
}

pub fn inspect_inventory(apk: &[u8]) -> Result<ApkInventory, InventoryError> {
    if apk.len() < 22 {
        return Err(Invalid("no end of central directory"));
    }
    // The comment length must end exactly at EOF. Avoid scanning the payload.
    let last = apk.len() - 22;
    let end = (last.saturating_sub(u16::MAX as usize)..=last)
        .rev()
        .find(|&p| {
            apk[p..p + 4] == *b"PK\x05\x06"
                && u16at(apk, p + 20).is_ok_and(|n| last - p == n as usize)
        })
        .ok_or(Invalid("no end of central directory"))?;
    if end >= 20 && &apk[end - 20..end - 16] == b"PK\x06\x07" {
        return Err(InventoryError::Zip64Unsupported);
    }
    let e = &apk[end..];
    let disk = u16at(e, 4)?;
    let cd_disk = u16at(e, 6)?;
    let disk_count = u16at(e, 8)?;
    let count = u16at(e, 10)?;
    let size = u32at(e, 12)?;
    let start = u32at(e, 16)?;
    if [disk, cd_disk, disk_count, count].contains(&u16::MAX) || [size, start].contains(&u32::MAX) {
        return Err(InventoryError::Zip64Unsupported);
    }
    if disk != 0 || cd_disk != 0 || disk_count != count {
        return Err(InventoryError::MultiDiskUnsupported);
    }
    let (count, size, start) = (count as usize, size as usize, start as usize);
    if count > MAX_ENTRIES || size > MAX_DIR_SIZE {
        return Err(InventoryError::Limit("central directory"));
    }
    if start.checked_add(size) != Some(end) {
        return Err(Invalid("central directory bounds"));
    }
    let central = take(apk, start, size)?;
    let local_area = &apk[..start];
    let mut pos = 0;
    let mut result = ApkInventory {
        entry_count: count,
        ..Default::default()
    };
    let mut dex = BTreeMap::new();
    let mut abis = BTreeSet::new();
    let mut spans = Vec::with_capacity(count);
    let mut libs = BTreeSet::new();
    for _ in 0..count {
        let h = take(central, pos, 46)?;
        if &h[..4] != b"PK\x01\x02" {
            return Err(Invalid("central signature"));
        }
        let (flags, method) = (u16at(h, 8)?, u16at(h, 10)?);
        let (compressed, uncompressed) = (u32at(h, 20)?, u32at(h, 24)?);
        let (nl, xl, cl) = (
            u16at(h, 28)? as usize,
            u16at(h, 30)? as usize,
            u16at(h, 32)? as usize,
        );
        let disk = u16at(h, 34)?;
        let offset = u32at(h, 42)?;
        if [compressed, uncompressed, offset].contains(&u32::MAX) || disk == u16::MAX {
            return Err(InventoryError::Zip64Unsupported);
        }
        if disk != 0 {
            return Err(InventoryError::MultiDiskUnsupported);
        }
        if nl > MAX_NAME {
            return Err(InventoryError::Limit("entry name"));
        }
        if nl == 0 {
            return Err(Invalid("empty entry name"));
        }
        let variable = take(central, pos + 46, nl + xl + cl)?;
        let name = &variable[..nl];
        extras(&variable[nl..nl + xl])?;
        pos += 46 + nl + xl + cl;
        let local = offset as usize;
        let lh = take(local_area, local, 30)?;
        if &lh[..4] != b"PK\x03\x04" || u16at(lh, 6)? != flags || u16at(lh, 8)? != method {
            return Err(Invalid("local header mismatch"));
        }
        let (lcs, lus) = (u32at(lh, 18)?, u32at(lh, 22)?);
        if lcs == u32::MAX || lus == u32::MAX {
            return Err(InventoryError::Zip64Unsupported);
        }
        if flags & 8 == 0 && (lcs != compressed || lus != uncompressed) {
            return Err(Invalid("local size mismatch"));
        }
        let (ln, lx) = (u16at(lh, 26)? as usize, u16at(lh, 28)? as usize);
        let var = take(local_area, local + 30, ln + lx)?;
        if &var[..ln] != name {
            return Err(Invalid("local filename mismatch"));
        }
        let extra = &var[ln..];
        let unpadded = local
            .checked_add(30 + ln)
            .ok_or(Invalid("offset overflow"))?;
        if !crate::apk::is_zipalign_local_padding(name, method, flags, xl, extra, unpadded) {
            extras(extra)?;
        }
        let data = local + 30 + ln + lx;
        take(local_area, data, compressed as usize)?;
        let mut record_end = data + compressed as usize;
        let crc = u32at(h, 16)?;
        if flags & 8 == 0 {
            if u32at(lh, 14)? != crc {
                return Err(Invalid("local CRC field mismatch"));
            }
        } else {
            // Descriptor signature is optional, and a CRC may itself equal the
            // signature constant. Compare complete tuples before selecting a form.
            let tail = &local_area[record_end..];
            let tuple = |p| {
                u32at(tail, p) == Ok(crc)
                    && u32at(tail, p + 4) == Ok(compressed)
                    && u32at(tail, p + 8) == Ok(uncompressed)
            };
            record_end += if tail.starts_with(b"PK\x07\x08") && tuple(4) {
                16
            } else if tuple(0) {
                12
            } else {
                return Err(Invalid("bad data descriptor"));
            };
        }
        spans.push((local, record_end));
        if method != 0 {
            result.compressed_entry_count += 1;
        }
        // APK-reserved names are UTF-8; unrelated legacy ZIP names needn't be.
        if let Ok(n) = std::str::from_utf8(name) {
            if n == "AndroidManifest.xml" && std::mem::replace(&mut result.has_manifest, true) {
                return Err(Invalid("duplicate manifest"));
            }
            if let Some(i) = dex_number(n)
                && dex.insert(i, n.to_owned()).is_some()
            {
                return Err(Invalid("duplicate dex"));
            }
            if let Some(a) = native(n) {
                if !libs.insert(n) {
                    return Err(Invalid("duplicate native library"));
                }
                abis.insert(a);
                result.native_library_count += 1;
            }
        }
    }
    if pos != size {
        return Err(Invalid("central entry count/size mismatch"));
    }
    spans.sort_unstable();
    if spans.windows(2).any(|w| w[0].1 > w[1].0) {
        return Err(Invalid("overlapping local records"));
    }
    result.dex_names = dex.into_values().collect();
    result.native_abis = abis.into_iter().map(str::to_owned).collect();
    result.has_compressed_entries = result.compressed_entry_count != 0;
    Ok(result)
}
#[cfg(test)]
mod tests {
    use super::*;

    // Independent builder: stored/deflated empty files, optional static ZIP comment.
    fn archive(entries: &[(&str, u16)], comment: &[u8]) -> Vec<u8> {
        let mut file = Vec::new();
        let mut dir = Vec::new();
        for &(name, method) in entries {
            let payload: &[u8] = if method == 8 { &[3, 0] } else { &[] };
            let mut h = [0u8; 30];
            h[..4].copy_from_slice(b"PK\x03\x04");
            h[4..6].copy_from_slice(&20u16.to_le_bytes());
            h[8..10].copy_from_slice(&method.to_le_bytes());
            h[18..22].copy_from_slice(&(payload.len() as u32).to_le_bytes());
            h[26..28].copy_from_slice(&(name.len() as u16).to_le_bytes());
            let mut c = [0u8; 46];
            c[..4].copy_from_slice(b"PK\x01\x02");
            c[4..6].copy_from_slice(&20u16.to_le_bytes());
            c[6..28].copy_from_slice(&h[4..26]);
            c[28..30].copy_from_slice(&h[26..28]);
            c[42..46].copy_from_slice(&(file.len() as u32).to_le_bytes());
            file.extend(h);
            file.extend(name.as_bytes());
            file.extend(payload);
            dir.extend(c);
            dir.extend(name.as_bytes());
        }
        let mut e = [0u8; 22];
        e[..4].copy_from_slice(b"PK\x05\x06");
        e[8..10].copy_from_slice(&(entries.len() as u16).to_le_bytes());
        e[10..12].copy_from_slice(&(entries.len() as u16).to_le_bytes());
        e[12..16].copy_from_slice(&(dir.len() as u32).to_le_bytes());
        e[16..20].copy_from_slice(&(file.len() as u32).to_le_bytes());
        e[20..22].copy_from_slice(&(comment.len() as u16).to_le_bytes());
        file.extend(dir);
        file.extend(e);
        file.extend(comment);
        file
    }
    #[test]
    fn inventories_fixture() {
        let v = inspect_inventory(include_bytes!("../fixtures/smoke/smoke.apk")).unwrap();
        assert!(v.has_manifest);
        assert_eq!(v.dex_names, ["classes.dex"]);
        assert!(v.native_abis.is_empty());
    }
    #[test]
    fn canonical_names_only_and_numeric_order() {
        let src = archive(
            &[
                ("classes11.dex", 8),
                ("classes.dex", 0),
                ("classes2.dex", 0),
                ("classes1.dex", 0),
                ("classes02.dex", 0),
                ("assets/classes3.dex", 0),
                ("lib/arm64-v8a/libx.so", 8),
                ("lib/x86_64/libx.so", 0),
                ("lib/arm64-v8a/../oops.so", 0),
                ("lib/../outside.so", 0),
                ("AndroidManifest.xml", 0),
            ],
            b"test PK\x05\x06",
        );
        let v = inspect_inventory(&src).unwrap();
        assert_eq!(
            v.dex_names,
            ["classes.dex", "classes2.dex", "classes11.dex"]
        );
        assert_eq!(v.native_abis, ["arm64-v8a", "x86_64"]);
        assert_eq!(v.native_library_count, 2);
        assert_eq!(v.entry_count, 11);
        assert_eq!(v.compressed_entry_count, 2);
        assert!(v.has_manifest && v.has_compressed_entries);
    }
    #[test]
    fn handles_both_data_descriptor_forms_and_rejects_missing_descriptor() {
        for signed in [false, true] {
            let mut b = archive(&[("classes.dex", 8)], b"");
            let e = b.len() - 22;
            let cd = u32at(&b, e + 16).unwrap() as usize;
            b[6] |= 8;
            b[cd + 8] |= 8;
            b[18..22].fill(0);
            assert!(inspect_inventory(&b).is_err());
            let mut d = Vec::new();
            if signed {
                d.extend(b"PK\x07\x08");
            }
            d.extend(0u32.to_le_bytes());
            d.extend(2u32.to_le_bytes());
            d.extend(0u32.to_le_bytes());
            b[e + 16..e + 20].copy_from_slice(&((cd + d.len()) as u32).to_le_bytes());
            b.splice(cd..cd, d);
            assert_eq!(inspect_inventory(&b).unwrap().dex_names, ["classes.dex"]);
            b[cd + 4] ^= 1;
            assert!(inspect_inventory(&b).is_err());
        }
    }
    #[test]
    fn empty_dir_is_valid_metadata_not_runnable() {
        assert_eq!(
            inspect_inventory(&archive(&[], b"")).unwrap(),
            ApkInventory::default()
        );
    }
    #[test]
    fn rejects_duplicate_reserved_names() {
        for name in [
            "AndroidManifest.xml",
            "classes2.dex",
            "lib/armeabi-v7a/libx.so",
        ] {
            assert!(matches!(
                inspect_inventory(&archive(&[(name, 0), (name, 0)], b"")),
                Err(InventoryError::Invalid(_))
            ));
        }
    }
    #[test]
    fn rejects_truncations_and_bad_offset() {
        let mut src = archive(&[("classes.dex", 8)], b"");
        for n in 0..src.len() {
            assert!(inspect_inventory(&src[..n]).is_err());
        }
        let e = src.len() - 22;
        src[e + 16..e + 20].copy_from_slice(&10u32.to_le_bytes());
        assert!(matches!(
            inspect_inventory(&src),
            Err(Invalid("central directory bounds"))
        ));
    }
    #[test]
    fn rejects_local_header_disagreement_and_wrong_count() {
        let mut src = archive(&[("classes.dex", 8)], b"");
        src[30] = b'X';
        assert!(matches!(
            inspect_inventory(&src),
            Err(Invalid("local filename mismatch"))
        ));
        src[30] = b'c';
        let e = src.len() - 22;
        src[e + 8..e + 12].fill(0);
        assert!(matches!(
            inspect_inventory(&src),
            Err(Invalid("central entry count/size mismatch"))
        ));
    }
    #[test]
    fn rejects_zip64_multidisk_and_limit() {
        let mut src = archive(&[], b"");
        src[12..16].fill(255);
        assert_eq!(
            inspect_inventory(&src),
            Err(InventoryError::Zip64Unsupported)
        );
        let mut src = archive(&[], b"");
        src[4] = 1;
        assert_eq!(
            inspect_inventory(&src),
            Err(InventoryError::MultiDiskUnsupported)
        );
        let mut src = archive(&[], b"");
        for i in [8, 10] {
            src[i..i + 2].copy_from_slice(&40000u16.to_le_bytes());
        }
        assert!(matches!(
            inspect_inventory(&src),
            Err(InventoryError::Limit(_))
        ));
    }
}
