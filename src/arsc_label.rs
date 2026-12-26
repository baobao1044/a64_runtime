//! Bounded, read-only resolver for one owned AAPT2-style resource table.
//! Format reference: Android Open Source Project, ResourceTypes.h:
//! https://android.googlesource.com/platform/frameworks/base/+/refs/heads/main/libs/androidfw/include/androidfw/ResourceTypes.h
//! Not a general AssetManager: no splits, overlays, resource references,
//! styled strings, complex values or configuration matching.

use std::fmt;

const TABLE: u16 = 0x0002;
const POOL: u16 = 0x0001;
const PACKAGE: u16 = 0x0200;
const TYPE: u16 = 0x0201;
const TYPE_SPEC: u16 = 0x0202;
const LIBRARY: u16 = 0x0203;
const OVERLAYABLE: u16 = 0x0204;
const OVERLAYABLE_POLICY: u16 = 0x0205;
const STAGED_ALIAS: u16 = 0x0206;
const NO_ENTRY: u32 = u32::MAX;
const MAX_TABLE: usize = 64 * 1024 * 1024;
const MAX_POOL_STRINGS: usize = 524_288;
const MAX_STRING_UNITS: usize = 4_096;
const MAX_STRING_BYTES: usize = 4 * MAX_STRING_UNITS;
const MAX_ENTRIES: usize = 65_536;
const MAX_REF_DEPTH: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArscLabelError {
    /// The supplied ID does not denote an existing entry in this table.
    NotFound,
    /// Well-known shape outside this deliberately narrow resolver.
    Unsupported(&'static str),
    /// Structurally invalid or ambiguous input.
    Format(&'static str),
    Limit(&'static str),
}

impl fmt::Display for ArscLabelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("resource ID not found"),
            Self::Unsupported(s) => write!(f, "unsupported resources.arsc: {s}"),
            Self::Format(s) => write!(f, "invalid resources.arsc: {s}"),
            Self::Limit(s) => write!(f, "resources.arsc limit: {s}"),
        }
    }
}
impl std::error::Error for ArscLabelError {}
type R<T> = Result<T, ArscLabelError>;
use ArscLabelError::{Format, Limit, NotFound, Unsupported};

fn at(b: &[u8], offset: usize, length: usize) -> R<&[u8]> {
    let end = offset
        .checked_add(length)
        .ok_or(Format("offset overflow"))?;
    b.get(offset..end).ok_or(Format("data extends past chunk"))
}
fn u16_at(b: &[u8], offset: usize) -> R<u16> {
    Ok(u16::from_le_bytes(at(b, offset, 2)?.try_into().unwrap()))
}
fn u32_at(b: &[u8], offset: usize) -> R<u32> {
    Ok(u32::from_le_bytes(at(b, offset, 4)?.try_into().unwrap()))
}
fn word(b: &[u8], offset: usize) -> R<usize> {
    usize::try_from(u32_at(b, offset)?).map_err(|_| Limit("offset"))
}

#[derive(Clone, Copy)]
struct Chunk<'a> {
    bytes: &'a [u8],
    kind: u16,
    header: usize,
}
impl<'a> Chunk<'a> {
    fn take(parent: &'a [u8], pos: &mut usize) -> R<Self> {
        if !pos.is_multiple_of(4) {
            return Err(Format("unaligned child chunk"));
        }
        let head = at(parent, *pos, 8)?;
        let kind = u16_at(head, 0)?;
        let header = usize::from(u16_at(head, 2)?);
        let size = word(head, 4)?;
        if header < 8 || size < header || !header.is_multiple_of(4) || !size.is_multiple_of(4) {
            return Err(Format("invalid chunk geometry"));
        }
        let bytes = at(parent, *pos, size)?;
        *pos += size;
        Ok(Self {
            bytes,
            kind,
            header,
        })
    }

    fn require(self, kind: u16) -> R<Self> {
        if self.kind == kind {
            Ok(self)
        } else {
            Err(Unsupported("unexpected chunk kind/order"))
        }
    }
}

struct Pool<'a> {
    offsets: &'a [u8],
    data: &'a [u8],
    utf8: bool,
    count: usize,
}
impl<'a> Pool<'a> {
    fn parse(chunk: Chunk<'a>) -> R<Self> {
        Self::parse_inner(chunk, true)
    }

    fn parse_prevalidated(chunk: Chunk<'a>) -> R<Self> {
        Self::parse_inner(chunk, false)
    }

    fn parse_inner(chunk: Chunk<'a>, validate_records: bool) -> R<Self> {
        chunk.require(POOL)?;
        if chunk.header != 28 {
            return Err(Unsupported("string pool header size"));
        }
        let b = chunk.bytes;
        let count = word(b, 8)?;
        if count > MAX_POOL_STRINGS {
            return Err(Limit("string count"));
        }
        let style_count = word(b, 12)?;
        if style_count > MAX_POOL_STRINGS {
            return Err(Limit("style count"));
        }
        let flags = u32_at(b, 16)?;
        if flags & !0x101 != 0 {
            return Err(Unsupported("string pool flags"));
        }
        let start = word(b, 20)?;
        let styles_start = word(b, 24)?;
        let index_len = count * 4;
        let data = if style_count == 0 {
            if styles_start != 0
                || (count == 0 && start != 0 && start != chunk.header)
                || (count != 0 && start != chunk.header + index_len)
            {
                return Err(Format("inconsistent string pool offsets"));
            }
            b.get(start.max(chunk.header)..)
                .ok_or(Format("string data start"))?
        } else {
            let expected_start = chunk.header + (count + style_count) * 4;
            if start != expected_start || styles_start < start || styles_start > b.len() {
                return Err(Format("inconsistent styled string pool offsets"));
            }
            let style_offsets = at(b, chunk.header + index_len, style_count * 4)?;
            let style_region_len = b.len() - styles_start;
            for entry in style_offsets.as_chunks::<4>().0 {
                let raw = u32::from_le_bytes(*entry);
                if raw != NO_ENTRY {
                    let off = usize::try_from(raw).map_err(|_| Limit("style offset"))?;
                    if !off.is_multiple_of(4) || off >= style_region_len {
                        return Err(Format("invalid string pool style offset"));
                    }
                }
            }
            &b[start..styles_start]
        };
        let pool = Self {
            offsets: at(b, chunk.header, index_len)?,
            data,
            utf8: flags & 0x100 != 0,
            count,
        };
        if validate_records {
            // The indexes may be unsorted or exact aliases; process distinct
            // offsets once and reject starts inside another record.
            let mut distinct = pool
                .offsets
                .as_chunks::<4>()
                .0
                .iter()
                .map(|a| {
                    usize::try_from(u32::from_le_bytes(*a)).map_err(|_| Limit("string offset"))
                })
                .collect::<R<Vec<_>>>()?;
            distinct.sort_unstable();
            distinct.dedup();
            let mut end = 0;
            for offset in distinct {
                if offset < end {
                    return Err(Format("overlapping string records"));
                }
                end = pool.decode(offset)?.1;
            }
        }
        Ok(pool)
    }

    fn get(&self, index: usize) -> R<String> {
        if index >= self.count {
            return Err(Format("string pool index out of range"));
        }
        Ok(self.decode(word(self.offsets, 4 * index)?)?.0)
    }

    fn decode(&self, offset: usize) -> R<(String, usize)> {
        let data = self.data;
        let mut p = offset;
        if self.utf8 {
            let units = utf8_length(data, &mut p)?;
            let bytes = utf8_length(data, &mut p)?;
            if units > MAX_STRING_UNITS || bytes > MAX_STRING_BYTES {
                return Err(Limit("UTF-8 string length"));
            }
            let word = at(data, p, bytes)?;
            p += bytes;
            let s = decode_mutf8(word)?;
            if data.get(p) != Some(&0) || word.contains(&0) || s.encode_utf16().count() != units {
                return Err(Format("UTF-8 length or terminator"));
            }
            Ok((s, p + 1))
        } else {
            if !offset.is_multiple_of(2) {
                return Err(Format("unaligned UTF-16 string"));
            }
            let units = utf16_length(data, &mut p)?;
            if units > MAX_STRING_UNITS {
                return Err(Limit("UTF-16 string length"));
            }
            let word = at(data, p, units * 2)?;
            p += units * 2;
            if u16_at(data, p)? != 0 {
                return Err(Format("UTF-16 terminator"));
            }
            let utf16 = word
                .as_chunks::<2>()
                .0
                .iter()
                .map(|a| u16::from_le_bytes(*a))
                .collect::<Vec<_>>();
            if utf16.contains(&0) {
                return Err(Format("embedded UTF-16 NUL"));
            }
            let s = String::from_utf16(&utf16).map_err(|_| Format("invalid UTF-16 string"))?;
            Ok((s, p + 2))
        }
    }
}

fn decode_mutf8(bytes: &[u8]) -> R<String> {
    if let Ok(s) = std::str::from_utf8(bytes) {
        return Ok(s.to_owned());
    }
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i];
        if b0 < 0x80 {
            out.push(b0 as char);
            i += 1;
        } else if b0 == 0xC0 {
            if bytes.get(i + 1) == Some(&0x80) {
                out.push('\0');
                i += 2;
            } else {
                return Err(Format("invalid UTF-8 string"));
            }
        } else if (0xC2..=0xDF).contains(&b0) {
            let b1 = *bytes.get(i + 1).ok_or(Format("invalid UTF-8 string"))?;
            if b1 & 0xC0 != 0x80 {
                return Err(Format("invalid UTF-8 string"));
            }
            let cp = (u32::from(b0 & 0x1f) << 6) | u32::from(b1 & 0x3f);
            out.push(char::from_u32(cp).ok_or(Format("invalid UTF-8 string"))?);
            i += 2;
        } else if (0xE0..=0xEF).contains(&b0) {
            let b1 = *bytes.get(i + 1).ok_or(Format("invalid UTF-8 string"))?;
            let b2 = *bytes.get(i + 2).ok_or(Format("invalid UTF-8 string"))?;
            if (b1 & 0xC0 != 0x80) || (b2 & 0xC0 != 0x80) || (b0 == 0xE0 && b1 < 0xA0) {
                return Err(Format("invalid UTF-8 string"));
            }
            let cp =
                (u32::from(b0 & 0x0f) << 12) | (u32::from(b1 & 0x3f) << 6) | u32::from(b2 & 0x3f);
            if (0xD800..=0xDBFF).contains(&cp) {
                let b3 = *bytes.get(i + 3).ok_or(Format("invalid UTF-8 string"))?;
                let b4 = *bytes.get(i + 4).ok_or(Format("invalid UTF-8 string"))?;
                let b5 = *bytes.get(i + 5).ok_or(Format("invalid UTF-8 string"))?;
                if b3 != 0xED || !(0xB0..=0xBF).contains(&b4) || (b5 & 0xC0 != 0x80) {
                    return Err(Format("invalid UTF-8 string"));
                }
                let lo = (u32::from(b3 & 0x0f) << 12)
                    | (u32::from(b4 & 0x3f) << 6)
                    | u32::from(b5 & 0x3f);
                let scalar = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                out.push(char::from_u32(scalar).ok_or(Format("invalid UTF-8 string"))?);
                i += 6;
            } else if (0xDC00..=0xDFFF).contains(&cp) {
                return Err(Format("invalid UTF-8 string"));
            } else {
                out.push(char::from_u32(cp).ok_or(Format("invalid UTF-8 string"))?);
                i += 3;
            }
        } else if (0xF0..=0xF4).contains(&b0) {
            let b1 = *bytes.get(i + 1).ok_or(Format("invalid UTF-8 string"))?;
            let b2 = *bytes.get(i + 2).ok_or(Format("invalid UTF-8 string"))?;
            let b3 = *bytes.get(i + 3).ok_or(Format("invalid UTF-8 string"))?;
            if (b1 & 0xC0 != 0x80)
                || (b2 & 0xC0 != 0x80)
                || (b3 & 0xC0 != 0x80)
                || (b0 == 0xF0 && b1 < 0x90)
                || (b0 == 0xF4 && b1 > 0x8F)
            {
                return Err(Format("invalid UTF-8 string"));
            }
            let cp = (u32::from(b0 & 0x07) << 18)
                | (u32::from(b1 & 0x3f) << 12)
                | (u32::from(b2 & 0x3f) << 6)
                | u32::from(b3 & 0x3f);
            out.push(char::from_u32(cp).ok_or(Format("invalid UTF-8 string"))?);
            i += 4;
        } else {
            return Err(Format("invalid UTF-8 string"));
        }
    }
    Ok(out)
}

fn utf8_length(data: &[u8], pos: &mut usize) -> R<usize> {
    let first = usize::from(at(data, *pos, 1)?[0]);
    *pos += 1;
    if first < 0x80 {
        return Ok(first);
    }
    let second = usize::from(at(data, *pos, 1)?[0]);
    *pos += 1;
    // Some real AAPT2/res-optimizer pools emit 2-byte length headers for <128 units;
    // decoded UTF-16 unit count and terminator are still verified strictly by Pool::decode.
    Ok(((first & 0x7f) << 8) | second)
}

fn utf16_length(data: &[u8], pos: &mut usize) -> R<usize> {
    let first = usize::from(u16_at(data, *pos)?);
    *pos += 2;
    if first < 0x8000 {
        return Ok(first);
    }
    let second = usize::from(u16_at(data, *pos)?);
    *pos += 2;
    let len = ((first & 0x7fff) << 16) | second;
    if len < 0x8000 {
        return Err(Format("noncanonical UTF-16 length"));
    }
    Ok(len)
}

/// Pre-validated immutable borrow of a `resources.arsc` table so repeated
/// string/layout/bool lookups skip redundant O(N) full-pool re-scans while
/// Rust's borrow checker statically prevents underlying byte mutation.
#[derive(Clone, Copy)]
pub struct ValidatedArsc<'a> {
    table: &'a [u8],
}

impl<'a> ValidatedArsc<'a> {
    pub fn new(table: &'a [u8]) -> R<Self> {
        if table.len() > MAX_TABLE {
            return Err(Limit("table byte count"));
        }
        let mut pos = 0;
        let top = Chunk::take(table, &mut pos)?.require(TABLE)?;
        if pos != table.len() {
            return Err(Format("bytes after resource table"));
        }
        let pkg_count = u32_at(table, 8)?;
        if top.header != 12 || pkg_count == 0 || pkg_count > 64 {
            return Err(Unsupported("unsupported resource package count"));
        }
        let mut pos = top.header;
        let _global = Pool::parse(Chunk::take(top.bytes, &mut pos)?)?;
        let mut seen_ids = Vec::with_capacity(pkg_count as usize);
        for _ in 0..pkg_count {
            let pkg_chunk = Chunk::take(top.bytes, &mut pos)?.require(PACKAGE)?;
            let b = pkg_chunk.bytes;
            let pid = u8::try_from(u32_at(b, 8)?).map_err(|_| Format("package ID"))?;
            if pid == 0 {
                return Err(Format("zero package ID"));
            }
            if seen_ids.contains(&pid) {
                return Err(Format("duplicate resource package ID"));
            }
            seen_ids.push(pid);
            if !matches!(pkg_chunk.header, 284 | 288) {
                return Err(Unsupported("resource package header size"));
            }
            if pkg_chunk.header == 288 && u32_at(b, 284)? != 0 {
                return Err(Unsupported("package type ID offset"));
            }
            let mut p = pkg_chunk.header;
            if word(b, 268)? != p {
                return Err(Format("type string pool package offset"));
            }
            let types = Pool::parse(Chunk::take(b, &mut p)?)?;
            if word(b, 276)? != p {
                return Err(Format("key string pool package offset"));
            }
            let keys = Pool::parse(Chunk::take(b, &mut p)?)?;
            if word(b, 272)? > types.count || word(b, 280)? > keys.count {
                return Err(Format("public type/key count"));
            }
        }
        if pos != table.len() {
            return Err(Unsupported("additional resource table chunks"));
        }
        Ok(Self { table })
    }

    pub fn resolve_string(&self, resource_id: u32) -> R<String> {
        match resolve_entry_inner(self.table, resource_id, "string", true)? {
            ResolvedEntry::Text(text) => Ok(text),
            _ => Err(Unsupported("resource value is not TYPE_STRING")),
        }
    }

    pub fn resolve_layout_path(&self, resource_id: u32) -> R<String> {
        let s = match resolve_entry_inner(self.table, resource_id, "layout", true)? {
            ResolvedEntry::Text(text) => text,
            _ => return Err(Unsupported("resource value is not TYPE_STRING")),
        };
        validate_layout_path(s)
    }

    pub fn resolve_drawable_path(&self, resource_id: u32) -> R<String> {
        let s = match resolve_entry_inner(self.table, resource_id, "drawable", true)? {
            ResolvedEntry::Text(text) => text,
            _ => return Err(Unsupported("resource value is not TYPE_STRING")),
        };
        if s.is_empty()
            || s.len() > 256
            || !s.starts_with("res/")
            || s.contains('\\')
            || s.split('/').any(|p| p.is_empty() || p == "." || p == "..")
        {
            return Err(Format("invalid drawable resource path"));
        }
        Ok(s)
    }

    pub fn resolve_entry_name(&self, resource_id: u32) -> Option<String> {
        let target_pkg = (resource_id >> 24) as u8;
        let type_id = (resource_id >> 16) as u8;
        let entry = (resource_id & 0xffff) as usize;
        if target_pkg == 0 || type_id == 0 {
            return None;
        }
        let mut pos = 0;
        let top = Chunk::take(self.table, &mut pos).ok()?;
        let pkg_count = u32_at(self.table, 8).ok()?;
        let mut pos = top.header;
        let _global = Chunk::take(top.bytes, &mut pos).ok()?;
        let mut selected = None;
        for _ in 0..pkg_count {
            let pkg_chunk = Chunk::take(top.bytes, &mut pos).ok()?;
            let pid = u8::try_from(u32_at(pkg_chunk.bytes, 8).ok()?).ok()?;
            if pid == target_pkg {
                selected = Some(pkg_chunk);
                break;
            }
        }
        let package = selected?;
        let b = package.bytes;
        let mut p = package.header;
        let _types = Pool::parse_prevalidated(Chunk::take(b, &mut p).ok()?).ok()?;
        let keys = Pool::parse_prevalidated(Chunk::take(b, &mut p).ok()?).ok()?;
        while p < b.len() {
            let chunk = Chunk::take(b, &mut p).ok()?;
            if chunk.kind != TYPE || chunk.header < 24 || chunk.bytes[8] != type_id {
                continue;
            }
            let tflags = chunk.bytes[9];
            if !matches!(tflags, 0 | 1) || u16_at(chunk.bytes, 10).ok()? != 0 {
                continue;
            }
            let count = word(chunk.bytes, 12).ok()?;
            let data_start = word(chunk.bytes, 16).ok()?;
            let off = if tflags == 0 {
                if entry >= count {
                    continue;
                }
                let raw = u32_at(chunk.bytes, chunk.header + entry * 4).ok()?;
                if raw == NO_ENTRY {
                    continue;
                }
                usize::try_from(raw).ok()?
            } else {
                let mut found = None;
                for i in 0..count {
                    let rec = chunk
                        .bytes
                        .get(chunk.header + i * 4..chunk.header + i * 4 + 4)?;
                    let idx = usize::from(u16::from_le_bytes([rec[0], rec[1]]));
                    let off4 = usize::from(u16::from_le_bytes([rec[2], rec[3]]));
                    if idx == entry {
                        found = Some(off4 * 4);
                        break;
                    }
                }
                match found {
                    Some(v) => v,
                    None => continue,
                }
            };
            let record = chunk
                .bytes
                .get(data_start..)?
                .get(off..off.checked_add(8)?)?;
            let key_idx = word(record, 4).ok()?;
            if let Ok(name) = keys.get(key_idx)
                && !name.is_empty()
            {
                return Some(name);
            }
        }
        None
    }

    pub fn read_bool_resource(&self, resource_id: u32) -> R<bool> {
        match resolve_entry_inner(self.table, resource_id, "bool", true)? {
            ResolvedEntry::Bool(b) => Ok(b),
            _ => Err(Unsupported("resource value is not TYPE_INT_BOOLEAN")),
        }
    }

    /// Resolve a color resource ID (`TYPE_INT_COLOR_*`, types `0x1c..=0x1f`) to `[r, g, b, a]`,
    /// following `TYPE_REFERENCE` hops up to `MAX_REF_DEPTH`. Prevalidated tables only.
    pub fn resolve_color(&self, resource_id: u32) -> Option<[u8; 4]> {
        let mut cur = resource_id;
        let mut visited = Vec::with_capacity(MAX_REF_DEPTH + 1);
        visited.push(cur);
        for _ in 0..=MAX_REF_DEPTH {
            let (ty, val) = self.read_raw_typed_value(cur)?;
            match ty {
                0x1c | 0x1d => return Some(decode_arsc_color(ty, val)),
                0x1e | 0x1f => return Some(decode_arsc_color(ty, val)),
                0x01 => {
                    if val == 0 || visited.contains(&val) {
                        return None;
                    }
                    visited.push(val);
                    cur = val;
                }
                _ => return None,
            }
        }
        None
    }

    /// Resolve a `res/...` file path string for `drawable`, `mipmap`, `color`, or `layout`
    /// resource IDs, following `TYPE_REFERENCE` hops up to `MAX_REF_DEPTH`.
    pub fn resolve_resource_path(&self, resource_id: u32) -> Option<String> {
        let mut cur = resource_id;
        let mut visited = Vec::with_capacity(MAX_REF_DEPTH + 1);
        visited.push(cur);
        for _ in 0..=MAX_REF_DEPTH {
            let (ty, val) = self.read_raw_typed_value(cur)?;
            match ty {
                0x03 => {
                    let mut pos = 0;
                    let top = Chunk::take(self.table, &mut pos).ok()?;
                    let mut p = top.header;
                    let global =
                        Pool::parse_prevalidated(Chunk::take(top.bytes, &mut p).ok()?).ok()?;
                    let s = global.get(usize::try_from(val).ok()?).ok()?;
                    if s.is_empty()
                        || s.len() > 256
                        || !s.starts_with("res/")
                        || s.contains('\\')
                        || s.split('/')
                            .any(|part| part.is_empty() || part == "." || part == "..")
                    {
                        return None;
                    }
                    return Some(s);
                }
                0x01 => {
                    if val == 0 || visited.contains(&val) {
                        return None;
                    }
                    visited.push(val);
                    cur = val;
                }
                _ => return None,
            }
        }
        None
    }

    fn read_raw_typed_value(&self, resource_id: u32) -> Option<(u8, u32)> {
        let target_pkg = (resource_id >> 24) as u8;
        let type_id = (resource_id >> 16) as u8;
        let entry = (resource_id & 0xffff) as usize;
        if target_pkg == 0 || type_id == 0 {
            return None;
        }
        let mut pos = 0;
        let top = Chunk::take(self.table, &mut pos).ok()?;
        let pkg_count = u32_at(self.table, 8).ok()?;
        let mut p = top.header;
        let _global = Chunk::take(top.bytes, &mut p).ok()?;
        let mut selected = None;
        for _ in 0..pkg_count {
            let pkg_chunk = Chunk::take(top.bytes, &mut p).ok()?;
            let pid = u8::try_from(u32_at(pkg_chunk.bytes, 8).ok()?).ok()?;
            if pid == target_pkg {
                selected = Some(pkg_chunk);
                break;
            }
        }
        let package = selected?;
        let b = package.bytes;
        let mut pp = package.header;
        let _types = Chunk::take(b, &mut pp).ok()?;
        let _keys = Chunk::take(b, &mut pp).ok()?;
        let mut default_ty = None;
        let mut en_tys = Vec::new();
        let mut other_tys = Vec::new();
        while pp < b.len() {
            let chunk = Chunk::take(b, &mut pp).ok()?;
            if chunk.kind != TYPE || chunk.header < 24 || chunk.bytes[8] != type_id {
                continue;
            }
            let tflags = chunk.bytes[9];
            if !matches!(tflags, 0 | 1) || u16_at(chunk.bytes, 10).ok()? != 0 {
                continue;
            }
            let config = word(chunk.bytes, 20).ok()?;
            if !(28..=64).contains(&config) || chunk.header != 20 + config {
                continue;
            }
            if chunk.bytes[24..chunk.header].iter().all(|&n| n == 0) {
                default_ty = Some(chunk);
            } else if chunk.bytes.get(28..30) == Some(b"en") {
                en_tys.push(chunk);
            } else {
                other_tys.push(chunk);
            }
        }
        for ty in default_ty
            .into_iter()
            .chain(en_tys.into_iter())
            .chain(other_tys.into_iter())
        {
            let tb = ty.bytes;
            let tflags = tb[9];
            let count = word(tb, 12).ok()?;
            let data_start = word(tb, 16).ok()?;
            if data_start != ty.header + count * 4 || data_start > tb.len() {
                continue;
            }
            let off = if tflags == 0 {
                if entry >= count {
                    continue;
                }
                let raw = u32_at(tb, ty.header + entry * 4).ok()?;
                if raw == NO_ENTRY {
                    continue;
                }
                usize::try_from(raw).ok()?
            } else {
                let mut found = None;
                for i in 0..count {
                    let rec = at(tb, ty.header + i * 4, 4).ok()?;
                    let idx = usize::from(u16::from_le_bytes([rec[0], rec[1]]));
                    let off4 = usize::from(u16::from_le_bytes([rec[2], rec[3]]));
                    if idx == entry {
                        found = Some(off4 * 4);
                        break;
                    }
                }
                match found {
                    Some(v) => v,
                    None => continue,
                }
            };
            if !off.is_multiple_of(4) {
                continue;
            }
            let data = &tb[data_start..];
            let Ok(record) = at(data, off, 16) else {
                continue;
            };
            let flags = u16_at(record, 2).ok()?;
            if flags & !0x0002 != 0 {
                continue;
            }
            if u16_at(record, 0).ok()? != 8 || u16_at(record, 8).ok()? != 8 || record[10] != 0 {
                continue;
            }
            return Some((record[11], u32_at(record, 12).ok()?));
        }
        None
    }
}

/// Convert an Android `Res_value` color integer (`0xAARRGGBB`) to `[r, g, b, a]`.
pub fn decode_arsc_color(val_type: u8, data: u32) -> [u8; 4] {
    match val_type {
        0x1c => {
            let a = ((data >> 24) & 0xff) as u8;
            let r = ((data >> 16) & 0xff) as u8;
            let g = ((data >> 8) & 0xff) as u8;
            let b = (data & 0xff) as u8;
            [r, g, b, a]
        }
        0x1d => {
            let r = ((data >> 16) & 0xff) as u8;
            let g = ((data >> 8) & 0xff) as u8;
            let b = (data & 0xff) as u8;
            [r, g, b, 255]
        }
        0x1e => {
            let a = (((data >> 12) & 0xf) * 17) as u8;
            let r = (((data >> 8) & 0xf) * 17) as u8;
            let g = (((data >> 4) & 0xf) * 17) as u8;
            let b = ((data & 0xf) * 17) as u8;
            [r, g, b, a]
        }
        0x1f => {
            let r = (((data >> 8) & 0xf) * 17) as u8;
            let g = (((data >> 4) & 0xf) * 17) as u8;
            let b = ((data & 0xf) * 17) as u8;
            [r, g, b, 255]
        }
        _ => [0, 0, 0, 0],
    }
}

fn validate_layout_path(s: String) -> R<String> {
    if s.is_empty()
        || s.len() > 256
        || !s.starts_with("res/")
        || !s.ends_with(".xml")
        || s.contains('\\')
        || s.split('/').any(|p| p.is_empty() || p == "." || p == "..")
    {
        return Err(Format("invalid layout resource path"));
    }
    Ok(s)
}

/// Resolve an exact numeric ID from one ordinary string type and its sole
/// default config. Follows bounded `TYPE_REFERENCE` aliases up to `MAX_REF_DEPTH`.
/// The returned contents are not an APK authentication or an app launch.
pub fn resolve_string(table: &[u8], resource_id: u32) -> R<String> {
    resolve_text_entry(table, resource_id, "string")
}

/// Resolve an exact layout resource ID to a validated `res/.../*.xml` path.
pub fn resolve_layout_path(table: &[u8], resource_id: u32) -> R<String> {
    validate_layout_path(resolve_text_entry(table, resource_id, "layout")?)
}

pub fn read_bool_resource(table: &[u8], resource_id: u32) -> R<bool> {
    match resolve_entry(table, resource_id, "bool")? {
        ResolvedEntry::Bool(b) => Ok(b),
        _ => Err(Unsupported("resource value is not TYPE_INT_BOOLEAN")),
    }
}

enum ResolvedEntry {
    Text(String),
    Bool(bool),
    DeclaredId,
}

fn resolve_text_entry(table: &[u8], resource_id: u32, kind: &str) -> R<String> {
    match resolve_entry(table, resource_id, kind)? {
        ResolvedEntry::Text(text) => Ok(text),
        _ => Err(Unsupported("resource value is not TYPE_STRING")),
    }
}

/// Require an exact ordinary compiled id resource in the same default
/// package/table format already used by the portable resource readers.
pub(crate) fn require_declared_view_id(table: &[u8], resource_id: u32) -> R<()> {
    match resolve_entry(table, resource_id, "id")? {
        ResolvedEntry::DeclaredId => Ok(()),
        _ => Err(Unsupported("resource value is not a declared view ID")),
    }
}

fn resolve_entry(table: &[u8], resource_id: u32, expected_type: &str) -> R<ResolvedEntry> {
    resolve_entry_inner(table, resource_id, expected_type, false)
}

fn resolve_entry_inner(
    table: &[u8],
    resource_id: u32,
    expected_type: &str,
    prevalidated: bool,
) -> R<ResolvedEntry> {
    let parse_pool = if prevalidated {
        Pool::parse_prevalidated
    } else {
        Pool::parse
    };
    if table.len() > MAX_TABLE {
        return Err(Limit("table byte count"));
    }
    let mut pos = 0;
    let top = Chunk::take(table, &mut pos)?.require(TABLE)?;
    if pos != table.len() {
        return Err(Format("bytes after resource table"));
    }
    let pkg_count = u32_at(table, 8)?;
    if top.header != 12 || pkg_count == 0 || pkg_count > 64 {
        return Err(Unsupported("unsupported resource package count"));
    }
    let target_pkg = (resource_id >> 24) as u8;
    let mut pos = top.header;
    let global = parse_pool(Chunk::take(top.bytes, &mut pos)?)?;
    let mut selected = None;
    let mut seen_ids = Vec::with_capacity(pkg_count as usize);
    for _ in 0..pkg_count {
        let pkg_chunk = Chunk::take(top.bytes, &mut pos)?.require(PACKAGE)?;
        let pid = u8::try_from(u32_at(pkg_chunk.bytes, 8)?).map_err(|_| Format("package ID"))?;
        if pid == 0 {
            return Err(Format("zero package ID"));
        }
        if seen_ids.contains(&pid) {
            return Err(Format("duplicate resource package ID"));
        }
        seen_ids.push(pid);
        if pid == target_pkg {
            selected = Some(pkg_chunk);
        }
    }
    if pos != table.len() {
        return Err(Unsupported("additional resource table chunks"));
    }
    let package = selected.ok_or(NotFound)?;

    let b = package.bytes;
    if !matches!(package.header, 284 | 288) {
        return Err(Unsupported("resource package header size"));
    }
    let package_id = u8::try_from(u32_at(b, 8)?).map_err(|_| Format("package ID"))?;
    if package_id == 0 {
        return Err(Format("zero package ID"));
    }
    if package.header == 288 && u32_at(b, 284)? != 0 {
        return Err(Unsupported("package type ID offset"));
    }

    let mut p = package.header;
    if word(b, 268)? != p {
        return Err(Format("type string pool package offset"));
    }
    let types = parse_pool(Chunk::take(b, &mut p)?)?;
    if word(b, 276)? != p {
        return Err(Format("key string pool package offset"));
    }
    let keys = parse_pool(Chunk::take(b, &mut p)?)?;
    if word(b, 272)? > types.count || word(b, 280)? > keys.count {
        return Err(Format("public type/key count"));
    }
    let pkg_chunks_start = p;
    let single_type_fast = types.count == 1 && types.get(0)? == expected_type;

    let mut current_id = resource_id;
    let mut visited = Vec::with_capacity(MAX_REF_DEPTH + 1);
    visited.push(current_id);

    for hops in 0..=MAX_REF_DEPTH {
        let pkg = (current_id >> 24) as u8;
        let type_id = (current_id >> 16) as u8;
        let entry = (current_id & 0xffff) as usize;
        let mut p = pkg_chunks_start;

        let (spec, ty, expected_type_id) = if single_type_fast {
            let spec = Chunk::take(b, &mut p)?.require(TYPE_SPEC)?;
            let ty = Chunk::take(b, &mut p)?.require(TYPE)?;
            if p != b.len() {
                return Err(Unsupported("config variants or additional package chunks"));
            }
            if spec.header != 16 || spec.bytes[8] != 1 || spec.bytes[9] != 0 {
                return Err(Unsupported("type specification profile"));
            }
            if u16_at(spec.bytes, 10)? > 1 {
                return Err(Unsupported("more than one configuration for type"));
            }
            (spec, ty, 1u8)
        } else {
            if pkg != package_id || type_id == 0 || usize::from(type_id) > types.count {
                return Err(NotFound);
            }
            if types.get(usize::from(type_id) - 1)? != expected_type {
                return Err(Unsupported(match expected_type {
                    "string" => "requested resource type is not string",
                    "bool" => "requested resource type is not bool",
                    "id" => "requested resource type is not id",
                    "drawable" => "requested resource type is not drawable",
                    _ => "requested resource type is not layout",
                }));
            }
            let mut spec = None;
            let mut default_ty = None;
            let mut en_tys = Vec::new();
            let mut other_tys = Vec::new();
            while p < b.len() {
                let chunk = Chunk::take(b, &mut p)?;
                match chunk.kind {
                    TYPE_SPEC => {
                        if chunk.header != 16 {
                            return Err(Unsupported("type specification profile"));
                        }
                        if chunk.bytes[8] == type_id {
                            if chunk.bytes[9] != 0 {
                                return Err(Unsupported("type specification profile"));
                            }
                            if spec.is_some() {
                                return Err(Format("duplicate type specification"));
                            }
                            spec = Some(chunk);
                        }
                    }
                    TYPE => {
                        if chunk.header < 24 {
                            return Err(Format("type header too short"));
                        }
                        if chunk.bytes[8] == type_id {
                            let tflags = chunk.bytes[9];
                            if u16_at(chunk.bytes, 10)? != 0
                                || (!prevalidated && tflags != 0)
                                || (prevalidated && !matches!(tflags, 0 | 1))
                            {
                                return Err(Unsupported(
                                    "sparse, short-offset, or other dense type flags",
                                ));
                            }
                            let config = word(chunk.bytes, 20)?;
                            if !(28..=64).contains(&config)
                                || !config.is_multiple_of(4)
                                || chunk.header != 20 + config
                            {
                                return Err(Unsupported("resource configuration header"));
                            }
                            if chunk.bytes[24..chunk.header].iter().all(|&n| n == 0) {
                                if default_ty.is_some() {
                                    return Err(Format("duplicate default configuration for type"));
                                }
                                default_ty = Some(chunk);
                            } else if prevalidated {
                                if chunk.bytes.get(28..30) == Some(b"en") {
                                    en_tys.push(chunk);
                                } else {
                                    other_tys.push(chunk);
                                }
                            }
                        }
                    }
                    LIBRARY | OVERLAYABLE | OVERLAYABLE_POLICY | STAGED_ALIAS => {}
                    _ => return Err(Unsupported("additional package chunks")),
                }
            }
            let spec = spec.ok_or(NotFound)?;
            if prevalidated {
                let count = word(spec.bytes, 12)?;
                if count > MAX_ENTRIES {
                    return Err(Limit("entry count"));
                }
                if count == 0 || spec.bytes.len() != spec.header + count * 4 {
                    return Err(Format("type specification length/count"));
                }
                if pkg != package_id || type_id == 0 || entry >= count {
                    return Err(NotFound);
                }
                let mut resolved = None;
                for cand_ty in default_ty
                    .into_iter()
                    .chain(en_tys.into_iter())
                    .chain(other_tys.into_iter())
                {
                    match entry_value_fast(
                        cand_ty,
                        type_id,
                        count,
                        keys.count,
                        global.count,
                        entry,
                        expected_type == "id",
                        expected_type == "bool",
                    )? {
                        Some(v) => {
                            resolved = Some(v);
                            break;
                        }
                        None => continue,
                    }
                }
                match resolved.ok_or(NotFound)? {
                    EntryVal::Str(index) => return global.get(index).map(ResolvedEntry::Text),
                    EntryVal::Bool(b) => return Ok(ResolvedEntry::Bool(b)),
                    EntryVal::DeclaredId => return Ok(ResolvedEntry::DeclaredId),
                    EntryVal::Ref(target) => {
                        if visited.contains(&target) {
                            return Err(Format("cyclic resource reference"));
                        }
                        if hops >= MAX_REF_DEPTH {
                            return Err(Limit("resource reference depth"));
                        }
                        visited.push(target);
                        current_id = target;
                        continue;
                    }
                }
            }
            (spec, default_ty.ok_or(NotFound)?, type_id)
        };
        let count = word(spec.bytes, 12)?;
        if count > MAX_ENTRIES {
            return Err(Limit("entry count"));
        }
        if count == 0 || spec.bytes.len() != spec.header + count * 4 {
            return Err(Format("type specification length/count"));
        }

        let candidate = if pkg == package_id && type_id == expected_type_id && entry < count {
            Some(entry)
        } else {
            None
        };
        match entry_value(
            ty,
            expected_type_id,
            count,
            keys.count,
            global.count,
            candidate,
            expected_type == "id",
            expected_type == "bool",
        )?
        .ok_or(NotFound)?
        {
            EntryVal::Str(index) => return global.get(index).map(ResolvedEntry::Text),
            EntryVal::Bool(b) => return Ok(ResolvedEntry::Bool(b)),
            EntryVal::DeclaredId => return Ok(ResolvedEntry::DeclaredId),
            EntryVal::Ref(target) => {
                if visited.contains(&target) {
                    return Err(Format("cyclic resource reference"));
                }
                if hops >= MAX_REF_DEPTH {
                    return Err(Limit("resource reference depth"));
                }
                visited.push(target);
                current_id = target;
            }
        }
    }
    Err(Limit("resource reference depth"))
}

enum EntryVal {
    Str(usize),
    Bool(bool),
    Ref(u32),
    DeclaredId,
}

/// Direct single-entry lookup for `ValidatedArsc` supporting dense (`flags = 0`)
/// and sparse (`flags = 1`, `FLAG_SPARSE`) `ResTable_type` chunks while skipping
/// unrelated sibling `FLAG_COMPLEX` entries.
#[allow(clippy::too_many_arguments)]
fn entry_value_fast(
    ty: Chunk<'_>,
    expected_type_id: u8,
    spec_count: usize,
    key_count: usize,
    global_count: usize,
    wanted: usize,
    declared_ids: bool,
    allow_bool: bool,
) -> R<Option<EntryVal>> {
    let b = ty.bytes;
    if ty.header < 24 || b[8] != expected_type_id || u16_at(b, 10)? != 0 {
        return Err(Unsupported(
            "sparse, short-offset, or other dense type flags",
        ));
    }
    let tflags = b[9];
    let entry_count = word(b, 12)?;
    let data_start = word(b, 16)?;
    if data_start != ty.header + entry_count * 4 || data_start > b.len() {
        return Err(Format("resource data boundary"));
    }
    let off = if tflags == 0 {
        if entry_count != spec_count || wanted >= entry_count {
            return Ok(None);
        }
        let raw = u32_at(b, ty.header + wanted * 4)?;
        if raw == NO_ENTRY {
            return Ok(None);
        }
        usize::try_from(raw).map_err(|_| Limit("entry offset"))?
    } else if tflags == 1 {
        let mut found = None;
        for i in 0..entry_count {
            let rec = at(b, ty.header + i * 4, 4)?;
            let idx = usize::from(u16::from_le_bytes([rec[0], rec[1]]));
            let off4 = usize::from(u16::from_le_bytes([rec[2], rec[3]]));
            if idx == wanted {
                found = Some(off4 * 4);
                break;
            }
        }
        let Some(v) = found else {
            return Ok(None);
        };
        v
    } else {
        return Err(Unsupported(
            "sparse, short-offset, or other dense type flags",
        ));
    };
    if !off.is_multiple_of(4) {
        return Err(Format("unaligned resource entry"));
    }
    let data = &b[data_start..];
    let record = at(data, off, 16)?;
    let flags = u16_at(record, 2)?;
    let allowed_flags = if declared_ids {
        0x0002 | 0x0004
    } else {
        0x0002
    };
    if flags & !allowed_flags != 0 {
        return Err(Unsupported("complex, compact, or other entry flags"));
    }
    if u16_at(record, 0)? != 8 || word(record, 4)? >= key_count {
        return Err(Format("resource entry header or key index"));
    }
    if u16_at(record, 8)? != 8 || record[10] != 0 {
        return Err(Format("resource value header"));
    }
    if declared_ids {
        if record[11] != 0x12 || u32_at(record, 12)? != 0 {
            return Err(Unsupported("resource value is not a declared view ID"));
        }
        return Ok(Some(EntryVal::DeclaredId));
    }
    match record[11] {
        0x12 if allow_bool => Ok(Some(EntryVal::Bool(u32_at(record, 12)? != 0))),
        3 => {
            let index = word(record, 12)?;
            if index >= global_count {
                return Err(Format("resource value string index"));
            }
            Ok(Some(EntryVal::Str(index)))
        }
        1 => {
            let target = u32_at(record, 12)?;
            if target >> 24 == 0 || (target >> 16) & 0xff == 0 {
                return Err(Unsupported("resource value is not TYPE_STRING"));
            }
            Ok(Some(EntryVal::Ref(target)))
        }
        _ => Err(Unsupported("resource value is not TYPE_STRING")),
    }
}

/// Validate every offset and record in the accepted dense type. Holes use
/// Android's NO_ENTRY sentinel; present records must be packed and distinct.
fn entry_value(
    ty: Chunk<'_>,
    expected_type_id: u8,
    count: usize,
    key_count: usize,
    global_count: usize,
    wanted: Option<usize>,
    declared_ids: bool,
    allow_bool: bool,
) -> R<Option<EntryVal>> {
    let b = ty.bytes;
    if ty.header < 24 {
        return Err(Format("type header too short"));
    }
    if b[8] != expected_type_id || b[9] != 0 || u16_at(b, 10)? != 0 {
        return Err(Unsupported(
            "sparse, short-offset, or other dense type flags",
        ));
    }
    if word(b, 12)? != count {
        return Err(Format("type entry count differs from spec"));
    }
    let config = word(b, 20)?;
    if !(28..=64).contains(&config) || !config.is_multiple_of(4) || ty.header != 20 + config {
        return Err(Unsupported("resource configuration header"));
    }
    if b[24..ty.header].iter().any(|&n| n != 0) {
        return Err(Unsupported("nondefault resource configuration"));
    }
    let data_start = word(b, 16)?;
    if data_start != ty.header + count * 4 || data_start > b.len() {
        return Err(Format("dense resource data boundary"));
    }
    let data = &b[data_start..];
    let mut offsets = Vec::new();
    let mut selected = None;
    for i in 0..count {
        let raw = u32_at(b, ty.header + i * 4)?;
        if raw == NO_ENTRY {
            continue;
        }
        let off = usize::try_from(raw).map_err(|_| Limit("entry offset"))?;
        if !off.is_multiple_of(4) {
            return Err(Format("unaligned resource entry"));
        }
        let record = at(data, off, 16)?;
        let flags = u16_at(record, 2)?;
        // AAPT2 marks a generated ID placeholder FLAG_WEAK. Accept it only
        // for this dedicated 16-byte boolean-zero ID marker, never for
        // string/layout values or a different record representation.
        let allowed_flags = if declared_ids {
            0x0002 | 0x0004
        } else {
            0x0002
        };
        if flags & !allowed_flags != 0 {
            return Err(Unsupported("complex, compact, or other entry flags"));
        }
        if u16_at(record, 0)? != 8 || word(record, 4)? >= key_count {
            return Err(Format("resource entry header or key index"));
        }
        if u16_at(record, 8)? != 8 || record[10] != 0 {
            return Err(Format("resource value header"));
        }
        if declared_ids {
            // AAPT2's ordinary empty <item type="id"/> marker.
            if record[11] != 0x12 || u32_at(record, 12)? != 0 {
                return Err(Unsupported("resource value is not a declared view ID"));
            }
            offsets.push(off);
            if wanted == Some(i) {
                selected = Some(EntryVal::DeclaredId);
            }
            continue;
        }
        match record[11] {
            0x12 if allow_bool => {
                let raw = u32_at(record, 12)?;
                offsets.push(off);
                if wanted == Some(i) {
                    selected = Some(EntryVal::Bool(raw != 0));
                }
            }
            3 => {
                let index = word(record, 12)?;
                if index >= global_count {
                    return Err(Format("resource value string index"));
                }
                offsets.push(off);
                if wanted == Some(i) {
                    selected = Some(EntryVal::Str(index));
                }
            }
            1 => {
                let target = u32_at(record, 12)?;
                if wanted == Some(i) {
                    if target >> 24 == 0 || (target >> 16) & 0xff == 0 {
                        return Err(Unsupported("resource value is not TYPE_STRING"));
                    }
                    selected = Some(EntryVal::Ref(target));
                }
                offsets.push(off);
            }
            _ => {
                if wanted == Some(i) {
                    return Err(Unsupported("resource value is not TYPE_STRING"));
                }
                offsets.push(off);
            }
        }
    }
    offsets.sort_unstable();
    if data.len() != offsets.len() * 16 || offsets.iter().enumerate().any(|(i, &off)| off != i * 16)
    {
        return Err(Format("overlapping or non-packed resource entries"));
    }
    Ok(selected)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &[u8] = include_bytes!("../fixtures/arsc_label/resources-A.arsc");
    const B: &[u8] = include_bytes!("../fixtures/arsc_label/resources-B.arsc");
    const TITLE: u32 = 0x7f01_0001;
    const DECOY: u32 = 0x7f01_0000;

    #[test]
    fn actual_aapt_tables_resolve_title_and_not_the_decoy() {
        for (table, label) in [(A, "Caf\u{e9} 42 \u{2600}"), (B, "Ch\u{e0}o 99 \u{2602}")] {
            assert_eq!(resolve_string(table, TITLE).unwrap(), label);
            assert_eq!(
                resolve_string(table, DECOY).unwrap(),
                "Ignore this independent entry"
            );
            for absent in [0, 0x7e01_0001, 0x7f02_0001, 0x7f01_0002] {
                assert_eq!(resolve_string(table, absent), Err(NotFound));
            }
        }
    }

    #[test]
    fn rejects_wrong_layout_and_complex_value_in_owned_controls() {
        let mut changed = A.to_vec();
        for (offset, byte) in [(521, 1), (521, 2), (536, 1), (622, 1), (622, 8), (631, 1)] {
            changed[offset] = byte;
            assert!(
                matches!(resolve_string(&changed, TITLE), Err(Unsupported(_))),
                "offset {offset}"
            );
            changed[offset] = A[offset];
        }
    }

    #[test]
    fn rejects_bad_global_index_alias_offsets_and_absurd_chunk_bounds() {
        let mut changed = A.to_vec();
        for (offset, value) in [(44, 1u32), (600, 0), (632, 2), (4, u32::MAX)] {
            changed[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            assert!(
                matches!(resolve_string(&changed, TITLE), Err(Format(_))),
                "offset {offset}"
            );
            changed[offset..offset + 4].copy_from_slice(&A[offset..offset + 4]);
        }
        for len in 0..A.len() {
            assert!(
                resolve_string(&A[..len], TITLE).is_err(),
                "accepted shortened table at {len}"
            );
        }
        changed.extend([0; 4]);
        assert_eq!(
            resolve_string(&changed, TITLE),
            Err(Format("bytes after resource table"))
        );
    }

    #[test]
    fn string_pool_unicode_lengths_include_surrogate_pairs() {
        let data = [3, 0, b'A', 0, 0x3d, 0xd8, 0x80, 0xde, 0, 0];
        let utf16 = Pool {
            offsets: &[],
            data: &data,
            utf8: false,
            count: 0,
        };
        assert_eq!(utf16.decode(0).unwrap(), ("A\u{1f680}".into(), 10));
        let invalid_data = [1, 0, 0x3d, 0xd8, 0, 0];
        let invalid_utf16 = Pool {
            data: &invalid_data,
            ..utf16
        };
        assert!(matches!(invalid_utf16.decode(0), Err(Format(_))));

        let data = [2, 4, 0xf0, 0x9f, 0x9a, 0x80, 0];
        let utf8 = Pool {
            offsets: &[],
            data: &data,
            utf8: true,
            count: 0,
        };
        assert_eq!(utf8.decode(0).unwrap(), ("\u{1f680}".into(), 7));
        let invalid_data = [1, 4, 0xf0, 0x9f, 0x9a, 0x80, 0];
        let invalid_utf8 = Pool {
            data: &invalid_data,
            ..utf8
        };
        assert!(matches!(invalid_utf8.decode(0), Err(Format(_))));
    }

    fn build_chunk(kind: u16, header: &[u8], payload: &[u8]) -> Vec<u8> {
        let header_size = header.len() + 8;
        assert!(header_size.is_multiple_of(4));
        let mut total = header_size + payload.len();
        let pad = (4 - total % 4) % 4;
        total += pad;
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&(header_size as u16).to_le_bytes());
        out.extend_from_slice(&(total as u32).to_le_bytes());
        out.extend_from_slice(header);
        out.extend_from_slice(payload);
        out.resize(total, 0);
        out
    }

    fn build_pool(strings: &[&str], styles: &[Option<&[u32]>], utf8: bool) -> Vec<u8> {
        let mut offsets = Vec::with_capacity(strings.len() * 4);
        let mut str_data = Vec::new();
        for &s in strings {
            offsets.extend_from_slice(&(str_data.len() as u32).to_le_bytes());
            if utf8 {
                let u16_len = s.encode_utf16().count();
                let bytes = s.as_bytes();
                let push_len = |buf: &mut Vec<u8>, len: usize| {
                    if len < 0x80 {
                        buf.push(len as u8);
                    } else {
                        buf.push(0x80 | ((len >> 8) as u8));
                        buf.push((len & 0xff) as u8);
                    }
                };
                push_len(&mut str_data, u16_len);
                push_len(&mut str_data, bytes.len());
                str_data.extend_from_slice(bytes);
                str_data.push(0);
            } else {
                let pad = str_data.len() % 2;
                if pad != 0 {
                    str_data.push(0);
                }
                let units: Vec<u16> = s.encode_utf16().collect();
                assert!(units.len() < 0x8000);
                str_data.extend_from_slice(&(units.len() as u16).to_le_bytes());
                for u in units {
                    str_data.extend_from_slice(&u.to_le_bytes());
                }
                str_data.extend_from_slice(&0u16.to_le_bytes());
            }
        }
        while !str_data.len().is_multiple_of(4) {
            str_data.push(0);
        }

        let mut style_offsets = Vec::with_capacity(styles.len() * 4);
        let mut style_data = Vec::new();
        for span in styles {
            match span {
                None => style_offsets.extend_from_slice(&NO_ENTRY.to_le_bytes()),
                Some(words) => {
                    style_offsets.extend_from_slice(&(style_data.len() as u32).to_le_bytes());
                    for &w in *words {
                        style_data.extend_from_slice(&w.to_le_bytes());
                    }
                }
            }
        }

        let header_size = 28usize;
        let strings_start = if strings.is_empty() && styles.is_empty() {
            0
        } else {
            header_size + offsets.len() + style_offsets.len()
        };
        let styles_start = if styles.is_empty() {
            0
        } else {
            strings_start + str_data.len()
        };
        let flags = if utf8 { 0x100u32 } else { 0 };
        let mut hdr = Vec::with_capacity(20);
        hdr.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        hdr.extend_from_slice(&(styles.len() as u32).to_le_bytes());
        hdr.extend_from_slice(&flags.to_le_bytes());
        hdr.extend_from_slice(&(strings_start as u32).to_le_bytes());
        hdr.extend_from_slice(&(styles_start as u32).to_le_bytes());

        let mut payload = Vec::new();
        payload.extend_from_slice(&offsets);
        payload.extend_from_slice(&style_offsets);
        payload.extend_from_slice(&str_data);
        payload.extend_from_slice(&style_data);
        build_chunk(POOL, &hdr, &payload)
    }

    enum TestVal {
        Str(u32),
        Ref(u32),
        Int(u32),
    }

    fn build_table(
        global_strings: &[&str],
        global_styles: &[Option<&[u32]>],
        types: &[(&str, &[(u32, TestVal)])],
    ) -> Vec<u8> {
        let global_pool = build_pool(global_strings, global_styles, true);
        let type_names: Vec<&str> = types.iter().map(|(n, _)| *n).collect();
        let type_pool = build_pool(&type_names, &[], true);

        let mut key_names = Vec::new();
        for (i, (_, entries)) in types.iter().enumerate() {
            for (j, _) in entries.iter().enumerate() {
                key_names.push(format!("k_{i}_{j}"));
            }
        }
        let key_refs: Vec<&str> = key_names.iter().map(String::as_str).collect();
        let key_pool = build_pool(&key_refs, &[], true);

        let pkg_header_size = 288usize;
        let type_strings_off = pkg_header_size as u32;
        let key_strings_off = type_strings_off + type_pool.len() as u32;
        let mut pkg_hdr = vec![0u8; pkg_header_size - 8];
        pkg_hdr[0..4].copy_from_slice(&0x7fu32.to_le_bytes());
        pkg_hdr[268 - 8..272 - 8].copy_from_slice(&type_strings_off.to_le_bytes());
        pkg_hdr[272 - 8..276 - 8].copy_from_slice(&(type_names.len() as u32).to_le_bytes());
        pkg_hdr[276 - 8..280 - 8].copy_from_slice(&key_strings_off.to_le_bytes());
        pkg_hdr[280 - 8..284 - 8].copy_from_slice(&(key_names.len() as u32).to_le_bytes());

        let mut pkg_payload = Vec::new();
        pkg_payload.extend_from_slice(&type_pool);
        pkg_payload.extend_from_slice(&key_pool);

        let mut key_cursor = 0u32;
        for (idx, (_, entries)) in types.iter().enumerate() {
            let type_id = (idx + 1) as u8;
            let mut spec_hdr = [0u8; 8];
            spec_hdr[0] = type_id;
            spec_hdr[4..8].copy_from_slice(&(entries.len() as u32).to_le_bytes());
            let spec_payload = vec![0u8; entries.len() * 4];
            pkg_payload.extend_from_slice(&build_chunk(TYPE_SPEC, &spec_hdr, &spec_payload));

            let config_size = 28usize;
            let ty_header_size = 20 + config_size;
            let entries_start = ty_header_size + entries.len() * 4;
            let mut ty_hdr = vec![0u8; ty_header_size - 8];
            ty_hdr[0] = type_id;
            ty_hdr[4..8].copy_from_slice(&(entries.len() as u32).to_le_bytes());
            ty_hdr[8..12].copy_from_slice(&(entries_start as u32).to_le_bytes());
            ty_hdr[12..16].copy_from_slice(&(config_size as u32).to_le_bytes());

            let mut ty_payload = Vec::new();
            let mut data = Vec::new();
            for (pos, (_, val)) in entries.iter().enumerate() {
                ty_payload.extend_from_slice(&((pos * 16) as u32).to_le_bytes());
                data.extend_from_slice(&8u16.to_le_bytes());
                data.extend_from_slice(&0u16.to_le_bytes());
                data.extend_from_slice(&key_cursor.to_le_bytes());
                key_cursor += 1;
                data.extend_from_slice(&8u16.to_le_bytes());
                data.push(0);
                match *val {
                    TestVal::Str(s) => {
                        data.push(3);
                        data.extend_from_slice(&s.to_le_bytes());
                    }
                    TestVal::Ref(r) => {
                        data.push(1);
                        data.extend_from_slice(&r.to_le_bytes());
                    }
                    TestVal::Int(v) => {
                        data.push(0x10);
                        data.extend_from_slice(&v.to_le_bytes());
                    }
                }
            }
            ty_payload.extend_from_slice(&data);
            pkg_payload.extend_from_slice(&build_chunk(TYPE, &ty_hdr, &ty_payload));
        }

        let pkg_chunk = build_chunk(PACKAGE, &pkg_hdr, &pkg_payload);
        let mut table_payload = Vec::new();
        table_payload.extend_from_slice(&global_pool);
        table_payload.extend_from_slice(&pkg_chunk);
        build_chunk(TABLE, &1u32.to_le_bytes(), &table_payload)
    }

    #[test]
    fn resolves_large_and_styled_string_pools() {
        let owned: Vec<String> = (0..20_000).map(|i| format!("s{i}")).collect();
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        let style_span = [0u32, 0, 1, NO_ENTRY];
        let table = build_table(
            &refs,
            &[Some(&style_span), None],
            &[("string", &[(0, TestVal::Str(19_999))])],
        );
        assert_eq!(resolve_string(&table, 0x7f01_0000).unwrap(), "s19999");

        // Exceeding MAX_POOL_STRINGS must still return Limit("string count").
        let huge_pool = build_chunk(
            POOL,
            &[
                ((MAX_POOL_STRINGS + 1) as u32).to_le_bytes(),
                0u32.to_le_bytes(),
                0u32.to_le_bytes(),
                0u32.to_le_bytes(),
                0u32.to_le_bytes(),
            ]
            .concat(),
            &[],
        );
        let pkg = build_chunk(PACKAGE, &vec![0u8; 280], &[]);
        let mut payload = huge_pool;
        payload.extend_from_slice(&pkg);
        let over = build_chunk(TABLE, &1u32.to_le_bytes(), &payload);
        assert_eq!(
            resolve_string(&over, 0x7f01_0000),
            Err(Limit("string count"))
        );

        // Corrupt style offset past chunk end -> Format.
        let bad_style = [0u32];
        let mut bad_table = build_table(
            &["ok"],
            &[Some(&bad_style)],
            &[("string", &[(0, TestVal::Str(0))])],
        );
        // Locate style offset inside global pool (chunk starts at 12, header 28, 1 string offset = 4).
        let style_off_pos = 12 + 28 + 4;
        bad_table[style_off_pos..style_off_pos + 4].copy_from_slice(&8u32.to_le_bytes());
        assert!(matches!(
            resolve_string(&bad_table, 0x7f01_0000),
            Err(Format(_))
        ));
    }

    #[test]
    fn resolves_type_reference_chains_and_rejects_cycles_and_depth_overflow() {
        // Chain: 0 -> 1 -> ... -> 8 (8 hops) -> "target", plus non-wanted ref entry & 9-hop & cycle.
        let table = build_table(
            &["target"],
            &[],
            &[(
                "string",
                &[
                    (0, TestVal::Ref(0x7f01_0001)),
                    (1, TestVal::Ref(0x7f01_0002)),
                    (2, TestVal::Ref(0x7f01_0003)),
                    (3, TestVal::Ref(0x7f01_0004)),
                    (4, TestVal::Ref(0x7f01_0005)),
                    (5, TestVal::Ref(0x7f01_0006)),
                    (6, TestVal::Ref(0x7f01_0007)),
                    (7, TestVal::Ref(0x7f01_0008)),
                    (8, TestVal::Str(0)),
                    (9, TestVal::Ref(0x7f01_0000)),  // 9 hops to 8
                    (10, TestVal::Ref(0x7f01_000b)), // 2-cycle: 10 <-> 11
                    (11, TestVal::Ref(0x7f01_000a)),
                    (12, TestVal::Ref(0x7f01_000c)), // self-cycle
                    (13, TestVal::Ref(0)),           // @null / invalid ref target
                    (14, TestVal::Int(42)),
                ],
            )],
        );
        assert_eq!(resolve_string(&table, 0x7f01_0000).unwrap(), "target");
        assert_eq!(
            resolve_string(&table, 0x7f01_0009),
            Err(Limit("resource reference depth"))
        );
        assert_eq!(
            resolve_string(&table, 0x7f01_000a),
            Err(Format("cyclic resource reference"))
        );
        assert_eq!(
            resolve_string(&table, 0x7f01_000c),
            Err(Format("cyclic resource reference"))
        );
        assert_eq!(
            resolve_string(&table, 0x7f01_000d),
            Err(Unsupported("resource value is not TYPE_STRING"))
        );
    }

    #[test]
    fn resolves_and_validates_layout_paths() {
        let single_layout = build_table(
            &["res/layout/main.xml", "res/../evil.xml"],
            &[],
            &[(
                "layout",
                &[
                    (0, TestVal::Str(0)),
                    (1, TestVal::Ref(0x7f01_0000)),
                    (2, TestVal::Str(1)),
                ],
            )],
        );
        assert_eq!(
            resolve_layout_path(&single_layout, 0x7f01_0000).unwrap(),
            "res/layout/main.xml"
        );
        assert_eq!(
            resolve_layout_path(&single_layout, 0x7f01_0001).unwrap(),
            "res/layout/main.xml"
        );
        assert_eq!(
            resolve_layout_path(&single_layout, 0x7f01_0002),
            Err(Format("invalid layout resource path"))
        );
        assert!(matches!(
            resolve_string(&single_layout, 0x7f01_0000),
            Err(Unsupported(_))
        ));

        let multi = build_table(
            &[
                "AppName",
                "res/layout-v21/home.xml",
                "res/layout/bad\\path.xml",
                "res//main.xml",
                "AndroidManifest.xml",
                "res/drawable/icon.png",
            ],
            &[],
            &[
                ("string", &[(0, TestVal::Str(0))]),
                (
                    "layout",
                    &[
                        (0, TestVal::Str(1)),
                        (1, TestVal::Str(2)),
                        (2, TestVal::Str(3)),
                        (3, TestVal::Str(4)),
                        (4, TestVal::Str(5)),
                    ],
                ),
            ],
        );
        assert_eq!(resolve_string(&multi, 0x7f01_0000).unwrap(), "AppName");
        assert_eq!(
            resolve_layout_path(&multi, 0x7f02_0000).unwrap(),
            "res/layout-v21/home.xml"
        );
        for id in [0x7f02_0001, 0x7f02_0002, 0x7f02_0003, 0x7f02_0004] {
            assert_eq!(
                resolve_layout_path(&multi, id),
                Err(Format("invalid layout resource path"))
            );
        }
        assert!(matches!(
            resolve_layout_path(&multi, 0x7f01_0000),
            Err(Unsupported(_))
        ));
    }

    #[test]
    fn decodes_cesu8_paired_surrogates_and_rejects_lone_surrogates() {
        // U+1F973 encoded as CESU-8 paired surrogates: ED A0 BE ED B5 B3 (units = 2, bytes = 6).
        let data = [3, 7, b'A', 0xED, 0xA0, 0xBE, 0xED, 0xB5, 0xB3, 0];
        let pool = Pool {
            offsets: &[],
            data: &data,
            utf8: true,
            count: 0,
        };
        assert_eq!(pool.decode(0).unwrap(), ("A\u{1F973}".into(), 10));

        // Lone high surrogate (ED A0 BE) and lone low surrogate (ED B5 B3) must be rejected.
        for bad in [[1, 3, 0xED, 0xA0, 0xBE, 0], [1, 3, 0xED, 0xB5, 0xB3, 0]] {
            let bad_pool = Pool { data: &bad, ..pool };
            assert_eq!(bad_pool.decode(0), Err(Format("invalid UTF-8 string")));
        }

        // Two consecutive high surrogates (ED A0 BE ED A0 BE) must also be rejected.
        let bad_pair = [2, 6, 0xED, 0xA0, 0xBE, 0xED, 0xA0, 0xBE, 0];
        let bad_pair_pool = Pool {
            data: &bad_pair,
            ..pool
        };
        assert_eq!(bad_pair_pool.decode(0), Err(Format("invalid UTF-8 string")));
    }

    #[test]
    fn validated_arsc_accepts_overlayable_metadata_and_rejects_unknown_package_chunks() {
        let base = build_table(
            &["Hello Chrome", "res/01.xml"],
            &[],
            &[
                ("string", &[(0, TestVal::Str(0))]),
                ("layout", &[(0, TestVal::Str(1))]),
            ],
        );
        // Append an OVERLAYABLE (0x0204) chunk and a LIBRARY (0x0203) chunk to the PACKAGE chunk.
        let overlayable = build_chunk(OVERLAYABLE, &[0u8; 8], &[0u8; 16]);
        let library = build_chunk(LIBRARY, &[0u8; 4], &[]);
        let extra_len = (overlayable.len() + library.len()) as u32;
        let mut with_meta = base.clone();
        with_meta.extend_from_slice(&overlayable);
        with_meta.extend_from_slice(&library);
        let new_total = (with_meta.len() as u32).to_le_bytes();
        with_meta[4..8].copy_from_slice(&new_total);
        let global_sz = u32::from_le_bytes(with_meta[16..20].try_into().unwrap()) as usize;
        let pkg_off = 12 + global_sz;
        let old_pkg_sz =
            u32::from_le_bytes(with_meta[pkg_off + 4..pkg_off + 8].try_into().unwrap());
        with_meta[pkg_off + 4..pkg_off + 8]
            .copy_from_slice(&(old_pkg_sz + extra_len).to_le_bytes());

        let v = ValidatedArsc::new(&with_meta).unwrap();
        assert_eq!(v.resolve_string(0x7f01_0000).unwrap(), "Hello Chrome");
        assert_eq!(v.resolve_layout_path(0x7f02_0000).unwrap(), "res/01.xml");
        assert_eq!(v.resolve_string(0x7f01_0099), Err(NotFound));
        assert_eq!(
            resolve_string(&with_meta, 0x7f01_0000).unwrap(),
            "Hello Chrome"
        );

        // Corrupt/truncated table must fail ValidatedArsc::new.
        assert!(matches!(
            ValidatedArsc::new(&with_meta[..16]),
            Err(Format(_))
        ));

        // Unknown package child chunk kind (0x02ff) must still return Unsupported.
        let unknown = build_chunk(0x02ff, &[], &[0u8; 8]);
        let mut with_unknown = base;
        let ulen = unknown.len() as u32;
        with_unknown.extend_from_slice(&unknown);
        let total_u = (with_unknown.len() as u32).to_le_bytes();
        with_unknown[4..8].copy_from_slice(&total_u);
        with_unknown[pkg_off + 4..pkg_off + 8].copy_from_slice(&(old_pkg_sz + ulen).to_le_bytes());
        let v_unk = ValidatedArsc::new(&with_unknown).unwrap();
        assert_eq!(
            v_unk.resolve_string(0x7f01_0000),
            Err(Unsupported("additional package chunks"))
        );

        let with_drawable_and_id = build_table(
            &["res/drawable/abc_vector_test.xml", "res/../escape.xml"],
            &[],
            &[
                ("drawable", &[(0, TestVal::Str(0)), (1, TestVal::Str(1))]),
                ("id", &[(0, TestVal::Int(0))]),
            ],
        );
        let vd = ValidatedArsc::new(&with_drawable_and_id).unwrap();
        assert_eq!(
            vd.resolve_drawable_path(0x7f01_0000).unwrap(),
            "res/drawable/abc_vector_test.xml"
        );
        assert!(matches!(
            vd.resolve_drawable_path(0x7f01_0001),
            Err(Format("invalid drawable resource path"))
        ));
        assert_eq!(vd.resolve_entry_name(0x7f02_0000).as_deref(), Some("k_1_0"));
        assert_eq!(vd.resolve_entry_name(0x7f02_0099), None);
    }
}
