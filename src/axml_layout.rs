//! Bounded parser and view-tree inflator for compiled Android Binary XML layouts.
//! Format reference: Android Open Source Project, ResourceTypes.h (`RES_XML_TYPE`).

use crate::arsc_label::{self, ArscLabelError};
use std::collections::HashSet;
use std::fmt;

const RES_XML_TYPE: u16 = 0x0003;
const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_XML_RESOURCE_MAP_TYPE: u16 = 0x0180;
const RES_XML_START_NAMESPACE_TYPE: u16 = 0x0100;
const RES_XML_END_NAMESPACE_TYPE: u16 = 0x0101;
const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
const RES_XML_END_ELEMENT_TYPE: u16 = 0x0103;
const RES_XML_CDATA_TYPE: u16 = 0x0104;

const NO_INDEX: u32 = u32::MAX;
const ANDROID_NS: &str = "http://schemas.android.com/apk/res/android";

const ATTR_TEXT_SIZE: u32 = 0x0101_0095;
const ATTR_TEXT_COLOR: u32 = 0x0101_0098;
const ATTR_TEXT_COLOR_HINT: u32 = 0x0101_009a;
const ATTR_GRAVITY: u32 = 0x0101_00af;
const ATTR_ORIENTATION: u32 = 0x0101_00c4;
const ATTR_ID: u32 = 0x0101_00d0;
const ATTR_BACKGROUND: u32 = 0x0101_00d4;
const ATTR_PADDING: u32 = 0x0101_00d5;
const ATTR_VISIBILITY: u32 = 0x0101_00dc;
const ATTR_LAYOUT: u32 = 0x0101_00f2;
const ATTR_INFLATED_ID: u32 = 0x0101_00f3;
const ATTR_LAYOUT_WIDTH: u32 = 0x0101_00f4;
const ATTR_LAYOUT_HEIGHT: u32 = 0x0101_00f5;
const ATTR_SRC: u32 = 0x0101_0119;
const ATTR_TINT: u32 = 0x0101_0121;
const ATTR_TEXT: u32 = 0x0101_014f;
const ATTR_HINT: u32 = 0x0101_0150;
const ATTR_CONTENT_DESCRIPTION: u32 = 0x0101_0273;
const ATTR_TEXT_ALL_CAPS: u32 = 0x0101_038c;

pub const VISIBILITY_VISIBLE: u8 = 0;
pub const VISIBILITY_INVISIBLE: u8 = 4;
pub const VISIBILITY_GONE: u8 = 8;

const TYPE_REFERENCE: u8 = 0x01;
const TYPE_STRING: u8 = 0x03;
const TYPE_DIMENSION: u8 = 0x05;
const TYPE_INT_DEC: u8 = 0x10;
const TYPE_INT_HEX: u8 = 0x11;
const TYPE_INT_BOOLEAN: u8 = 0x12;

const MAX_INPUT: usize = 1024 * 1024;
const MAX_STRINGS: usize = 65_536;
const MAX_CHUNKS: usize = 16_384;
const MAX_DEPTH: usize = 64;
const MAX_NODES: usize = 1024;
const MAX_ATTRS: usize = 128;
const MAX_INCLUDE_DEPTH: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewStubBinding {
    pub stub_id: u32,
    pub layout_res: u32,
    pub inflated_id: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InflatedNode {
    pub tag: String,
    pub id: Option<u32>,
    pub view_obj: Option<usize>,
    pub text: Option<String>,
    pub hint: Option<String>,
    pub orientation: Option<String>,
    pub layout_width: Option<String>,
    pub layout_height: Option<String>,
    pub visibility: u8,
    pub bg_color: Option<[u8; 4]>,
    pub bg_drawable: Option<u32>,
    pub text_color: Option<[u8; 4]>,
    pub hint_color: Option<[u8; 4]>,
    pub src_drawable: Option<u32>,
    pub tint_color: Option<[u8; 4]>,
    pub content_desc: Option<String>,
    pub children: Vec<InflatedNode>,
}

impl InflatedNode {
    /// Depth-first search for the first non-empty visible `text` value in this view tree.
    pub fn first_text(&self) -> Option<&str> {
        if self.visibility == VISIBILITY_GONE {
            return None;
        }
        if let Some(t) = self.text.as_deref().filter(|s| !s.is_empty()) {
            return Some(t);
        }
        for child in &self.children {
            if let Some(t) = child.first_text() {
                return Some(t);
            }
        }
        None
    }

    /// Depth-first collection of all non-`GONE` `text` values in this view tree.
    pub fn collect_texts(&self) -> Vec<&str> {
        let mut out = Vec::new();
        self.collect_texts_into(&mut out);
        out
    }

    fn collect_texts_into<'a>(&'a self, out: &mut Vec<&'a str>) {
        if self.visibility == VISIBILITY_GONE {
            return;
        }
        if let Some(t) = self.text.as_deref() {
            out.push(t);
        }
        for child in &self.children {
            child.collect_texts_into(out);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AxmlError {
    Limit(&'static str),
    Format(&'static str),
    Resource(ArscLabelError),
}

impl fmt::Display for AxmlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Limit(s) => write!(f, "binary XML limit: {s}"),
            Self::Format(s) => write!(f, "invalid binary XML: {s}"),
            Self::Resource(e) => write!(f, "resolving layout resource: {e}"),
        }
    }
}

impl std::error::Error for AxmlError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Resource(e) => Some(e),
            Self::Limit(_) | Self::Format(_) => None,
        }
    }
}

type R<T> = Result<T, AxmlError>;

fn slice_at(b: &[u8], off: usize, len: usize) -> R<&[u8]> {
    let end = off
        .checked_add(len)
        .ok_or(AxmlError::Format("offset overflow"))?;
    b.get(off..end)
        .ok_or(AxmlError::Format("data extends past chunk"))
}

fn u16_at(b: &[u8], off: usize) -> R<u16> {
    Ok(u16::from_le_bytes(slice_at(b, off, 2)?.try_into().unwrap()))
}

fn u32_at(b: &[u8], off: usize) -> R<u32> {
    Ok(u32::from_le_bytes(slice_at(b, off, 4)?.try_into().unwrap()))
}

fn take_chunk(b: &[u8]) -> R<(u16, usize, &[u8])> {
    let ty = u16_at(b, 0)?;
    let head = usize::from(u16_at(b, 2)?);
    let size = usize::try_from(u32_at(b, 4)?).map_err(|_| AxmlError::Limit("chunk size"))?;
    if head < 8
        || size < head
        || size > b.len()
        || !head.is_multiple_of(4)
        || !size.is_multiple_of(4)
    {
        return Err(AxmlError::Format("invalid chunk geometry"));
    }
    Ok((ty, head, &b[..size]))
}

fn utf8_len(data: &[u8], pos: &mut usize) -> R<usize> {
    let first = usize::from(slice_at(data, *pos, 1)?[0]);
    *pos += 1;
    if first < 0x80 {
        return Ok(first);
    }
    let second = usize::from(slice_at(data, *pos, 1)?[0]);
    *pos += 1;
    let len = ((first & 0x7f) << 8) | second;
    if len < 0x80 {
        return Err(AxmlError::Format("noncanonical UTF-8 string length"));
    }
    Ok(len)
}

fn utf16_len(data: &[u8], pos: &mut usize) -> R<usize> {
    let first = usize::from(u16_at(data, *pos)?);
    *pos += 2;
    if first < 0x8000 {
        return Ok(first);
    }
    let second = usize::from(u16_at(data, *pos)?);
    *pos += 2;
    let len = ((first & 0x7fff) << 16) | second;
    if len < 0x8000 {
        return Err(AxmlError::Format("noncanonical UTF-16 string length"));
    }
    Ok(len)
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
                return Err(AxmlError::Format("invalid UTF-8 string"));
            }
        } else if (0xC2..=0xDF).contains(&b0) {
            let b1 = *bytes
                .get(i + 1)
                .ok_or(AxmlError::Format("invalid UTF-8 string"))?;
            if b1 & 0xC0 != 0x80 {
                return Err(AxmlError::Format("invalid UTF-8 string"));
            }
            let cp = (u32::from(b0 & 0x1f) << 6) | u32::from(b1 & 0x3f);
            out.push(char::from_u32(cp).ok_or(AxmlError::Format("invalid UTF-8 string"))?);
            i += 2;
        } else if (0xE0..=0xEF).contains(&b0) {
            let b1 = *bytes
                .get(i + 1)
                .ok_or(AxmlError::Format("invalid UTF-8 string"))?;
            let b2 = *bytes
                .get(i + 2)
                .ok_or(AxmlError::Format("invalid UTF-8 string"))?;
            if (b1 & 0xC0 != 0x80) || (b2 & 0xC0 != 0x80) || (b0 == 0xE0 && b1 < 0xA0) {
                return Err(AxmlError::Format("invalid UTF-8 string"));
            }
            let cp =
                (u32::from(b0 & 0x0f) << 12) | (u32::from(b1 & 0x3f) << 6) | u32::from(b2 & 0x3f);
            if (0xD800..=0xDBFF).contains(&cp) {
                let b3 = *bytes
                    .get(i + 3)
                    .ok_or(AxmlError::Format("invalid UTF-8 string"))?;
                let b4 = *bytes
                    .get(i + 4)
                    .ok_or(AxmlError::Format("invalid UTF-8 string"))?;
                let b5 = *bytes
                    .get(i + 5)
                    .ok_or(AxmlError::Format("invalid UTF-8 string"))?;
                if b3 != 0xED || !(0xB0..=0xBF).contains(&b4) || (b5 & 0xC0 != 0x80) {
                    return Err(AxmlError::Format("invalid UTF-8 string"));
                }
                let lo = (u32::from(b3 & 0x0f) << 12)
                    | (u32::from(b4 & 0x3f) << 6)
                    | u32::from(b5 & 0x3f);
                let scalar = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                out.push(char::from_u32(scalar).ok_or(AxmlError::Format("invalid UTF-8 string"))?);
                i += 6;
            } else if (0xDC00..=0xDFFF).contains(&cp) {
                return Err(AxmlError::Format("invalid UTF-8 string"));
            } else {
                out.push(char::from_u32(cp).ok_or(AxmlError::Format("invalid UTF-8 string"))?);
                i += 3;
            }
        } else if (0xF0..=0xF4).contains(&b0) {
            let b1 = *bytes
                .get(i + 1)
                .ok_or(AxmlError::Format("invalid UTF-8 string"))?;
            let b2 = *bytes
                .get(i + 2)
                .ok_or(AxmlError::Format("invalid UTF-8 string"))?;
            let b3 = *bytes
                .get(i + 3)
                .ok_or(AxmlError::Format("invalid UTF-8 string"))?;
            if (b1 & 0xC0 != 0x80)
                || (b2 & 0xC0 != 0x80)
                || (b3 & 0xC0 != 0x80)
                || (b0 == 0xF0 && b1 < 0x90)
                || (b0 == 0xF4 && b1 > 0x8F)
            {
                return Err(AxmlError::Format("invalid UTF-8 string"));
            }
            let cp = (u32::from(b0 & 0x07) << 18)
                | (u32::from(b1 & 0x3f) << 12)
                | (u32::from(b2 & 0x3f) << 6)
                | u32::from(b3 & 0x3f);
            out.push(char::from_u32(cp).ok_or(AxmlError::Format("invalid UTF-8 string"))?);
            i += 4;
        } else {
            return Err(AxmlError::Format("invalid UTF-8 string"));
        }
    }
    Ok(out)
}

fn parse_string_pool(c: &[u8], head: usize) -> R<Vec<String>> {
    if head != 28 {
        return Err(AxmlError::Format("unsupported string pool header size"));
    }
    let count = usize::try_from(u32_at(c, 8)?).map_err(|_| AxmlError::Limit("string count"))?;
    let style_count =
        usize::try_from(u32_at(c, 12)?).map_err(|_| AxmlError::Limit("style count"))?;
    if count > MAX_STRINGS {
        return Err(AxmlError::Limit("string count"));
    }
    if style_count > MAX_STRINGS {
        return Err(AxmlError::Limit("style count"));
    }
    let flags = u32_at(c, 16)?;
    if flags & !0x101 != 0 {
        return Err(AxmlError::Format("unsupported string pool flags"));
    }
    let strings_start =
        usize::try_from(u32_at(c, 20)?).map_err(|_| AxmlError::Limit("string offset"))?;
    let styles_start =
        usize::try_from(u32_at(c, 24)?).map_err(|_| AxmlError::Limit("style offset"))?;

    let index_end = head + (count + style_count) * 4;
    if count == 0 && style_count == 0 {
        if strings_start != 0 && (strings_start < head || strings_start > c.len()) {
            return Err(AxmlError::Format("invalid empty string pool offset"));
        }
    } else if strings_start < index_end || strings_start > c.len() {
        return Err(AxmlError::Format("invalid string pool data start"));
    }

    let data_end = if style_count == 0 {
        if styles_start != 0 {
            return Err(AxmlError::Format(
                "nonzero stylesStart with zero styleCount",
            ));
        }
        c.len()
    } else {
        if styles_start < strings_start || styles_start > c.len() {
            return Err(AxmlError::Format("invalid styled string pool boundary"));
        }
        let style_offsets = slice_at(c, head + count * 4, style_count * 4)?;
        let style_region_len = c.len() - styles_start;
        for entry in style_offsets.as_chunks::<4>().0 {
            let raw = u32::from_le_bytes(*entry);
            if raw != NO_INDEX {
                let off = usize::try_from(raw).map_err(|_| AxmlError::Limit("style offset"))?;
                if !off.is_multiple_of(4) || off >= style_region_len {
                    return Err(AxmlError::Format("invalid string pool style offset"));
                }
            }
        }
        styles_start
    };

    let data = if count == 0 && strings_start == 0 {
        &[][..]
    } else {
        &c[strings_start..data_end]
    };

    let str_offsets = slice_at(c, head, count * 4)?;
    let utf8 = flags & 0x100 != 0;
    let mut out = Vec::with_capacity(count);
    let mut budget = MAX_INPUT * 2;

    for raw in str_offsets.as_chunks::<4>().0 {
        let mut p =
            usize::try_from(u32::from_le_bytes(*raw)).map_err(|_| AxmlError::Limit("offset"))?;
        if p >= data.len() {
            return Err(AxmlError::Format("string offset outside pool"));
        }
        let s = if utf8 {
            let units = utf8_len(data, &mut p)?;
            let bytes = utf8_len(data, &mut p)?;
            if bytes > budget || bytes >= data.len() - p {
                return Err(AxmlError::Format("oversized or truncated UTF-8 string"));
            }
            budget -= bytes;
            let raw_bytes = &data[p..p + bytes];
            let s = decode_mutf8(raw_bytes)?;
            if data[p + bytes] != 0 || raw_bytes.contains(&0) || s.encode_utf16().count() != units {
                return Err(AxmlError::Format("malformed UTF-8 string"));
            }
            s
        } else {
            if !p.is_multiple_of(2) {
                return Err(AxmlError::Format("unaligned UTF-16 string"));
            }
            let units = utf16_len(data, &mut p)?;
            let byte_len = units
                .checked_mul(2)
                .ok_or(AxmlError::Format("UTF-16 length overflow"))?;
            if byte_len > budget || byte_len + 2 > data.len() - p {
                return Err(AxmlError::Format("oversized or truncated UTF-16 string"));
            }
            budget -= byte_len;
            if u16_at(data, p + byte_len)? != 0 {
                return Err(AxmlError::Format("missing UTF-16 terminator"));
            }
            let words = data[p..p + byte_len]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|w| u16::from_le_bytes(*w));
            let mut s = String::with_capacity(units);
            for ch in char::decode_utf16(words) {
                let ch = ch.map_err(|_| AxmlError::Format("invalid UTF-16 string"))?;
                if ch == '\0' {
                    return Err(AxmlError::Format("embedded UTF-16 NUL"));
                }
                s.push(ch);
            }
            s
        };
        out.push(s);
    }

    Ok(out)
}

fn lookup_str(pool: &[String], idx: u32) -> R<&str> {
    pool.get(idx as usize)
        .map(String::as_str)
        .ok_or(AxmlError::Format("string index out of range"))
}

fn lookup_optional(pool: &[String], idx: u32) -> R<Option<&str>> {
    if idx == NO_INDEX {
        Ok(None)
    } else {
        lookup_str(pool, idx).map(Some)
    }
}

fn lookup_xml_name(pool: &[String], idx: u32) -> R<&str> {
    let s = lookup_str(pool, idx)?;
    if s.is_empty() || s.len() > 512 {
        return Err(AxmlError::Format("invalid XML name"));
    }
    Ok(s)
}

fn lookup_ns<'a>(
    pool: &'a [String],
    idx: u32,
    ns_stack: &[(u32, u32, usize)],
) -> R<Option<&'a str>> {
    if idx == NO_INDEX {
        return Ok(None);
    }
    let uri = lookup_xml_name(pool, idx)?;
    if !ns_stack.iter().any(|&(_, u, _)| pool[u as usize] == uri) {
        return Err(AxmlError::Format("undeclared XML namespace URI"));
    }
    Ok(Some(uri))
}

fn format_dimension(data: u32) -> Option<String> {
    let unit = match data & 0x0f {
        0 => "px",
        1 => "dp",
        2 => "sp",
        3 => "pt",
        4 => "in",
        5 => "mm",
        _ => return None,
    };
    let mult = match (data >> 4) & 0x03 {
        0 => 1.0,
        1 => 1.0 / 128.0,
        2 => 1.0 / 32_768.0,
        3 => 1.0 / 8_388_608.0,
        _ => unreachable!(),
    };
    let mantissa = ((data as i32) >> 8) as f64;
    let value = mantissa * mult;
    Some(format!("{value}{unit}"))
}

struct OpenElem {
    ns_idx: u32,
    name_idx: u32,
    include_layout: Option<u32>,
    explicit_visibility: Option<u8>,
    node: InflatedNode,
}

/// Fast O(1)-tree peek of the root element tag name of a compiled Android Binary XML file
/// (e.g. `"vector"`, `"layer-list"`, `"selector"`, `"ripple"`, `"shape"`).
pub fn peek_root_tag(xml: &[u8]) -> Option<String> {
    if xml.len() > MAX_INPUT {
        return None;
    }
    let (top_ty, top_head, top_bytes) = take_chunk(xml).ok()?;
    if top_ty != RES_XML_TYPE || top_head != 8 || top_bytes.len() != xml.len() {
        return None;
    }
    let mut cursor = top_head;
    let mut pool: Option<Vec<String>> = None;
    let mut chunks = 0usize;
    while cursor < top_bytes.len() && chunks < MAX_CHUNKS {
        chunks += 1;
        let (ty, head, c) = take_chunk(&top_bytes[cursor..]).ok()?;
        cursor += c.len();
        if ty == RES_STRING_POOL_TYPE {
            if pool.is_some() {
                return None;
            }
            pool = Some(parse_string_pool(c, head).ok()?);
        } else if ty == RES_XML_START_ELEMENT_TYPE {
            if head != 16 || c.len() < 36 {
                return None;
            }
            let sp = pool.as_deref()?;
            let name_idx = u32_at(c, head + 4).ok()?;
            return Some(lookup_xml_name(sp, name_idx).ok()?.to_owned());
        }
    }
    None
}

/// Inflate a compiled Android Binary XML layout into an `InflatedNode` tree,
/// optionally resolving `@string/...` references from `resources.arsc`.
pub fn inflate_layout(xml: &[u8], resources: Option<&[u8]>) -> Result<InflatedNode, AxmlError> {
    inflate_document(xml, resources, None)
}

/// Return `(attribute ID, referenced resource ID)` pairs in binary XML order,
/// including custom namespaces. Each source element gets a row in preorder,
/// even if empty. Includes are not expanded and null references are omitted.
pub fn resource_attrs_preorder(xml: &[u8]) -> Result<Vec<Vec<(u32, u32)>>, AxmlError> {
    let mut rows = Vec::new();
    inflate_document(xml, None, Some(&mut rows))?;
    Ok(rows)
}

fn inflate_document(
    xml: &[u8],
    resources: Option<&[u8]>,
    rows: Option<&mut Vec<Vec<(u32, u32)>>>,
) -> R<InflatedNode> {
    let mut total_nodes = 0usize;
    let mut active_includes = HashSet::new();
    let mut stubs = Vec::new();
    let validated = std::cell::OnceCell::new();
    let mut no_includes = |_id: u32| -> Result<Option<Vec<u8>>, AxmlError> { Ok(None) };
    inflate_layout_inner(
        xml,
        resources,
        &validated,
        false,
        None,
        0,
        &mut total_nodes,
        &mut active_includes,
        &mut stubs,
        rows,
        &mut no_includes,
    )
}

/// Inflate a compiled Android Binary XML layout, recursively expanding `<include layout="@layout/..." />`
/// tags (splicing `<merge>` roots into their parent) and recording `<ViewStub>` XML bindings.
pub fn inflate_layout_with_includes<F>(
    xml: &[u8],
    resources: Option<&[u8]>,
    mut resolve_layout: F,
) -> Result<(InflatedNode, Vec<ViewStubBinding>), AxmlError>
where
    F: FnMut(u32) -> Result<Option<Vec<u8>>, AxmlError>,
{
    let mut total_nodes = 0usize;
    let mut active_includes = HashSet::new();
    let mut stubs = Vec::new();
    let validated = std::cell::OnceCell::new();
    let tree = inflate_layout_inner(
        xml,
        resources,
        &validated,
        false,
        None,
        0,
        &mut total_nodes,
        &mut active_includes,
        &mut stubs,
        None,
        &mut resolve_layout,
    )?;
    Ok((tree, stubs))
}

/// Strict opt-in subset for the portable VM. Keep the existing diagnostic
/// parser's permissive resolution rules unchanged.
pub(crate) fn inflate_portable_layout(xml: &[u8], table: &[u8]) -> R<InflatedNode> {
    let mut total_nodes = 0usize;
    let mut active_includes = HashSet::new();
    let mut stubs = Vec::new();
    let validated = std::cell::OnceCell::new();
    let mut no_includes = |_id: u32| -> Result<Option<Vec<u8>>, AxmlError> { Ok(None) };
    inflate_layout_inner(
        xml,
        Some(table),
        &validated,
        true,
        None,
        0,
        &mut total_nodes,
        &mut active_includes,
        &mut stubs,
        None,
        &mut no_includes,
    )
}

#[allow(clippy::too_many_arguments)]
fn inflate_layout_inner<'r>(
    xml: &[u8],
    resources: Option<&'r [u8]>,
    validated: &std::cell::OnceCell<Result<arsc_label::ValidatedArsc<'r>, ArscLabelError>>,
    portable: bool,
    inherited_root_id: Option<u32>,
    include_depth: usize,
    total_nodes: &mut usize,
    active_includes: &mut HashSet<u32>,
    stubs: &mut Vec<ViewStubBinding>,
    mut rows: Option<&mut Vec<Vec<(u32, u32)>>>,
    resolve_layout: &mut dyn FnMut(u32) -> Result<Option<Vec<u8>>, AxmlError>,
) -> R<InflatedNode> {
    if xml.len() > MAX_INPUT {
        return Err(AxmlError::Limit("AXML exceeds 1 MiB"));
    }
    let (top_ty, top_head, top_bytes) = take_chunk(xml)?;
    if top_ty != RES_XML_TYPE || top_head != 8 || top_bytes.len() != xml.len() {
        return Err(AxmlError::Format("expected compiled binary XML document"));
    }

    let mut cursor = top_head;
    let mut chunk_count = 0usize;
    let mut pool: Option<Vec<String>> = None;
    let mut res_map: Option<Vec<u32>> = None;
    let mut ns_stack: Vec<(u32, u32, usize)> = Vec::new();
    let mut elem_stack: Vec<OpenElem> = Vec::new();
    let mut root: Option<InflatedNode> = None;
    let mut tree_started = false;

    while cursor < top_bytes.len() {
        chunk_count += 1;
        if chunk_count > MAX_CHUNKS {
            return Err(AxmlError::Limit("AXML chunk count"));
        }
        let (ty, head, c) = take_chunk(&top_bytes[cursor..])?;
        cursor += c.len();

        if ty == RES_STRING_POOL_TYPE {
            if pool.is_some() || tree_started {
                return Err(AxmlError::Format("duplicate or misplaced string pool"));
            }
            pool = Some(parse_string_pool(c, head)?);
            continue;
        }

        let sp = pool
            .as_deref()
            .ok_or(AxmlError::Format("missing leading string pool"))?;

        if ty == RES_XML_RESOURCE_MAP_TYPE {
            if head != 8 || tree_started || res_map.is_some() || (c.len() - head) / 4 > sp.len() {
                return Err(AxmlError::Format("invalid XML resource map"));
            }
            let entries = slice_at(c, head, c.len() - head)?;
            res_map = Some(
                entries
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|w| u32::from_le_bytes(*w))
                    .collect(),
            );
            continue;
        }

        tree_started = true;
        if head != 16 {
            return Err(AxmlError::Format("invalid XML node header size"));
        }
        let _ = lookup_optional(sp, u32_at(c, 12)?)?;

        match ty {
            RES_XML_START_NAMESPACE_TYPE | RES_XML_END_NAMESPACE_TYPE => {
                if c.len() != 24 {
                    return Err(AxmlError::Format("invalid namespace chunk size"));
                }
                let prefix = u32_at(c, head)?;
                let uri = u32_at(c, head + 4)?;
                if prefix != NO_INDEX {
                    let _ = lookup_xml_name(sp, prefix)?;
                }
                let _ = lookup_xml_name(sp, uri)?;
                let entry = (prefix, uri, elem_stack.len());
                if ty == RES_XML_START_NAMESPACE_TYPE {
                    if ns_stack.len() >= MAX_DEPTH {
                        return Err(AxmlError::Limit("namespace nesting depth"));
                    }
                    ns_stack.push(entry);
                } else if ns_stack.pop() != Some(entry) {
                    return Err(AxmlError::Format("unbalanced XML namespace"));
                }
            }
            RES_XML_START_ELEMENT_TYPE => {
                if root.is_some() {
                    return Err(AxmlError::Format("multiple root elements"));
                }
                if elem_stack.len() >= MAX_DEPTH {
                    return Err(AxmlError::Limit("XML element depth"));
                }
                *total_nodes += 1;
                if *total_nodes > MAX_NODES {
                    return Err(AxmlError::Limit("XML node count"));
                }
                if c.len() < 36 {
                    return Err(AxmlError::Format("truncated start element"));
                }
                let ns_idx = u32_at(c, head)?;
                let name_idx = u32_at(c, head + 4)?;
                let _ = lookup_ns(sp, ns_idx, &ns_stack)?;
                let mut tag = lookup_xml_name(sp, name_idx)?.to_owned();
                if portable
                    && (ns_idx != NO_INDEX
                        || !matches!(tag.as_str(), "LinearLayout" | "TextView" | "Button"))
                {
                    return Err(AxmlError::Format("unsupported portable layout element"));
                }

                let attr_start = usize::from(u16_at(c, head + 8)?);
                let attr_size = usize::from(u16_at(c, head + 10)?);
                let attr_count = usize::from(u16_at(c, head + 12)?);
                if attr_count > MAX_ATTRS {
                    return Err(AxmlError::Limit("attribute count"));
                }
                if attr_start != 20
                    || attr_size != 20
                    || head + attr_start + attr_size * attr_count != c.len()
                {
                    return Err(AxmlError::Format("invalid element attribute table"));
                }
                for off in [14, 16, 18] {
                    if usize::from(u16_at(c, head + off)?) > attr_count {
                        return Err(AxmlError::Format("invalid special attribute index"));
                    }
                }

                let mut id = None;
                let mut text = None;
                let mut hint = None;
                let mut orientation = None;
                let mut layout_width = None;
                let mut layout_height = None;
                let mut visibility = VISIBILITY_VISIBLE;
                let mut bg_color = None;
                let mut bg_drawable = None;
                let mut text_color = None;
                let mut hint_color = None;
                let mut src_drawable = None;
                let mut tint_color = None;
                let mut content_desc = None;
                let mut explicit_visibility = None;
                let mut include_layout = None;
                let mut stub_layout = None;
                let mut stub_inflated_id = None;
                let is_stub_tag = !portable
                    && (tag == "ViewStub"
                        || tag.ends_with(".ViewStub")
                        || tag.ends_with("ViewStubCompat")
                        || tag.ends_with("AsyncViewStub"));
                let mut seen_attrs = HashSet::with_capacity(attr_count);
                let mut references = Vec::new();

                for i in 0..attr_count {
                    let p = head + attr_start + i * attr_size;
                    let attr_ns = lookup_ns(sp, u32_at(c, p)?, &ns_stack)?;
                    let attr_name_idx = u32_at(c, p + 4)?;
                    let attr_name = lookup_xml_name(sp, attr_name_idx)?;
                    if !seen_attrs.insert((attr_ns, attr_name)) {
                        return Err(AxmlError::Format("duplicate XML attribute"));
                    }
                    let _ = lookup_optional(sp, u32_at(c, p + 8)?)?;
                    if u16_at(c, p + 12)? != 8 || c[p + 14] != 0 {
                        return Err(AxmlError::Format("invalid attribute typed value"));
                    }
                    let val_type = c[p + 15];
                    let val_data = u32_at(c, p + 16)?;
                    if val_type == TYPE_STRING {
                        let s = lookup_str(sp, val_data)?;
                        if !portable
                            && tag == "view"
                            && attr_ns.is_none()
                            && attr_name == "class"
                            && !s.is_empty()
                        {
                            tag = s.to_owned();
                        }
                    }

                    let res_id = res_map
                        .as_deref()
                        .and_then(|m| m.get(attr_name_idx as usize).copied())
                        .unwrap_or(0);

                    if !portable && val_type == TYPE_REFERENCE && val_data != 0 {
                        if rows.is_some() && res_id != 0 {
                            references.push((res_id, val_data));
                        }
                        if tag == "include" && attr_ns.is_none() && attr_name == "layout" {
                            include_layout = Some(val_data);
                        } else if is_stub_tag && (attr_ns == Some(ANDROID_NS) || attr_ns.is_none())
                        {
                            if res_id == ATTR_LAYOUT || attr_name == "layout" {
                                stub_layout = Some(val_data);
                            } else if res_id == ATTR_INFLATED_ID || attr_name == "inflatedId" {
                                stub_inflated_id = Some(val_data);
                            }
                        }
                    }

                    let is_android = if portable {
                        attr_ns == Some(ANDROID_NS)
                    } else {
                        attr_ns == Some(ANDROID_NS)
                            || (attr_ns.is_none() && (res_id & 0xffff_0000) == 0x0101_0000)
                    };
                    if !is_android {
                        if portable {
                            return Err(AxmlError::Format(
                                "unsupported portable layout attribute namespace",
                            ));
                        }
                        if attr_name == "srcCompat" && val_type == TYPE_REFERENCE && val_data != 0 {
                            src_drawable = Some(val_data);
                        } else if attr_name == "tint" {
                            if matches!(val_type, 0x1c..=0x1f) {
                                tint_color =
                                    Some(arsc_label::decode_arsc_color(val_type, val_data));
                            } else if val_type == TYPE_REFERENCE
                                && val_data != 0
                                && let Some(table) = resources
                                && let Ok(v) =
                                    validated.get_or_init(|| arsc_label::ValidatedArsc::new(table))
                            {
                                tint_color = v.resolve_color(val_data);
                            }
                        }
                        continue;
                    }
                    if portable {
                        let table = resources
                            .ok_or(AxmlError::Format("portable layout requires resources"))?;
                        match attr_name {
                            "id" if res_id == ATTR_ID
                                && val_type == TYPE_REFERENCE
                                && val_data != 0 =>
                            {
                                arsc_label::require_declared_view_id(table, val_data)
                                    .map_err(AxmlError::Resource)?;
                                id = Some(val_data);
                            }
                            "text" if res_id == ATTR_TEXT && val_type == TYPE_STRING => {
                                text = Some(lookup_str(sp, val_data)?.to_owned());
                            }
                            "text"
                                if res_id == ATTR_TEXT
                                    && val_type == TYPE_REFERENCE
                                    && val_data != 0 =>
                            {
                                text = Some(
                                    arsc_label::resolve_string(table, val_data)
                                        .map_err(AxmlError::Resource)?,
                                );
                            }
                            "orientation"
                                if res_id == ATTR_ORIENTATION
                                    && matches!(val_type, TYPE_INT_DEC | TYPE_INT_HEX)
                                    && val_data <= 1 =>
                            {
                                orientation = Some(
                                    if val_data == 0 {
                                        "horizontal"
                                    } else {
                                        "vertical"
                                    }
                                    .into(),
                                );
                            }
                            "layout_width" if res_id == ATTR_LAYOUT_WIDTH => {
                                layout_width = decode_layout_dim(sp, val_type, val_data)?;
                            }
                            "layout_height" if res_id == ATTR_LAYOUT_HEIGHT => {
                                layout_height = decode_layout_dim(sp, val_type, val_data)?;
                            }
                            // Explicit display-only metadata is validated but
                            // not represented by the row-based host surface.
                            "gravity"
                                if res_id == ATTR_GRAVITY
                                    && matches!(val_type, TYPE_INT_DEC | TYPE_INT_HEX) => {}
                            "padding" if res_id == ATTR_PADDING && val_type == TYPE_DIMENSION => {}
                            "textSize"
                                if res_id == ATTR_TEXT_SIZE && val_type == TYPE_DIMENSION => {}
                            "textAllCaps"
                                if res_id == ATTR_TEXT_ALL_CAPS
                                    && val_type == TYPE_INT_BOOLEAN
                                    && val_data == 0 => {}
                            _ => {
                                return Err(AxmlError::Format(
                                    "unsupported portable layout attribute or value",
                                ));
                            }
                        }
                        continue;
                    }
                    if res_id == ATTR_ID || attr_name == "id" {
                        if val_type == TYPE_REFERENCE && val_data != 0 {
                            id = Some(val_data);
                        }
                    } else if res_id == ATTR_TEXT || attr_name == "text" {
                        text =
                            resolve_axml_text_attr(sp, resources, validated, val_type, val_data)?;
                    } else if res_id == ATTR_HINT || attr_name == "hint" {
                        hint =
                            resolve_axml_text_attr(sp, resources, validated, val_type, val_data)?;
                    } else if res_id == ATTR_VISIBILITY || attr_name == "visibility" {
                        visibility = match val_type {
                            TYPE_INT_DEC | TYPE_INT_HEX => match val_data {
                                1 | 4 => VISIBILITY_INVISIBLE,
                                2 | 8 => VISIBILITY_GONE,
                                _ => VISIBILITY_VISIBLE,
                            },
                            TYPE_STRING => {
                                let s = lookup_str(sp, val_data)?;
                                if s.eq_ignore_ascii_case("gone") {
                                    VISIBILITY_GONE
                                } else if s.eq_ignore_ascii_case("invisible") {
                                    VISIBILITY_INVISIBLE
                                } else {
                                    VISIBILITY_VISIBLE
                                }
                            }
                            _ => VISIBILITY_VISIBLE,
                        };
                        explicit_visibility = Some(visibility);
                    } else if res_id == ATTR_ORIENTATION || attr_name == "orientation" {
                        orientation = match val_type {
                            TYPE_INT_DEC | TYPE_INT_HEX => match val_data {
                                0 => Some("horizontal".to_owned()),
                                1 => Some("vertical".to_owned()),
                                _ => None,
                            },
                            TYPE_STRING => Some(lookup_str(sp, val_data)?.to_owned()),
                            _ => None,
                        };
                    } else if res_id == ATTR_LAYOUT_WIDTH || attr_name == "layout_width" {
                        layout_width = decode_layout_dim(sp, val_type, val_data)?;
                    } else if res_id == ATTR_LAYOUT_HEIGHT || attr_name == "layout_height" {
                        layout_height = decode_layout_dim(sp, val_type, val_data)?;
                    } else if res_id == ATTR_BACKGROUND || attr_name == "background" {
                        if matches!(val_type, 0x1c..=0x1f) {
                            bg_color = Some(arsc_label::decode_arsc_color(val_type, val_data));
                        } else if val_type == TYPE_REFERENCE && val_data != 0 {
                            bg_drawable = Some(val_data);
                            if let Some(table) = resources
                                && let Ok(v) =
                                    validated.get_or_init(|| arsc_label::ValidatedArsc::new(table))
                                && let Some(c) = v.resolve_color(val_data)
                            {
                                bg_color = Some(c);
                            }
                        }
                    } else if res_id == ATTR_TEXT_COLOR || attr_name == "textColor" {
                        if matches!(val_type, 0x1c..=0x1f) {
                            text_color = Some(arsc_label::decode_arsc_color(val_type, val_data));
                        } else if val_type == TYPE_REFERENCE
                            && val_data != 0
                            && let Some(table) = resources
                            && let Ok(v) =
                                validated.get_or_init(|| arsc_label::ValidatedArsc::new(table))
                        {
                            text_color = v.resolve_color(val_data);
                        }
                    } else if res_id == ATTR_TEXT_COLOR_HINT || attr_name == "textColorHint" {
                        if matches!(val_type, 0x1c..=0x1f) {
                            hint_color = Some(arsc_label::decode_arsc_color(val_type, val_data));
                        } else if val_type == TYPE_REFERENCE
                            && val_data != 0
                            && let Some(table) = resources
                            && let Ok(v) =
                                validated.get_or_init(|| arsc_label::ValidatedArsc::new(table))
                        {
                            hint_color = v.resolve_color(val_data);
                        }
                    } else if res_id == ATTR_SRC || attr_name == "src" || attr_name == "srcCompat" {
                        if val_type == TYPE_REFERENCE && val_data != 0 {
                            src_drawable = Some(val_data);
                        }
                    } else if res_id == ATTR_TINT || attr_name == "tint" {
                        if matches!(val_type, 0x1c..=0x1f) {
                            tint_color = Some(arsc_label::decode_arsc_color(val_type, val_data));
                        } else if val_type == TYPE_REFERENCE
                            && val_data != 0
                            && let Some(table) = resources
                            && let Ok(v) =
                                validated.get_or_init(|| arsc_label::ValidatedArsc::new(table))
                        {
                            tint_color = v.resolve_color(val_data);
                        }
                    } else if res_id == ATTR_CONTENT_DESCRIPTION
                        || attr_name == "contentDescription"
                    {
                        content_desc =
                            resolve_axml_text_attr(sp, resources, validated, val_type, val_data)?;
                    }
                }

                if !portable
                    && elem_stack.is_empty()
                    && tag != "merge"
                    && inherited_root_id.is_some()
                {
                    id = inherited_root_id;
                }
                if is_stub_tag
                    && let Some(sid) = id
                    && (stub_layout.is_some() || stub_inflated_id.is_some())
                {
                    stubs.push(ViewStubBinding {
                        stub_id: sid,
                        layout_res: stub_layout.unwrap_or(0),
                        inflated_id: stub_inflated_id,
                    });
                }

                if let Some(rows) = rows.as_deref_mut() {
                    rows.push(references);
                }
                elem_stack.push(OpenElem {
                    ns_idx,
                    name_idx,
                    include_layout,
                    explicit_visibility,
                    node: InflatedNode {
                        tag,
                        id,
                        view_obj: None,
                        text,
                        hint,
                        orientation,
                        layout_width,
                        layout_height,
                        visibility,
                        bg_color,
                        bg_drawable,
                        text_color,
                        hint_color,
                        src_drawable,
                        tint_color,
                        content_desc,
                        children: Vec::new(),
                    },
                });
            }
            RES_XML_END_ELEMENT_TYPE => {
                if c.len() != 24 {
                    return Err(AxmlError::Format("invalid end element chunk size"));
                }
                let ns_idx = u32_at(c, head)?;
                let name_idx = u32_at(c, head + 4)?;
                let open = elem_stack
                    .pop()
                    .ok_or(AxmlError::Format("unexpected XML end element"))?;
                if open.ns_idx != ns_idx || open.name_idx != name_idx {
                    return Err(AxmlError::Format("mismatched XML end element"));
                }
                if !portable
                    && open.node.tag == "include"
                    && let Some(inc_id) = open.include_layout
                {
                    if include_depth >= MAX_INCLUDE_DEPTH || !active_includes.insert(inc_id) {
                        return Err(AxmlError::Limit("XML include depth"));
                    }
                    let resolved = resolve_layout(inc_id);
                    let inc_tree = match resolved {
                        Ok(Some(inc_xml)) => {
                            let res = inflate_layout_inner(
                                &inc_xml,
                                resources,
                                validated,
                                false,
                                open.node.id,
                                include_depth + 1,
                                total_nodes,
                                active_includes,
                                stubs,
                                None,
                                resolve_layout,
                            );
                            active_includes.remove(&inc_id);
                            Some(res?)
                        }
                        Ok(None) => {
                            active_includes.remove(&inc_id);
                            None
                        }
                        Err(e) => {
                            active_includes.remove(&inc_id);
                            return Err(e);
                        }
                    };
                    if let Some(mut inc_root) = inc_tree {
                        if inc_root.tag == "merge" {
                            if let Some(inc_vis) = open.explicit_visibility {
                                if inc_vis == VISIBILITY_GONE {
                                    for ch in &mut inc_root.children {
                                        ch.visibility = VISIBILITY_GONE;
                                    }
                                } else if inc_vis == VISIBILITY_INVISIBLE {
                                    for ch in &mut inc_root.children {
                                        if ch.visibility == VISIBILITY_VISIBLE {
                                            ch.visibility = VISIBILITY_INVISIBLE;
                                        }
                                    }
                                }
                            }
                            if let Some(parent) = elem_stack.last_mut() {
                                parent.node.children.extend(inc_root.children);
                            } else {
                                root = Some(inc_root);
                            }
                        } else {
                            if open.node.id.is_some() {
                                inc_root.id = open.node.id;
                            }
                            if open.node.layout_width.is_some() {
                                inc_root.layout_width = open.node.layout_width;
                            }
                            if open.node.layout_height.is_some() {
                                inc_root.layout_height = open.node.layout_height;
                            }
                            if let Some(inc_vis) = open.explicit_visibility {
                                inc_root.visibility = inc_vis;
                            }
                            if let Some(parent) = elem_stack.last_mut() {
                                parent.node.children.push(inc_root);
                            } else {
                                root = Some(inc_root);
                            }
                        }
                        continue;
                    }
                }
                if let Some(parent) = elem_stack.last_mut() {
                    parent.node.children.push(open.node);
                } else {
                    root = Some(open.node);
                }
            }
            RES_XML_CDATA_TYPE => {
                if c.len() != 28 {
                    return Err(AxmlError::Format("invalid CDATA chunk size"));
                }
                let _ = lookup_str(sp, u32_at(c, head)?)?;
                if u16_at(c, head + 4)? != 8 || c[head + 6] != 0 {
                    return Err(AxmlError::Format("invalid CDATA typed value"));
                }
                if c[head + 7] == TYPE_STRING {
                    let _ = lookup_str(sp, u32_at(c, head + 8)?)?;
                }
            }
            _ => return Err(AxmlError::Format("unsupported XML chunk type")),
        }
    }

    if !elem_stack.is_empty() || !ns_stack.is_empty() {
        return Err(AxmlError::Format("unclosed XML element or namespace"));
    }
    root.ok_or(AxmlError::Format("missing root XML element"))
}

fn resolve_axml_text_attr<'r>(
    sp: &[String],
    resources: Option<&'r [u8]>,
    validated: &std::cell::OnceCell<Result<arsc_label::ValidatedArsc<'r>, ArscLabelError>>,
    val_type: u8,
    val_data: u32,
) -> R<Option<String>> {
    match val_type {
        TYPE_STRING => Ok(Some(lookup_str(sp, val_data)?.to_owned())),
        TYPE_REFERENCE => {
            if val_data == 0 {
                Ok(None)
            } else if let Some(table) = resources {
                let res = match *validated.get_or_init(|| arsc_label::ValidatedArsc::new(table)) {
                    Ok(v) => v.resolve_string(val_data),
                    Err(e) => Err(e),
                };
                match res {
                    Ok(s) => Ok(Some(s)),
                    Err(ArscLabelError::NotFound | ArscLabelError::Unsupported(_)) => Ok(None),
                    Err(e @ (ArscLabelError::Format(_) | ArscLabelError::Limit(_))) => {
                        Err(AxmlError::Resource(e))
                    }
                }
            } else {
                Ok(None)
            }
        }
        _ => Ok(None),
    }
}

fn decode_layout_dim(sp: &[String], val_type: u8, val_data: u32) -> R<Option<String>> {
    Ok(match val_type {
        TYPE_INT_DEC | TYPE_INT_HEX => match val_data as i32 {
            -1 => Some("match_parent".to_owned()),
            -2 => Some("wrap_content".to_owned()),
            _ => None,
        },
        TYPE_DIMENSION => format_dimension(val_data),
        TYPE_STRING => Some(lookup_str(sp, val_data)?.to_owned()),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk(kind: u16, head_extra: &[u8], body: &[u8]) -> Vec<u8> {
        let head = 8 + head_extra.len();
        assert!(head.is_multiple_of(4));
        let raw_len = head + body.len();
        let total = (raw_len + 3) & !3;
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&(head as u16).to_le_bytes());
        out.extend_from_slice(&(total as u32).to_le_bytes());
        out.extend_from_slice(head_extra);
        out.extend_from_slice(body);
        out.resize(total, 0);
        out
    }

    fn string_pool(strings: &[&str], styled: bool, utf8: bool) -> Vec<u8> {
        let mut offsets = Vec::new();
        let mut data = Vec::new();
        for &s in strings {
            offsets.extend_from_slice(&(data.len() as u32).to_le_bytes());
            if utf8 {
                let u16_len = s.encode_utf16().count();
                assert!(u16_len < 0x80 && s.len() < 0x80);
                data.push(u16_len as u8);
                data.push(s.len() as u8);
                data.extend_from_slice(s.as_bytes());
                data.push(0);
            } else {
                if !data.len().is_multiple_of(2) {
                    data.push(0);
                }
                let units: Vec<u16> = s.encode_utf16().collect();
                assert!(units.len() < 0x8000);
                data.extend_from_slice(&(units.len() as u16).to_le_bytes());
                for u in units {
                    data.extend_from_slice(&u.to_le_bytes());
                }
                data.extend_from_slice(&0u16.to_le_bytes());
            }
        }
        while !data.len().is_multiple_of(4) {
            data.push(0);
        }
        let style_count = usize::from(styled);
        let strings_start = 28 + (strings.len() + style_count) * 4;
        let styles_start = if styled {
            strings_start + data.len()
        } else {
            0
        };
        let flags = if utf8 { 0x100u32 } else { 0 };
        let mut hdr = Vec::new();
        hdr.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        hdr.extend_from_slice(&(style_count as u32).to_le_bytes());
        hdr.extend_from_slice(&flags.to_le_bytes());
        hdr.extend_from_slice(&(strings_start as u32).to_le_bytes());
        hdr.extend_from_slice(&(styles_start as u32).to_le_bytes());
        let mut body = offsets;
        if styled {
            body.extend_from_slice(&0u32.to_le_bytes());
        }
        body.extend_from_slice(&data);
        if styled {
            body.extend_from_slice(&NO_INDEX.to_le_bytes());
        }
        chunk(RES_STRING_POOL_TYPE, &hdr, &body)
    }

    fn node_hdr(line: u32) -> Vec<u8> {
        let mut h = Vec::with_capacity(8);
        h.extend_from_slice(&line.to_le_bytes());
        h.extend_from_slice(&NO_INDEX.to_le_bytes());
        h
    }

    fn start_ns(prefix: u32, uri: u32) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&prefix.to_le_bytes());
        b.extend_from_slice(&uri.to_le_bytes());
        chunk(RES_XML_START_NAMESPACE_TYPE, &node_hdr(1), &b)
    }

    fn end_ns(prefix: u32, uri: u32) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&prefix.to_le_bytes());
        b.extend_from_slice(&uri.to_le_bytes());
        chunk(RES_XML_END_NAMESPACE_TYPE, &node_hdr(1), &b)
    }

    fn start_elem(ns: u32, name: u32, attrs: &[(u32, u32, u32, u8, u32)]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&ns.to_le_bytes());
        b.extend_from_slice(&name.to_le_bytes());
        b.extend_from_slice(&20u16.to_le_bytes());
        b.extend_from_slice(&20u16.to_le_bytes());
        b.extend_from_slice(&(attrs.len() as u16).to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        for &(a_ns, a_name, raw, val_type, val_data) in attrs {
            b.extend_from_slice(&a_ns.to_le_bytes());
            b.extend_from_slice(&a_name.to_le_bytes());
            b.extend_from_slice(&raw.to_le_bytes());
            b.extend_from_slice(&8u16.to_le_bytes());
            b.push(0);
            b.push(val_type);
            b.extend_from_slice(&val_data.to_le_bytes());
        }
        chunk(RES_XML_START_ELEMENT_TYPE, &node_hdr(1), &b)
    }

    fn end_elem(ns: u32, name: u32) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&ns.to_le_bytes());
        b.extend_from_slice(&name.to_le_bytes());
        chunk(RES_XML_END_ELEMENT_TYPE, &node_hdr(1), &b)
    }

    fn build_arsc_one_string(text: &str) -> Vec<u8> {
        let pool_data = {
            let mut d = Vec::new();
            d.push(text.encode_utf16().count() as u8);
            d.push(text.len() as u8);
            d.extend_from_slice(text.as_bytes());
            d.push(0);
            while !d.len().is_multiple_of(4) {
                d.push(0);
            }
            d
        };
        let mut global = Vec::new();
        global.extend_from_slice(&1u32.to_le_bytes());
        global.extend_from_slice(&0u32.to_le_bytes());
        global.extend_from_slice(&0x100u32.to_le_bytes());
        global.extend_from_slice(&32u32.to_le_bytes());
        global.extend_from_slice(&0u32.to_le_bytes());
        let mut global_body = vec![0u8; 4];
        global_body.extend_from_slice(&pool_data);
        let global_chunk = chunk(0x0001, &global, &global_body);

        let type_pool = string_pool(&["string"], false, true);
        let key_pool = string_pool(&["hello"], false, true);
        let mut pkg_hdr = vec![0u8; 280];
        pkg_hdr[0..4].copy_from_slice(&0x7fu32.to_le_bytes());
        let type_off = 288u32;
        let key_off = type_off + type_pool.len() as u32;
        pkg_hdr[268 - 8..272 - 8].copy_from_slice(&type_off.to_le_bytes());
        pkg_hdr[272 - 8..276 - 8].copy_from_slice(&1u32.to_le_bytes());
        pkg_hdr[276 - 8..280 - 8].copy_from_slice(&key_off.to_le_bytes());
        pkg_hdr[280 - 8..284 - 8].copy_from_slice(&1u32.to_le_bytes());

        let spec = chunk(0x0202, &[1, 0, 0, 0, 1, 0, 0, 0], &[0, 0, 0, 0]);
        let mut ty_hdr = vec![0u8; 40];
        ty_hdr[0] = 1;
        ty_hdr[4..8].copy_from_slice(&1u32.to_le_bytes());
        ty_hdr[8..12].copy_from_slice(&52u32.to_le_bytes());
        ty_hdr[12..16].copy_from_slice(&28u32.to_le_bytes());
        let mut ty_body = vec![0u8; 4]; // entry offset 0
        ty_body.extend_from_slice(&8u16.to_le_bytes());
        ty_body.extend_from_slice(&0u16.to_le_bytes());
        ty_body.extend_from_slice(&0u32.to_le_bytes());
        ty_body.extend_from_slice(&8u16.to_le_bytes());
        ty_body.push(0);
        ty_body.push(3);
        ty_body.extend_from_slice(&0u32.to_le_bytes());
        let ty = chunk(0x0201, &ty_hdr, &ty_body);

        let mut pkg_body = Vec::new();
        pkg_body.extend_from_slice(&type_pool);
        pkg_body.extend_from_slice(&key_pool);
        pkg_body.extend_from_slice(&spec);
        pkg_body.extend_from_slice(&ty);
        let pkg = chunk(0x0200, &pkg_hdr, &pkg_body);

        let mut table_body = Vec::new();
        table_body.extend_from_slice(&global_chunk);
        table_body.extend_from_slice(&pkg);
        chunk(0x0002, &1u32.to_le_bytes(), &table_body)
    }

    #[test]
    fn inflates_layout_with_utf8_and_utf16_pools_and_resolves_resources() {
        // Pool indices:
        // 0: "id", 1: "text", 2: "orientation", 3: "layout_width", 4: "layout_height"
        // 5: "android", 6: ANDROID_NS, 7: "LinearLayout", 8: "TextView", 9: "Literal"
        let strings = [
            "id",
            "text",
            "orientation",
            "layout_width",
            "layout_height",
            "android",
            ANDROID_NS,
            "LinearLayout",
            "TextView",
            "Literal",
        ];
        let mut map_bytes = Vec::new();
        for id in [
            ATTR_ID,
            ATTR_TEXT,
            ATTR_ORIENTATION,
            ATTR_LAYOUT_WIDTH,
            ATTR_LAYOUT_HEIGHT,
        ] {
            map_bytes.extend_from_slice(&id.to_le_bytes());
        }
        let map = chunk(RES_XML_RESOURCE_MAP_TYPE, &[], &map_bytes);
        let mut cdata_body = Vec::new();
        cdata_body.extend_from_slice(&9u32.to_le_bytes());
        cdata_body.extend_from_slice(&8u16.to_le_bytes());
        cdata_body.push(0);
        cdata_body.push(0);
        cdata_body.extend_from_slice(&0u32.to_le_bytes());
        let cdata = chunk(RES_XML_CDATA_TYPE, &node_hdr(2), &cdata_body);

        let dim_16dp = (16u32 << 8) | 1; // 16dp (radix 0, unit dp)
        let dim_half_sp = (64u32 << 8) | (1 << 4) | 2; // 0.5sp (radix 1 => 64/128 = 0.5, unit sp)

        for (utf8, styled) in [(true, false), (false, true)] {
            let mut body = Vec::new();
            body.extend_from_slice(&string_pool(&strings, styled, utf8));
            body.extend_from_slice(&map);
            body.extend_from_slice(&start_ns(5, 6));
            body.extend_from_slice(&start_elem(
                NO_INDEX,
                7,
                &[
                    (6, 2, NO_INDEX, TYPE_INT_DEC, 1),
                    (6, 3, NO_INDEX, TYPE_INT_DEC, (-1i32) as u32),
                    (6, 4, NO_INDEX, TYPE_INT_DEC, (-2i32) as u32),
                ],
            ));
            body.extend_from_slice(&start_elem(
                NO_INDEX,
                8,
                &[
                    (6, 0, NO_INDEX, TYPE_REFERENCE, 0x7f03_0001),
                    (6, 1, NO_INDEX, TYPE_REFERENCE, 0x7f01_0000),
                    (6, 3, NO_INDEX, TYPE_DIMENSION, dim_16dp),
                    (6, 4, NO_INDEX, TYPE_DIMENSION, dim_half_sp),
                ],
            ));
            body.extend_from_slice(&cdata);
            body.extend_from_slice(&end_elem(NO_INDEX, 8));
            body.extend_from_slice(&start_elem(
                NO_INDEX,
                8,
                &[
                    (6, 1, NO_INDEX, TYPE_STRING, 9),
                    (6, 0, NO_INDEX, TYPE_REFERENCE, 0x0104_000a),
                ],
            ));
            body.extend_from_slice(&end_elem(NO_INDEX, 8));
            body.extend_from_slice(&end_elem(NO_INDEX, 7));
            body.extend_from_slice(&end_ns(5, 6));

            let xml = chunk(RES_XML_TYPE, &[], &body);
            let arsc = build_arsc_one_string("FromARSC");
            let tree = inflate_layout(&xml, Some(&arsc)).unwrap();
            assert_eq!(tree.tag, "LinearLayout");
            assert_eq!(tree.orientation.as_deref(), Some("vertical"));
            assert_eq!(tree.layout_width.as_deref(), Some("match_parent"));
            assert_eq!(tree.layout_height.as_deref(), Some("wrap_content"));
            assert_eq!(tree.children.len(), 2);
            assert_eq!(tree.children[0].id, Some(0x7f03_0001));
            assert_eq!(tree.children[0].text.as_deref(), Some("FromARSC"));
            assert_eq!(tree.children[0].layout_width.as_deref(), Some("16dp"));
            assert_eq!(tree.children[0].layout_height.as_deref(), Some("0.5sp"));
            assert_eq!(tree.children[1].text.as_deref(), Some("Literal"));
            assert_eq!(tree.first_text(), Some("FromARSC"));
            assert_eq!(tree.collect_texts(), vec!["FromARSC", "Literal"]);

            // Framework @android:string/* (0x0104xxxx) returns NotFound -> text = None without error.
            let mut body_fw = Vec::new();
            body_fw.extend_from_slice(&string_pool(&strings, false, true));
            body_fw.extend_from_slice(&map);
            body_fw.extend_from_slice(&start_ns(5, 6));
            body_fw.extend_from_slice(&start_elem(
                NO_INDEX,
                8,
                &[(6, 1, NO_INDEX, TYPE_REFERENCE, 0x0104_000a)],
            ));
            body_fw.extend_from_slice(&end_elem(NO_INDEX, 8));
            body_fw.extend_from_slice(&end_ns(5, 6));
            let xml_fw = chunk(RES_XML_TYPE, &[], &body_fw);
            let fw_tree = inflate_layout(&xml_fw, Some(&arsc)).unwrap();
            assert_eq!(fw_tree.text, None);
            assert_eq!(fw_tree.first_text(), None);

            // Corrupt ARSC passed to inflate_layout propagates AxmlError::Resource(Format(_)).
            let err = inflate_layout(&xml, Some(&arsc[..8])).unwrap_err();
            assert!(matches!(
                err,
                AxmlError::Resource(ArscLabelError::Format(_))
            ));
        }
    }

    #[test]
    fn rejects_truncated_or_mismatched_axml() {
        let strings = ["LinearLayout"];
        let mut body = Vec::new();
        body.extend_from_slice(&string_pool(&strings, false, true));
        body.extend_from_slice(&start_elem(NO_INDEX, 0, &[]));
        body.extend_from_slice(&end_elem(NO_INDEX, 0));
        let xml = chunk(RES_XML_TYPE, &[], &body);
        assert!(inflate_layout(&xml, None).is_ok());
        for len in 0..xml.len() {
            assert!(inflate_layout(&xml[..len], None).is_err(), "len={len}");
        }
    }

    #[test]
    fn decodes_cesu8_paired_surrogates_in_axml_and_rejects_lone_surrogates() {
        // Pool: 0="text", 1="\u{1F973}" (CESU-8), 2="TextView", 3="android", 4=ANDROID_NS.
        let cesu8_bytes = [0xEDu8, 0xA0, 0xBE, 0xED, 0xB5, 0xB3];
        let build_pool_with_raw = |raw: &[u8], units: u8| -> Vec<u8> {
            let mut data = Vec::new();
            let mut offsets = Vec::new();
            let push_ascii = |d: &mut Vec<u8>, offs: &mut Vec<u32>, s: &[u8]| {
                offs.push(d.len() as u32);
                d.push(s.len() as u8);
                d.push(s.len() as u8);
                d.extend_from_slice(s);
                d.push(0);
            };
            push_ascii(&mut data, &mut offsets, b"text");
            offsets.push(data.len() as u32);
            data.push(units);
            data.push(raw.len() as u8);
            data.extend_from_slice(raw);
            data.push(0);
            push_ascii(&mut data, &mut offsets, b"TextView");
            push_ascii(&mut data, &mut offsets, b"android");
            push_ascii(&mut data, &mut offsets, ANDROID_NS.as_bytes());
            while !data.len().is_multiple_of(4) {
                data.push(0);
            }
            let mut hdr = Vec::new();
            hdr.extend_from_slice(&(offsets.len() as u32).to_le_bytes());
            hdr.extend_from_slice(&0u32.to_le_bytes());
            hdr.extend_from_slice(&0x100u32.to_le_bytes());
            hdr.extend_from_slice(&((28 + offsets.len() * 4) as u32).to_le_bytes());
            hdr.extend_from_slice(&0u32.to_le_bytes());
            let mut body = Vec::new();
            for off in offsets {
                body.extend_from_slice(&off.to_le_bytes());
            }
            body.extend_from_slice(&data);
            chunk(RES_STRING_POOL_TYPE, &hdr, &body)
        };

        let mut body = Vec::new();
        body.extend_from_slice(&build_pool_with_raw(&cesu8_bytes, 2));
        body.extend_from_slice(&chunk(
            RES_XML_RESOURCE_MAP_TYPE,
            &[],
            &ATTR_TEXT.to_le_bytes(),
        ));
        body.extend_from_slice(&start_ns(3, 4));
        body.extend_from_slice(&start_elem(
            NO_INDEX,
            2,
            &[(4, 0, NO_INDEX, TYPE_STRING, 1)],
        ));
        body.extend_from_slice(&end_elem(NO_INDEX, 2));
        body.extend_from_slice(&end_ns(3, 4));
        let xml = chunk(RES_XML_TYPE, &[], &body);
        let tree = inflate_layout(&xml, None).unwrap();
        assert_eq!(tree.text.as_deref(), Some("\u{1F973}"));

        // Lone high surrogate must be rejected with Format("invalid UTF-8 string").
        let mut bad_body = Vec::new();
        bad_body.extend_from_slice(&build_pool_with_raw(&[0xED, 0xA0, 0xBE], 1));
        bad_body.extend_from_slice(&start_elem(NO_INDEX, 2, &[]));
        bad_body.extend_from_slice(&end_elem(NO_INDEX, 2));
        let bad_xml = chunk(RES_XML_TYPE, &[], &bad_body);
        assert_eq!(
            inflate_layout(&bad_xml, None),
            Err(AxmlError::Format("invalid UTF-8 string"))
        );
    }

    #[test]
    fn captures_mapped_resource_references_in_element_preorder() {
        let strings = [
            "id",
            "icon",
            "fallback",
            "unmapped",
            "app",
            "http://schemas.android.com/apk/res-auto",
            "FrameLayout",
            "example.Badge",
        ];
        let icon = 0x7f04_002au32;
        let map = [ATTR_ID, icon, icon + 1].map(u32::to_le_bytes).concat();
        let mut body = string_pool(&strings, false, true);
        body.extend(chunk(RES_XML_RESOURCE_MAP_TYPE, &[], &map));
        body.extend(start_ns(4, 5));
        body.extend(start_elem(NO_INDEX, 6, &[]));
        body.extend(start_elem(
            NO_INDEX,
            7,
            &[
                (NO_INDEX, 0, NO_INDEX, TYPE_REFERENCE, 0x7f09_0001),
                (5, 1, NO_INDEX, TYPE_REFERENCE, 0x7f08_0012),
                (5, 2, NO_INDEX, TYPE_REFERENCE, 0),
                (5, 3, NO_INDEX, TYPE_REFERENCE, 0x7f08_0013),
            ],
        ));
        body.extend(start_elem(
            NO_INDEX,
            7,
            &[
                (5, 1, NO_INDEX, TYPE_INT_DEC, 42),
                (5, 2, NO_INDEX, TYPE_REFERENCE, 0x7f08_0014),
            ],
        ));
        body.extend(end_elem(NO_INDEX, 7));
        body.extend(end_elem(NO_INDEX, 7));
        body.extend(end_elem(NO_INDEX, 6));
        body.extend(end_ns(4, 5));
        let xml = chunk(RES_XML_TYPE, &[], &body);
        assert_eq!(
            resource_attrs_preorder(&xml).unwrap(),
            vec![
                vec![],
                vec![(ATTR_ID, 0x7f09_0001), (icon, 0x7f08_0012)],
                vec![(icon + 1, 0x7f08_0014)],
            ]
        );
        assert!(resource_attrs_preorder(&xml[..xml.len() - 1]).is_err());
    }

    #[test]
    fn ignores_non_android_namespace_attributes_sharing_resource_map_ids() {
        const TOOLS_NS: &str = "http://schemas.android.com/tools";
        let strings = [
            "id",
            "text",
            "orientation",
            "layout_width",
            "layout_height",
            "android",
            ANDROID_NS,
            "tools",
            TOOLS_NS,
            "TextView",
            "android_val",
            "tools_val",
        ];
        let mut map_bytes = Vec::new();
        for id in [
            ATTR_ID,
            ATTR_TEXT,
            ATTR_ORIENTATION,
            ATTR_LAYOUT_WIDTH,
            ATTR_LAYOUT_HEIGHT,
        ] {
            map_bytes.extend_from_slice(&id.to_le_bytes());
        }
        let mut body = Vec::new();
        body.extend_from_slice(&string_pool(&strings, false, true));
        body.extend_from_slice(&chunk(RES_XML_RESOURCE_MAP_TYPE, &[], &map_bytes));
        body.extend_from_slice(&start_ns(5, 6));
        body.extend_from_slice(&start_ns(7, 8));
        body.extend_from_slice(&start_elem(
            NO_INDEX,
            9,
            &[
                (6, 0, NO_INDEX, TYPE_REFERENCE, 0x7f03_0001),
                (8, 0, NO_INDEX, TYPE_REFERENCE, 0x7f03_0099),
                (6, 1, NO_INDEX, TYPE_STRING, 10),
                (8, 1, NO_INDEX, TYPE_STRING, 11),
                (6, 2, NO_INDEX, TYPE_INT_DEC, 1),
                (8, 2, NO_INDEX, TYPE_INT_DEC, 0),
                (6, 3, NO_INDEX, TYPE_INT_DEC, (-1i32) as u32),
                (8, 3, NO_INDEX, TYPE_INT_DEC, (-2i32) as u32),
                (8, 4, NO_INDEX, TYPE_INT_DEC, (-1i32) as u32),
            ],
        ));
        body.extend_from_slice(&end_elem(NO_INDEX, 9));
        body.extend_from_slice(&end_ns(7, 8));
        body.extend_from_slice(&end_ns(5, 6));

        let xml = chunk(RES_XML_TYPE, &[], &body);
        let tree = inflate_layout(&xml, None).unwrap();
        assert_eq!(tree.id, Some(0x7f03_0001));
        assert_eq!(tree.text.as_deref(), Some("android_val"));
        assert_eq!(tree.orientation.as_deref(), Some("vertical"));
        assert_eq!(tree.layout_width.as_deref(), Some("match_parent"));
        assert_eq!(tree.layout_height, None);
    }

    #[test]
    fn inflates_include_merge_stripped_android_ns_viewstub_bindings_and_rejects_cycles() {
        // Stripped android namespace (NO_INDEX) with RES_XML_RESOURCE_MAP_TYPE IDs:
        // 0: "id" (ATTR_ID), 1: "text" (ATTR_TEXT), 2: "layout" (ATTR_LAYOUT),
        // 3: "inflatedId" (ATTR_INFLATED_ID), 4: "layout_width" (ATTR_LAYOUT_WIDTH),
        // 5: "layout_height" (ATTR_LAYOUT_HEIGHT), 6: "layout" (unnamespaced include attr, res_id=0),
        // 7: "LinearLayout", 8: "include", 9: "merge", 10: "TextView", 11: "FrameLayout",
        // 12: "ViewStub", 13: "MergedHello", 14: "CardBody"
        let strings = [
            "id",
            "text",
            "layout",
            "inflatedId",
            "layout_width",
            "layout_height",
            "layout",
            "LinearLayout",
            "include",
            "merge",
            "TextView",
            "FrameLayout",
            "ViewStub",
            "MergedHello",
            "CardBody",
        ];
        let mut map_bytes = Vec::new();
        for id in [
            ATTR_ID,
            ATTR_TEXT,
            ATTR_LAYOUT,
            ATTR_INFLATED_ID,
            ATTR_LAYOUT_WIDTH,
            ATTR_LAYOUT_HEIGHT,
            0,
        ] {
            map_bytes.extend_from_slice(&id.to_le_bytes());
        }
        let res_map_chunk = chunk(RES_XML_RESOURCE_MAP_TYPE, &[], &map_bytes);
        let pool_chunk = string_pool(&strings, false, true);

        // Included layout 0x7f0c0010: <merge><TextView id=0x7f090001 text="MergedHello"/></merge>
        let inc_merge = {
            let mut b = Vec::new();
            b.extend_from_slice(&pool_chunk);
            b.extend_from_slice(&res_map_chunk);
            b.extend_from_slice(&start_elem(NO_INDEX, 9, &[]));
            b.extend_from_slice(&start_elem(
                NO_INDEX,
                10,
                &[
                    (NO_INDEX, 0, NO_INDEX, TYPE_REFERENCE, 0x7f09_0001),
                    (NO_INDEX, 1, NO_INDEX, TYPE_STRING, 13),
                ],
            ));
            b.extend_from_slice(&end_elem(NO_INDEX, 10));
            b.extend_from_slice(&end_elem(NO_INDEX, 9));
            chunk(RES_XML_TYPE, &[], &b)
        };

        // Included layout 0x7f0c0011: <FrameLayout id=0x7f090002 text="CardBody"/>
        let inc_card = {
            let mut b = Vec::new();
            b.extend_from_slice(&pool_chunk);
            b.extend_from_slice(&res_map_chunk);
            b.extend_from_slice(&start_elem(
                NO_INDEX,
                11,
                &[
                    (NO_INDEX, 0, NO_INDEX, TYPE_REFERENCE, 0x7f09_0002),
                    (NO_INDEX, 1, NO_INDEX, TYPE_STRING, 14),
                ],
            ));
            b.extend_from_slice(&end_elem(NO_INDEX, 11));
            chunk(RES_XML_TYPE, &[], &b)
        };

        // Main layout: <LinearLayout><include layout=0x7f0c0010/><include id=0x7f090099 layout=0x7f0c0011/><ViewStub id=0x7f090050 layout=0x7f0c0055 inflatedId=0x7f090051/></LinearLayout>
        let main_xml = {
            let mut b = Vec::new();
            b.extend_from_slice(&pool_chunk);
            b.extend_from_slice(&res_map_chunk);
            b.extend_from_slice(&start_elem(
                NO_INDEX,
                7,
                &[
                    (NO_INDEX, 4, NO_INDEX, TYPE_INT_DEC, (-1i32) as u32),
                    (NO_INDEX, 5, NO_INDEX, TYPE_INT_DEC, (-2i32) as u32),
                ],
            ));
            b.extend_from_slice(&start_elem(
                NO_INDEX,
                8,
                &[(NO_INDEX, 6, NO_INDEX, TYPE_REFERENCE, 0x7f0c_0010)],
            ));
            b.extend_from_slice(&end_elem(NO_INDEX, 8));
            b.extend_from_slice(&start_elem(
                NO_INDEX,
                8,
                &[
                    (NO_INDEX, 0, NO_INDEX, TYPE_REFERENCE, 0x7f09_0099),
                    (NO_INDEX, 6, NO_INDEX, TYPE_REFERENCE, 0x7f0c_0011),
                ],
            ));
            b.extend_from_slice(&end_elem(NO_INDEX, 8));
            b.extend_from_slice(&start_elem(
                NO_INDEX,
                12,
                &[
                    (NO_INDEX, 0, NO_INDEX, TYPE_REFERENCE, 0x7f09_0050),
                    (NO_INDEX, 2, NO_INDEX, TYPE_REFERENCE, 0x7f0c_0055),
                    (NO_INDEX, 3, NO_INDEX, TYPE_REFERENCE, 0x7f09_0051),
                ],
            ));
            b.extend_from_slice(&end_elem(NO_INDEX, 12));
            b.extend_from_slice(&end_elem(NO_INDEX, 7));
            chunk(RES_XML_TYPE, &[], &b)
        };

        let (tree, stubs) = inflate_layout_with_includes(&main_xml, None, |id| match id {
            0x7f0c_0010 => Ok(Some(inc_merge.clone())),
            0x7f0c_0011 => Ok(Some(inc_card.clone())),
            _ => Ok(None),
        })
        .unwrap();
        assert_eq!(tree.tag, "LinearLayout");
        assert_eq!(tree.layout_width.as_deref(), Some("match_parent"));
        assert_eq!(tree.layout_height.as_deref(), Some("wrap_content"));
        assert_eq!(tree.children.len(), 3);
        assert_eq!(tree.children[0].tag, "TextView");
        assert_eq!(tree.children[0].id, Some(0x7f09_0001));
        assert_eq!(tree.children[0].text.as_deref(), Some("MergedHello"));
        assert_eq!(tree.children[1].tag, "FrameLayout");
        assert_eq!(tree.children[1].id, Some(0x7f09_0099));
        assert_eq!(tree.children[1].text.as_deref(), Some("CardBody"));
        assert_eq!(
            stubs,
            vec![ViewStubBinding {
                stub_id: 0x7f09_0050,
                layout_res: 0x7f0c_0055,
                inflated_id: Some(0x7f09_0051),
            }]
        );

        // <include android:id="0x7f09_00aa" layout="0x7f0c_0012" /> overriding a root <ViewStub>
        // without an inner android:id must propagate 0x7f09_00aa into ViewStubBinding.stub_id,
        // and peek_root_tag must identify root element names in O(1).
        let inc_stub = {
            let mut b = Vec::new();
            b.extend_from_slice(&pool_chunk);
            b.extend_from_slice(&res_map_chunk);
            b.extend_from_slice(&start_elem(
                NO_INDEX,
                12,
                &[
                    (NO_INDEX, 2, NO_INDEX, TYPE_REFERENCE, 0x7f0c_0055),
                    (NO_INDEX, 3, NO_INDEX, TYPE_REFERENCE, 0x7f09_0051),
                ],
            ));
            b.extend_from_slice(&end_elem(NO_INDEX, 12));
            chunk(RES_XML_TYPE, &[], &b)
        };
        assert_eq!(peek_root_tag(&inc_stub).as_deref(), Some("ViewStub"));
        let inc_stub_parent = {
            let mut b = Vec::new();
            b.extend_from_slice(&pool_chunk);
            b.extend_from_slice(&res_map_chunk);
            b.extend_from_slice(&start_elem(NO_INDEX, 7, &[]));
            b.extend_from_slice(&start_elem(
                NO_INDEX,
                8,
                &[
                    (NO_INDEX, 0, NO_INDEX, TYPE_REFERENCE, 0x7f09_00aa),
                    (NO_INDEX, 6, NO_INDEX, TYPE_REFERENCE, 0x7f0c_0012),
                ],
            ));
            b.extend_from_slice(&end_elem(NO_INDEX, 8));
            b.extend_from_slice(&end_elem(NO_INDEX, 7));
            chunk(RES_XML_TYPE, &[], &b)
        };
        let (stub_tree, overridden_stubs) =
            inflate_layout_with_includes(&inc_stub_parent, None, |id| match id {
                0x7f0c_0012 => Ok(Some(inc_stub.clone())),
                _ => Ok(None),
            })
            .unwrap();
        assert_eq!(stub_tree.children[0].id, Some(0x7f09_00aa));
        assert_eq!(
            overridden_stubs,
            vec![ViewStubBinding {
                stub_id: 0x7f09_00aa,
                layout_res: 0x7f0c_0055,
                inflated_id: Some(0x7f09_0051),
            }]
        );

        // Cyclic include (0x7f0c0020 -> 0x7f0c0021 -> 0x7f0c0020) must be rejected.
        let make_cycle_doc = |target: u32| {
            let mut b = Vec::new();
            b.extend_from_slice(&pool_chunk);
            b.extend_from_slice(&res_map_chunk);
            b.extend_from_slice(&start_elem(NO_INDEX, 7, &[]));
            b.extend_from_slice(&start_elem(
                NO_INDEX,
                8,
                &[(NO_INDEX, 6, NO_INDEX, TYPE_REFERENCE, target)],
            ));
            b.extend_from_slice(&end_elem(NO_INDEX, 8));
            b.extend_from_slice(&end_elem(NO_INDEX, 7));
            chunk(RES_XML_TYPE, &[], &b)
        };
        let cyc_a = make_cycle_doc(0x7f0c_0021);
        let cyc_b = make_cycle_doc(0x7f0c_0020);
        let err = inflate_layout_with_includes(&cyc_a, None, |id| match id {
            0x7f0c_0020 => Ok(Some(cyc_a.clone())),
            0x7f0c_0021 => Ok(Some(cyc_b.clone())),
            _ => Ok(None),
        })
        .unwrap_err();
        assert_eq!(err, AxmlError::Limit("XML include depth"));
    }

    #[test]
    fn parses_visibility_enums_hint_and_filters_gone_texts() {
        let strings = [
            "text",
            "hint",
            "visibility",
            "android",
            ANDROID_NS,
            "LinearLayout",
            "EditText",
            "Button",
            "Search or type URL",
            "AI Mode",
            "Go",
            "gone",
        ];
        let mut map_bytes = Vec::new();
        for id in [ATTR_TEXT, ATTR_HINT, ATTR_VISIBILITY] {
            map_bytes.extend_from_slice(&id.to_le_bytes());
        }
        let mut body = Vec::new();
        body.extend_from_slice(&string_pool(&strings, false, true));
        body.extend_from_slice(&chunk(RES_XML_RESOURCE_MAP_TYPE, &[], &map_bytes));
        body.extend_from_slice(&start_ns(3, 4));
        body.extend_from_slice(&start_elem(NO_INDEX, 5, &[]));
        // Child 0: visible EditText with hint="Search or type URL"
        body.extend_from_slice(&start_elem(
            NO_INDEX,
            6,
            &[(4, 1, NO_INDEX, TYPE_STRING, 8)],
        ));
        body.extend_from_slice(&end_elem(NO_INDEX, 6));
        // Child 1: GONE Button via AOSP enum value 2 ("AI Mode")
        body.extend_from_slice(&start_elem(
            NO_INDEX,
            7,
            &[
                (4, 0, NO_INDEX, TYPE_STRING, 9),
                (4, 2, NO_INDEX, TYPE_INT_DEC, 2),
            ],
        ));
        body.extend_from_slice(&end_elem(NO_INDEX, 7));
        // Child 2: INVISIBLE Button via AOSP enum value 1 ("Go")
        body.extend_from_slice(&start_elem(
            NO_INDEX,
            7,
            &[
                (4, 0, NO_INDEX, TYPE_STRING, 10),
                (4, 2, NO_INDEX, TYPE_INT_DEC, 1),
            ],
        ));
        body.extend_from_slice(&end_elem(NO_INDEX, 7));
        // Child 3: GONE Button via string "gone"
        body.extend_from_slice(&start_elem(
            NO_INDEX,
            7,
            &[(4, 2, NO_INDEX, TYPE_STRING, 11)],
        ));
        body.extend_from_slice(&end_elem(NO_INDEX, 7));
        body.extend_from_slice(&end_elem(NO_INDEX, 5));
        body.extend_from_slice(&end_ns(3, 4));

        let xml = chunk(RES_XML_TYPE, &[], &body);
        let tree = inflate_layout(&xml, None).unwrap();
        assert_eq!(tree.children.len(), 4);
        assert_eq!(tree.children[0].visibility, VISIBILITY_VISIBLE);
        assert_eq!(tree.children[0].hint.as_deref(), Some("Search or type URL"));
        assert_eq!(tree.children[1].visibility, VISIBILITY_GONE);
        assert_eq!(tree.children[2].visibility, VISIBILITY_INVISIBLE);
        assert_eq!(tree.children[3].visibility, VISIBILITY_GONE);
        // GONE child ("AI Mode") must be excluded from first_text() and collect_texts().
        assert_eq!(tree.first_text(), Some("Go"));
        assert_eq!(tree.collect_texts(), vec!["Go"]);

        // <include android:visibility="visible"/> must override an included GONE root,
        // and <include android:visibility="gone"/> on a <merge> must override INVISIBLE children.
        let inc_strings = [
            "visibility",
            "layout",
            "android",
            ANDROID_NS,
            "LinearLayout",
            "include",
            "merge",
            "Button",
        ];
        let mut inc_map = Vec::new();
        for id in [ATTR_VISIBILITY, 0] {
            inc_map.extend_from_slice(&id.to_le_bytes());
        }
        let inc_pool = string_pool(&inc_strings, false, true);
        let inc_res_map = chunk(RES_XML_RESOURCE_MAP_TYPE, &[], &inc_map);
        // Included layout 0x7f0c0100: root Button with android:visibility="gone" (2)
        let hidden_child_doc = {
            let mut b = Vec::new();
            b.extend_from_slice(&inc_pool);
            b.extend_from_slice(&inc_res_map);
            b.extend_from_slice(&start_ns(2, 3));
            b.extend_from_slice(&start_elem(
                NO_INDEX,
                7,
                &[(3, 0, NO_INDEX, TYPE_INT_DEC, 2)],
            ));
            b.extend_from_slice(&end_elem(NO_INDEX, 7));
            b.extend_from_slice(&end_ns(2, 3));
            chunk(RES_XML_TYPE, &[], &b)
        };
        // Included layout 0x7f0c0101: <merge> with an INVISIBLE (1) Button child
        let merge_invis_doc = {
            let mut b = Vec::new();
            b.extend_from_slice(&inc_pool);
            b.extend_from_slice(&inc_res_map);
            b.extend_from_slice(&start_ns(2, 3));
            b.extend_from_slice(&start_elem(NO_INDEX, 6, &[]));
            b.extend_from_slice(&start_elem(
                NO_INDEX,
                7,
                &[(3, 0, NO_INDEX, TYPE_INT_DEC, 1)],
            ));
            b.extend_from_slice(&end_elem(NO_INDEX, 7));
            b.extend_from_slice(&end_elem(NO_INDEX, 6));
            b.extend_from_slice(&end_ns(2, 3));
            chunk(RES_XML_TYPE, &[], &b)
        };
        let parent_doc = {
            let mut b = Vec::new();
            b.extend_from_slice(&inc_pool);
            b.extend_from_slice(&inc_res_map);
            b.extend_from_slice(&start_ns(2, 3));
            b.extend_from_slice(&start_elem(NO_INDEX, 4, &[]));
            // <include layout="0x7f0c0100" android:visibility="visible" (0) />
            b.extend_from_slice(&start_elem(
                NO_INDEX,
                5,
                &[
                    (3, 0, NO_INDEX, TYPE_INT_DEC, 0),
                    (NO_INDEX, 1, NO_INDEX, TYPE_REFERENCE, 0x7f0c_0100),
                ],
            ));
            b.extend_from_slice(&end_elem(NO_INDEX, 5));
            // <include layout="0x7f0c0101" android:visibility="gone" (2) />
            b.extend_from_slice(&start_elem(
                NO_INDEX,
                5,
                &[
                    (3, 0, NO_INDEX, TYPE_INT_DEC, 2),
                    (NO_INDEX, 1, NO_INDEX, TYPE_REFERENCE, 0x7f0c_0101),
                ],
            ));
            b.extend_from_slice(&end_elem(NO_INDEX, 5));
            b.extend_from_slice(&end_elem(NO_INDEX, 4));
            b.extend_from_slice(&end_ns(2, 3));
            chunk(RES_XML_TYPE, &[], &b)
        };
        let (inc_tree, _) = inflate_layout_with_includes(&parent_doc, None, |id| match id {
            0x7f0c_0100 => Ok(Some(hidden_child_doc.clone())),
            0x7f0c_0101 => Ok(Some(merge_invis_doc.clone())),
            _ => Ok(None),
        })
        .unwrap();
        assert_eq!(inc_tree.children.len(), 2);
        assert_eq!(inc_tree.children[0].visibility, VISIBILITY_VISIBLE);
        assert_eq!(inc_tree.children[1].visibility, VISIBILITY_GONE);
    }
}
