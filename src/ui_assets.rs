//! Clean-room bounded decoder for APK visual assets (`0` external crates):
//! - PNG bitmaps (`IHDR`, `PLTE`, `tRNS`, `IDAT`, `npTc` 9-patch border crop)
//! - Android compiled binary XML `<shape>`, `<selector>`/`<ripple>`/`<layer-list>`,
//!   color-state-lists, and `<vector>` SVG `pathData` rasterization.

use crate::arsc_label::decode_arsc_color;
use crate::deflate::inflate_raw;
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiBitmap {
    pub width: u32,
    pub height: u32,
    pub rgba: Arc<[u8]>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ResolvedDrawable {
    pub fill_rgba: Option<[u8; 4]>,
    pub stroke: Option<([u8; 4], u16)>,
    pub corner_radius_px: Option<u16>,
    pub bitmap: Option<UiBitmap>,
}

fn adler32(bytes: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in bytes {
        a = (a + u32::from(byte)) % MOD;
        b = (b + a) % MOD;
    }
    (b << 16) | a
}

fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let ai = i32::from(a);
    let bi = i32::from(b);
    let ci = i32::from(c);
    let p = ai + bi - ci;
    let pa = (p - ai).abs();
    let pb = (p - bi).abs();
    let pc = (p - ci).abs();
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

/// Decode a bounded PNG byte slice (non-interlaced, bit depth 1/2/4/8, color types 0/2/3/4/6)
/// into top-down RGBA8 pixels. If an Android 9-patch `npTc` chunk is present, crops the 1px
/// guide border.
pub fn decode_png_rgba8(bytes: &[u8]) -> Option<UiBitmap> {
    const SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if bytes.len() < 33 || &bytes[..8] != SIG {
        return None;
    }
    let mut pos = 8usize;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut bit_depth = 0u8;
    let mut color_type = 0u8;
    let mut has_ihdr = false;
    let mut is_nine_patch = false;
    let mut palette: Vec<[u8; 3]> = Vec::new();
    let mut trns: Vec<u8> = Vec::new();
    let mut idat: Vec<u8> = Vec::new();

    while pos + 12 <= bytes.len() {
        let len = u32::from_be_bytes(bytes[pos..pos + 4].try_into().ok()?) as usize;
        let kind = &bytes[pos + 4..pos + 8];
        let data_start = pos + 8;
        let data_end = data_start.checked_add(len)?;
        let crc_end = data_end.checked_add(4)?;
        if crc_end > bytes.len() {
            return None;
        }
        let data = &bytes[data_start..data_end];
        match kind {
            b"IHDR" => {
                if len != 13 {
                    return None;
                }
                width = u32::from_be_bytes(data[0..4].try_into().ok()?);
                height = u32::from_be_bytes(data[4..8].try_into().ok()?);
                bit_depth = data[8];
                color_type = data[9];
                let comp = data[10];
                let filt = data[11];
                let interlace = data[12];
                if width == 0
                    || height == 0
                    || width > 2048
                    || height > 2048
                    || u64::from(width) * u64::from(height) > 2_097_152
                    || comp != 0
                    || filt != 0
                    || interlace != 0
                {
                    return None;
                }
                has_ihdr = true;
            }
            b"PLTE" => {
                if len % 3 != 0 || len > 256 * 3 {
                    return None;
                }
                palette.clear();
                for chunk in data.chunks_exact(3) {
                    palette.push([chunk[0], chunk[1], chunk[2]]);
                }
            }
            b"tRNS" => {
                trns = data.to_vec();
            }
            b"npTc" => {
                is_nine_patch = true;
            }
            b"IDAT" => {
                if idat.len().saturating_add(len) > 8 * 1024 * 1024 {
                    return None;
                }
                idat.extend_from_slice(data);
            }
            b"IEND" => break,
            _ => {}
        }
        pos = crc_end;
    }

    if !has_ihdr || idat.len() < 6 {
        return None;
    }
    let cmf = idat[0];
    let flg = idat[1];
    if (cmf & 0x0f) != 8 || (u16::from(cmf) * 256 + u16::from(flg)) % 31 != 0 || (flg & 0x20) != 0 {
        return None;
    }
    let expected_adler = u32::from_be_bytes(idat[idat.len() - 4..].try_into().ok()?);
    let deflate_body = &idat[2..idat.len() - 4];

    let (channels, valid_depth) = match (color_type, bit_depth) {
        (0, 1 | 2 | 4 | 8) => (1usize, true),
        (2, 8) => (3usize, true),
        (3, 1 | 2 | 4 | 8) => (1usize, true),
        (4, 8) => (2usize, true),
        (6, 8) => (4usize, true),
        _ => (0, false),
    };
    if !valid_depth {
        return None;
    }
    let bpp = ((channels * usize::from(bit_depth)) + 7) / 8;
    let row_bytes = ((usize::try_from(width).ok()? * channels * usize::from(bit_depth)) + 7) / 8;
    let stride = row_bytes.checked_add(1)?;
    let expected_raw = stride.checked_mul(usize::try_from(height).ok()?)?;
    let raw = inflate_raw(deflate_body, expected_raw).ok()?;
    if raw.len() != expected_raw || adler32(&raw) != expected_adler {
        return None;
    }

    let mut prev = vec![0u8; row_bytes];
    let mut cur = vec![0u8; row_bytes];
    let mut rgba = vec![0u8; (width as usize) * (height as usize) * 4];
    for y in 0..(height as usize) {
        let row_in = &raw[y * stride..(y + 1) * stride];
        let filter = row_in[0];
        let src = &row_in[1..];
        match filter {
            0 => cur.copy_from_slice(src),
            1 => {
                for i in 0..row_bytes {
                    let left = if i >= bpp { cur[i - bpp] } else { 0 };
                    cur[i] = src[i].wrapping_add(left);
                }
            }
            2 => {
                for i in 0..row_bytes {
                    cur[i] = src[i].wrapping_add(prev[i]);
                }
            }
            3 => {
                for i in 0..row_bytes {
                    let left = if i >= bpp { cur[i - bpp] } else { 0 };
                    let avg = ((u16::from(left) + u16::from(prev[i])) / 2) as u8;
                    cur[i] = src[i].wrapping_add(avg);
                }
            }
            4 => {
                for i in 0..row_bytes {
                    let left = if i >= bpp { cur[i - bpp] } else { 0 };
                    let up = prev[i];
                    let ul = if i >= bpp { prev[i - bpp] } else { 0 };
                    cur[i] = src[i].wrapping_add(paeth(left, up, ul));
                }
            }
            _ => return None,
        }
        let dst_row = &mut rgba[y * (width as usize) * 4..(y + 1) * (width as usize) * 4];
        match color_type {
            6 => dst_row.copy_from_slice(&cur),
            2 => {
                for x in 0..(width as usize) {
                    let s = &cur[x * 3..x * 3 + 3];
                    let d = &mut dst_row[x * 4..x * 4 + 4];
                    d[0] = s[0];
                    d[1] = s[1];
                    d[2] = s[2];
                    d[3] = 255;
                }
            }
            4 => {
                for x in 0..(width as usize) {
                    let g = cur[x * 2];
                    let a = cur[x * 2 + 1];
                    let d = &mut dst_row[x * 4..x * 4 + 4];
                    d[0] = g;
                    d[1] = g;
                    d[2] = g;
                    d[3] = a;
                }
            }
            0 => {
                let max_v = ((1u32 << bit_depth) - 1) as u32;
                for x in 0..(width as usize) {
                    let idx = read_packed_sample(&cur, x, bit_depth);
                    let g = ((u32::from(idx) * 255) / max_v) as u8;
                    let d = &mut dst_row[x * 4..x * 4 + 4];
                    d[0] = g;
                    d[1] = g;
                    d[2] = g;
                    d[3] = 255;
                }
            }
            3 => {
                for x in 0..(width as usize) {
                    let idx = usize::from(read_packed_sample(&cur, x, bit_depth));
                    let rgb = palette.get(idx).copied().unwrap_or([0, 0, 0]);
                    let a = trns.get(idx).copied().unwrap_or(255);
                    let d = &mut dst_row[x * 4..x * 4 + 4];
                    d[0] = rgb[0];
                    d[1] = rgb[1];
                    d[2] = rgb[2];
                    d[3] = a;
                }
            }
            _ => return None,
        }
        std::mem::swap(&mut prev, &mut cur);
    }

    if is_nine_patch && width >= 3 && height >= 3 {
        let nw = width - 2;
        let nh = height - 2;
        let mut cropped = vec![0u8; (nw as usize) * (nh as usize) * 4];
        for y in 0..(nh as usize) {
            let src_start = ((y + 1) * (width as usize) + 1) * 4;
            let dst_start = y * (nw as usize) * 4;
            let len = (nw as usize) * 4;
            cropped[dst_start..dst_start + len].copy_from_slice(&rgba[src_start..src_start + len]);
        }
        return Some(UiBitmap {
            width: nw,
            height: nh,
            rgba: Arc::from(cropped),
        });
    }

    Some(UiBitmap {
        width,
        height,
        rgba: Arc::from(rgba),
    })
}

fn read_packed_sample(row: &[u8], x: usize, bit_depth: u8) -> u8 {
    match bit_depth {
        8 => row[x],
        4 => {
            let b = row[x / 2];
            if x % 2 == 0 { b >> 4 } else { b & 0x0f }
        }
        2 => {
            let b = row[x / 4];
            let shift = 6 - (x % 4) * 2;
            (b >> shift) & 0x03
        }
        1 => {
            let b = row[x / 8];
            let shift = 7 - (x % 8);
            (b >> shift) & 0x01
        }
        _ => 0,
    }
}

// -----------------------------------------------------------------------------
// Clean-room AXML `<shape>`, `<vector>`, wrapper drawable & color-state-list
// -----------------------------------------------------------------------------

const RES_XML_TYPE: u16 = 0x0003;
const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_XML_RESOURCE_MAP_TYPE: u16 = 0x0180;
const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
const RES_XML_END_ELEMENT_TYPE: u16 = 0x0103;
const NO_INDEX: u32 = u32::MAX;

const TYPE_REFERENCE: u8 = 0x01;
const TYPE_STRING: u8 = 0x03;
const TYPE_FLOAT: u8 = 0x04;
const TYPE_DIMENSION: u8 = 0x05;
const TYPE_INT_DEC: u8 = 0x10;
const TYPE_INT_HEX: u8 = 0x11;

fn u16_le(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}
fn u32_le(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn parse_string_pool(b: &[u8]) -> Option<Vec<String>> {
    let head = usize::from(u16_le(b, 2)?);
    let count = usize::try_from(u32_le(b, 8)?).ok()?;
    let flags = u32_le(b, 16)?;
    let start = usize::try_from(u32_le(b, 20)?).ok()?;
    let utf8 = (flags & 0x100) != 0;
    if count > 65_536 || start > b.len() {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let off = usize::try_from(u32_le(b, head + i * 4)?).ok()?;
        let mut p = start.checked_add(off)?;
        if utf8 {
            let read_len = |pos: &mut usize| -> Option<usize> {
                let first = usize::from(*b.get(*pos)?);
                *pos += 1;
                if first < 0x80 {
                    Some(first)
                } else {
                    let second = usize::from(*b.get(*pos)?);
                    *pos += 1;
                    Some(((first & 0x7f) << 8) | second)
                }
            };
            let _u16_len = read_len(&mut p)?;
            let byte_len = read_len(&mut p)?;
            let raw = b.get(p..p.checked_add(byte_len)?)?;
            out.push(String::from_utf8_lossy(raw).into_owned());
        } else {
            let first = usize::from(u16_le(b, p)?);
            p += 2;
            let len = if first < 0x8000 {
                first
            } else {
                let second = usize::from(u16_le(b, p)?);
                p += 2;
                ((first & 0x7fff) << 16) | second
            };
            let raw = b.get(p..p.checked_add(len.checked_mul(2)?)?)?;
            let units: Vec<u16> = raw
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            out.push(String::from_utf16_lossy(&units));
        }
    }
    Some(out)
}

struct AxmlAttr<'a> {
    name: &'a str,
    res_id: Option<u32>,
    val_type: u8,
    val_data: u32,
}

fn iter_axml_events(
    xml: &[u8],
    mut on_event: impl FnMut(bool, &str, &[AxmlAttr<'_>]),
) -> Option<()> {
    if xml.len() < 8 || u16_le(xml, 0)? != RES_XML_TYPE {
        return None;
    }
    let top_head = usize::from(u16_le(xml, 2)?);
    let top_size = usize::try_from(u32_le(xml, 4)?).ok()?.min(xml.len());
    let mut pos = top_head;
    let mut sp: Vec<String> = Vec::new();
    let mut res_map: Vec<u32> = Vec::new();
    while pos + 8 <= top_size {
        let kind = u16_le(xml, pos)?;
        let head = usize::from(u16_le(xml, pos + 2)?);
        let size = usize::try_from(u32_le(xml, pos + 4)?).ok()?;
        if size < head || size < 8 || pos.checked_add(size)? > top_size {
            return None;
        }
        let chunk = &xml[pos..pos + size];
        pos += size;
        match kind {
            RES_STRING_POOL_TYPE => {
                sp = parse_string_pool(chunk)?;
            }
            RES_XML_RESOURCE_MAP_TYPE => {
                res_map.clear();
                for c in chunk[head..].chunks_exact(4) {
                    res_map.push(u32::from_le_bytes([c[0], c[1], c[2], c[3]]));
                }
            }
            RES_XML_START_ELEMENT_TYPE => {
                let name_idx = u32_le(chunk, head + 4)?;
                let attr_start = usize::from(u16_le(chunk, head + 8)?);
                let attr_size = usize::from(u16_le(chunk, head + 10)?);
                let attr_count = usize::from(u16_le(chunk, head + 12)?);
                let tag = sp.get(name_idx as usize)?.as_str();
                let mut attrs_buf: Vec<AxmlAttr<'_>> = Vec::with_capacity(attr_count.min(64));
                if attr_size >= 20 && attr_count <= 64 {
                    for i in 0..attr_count {
                        let aoff = head + attr_start + i * attr_size;
                        if aoff + 20 > chunk.len() {
                            break;
                        }
                        let aname_idx = u32_le(chunk, aoff + 4)?;
                        if aname_idx == NO_INDEX {
                            continue;
                        }
                        let aname = match sp.get(aname_idx as usize) {
                            Some(s) => s.as_str(),
                            None => continue,
                        };
                        let res_id = res_map.get(aname_idx as usize).copied();
                        let val_type = chunk[aoff + 15];
                        let val_data = u32_le(chunk, aoff + 16)?;
                        attrs_buf.push(AxmlAttr {
                            name: aname,
                            res_id,
                            val_type,
                            val_data,
                        });
                    }
                }
                on_event(true, tag, &attrs_buf);
            }
            RES_XML_END_ELEMENT_TYPE => {
                let name_idx = u32_le(chunk, head + 4)?;
                if let Some(tag) = sp.get(name_idx as usize) {
                    on_event(false, tag.as_str(), &[]);
                }
            }
            _ => {}
        }
    }
    Some(())
}

fn decode_dim_px(data: u32) -> f32 {
    let mantissa = (data as i32 >> 8) as f32;
    let radix = (data >> 4) & 3;
    let scale = match radix {
        0 => 1.0f32,
        1 => 1.0 / 128.0,
        2 => 1.0 / 32_768.0,
        _ => 1.0 / 8_388_608.0,
    };
    mantissa * scale
}

fn decode_attr_float(val_type: u8, val_data: u32) -> Option<f32> {
    match val_type {
        TYPE_FLOAT => Some(f32::from_bits(val_data)),
        TYPE_DIMENSION => Some(decode_dim_px(val_data)),
        TYPE_INT_DEC | TYPE_INT_HEX => Some((val_data as i32) as f32),
        _ => None,
    }
}

fn decode_attr_color(
    val_type: u8,
    val_data: u32,
    resolve_color: &impl Fn(u32) -> Option<[u8; 4]>,
) -> Option<[u8; 4]> {
    match val_type {
        0x1c..=0x1f => Some(decode_arsc_color(val_type, val_data)),
        TYPE_REFERENCE if val_data != 0 => resolve_color(val_data),
        _ => None,
    }
}

/// Resolve a compiled color-state-list `<selector><item android:color="..."/></selector>` XML
/// to its default `[r, g, b, a]` color.
pub fn resolve_color_state_list_xml(
    xml: &[u8],
    resolve_color: &impl Fn(u32) -> Option<[u8; 4]>,
) -> Option<[u8; 4]> {
    let mut picked = None;
    iter_axml_events(xml, |is_start, tag, attrs| {
        if is_start && tag == "item" {
            for a in attrs {
                if a.name == "color" || a.res_id == Some(0x0101_01a5) {
                    if let Some(c) = decode_attr_color(a.val_type, a.val_data, resolve_color) {
                        picked = Some(c);
                    }
                }
            }
        }
    })?;
    picked
}

/// Decode a compiled drawable XML (`<shape>`, `<vector>`, `<selector>`, `<ripple>`,
/// `<layer-list>`, `<inset>`, `<bitmap>`) into a `ResolvedDrawable`.
pub fn decode_drawable_xml(
    xml: &[u8],
    resolve_color: &impl Fn(u32) -> Option<[u8; 4]>,
    resolve_res: &impl Fn(u32, u8) -> Option<ResolvedDrawable>,
    depth: u8,
) -> Option<ResolvedDrawable> {
    if depth > 6 {
        return None;
    }
    let mut root_tag: Option<String> = None;
    iter_axml_events(xml, |is_start, tag, _| {
        if is_start && root_tag.is_none() {
            root_tag = Some(tag.to_owned());
        }
    })?;
    match root_tag.as_deref()? {
        "shape" => decode_shape_xml(xml, resolve_color),
        "vector" => decode_vector_xml(xml, resolve_color, 48),
        "selector" | "animated-selector" | "ripple" | "layer-list" | "inset" | "scale"
        | "rotate" | "bitmap" => {
            let mut out = ResolvedDrawable::default();
            let mut in_shape = false;
            let mut shape_fill = None;
            let mut shape_stroke = None;
            let mut shape_radius = None;
            let mut ref_ids: Vec<u32> = Vec::new();
            iter_axml_events(xml, |is_start, tag, attrs| {
                if !is_start {
                    if tag == "shape" {
                        in_shape = false;
                    }
                    return;
                }
                match tag {
                    "shape" => {
                        in_shape = true;
                        for a in attrs {
                            if (a.name == "shape" || a.res_id == Some(0x0101_019a))
                                && a.val_data == 1
                            {
                                shape_radius = Some(999);
                            }
                        }
                    }
                    "solid" if in_shape => {
                        for a in attrs {
                            if a.name == "color" || a.res_id == Some(0x0101_01a5) {
                                shape_fill =
                                    decode_attr_color(a.val_type, a.val_data, resolve_color);
                            }
                        }
                    }
                    "corners" if in_shape => {
                        for a in attrs {
                            if a.name == "radius" || a.res_id == Some(0x0101_01a8) {
                                if let Some(r) = decode_attr_float(a.val_type, a.val_data) {
                                    shape_radius = Some(r.max(0.0).min(999.0) as u16);
                                }
                            }
                        }
                    }
                    "stroke" if in_shape => {
                        let mut c = None;
                        let mut w = 1u16;
                        for a in attrs {
                            if a.name == "color" || a.res_id == Some(0x0101_01a5) {
                                c = decode_attr_color(a.val_type, a.val_data, resolve_color);
                            } else if a.name == "width" || a.res_id == Some(0x0101_0159) {
                                if let Some(fw) = decode_attr_float(a.val_type, a.val_data) {
                                    w = fw.max(1.0).min(12.0) as u16;
                                }
                            }
                        }
                        if let Some(col) = c {
                            shape_stroke = Some((col, w));
                        }
                    }
                    "item" | "bitmap" | "inset" | "scale" | "rotate" => {
                        for a in attrs {
                            if matches!(a.name, "drawable" | "src")
                                || matches!(a.res_id, Some(0x0101_0119 | 0x0101_0199))
                            {
                                if a.val_type == TYPE_REFERENCE && a.val_data != 0 {
                                    ref_ids.push(a.val_data);
                                } else if a.val_type >= 0x1c && a.val_type <= 0x1f {
                                    out.fill_rgba = Some(decode_arsc_color(a.val_type, a.val_data));
                                }
                            }
                        }
                    }
                    _ => {}
                }
            })?;
            if shape_fill.is_some() || shape_stroke.is_some() || shape_radius.is_some() {
                out.fill_rgba = out.fill_rgba.or(shape_fill);
                out.stroke = out.stroke.or(shape_stroke);
                out.corner_radius_px = out.corner_radius_px.or(shape_radius);
            }
            for rid in ref_ids.into_iter().rev() {
                if let Some(sub) = resolve_res(rid, depth + 1) {
                    if out.bitmap.is_none() && sub.bitmap.is_some() {
                        out.bitmap = sub.bitmap;
                    }
                    if out.fill_rgba.is_none() && sub.fill_rgba.is_some() {
                        out.fill_rgba = sub.fill_rgba;
                    }
                    if out.stroke.is_none() && sub.stroke.is_some() {
                        out.stroke = sub.stroke;
                    }
                    if out.corner_radius_px.is_none() && sub.corner_radius_px.is_some() {
                        out.corner_radius_px = sub.corner_radius_px;
                    }
                    if out.bitmap.is_some() {
                        break;
                    }
                }
            }
            (out.bitmap.is_some()
                || out.fill_rgba.is_some()
                || out.stroke.is_some()
                || out.corner_radius_px.is_some())
            .then_some(out)
        }
        _ => None,
    }
}

fn decode_shape_xml(
    xml: &[u8],
    resolve_color: &impl Fn(u32) -> Option<[u8; 4]>,
) -> Option<ResolvedDrawable> {
    let mut d = ResolvedDrawable::default();
    iter_axml_events(xml, |is_start, tag, attrs| {
        if !is_start {
            return;
        }
        match tag {
            "shape" => {
                for a in attrs {
                    if (a.name == "shape" || a.res_id == Some(0x0101_019a)) && a.val_data == 1 {
                        d.corner_radius_px = Some(999);
                    }
                }
            }
            "solid" => {
                for a in attrs {
                    if a.name == "color" || a.res_id == Some(0x0101_01a5) {
                        d.fill_rgba = decode_attr_color(a.val_type, a.val_data, resolve_color);
                    }
                }
            }
            "gradient" => {
                if d.fill_rgba.is_none() {
                    for a in attrs {
                        if a.name == "startColor" || a.res_id == Some(0x0101_019d) {
                            d.fill_rgba = decode_attr_color(a.val_type, a.val_data, resolve_color);
                        }
                    }
                }
            }
            "corners" => {
                for a in attrs {
                    if a.name == "radius"
                        || a.name == "topLeftRadius"
                        || a.res_id == Some(0x0101_01a8)
                    {
                        if let Some(r) = decode_attr_float(a.val_type, a.val_data) {
                            d.corner_radius_px = Some(r.max(0.0).min(999.0) as u16);
                        }
                    }
                }
            }
            "stroke" => {
                let mut c = None;
                let mut w = 1u16;
                for a in attrs {
                    if a.name == "color" || a.res_id == Some(0x0101_01a5) {
                        c = decode_attr_color(a.val_type, a.val_data, resolve_color);
                    } else if a.name == "width" || a.res_id == Some(0x0101_0159) {
                        if let Some(fw) = decode_attr_float(a.val_type, a.val_data) {
                            w = fw.max(1.0).min(12.0) as u16;
                        }
                    }
                }
                if let Some(col) = c {
                    d.stroke = Some((col, w));
                }
            }
            _ => {}
        }
    })?;
    (d.fill_rgba.is_some() || d.stroke.is_some() || d.corner_radius_px.is_some()).then_some(d)
}

#[derive(Clone)]
struct VecPath {
    subpaths: Vec<Vec<(f32, f32)>>,
    fill_rgba: Option<[u8; 4]>,
    stroke_rgba: Option<[u8; 4]>,
    stroke_width: f32,
}

fn decode_vector_xml(
    xml: &[u8],
    resolve_color: &impl Fn(u32) -> Option<[u8; 4]>,
    size: u32,
) -> Option<ResolvedDrawable> {
    let mut vw = 24.0f32;
    let mut vh = 24.0f32;
    let mut vec_tint: Option<[u8; 4]> = None;
    let mut paths: Vec<VecPath> = Vec::new();
    let mut tx_stack: Vec<(f32, f32)> = vec![(0.0, 0.0)];

    // We need string pool lookup for `pathData` (TYPE_STRING).
    let top_head = usize::from(u16_le(xml, 2)?);
    let top_size = usize::try_from(u32_le(xml, 4)?).ok()?.min(xml.len());
    let mut pos = top_head;
    let mut sp: Vec<String> = Vec::new();
    let mut res_map: Vec<u32> = Vec::new();
    while pos + 8 <= top_size {
        let kind = u16_le(xml, pos)?;
        let head = usize::from(u16_le(xml, pos + 2)?);
        let csize = usize::try_from(u32_le(xml, pos + 4)?).ok()?;
        if csize < head || csize < 8 || pos.checked_add(csize)? > top_size {
            return None;
        }
        let chunk = &xml[pos..pos + csize];
        pos += csize;
        match kind {
            RES_STRING_POOL_TYPE => sp = parse_string_pool(chunk)?,
            RES_XML_RESOURCE_MAP_TYPE => {
                res_map.clear();
                for c in chunk[head..].chunks_exact(4) {
                    res_map.push(u32::from_le_bytes([c[0], c[1], c[2], c[3]]));
                }
            }
            RES_XML_START_ELEMENT_TYPE => {
                let name_idx = u32_le(chunk, head + 4)?;
                let attr_start = usize::from(u16_le(chunk, head + 8)?);
                let attr_size = usize::from(u16_le(chunk, head + 10)?);
                let attr_count = usize::from(u16_le(chunk, head + 12)?);
                let tag = sp.get(name_idx as usize)?.as_str();
                match tag {
                    "vector" => {
                        for i in 0..attr_count {
                            let aoff = head + attr_start + i * attr_size;
                            if aoff + 20 > chunk.len() {
                                break;
                            }
                            let an = sp.get(u32_le(chunk, aoff + 4)? as usize)?.as_str();
                            let vt = chunk[aoff + 15];
                            let vd = u32_le(chunk, aoff + 16)?;
                            if an == "viewportWidth" {
                                if let Some(v) = decode_attr_float(vt, vd)
                                    && v > 0.0
                                {
                                    vw = v;
                                }
                            } else if an == "viewportHeight" {
                                if let Some(v) = decode_attr_float(vt, vd)
                                    && v > 0.0
                                {
                                    vh = v;
                                }
                            } else if an == "tint" {
                                vec_tint = decode_attr_color(vt, vd, resolve_color);
                            }
                        }
                    }
                    "group" => {
                        let (mut gx, mut gy) = tx_stack.last().copied().unwrap_or((0.0, 0.0));
                        for i in 0..attr_count {
                            let aoff = head + attr_start + i * attr_size;
                            if aoff + 20 > chunk.len() {
                                break;
                            }
                            let an = sp.get(u32_le(chunk, aoff + 4)? as usize)?.as_str();
                            let vt = chunk[aoff + 15];
                            let vd = u32_le(chunk, aoff + 16)?;
                            if an == "translateX" {
                                gx += decode_attr_float(vt, vd).unwrap_or(0.0);
                            } else if an == "translateY" {
                                gy += decode_attr_float(vt, vd).unwrap_or(0.0);
                            }
                        }
                        tx_stack.push((gx, gy));
                    }
                    "path" if paths.len() < 64 => {
                        let mut path_data: Option<&str> = None;
                        let mut fill_rgba: Option<[u8; 4]> = None;
                        let mut stroke_rgba: Option<[u8; 4]> = None;
                        let mut stroke_width = 0.0f32;
                        let mut fill_alpha = 1.0f32;
                        let mut stroke_alpha = 1.0f32;
                        for i in 0..attr_count {
                            let aoff = head + attr_start + i * attr_size;
                            if aoff + 20 > chunk.len() {
                                break;
                            }
                            let an = sp.get(u32_le(chunk, aoff + 4)? as usize)?.as_str();
                            let vt = chunk[aoff + 15];
                            let vd = u32_le(chunk, aoff + 16)?;
                            match an {
                                "pathData" if vt == TYPE_STRING => {
                                    path_data = sp.get(vd as usize).map(String::as_str);
                                }
                                "fillColor" => {
                                    fill_rgba = decode_attr_color(vt, vd, resolve_color);
                                }
                                "strokeColor" => {
                                    stroke_rgba = decode_attr_color(vt, vd, resolve_color);
                                }
                                "strokeWidth" => {
                                    stroke_width = decode_attr_float(vt, vd).unwrap_or(0.0);
                                }
                                "fillAlpha" => {
                                    fill_alpha =
                                        decode_attr_float(vt, vd).unwrap_or(1.0).clamp(0.0, 1.0);
                                }
                                "strokeAlpha" => {
                                    stroke_alpha =
                                        decode_attr_float(vt, vd).unwrap_or(1.0).clamp(0.0, 1.0);
                                }
                                _ => {}
                            }
                        }
                        if let Some(pd) = path_data {
                            let (gx, gy) = tx_stack.last().copied().unwrap_or((0.0, 0.0));
                            let subpaths = parse_svg_path(pd, gx, gy);
                            if !subpaths.is_empty() {
                                let apply_alpha = |c: [u8; 4], a: f32| -> [u8; 4] {
                                    [c[0], c[1], c[2], (f32::from(c[3]) * a).round() as u8]
                                };
                                let fill_rgba = fill_rgba.map(|c| apply_alpha(c, fill_alpha));
                                let stroke_rgba = stroke_rgba.map(|c| apply_alpha(c, stroke_alpha));
                                paths.push(VecPath {
                                    subpaths,
                                    fill_rgba,
                                    stroke_rgba,
                                    stroke_width,
                                });
                            }
                        }
                    }
                    _ => {}
                }
            }
            RES_XML_END_ELEMENT_TYPE => {
                let name_idx = u32_le(chunk, head + 4)?;
                if sp.get(name_idx as usize).map(String::as_str) == Some("group")
                    && tx_stack.len() > 1
                {
                    tx_stack.pop();
                }
            }
            _ => {}
        }
    }

    if paths.is_empty() {
        return None;
    }
    let sx = size as f32 / vw;
    let sy = size as f32 / vh;
    let mut rgba = vec![0u8; (size * size * 4) as usize];

    for p in &paths {
        if let Some(fc) = p.fill_rgba
            && fc[3] > 0
        {
            // 2x2 supersampled even-odd scanline fill.
            let mut hits: Vec<f32> = Vec::with_capacity(16);
            for py in 0..size {
                for px in 0..size {
                    let mut cov = 0u32;
                    for sy_sub in [0.25f32, 0.75f32] {
                        let y = (py as f32 + sy_sub) / sy;
                        hits.clear();
                        for sp_pts in &p.subpaths {
                            let n = sp_pts.len();
                            if n < 3 {
                                continue;
                            }
                            for i in 0..n {
                                let (x0, y0) = sp_pts[i];
                                let (x1, y1) = sp_pts[(i + 1) % n];
                                if (y0 <= y && y1 > y) || (y1 <= y && y0 > y) {
                                    let t = (y - y0) / (y1 - y0);
                                    hits.push(x0 + t * (x1 - x0));
                                }
                            }
                        }
                        hits.sort_by(|a, b| a.total_cmp(b));
                        for sx_sub in [0.25f32, 0.75f32] {
                            let x = (px as f32 + sx_sub) / sx;
                            let crossings = hits.iter().filter(|&&hx| hx < x).count();
                            if crossings % 2 == 1 {
                                cov += 1;
                            }
                        }
                    }
                    if cov > 0 {
                        let alpha = ((u32::from(fc[3]) * cov) / 4) as u8;
                        let col = if let Some(t) = vec_tint {
                            [
                                t[0],
                                t[1],
                                t[2],
                                ((u32::from(alpha) * u32::from(t[3])) / 255) as u8,
                            ]
                        } else {
                            [fc[0], fc[1], fc[2], alpha]
                        };
                        blend_px(&mut rgba, size, px, py, col);
                    }
                }
            }
        }
        if let Some(sc) = p.stroke_rgba
            && sc[3] > 0
            && p.stroke_width > 0.0
        {
            let r = (p.stroke_width * 0.5 * sx.min(sy)).max(0.6);
            let r2 = r * r;
            let col = if let Some(t) = vec_tint {
                [
                    t[0],
                    t[1],
                    t[2],
                    ((u32::from(sc[3]) * u32::from(t[3])) / 255) as u8,
                ]
            } else {
                sc
            };
            for sp_pts in &p.subpaths {
                for w in sp_pts.windows(2) {
                    let (x0, y0) = (w[0].0 * sx, w[0].1 * sy);
                    let (x1, y1) = (w[1].0 * sx, w[1].1 * sy);
                    let dx = x1 - x0;
                    let dy = y1 - y0;
                    let len2 = dx * dx + dy * dy;
                    let minx = (x0.min(x1) - r - 1.0).max(0.0) as u32;
                    let maxx = (x0.max(x1) + r + 1.0).min(size as f32 - 1.0) as u32;
                    let miny = (y0.min(y1) - r - 1.0).max(0.0) as u32;
                    let maxy = (y0.max(y1) + r + 1.0).min(size as f32 - 1.0) as u32;
                    for py in miny..=maxy {
                        let fy = py as f32 + 0.5;
                        for px in minx..=maxx {
                            let fx = px as f32 + 0.5;
                            let t = if len2 > 1e-5 {
                                (((fx - x0) * dx + (fy - y0) * dy) / len2).clamp(0.0, 1.0)
                            } else {
                                0.0
                            };
                            let dist2 = (fx - (x0 + t * dx)).powi(2) + (fy - (y0 + t * dy)).powi(2);
                            if dist2 <= r2 {
                                blend_px(&mut rgba, size, px, py, col);
                            }
                        }
                    }
                }
            }
        }
    }

    Some(ResolvedDrawable {
        bitmap: Some(UiBitmap {
            width: size,
            height: size,
            rgba: Arc::from(rgba),
        }),
        ..Default::default()
    })
}

fn blend_px(rgba: &mut [u8], width: u32, x: u32, y: u32, src: [u8; 4]) {
    let off = ((y * width + x) * 4) as usize;
    let sa = u32::from(src[3]);
    if sa == 0 || off + 4 > rgba.len() {
        return;
    }
    if sa == 255 {
        rgba[off..off + 4].copy_from_slice(&src);
        return;
    }
    let inv = 255 - sa;
    let da = u32::from(rgba[off + 3]);
    let out_a = sa + (da * inv) / 255;
    if out_a == 0 {
        return;
    }
    for c in 0..3 {
        let num = u32::from(src[c]) * sa + (u32::from(rgba[off + c]) * da * inv) / 255;
        rgba[off + c] = (num / out_a).min(255) as u8;
    }
    rgba[off + 3] = out_a.min(255) as u8;
}

fn parse_svg_path(d: &str, gx: f32, gy: f32) -> Vec<Vec<(f32, f32)>> {
    let b = d.as_bytes();
    let mut i = 0usize;
    let mut cmd = b' ';
    let mut cx = 0.0f32;
    let mut cy = 0.0f32;
    let mut sx = 0.0f32;
    let mut sy = 0.0f32;
    let mut subpaths: Vec<Vec<(f32, f32)>> = Vec::new();
    let mut cur: Vec<(f32, f32)> = Vec::new();

    let skip_ws = |idx: &mut usize| {
        while *idx < b.len() && matches!(b[*idx], b' ' | b'\t' | b'\n' | b'\r' | b',') {
            *idx += 1;
        }
    };
    let read_num = |idx: &mut usize| -> Option<f32> {
        skip_ws(idx);
        let start = *idx;
        if *idx < b.len() && matches!(b[*idx], b'+' | b'-') {
            *idx += 1;
        }
        let mut seen_dot = false;
        let mut seen_digit = false;
        while *idx < b.len() {
            match b[*idx] {
                b'0'..=b'9' => {
                    seen_digit = true;
                    *idx += 1;
                }
                b'.' if !seen_dot => {
                    seen_dot = true;
                    *idx += 1;
                }
                b'e' | b'E' if seen_digit => {
                    *idx += 1;
                    if *idx < b.len() && matches!(b[*idx], b'+' | b'-') {
                        *idx += 1;
                    }
                }
                _ => break,
            }
        }
        if !seen_digit {
            *idx = start;
            return None;
        }
        std::str::from_utf8(&b[start..*idx])
            .ok()?
            .parse::<f32>()
            .ok()
    };

    while i < b.len() {
        skip_ws(&mut i);
        if i >= b.len() {
            break;
        }
        if b[i].is_ascii_alphabetic() {
            cmd = b[i];
            i += 1;
        } else if cmd == b' ' {
            break;
        }
        let rel = cmd.is_ascii_lowercase();
        match cmd.to_ascii_uppercase() {
            b'M' => {
                let (Some(x), Some(y)) = (read_num(&mut i), read_num(&mut i)) else {
                    break;
                };
                if !cur.is_empty() {
                    subpaths.push(std::mem::take(&mut cur));
                }
                cx = if rel { cx + x } else { x };
                cy = if rel { cy + y } else { y };
                sx = cx;
                sy = cy;
                cur.push((cx + gx, cy + gy));
                cmd = if rel { b'l' } else { b'L' };
            }
            b'L' => {
                let (Some(x), Some(y)) = (read_num(&mut i), read_num(&mut i)) else {
                    break;
                };
                cx = if rel { cx + x } else { x };
                cy = if rel { cy + y } else { y };
                cur.push((cx + gx, cy + gy));
            }
            b'H' => {
                let Some(x) = read_num(&mut i) else { break };
                cx = if rel { cx + x } else { x };
                cur.push((cx + gx, cy + gy));
            }
            b'V' => {
                let Some(y) = read_num(&mut i) else { break };
                cy = if rel { cy + y } else { y };
                cur.push((cx + gx, cy + gy));
            }
            b'C' => {
                let (Some(x1), Some(y1), Some(x2), Some(y2), Some(x), Some(y)) = (
                    read_num(&mut i),
                    read_num(&mut i),
                    read_num(&mut i),
                    read_num(&mut i),
                    read_num(&mut i),
                    read_num(&mut i),
                ) else {
                    break;
                };
                let (p0x, p0y) = (cx, cy);
                let (p1x, p1y) = if rel { (cx + x1, cy + y1) } else { (x1, y1) };
                let (p2x, p2y) = if rel { (cx + x2, cy + y2) } else { (x2, y2) };
                let (p3x, p3y) = if rel { (cx + x, cy + y) } else { (x, y) };
                for step in 1..=6 {
                    let t = step as f32 / 6.0;
                    let mt = 1.0 - t;
                    let px = mt * mt * mt * p0x
                        + 3.0 * mt * mt * t * p1x
                        + 3.0 * mt * t * t * p2x
                        + t * t * t * p3x;
                    let py = mt * mt * mt * p0y
                        + 3.0 * mt * mt * t * p1y
                        + 3.0 * mt * t * t * p2y
                        + t * t * t * p3y;
                    cur.push((px + gx, py + gy));
                }
                cx = p3x;
                cy = p3y;
            }
            b'S' | b'Q' => {
                let (Some(x1), Some(y1), Some(x), Some(y)) = (
                    read_num(&mut i),
                    read_num(&mut i),
                    read_num(&mut i),
                    read_num(&mut i),
                ) else {
                    break;
                };
                let (p0x, p0y) = (cx, cy);
                let (p1x, p1y) = if rel { (cx + x1, cy + y1) } else { (x1, y1) };
                let (p2x, p2y) = if rel { (cx + x, cy + y) } else { (x, y) };
                for step in 1..=4 {
                    let t = step as f32 / 4.0;
                    let mt = 1.0 - t;
                    let px = mt * mt * p0x + 2.0 * mt * t * p1x + t * t * p2x;
                    let py = mt * mt * p0y + 2.0 * mt * t * p1y + t * t * p2y;
                    cur.push((px + gx, py + gy));
                }
                cx = p2x;
                cy = p2y;
            }
            b'T' => {
                let (Some(x), Some(y)) = (read_num(&mut i), read_num(&mut i)) else {
                    break;
                };
                cx = if rel { cx + x } else { x };
                cy = if rel { cy + y } else { y };
                cur.push((cx + gx, cy + gy));
            }
            b'A' => {
                let (Some(_rx), Some(_ry), Some(_rot), Some(_la), Some(_sw), Some(x), Some(y)) = (
                    read_num(&mut i),
                    read_num(&mut i),
                    read_num(&mut i),
                    read_num(&mut i),
                    read_num(&mut i),
                    read_num(&mut i),
                    read_num(&mut i),
                ) else {
                    break;
                };
                cx = if rel { cx + x } else { x };
                cy = if rel { cy + y } else { y };
                cur.push((cx + gx, cy + gy));
            }
            b'Z' => {
                cx = sx;
                cy = sy;
                if !cur.is_empty() {
                    cur.push((sx + gx, sy + gy));
                    subpaths.push(std::mem::take(&mut cur));
                }
                cmd = b' ';
            }
            _ => break,
        }
    }
    if !cur.is_empty() {
        subpaths.push(cur);
    }
    subpaths
}
