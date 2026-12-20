use a64_runtime::{
    apk, apk_label,
    arsc_label::{self, ArscLabelError},
    axml_layout::{self, InflatedNode},
};
use std::path::Path;

const CHUNK_STRING_POOL: u16 = 0x0001;
const CHUNK_TABLE: u16 = 0x0002;
const CHUNK_PACKAGE: u16 = 0x0200;
const CHUNK_TYPE: u16 = 0x0201;
const CHUNK_TYPE_SPEC: u16 = 0x0202;

const RES_XML_TYPE: u16 = 0x0003;
const RES_XML_START_NAMESPACE: u16 = 0x0100;
const RES_XML_END_NAMESPACE: u16 = 0x0101;
const RES_XML_START_ELEMENT: u16 = 0x0102;
const RES_XML_END_ELEMENT: u16 = 0x0103;
const RES_XML_RESOURCE_MAP: u16 = 0x0180;

const NO_ENTRY: u32 = u32::MAX;
const NO_INDEX: u32 = u32::MAX;
const ANDROID_NS: &str = "http://schemas.android.com/apk/res/android";

const ATTR_ORIENTATION: u32 = 0x0101_00c4;
const ATTR_ID: u32 = 0x0101_00d0;
const ATTR_LAYOUT_WIDTH: u32 = 0x0101_00f4;
const ATTR_LAYOUT_HEIGHT: u32 = 0x0101_00f5;
const ATTR_TEXT: u32 = 0x0101_014f;

const TYPE_REFERENCE: u8 = 0x01;
const TYPE_STRING: u8 = 0x03;
const TYPE_DIMENSION: u8 = 0x05;
const TYPE_INT_DEC: u8 = 0x10;

#[derive(Clone, Copy)]
enum ArscVal {
    Str(u32),
    Ref(u32),
    Int(u32),
}

fn make_chunk(kind: u16, header_extra: &[u8], body: &[u8]) -> Vec<u8> {
    let header_size = 8 + header_extra.len();
    assert!(header_size.is_multiple_of(4));
    let raw_len = header_size + body.len();
    let total = (raw_len + 3) & !3;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&(header_size as u16).to_le_bytes());
    out.extend_from_slice(&(total as u32).to_le_bytes());
    out.extend_from_slice(header_extra);
    out.extend_from_slice(body);
    out.resize(total, 0);
    out
}

fn push_utf8_len(buf: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        buf.push(len as u8);
    } else {
        buf.push(0x80 | ((len >> 8) as u8));
        buf.push((len & 0xff) as u8);
    }
}

fn make_string_pool(strings: &[&str], styles: &[Option<&[u32]>], utf8: bool) -> Vec<u8> {
    let mut str_offsets = Vec::with_capacity(strings.len() * 4);
    let mut str_data = Vec::new();
    for &s in strings {
        if !utf8 && !str_data.len().is_multiple_of(2) {
            str_data.push(0);
        }
        str_offsets.extend_from_slice(&(str_data.len() as u32).to_le_bytes());
        if utf8 {
            push_utf8_len(&mut str_data, s.encode_utf16().count());
            push_utf8_len(&mut str_data, s.len());
            str_data.extend_from_slice(s.as_bytes());
            str_data.push(0);
        } else {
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

    let strings_start = if strings.is_empty() && styles.is_empty() {
        0
    } else {
        28 + str_offsets.len() + style_offsets.len()
    };
    let styles_start = if styles.is_empty() {
        0
    } else {
        strings_start + str_data.len()
    };
    let flags = if utf8 { 0x100u32 } else { 0u32 };

    let mut hdr = Vec::with_capacity(20);
    hdr.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    hdr.extend_from_slice(&(styles.len() as u32).to_le_bytes());
    hdr.extend_from_slice(&flags.to_le_bytes());
    hdr.extend_from_slice(&(strings_start as u32).to_le_bytes());
    hdr.extend_from_slice(&(styles_start as u32).to_le_bytes());

    let mut body = Vec::new();
    body.extend_from_slice(&str_offsets);
    body.extend_from_slice(&style_offsets);
    body.extend_from_slice(&str_data);
    body.extend_from_slice(&style_data);
    make_chunk(CHUNK_STRING_POOL, &hdr, &body)
}

fn build_arsc_table(
    global_strings: &[&str],
    global_styles: &[Option<&[u32]>],
    utf8_global: bool,
    types: &[(&str, &[ArscVal])],
) -> Vec<u8> {
    let global_pool = make_string_pool(global_strings, global_styles, utf8_global);
    let type_names: Vec<&str> = types.iter().map(|(name, _)| *name).collect();
    let type_pool = make_string_pool(&type_names, &[], true);

    let mut key_names = Vec::new();
    for (ti, (_, entries)) in types.iter().enumerate() {
        for ei in 0..entries.len() {
            key_names.push(format!("k_{ti}_{ei}"));
        }
    }
    let key_refs: Vec<&str> = key_names.iter().map(String::as_str).collect();
    let key_pool = make_string_pool(&key_refs, &[], true);

    let pkg_header_size = 288usize;
    let type_strings_off = pkg_header_size as u32;
    let key_strings_off = type_strings_off + type_pool.len() as u32;

    let mut pkg_hdr = vec![0u8; pkg_header_size - 8];
    pkg_hdr[0..4].copy_from_slice(&0x7fu32.to_le_bytes());
    pkg_hdr[268 - 8..272 - 8].copy_from_slice(&type_strings_off.to_le_bytes());
    pkg_hdr[272 - 8..276 - 8].copy_from_slice(&(type_names.len() as u32).to_le_bytes());
    pkg_hdr[276 - 8..280 - 8].copy_from_slice(&key_strings_off.to_le_bytes());
    pkg_hdr[280 - 8..284 - 8].copy_from_slice(&(key_names.len() as u32).to_le_bytes());

    let mut pkg_body = Vec::new();
    pkg_body.extend_from_slice(&type_pool);
    pkg_body.extend_from_slice(&key_pool);

    let mut key_idx = 0u32;
    for (idx, (_, entries)) in types.iter().enumerate() {
        let type_id = (idx + 1) as u8;
        let mut spec_hdr = [0u8; 8];
        spec_hdr[0] = type_id;
        spec_hdr[4..8].copy_from_slice(&(entries.len() as u32).to_le_bytes());
        let spec_body = vec![0u8; entries.len() * 4];
        pkg_body.extend_from_slice(&make_chunk(CHUNK_TYPE_SPEC, &spec_hdr, &spec_body));

        let config_size = 28usize;
        let ty_header_size = 20 + config_size;
        let entries_start = ty_header_size + entries.len() * 4;
        let mut ty_hdr = vec![0u8; ty_header_size - 8];
        ty_hdr[0] = type_id;
        ty_hdr[4..8].copy_from_slice(&(entries.len() as u32).to_le_bytes());
        ty_hdr[8..12].copy_from_slice(&(entries_start as u32).to_le_bytes());
        ty_hdr[12..16].copy_from_slice(&(config_size as u32).to_le_bytes());

        let mut ty_body = Vec::new();
        let mut entry_data = Vec::new();
        for (pos, val) in entries.iter().enumerate() {
            ty_body.extend_from_slice(&((pos * 16) as u32).to_le_bytes());
            entry_data.extend_from_slice(&8u16.to_le_bytes());
            entry_data.extend_from_slice(&0u16.to_le_bytes());
            entry_data.extend_from_slice(&key_idx.to_le_bytes());
            key_idx += 1;
            entry_data.extend_from_slice(&8u16.to_le_bytes());
            entry_data.push(0);
            match *val {
                ArscVal::Str(s) => {
                    entry_data.push(TYPE_STRING);
                    entry_data.extend_from_slice(&s.to_le_bytes());
                }
                ArscVal::Ref(r) => {
                    entry_data.push(TYPE_REFERENCE);
                    entry_data.extend_from_slice(&r.to_le_bytes());
                }
                ArscVal::Int(v) => {
                    entry_data.push(TYPE_INT_DEC);
                    entry_data.extend_from_slice(&v.to_le_bytes());
                }
            }
        }
        ty_body.extend_from_slice(&entry_data);
        pkg_body.extend_from_slice(&make_chunk(CHUNK_TYPE, &ty_hdr, &ty_body));
    }

    let pkg_chunk = make_chunk(CHUNK_PACKAGE, &pkg_hdr, &pkg_body);
    let mut table_body = Vec::new();
    table_body.extend_from_slice(&global_pool);
    table_body.extend_from_slice(&pkg_chunk);
    make_chunk(CHUNK_TABLE, &1u32.to_le_bytes(), &table_body)
}

fn axml_node_hdr(line: u32) -> Vec<u8> {
    let mut h = Vec::with_capacity(8);
    h.extend_from_slice(&line.to_le_bytes());
    h.extend_from_slice(&NO_ENTRY.to_le_bytes());
    h
}

fn axml_start_ns(prefix: u32, uri: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(8);
    b.extend_from_slice(&prefix.to_le_bytes());
    b.extend_from_slice(&uri.to_le_bytes());
    make_chunk(RES_XML_START_NAMESPACE, &axml_node_hdr(1), &b)
}

fn axml_end_ns(prefix: u32, uri: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(8);
    b.extend_from_slice(&prefix.to_le_bytes());
    b.extend_from_slice(&uri.to_le_bytes());
    make_chunk(RES_XML_END_NAMESPACE, &axml_node_hdr(1), &b)
}

fn axml_start_elem(ns: u32, name: u32, attrs: &[(u32, u32, u32, u8, u32)]) -> Vec<u8> {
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
    make_chunk(RES_XML_START_ELEMENT, &axml_node_hdr(1), &b)
}

fn axml_end_elem(ns: u32, name: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(8);
    b.extend_from_slice(&ns.to_le_bytes());
    b.extend_from_slice(&name.to_le_bytes());
    make_chunk(RES_XML_END_ELEMENT, &axml_node_hdr(1), &b)
}

fn build_sample_layout_axml(utf8: bool, styled: bool) -> Vec<u8> {
    // Pool indices:
    // 0: id, 1: text, 2: orientation, 3: layout_width, 4: layout_height
    // 5: android, 6: ANDROID_NS, 7: LinearLayout, 8: TextView, 9: Button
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
        "Button",
    ];
    let style_span = [0u32, 0, 1, NO_ENTRY];
    let styles: &[Option<&[u32]>] = if styled { &[Some(&style_span)] } else { &[] };
    let pool = make_string_pool(&strings, styles, utf8);

    let mut map_body = Vec::new();
    for id in [
        ATTR_ID,
        ATTR_TEXT,
        ATTR_ORIENTATION,
        ATTR_LAYOUT_WIDTH,
        ATTR_LAYOUT_HEIGHT,
    ] {
        map_body.extend_from_slice(&id.to_le_bytes());
    }
    let res_map = make_chunk(RES_XML_RESOURCE_MAP, &[], &map_body);

    let dim_16dp = (16u32 << 8) | 1; // unit=1 (dp)
    let dim_48dp = (48u32 << 8) | 1; // unit=1 (dp)
    let dim_20sp = (20u32 << 8) | 2; // unit=2 (sp)

    let mut body = Vec::new();
    body.extend_from_slice(&pool);
    body.extend_from_slice(&res_map);
    body.extend_from_slice(&axml_start_ns(5, 6));
    body.extend_from_slice(&axml_start_elem(
        NO_INDEX,
        7,
        &[
            (6, 0, NO_INDEX, TYPE_REFERENCE, 0x7f03_0001),
            (6, 2, NO_INDEX, TYPE_INT_DEC, 1),
            (6, 3, NO_INDEX, TYPE_INT_DEC, (-1i32) as u32),
            (6, 4, NO_INDEX, TYPE_INT_DEC, (-2i32) as u32),
        ],
    ));
    body.extend_from_slice(&axml_start_elem(
        NO_INDEX,
        8,
        &[
            (6, 0, NO_INDEX, TYPE_REFERENCE, 0x7f03_0002),
            (6, 1, NO_INDEX, TYPE_REFERENCE, 0x7f01_0000),
            (6, 3, NO_INDEX, TYPE_DIMENSION, dim_16dp),
            (6, 4, NO_INDEX, TYPE_DIMENSION, dim_20sp),
        ],
    ));
    body.extend_from_slice(&axml_end_elem(NO_INDEX, 8));
    body.extend_from_slice(&axml_start_elem(
        NO_INDEX,
        9,
        &[
            (6, 0, NO_INDEX, TYPE_REFERENCE, 0x7f03_0003),
            // Missing framework @android:string/* resource must degrade to None without failing.
            (6, 1, NO_INDEX, TYPE_REFERENCE, 0x0104_000a),
            (6, 3, NO_INDEX, TYPE_DIMENSION, dim_48dp),
            (6, 4, NO_INDEX, TYPE_INT_DEC, (-2i32) as u32),
        ],
    ));
    body.extend_from_slice(&axml_end_elem(NO_INDEX, 9));
    body.extend_from_slice(&axml_end_elem(NO_INDEX, 7));
    body.extend_from_slice(&axml_end_ns(5, 6));
    make_chunk(RES_XML_TYPE, &[], &body)
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();

    for &(name, data) in entries {
        let name_bytes = name.as_bytes();
        let crc = crc32(data);
        let size = data.len() as u32;
        let local_offset = out.len() as u32;

        // Pad local extra field with bare zeros for stored resources.arsc alignment if needed.
        let unpadded = out.len() + 30 + name_bytes.len();
        let extra_len = if name == "resources.arsc" {
            (4 - unpadded % 4) % 4
        } else {
            0
        };

        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // STORE
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&(extra_len as u16).to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.resize(out.len() + extra_len, 0);
        out.extend_from_slice(data);

        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&local_offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }

    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    let count = entries.len() as u16;
    out.extend_from_slice(&central);

    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn large_styled_arsc_with_type_reference_chain_resolves_string() {
    let owned_strings: Vec<String> = (0..22_500)
        .map(|i| {
            if i == 22_499 {
                "F-Droid".to_owned()
            } else {
                format!("str_{i}")
            }
        })
        .collect();
    let string_refs: Vec<&str> = owned_strings.iter().map(String::as_str).collect();
    let style_span = [0u32, 0, 5, NO_ENTRY];

    // Chain: 0x7f01_0000 -> 0x7f01_0001 -> 0x7f01_0002 -> Str(22_499) == "F-Droid"
    let table = build_arsc_table(
        &string_refs,
        &[Some(&style_span), None],
        true,
        &[(
            "string",
            &[
                ArscVal::Ref(0x7f01_0001),
                ArscVal::Ref(0x7f01_0002),
                ArscVal::Str(22_499),
            ],
        )],
    );

    assert_eq!(
        arsc_label::resolve_string(&table, 0x7f01_0000).unwrap(),
        "F-Droid"
    );
    assert_eq!(
        arsc_label::resolve_string(&table, 0x7f01_0002).unwrap(),
        "F-Droid"
    );
}

#[test]
fn arsc_and_res_xml_negative_controls_reject_cycles_depth_paths_and_bad_styles() {
    let table = build_arsc_table(
        &[
            "ok",
            "../evil.xml",
            "res/../evil.xml",
            "layout/main.xml",
            "res/layout/main.txt",
            "res/layout/bad\\path.xml",
        ],
        &[],
        true,
        &[
            (
                "string",
                &[
                    // 0..=8: 8-hop valid chain ending at 8 -> Str(0)
                    ArscVal::Ref(0x7f01_0001),
                    ArscVal::Ref(0x7f01_0002),
                    ArscVal::Ref(0x7f01_0003),
                    ArscVal::Ref(0x7f01_0004),
                    ArscVal::Ref(0x7f01_0005),
                    ArscVal::Ref(0x7f01_0006),
                    ArscVal::Ref(0x7f01_0007),
                    ArscVal::Ref(0x7f01_0008),
                    ArscVal::Str(0),
                    // 9: 9-hop chain (> MAX_REF_DEPTH = 8)
                    ArscVal::Ref(0x7f01_0000),
                    // 10 <-> 11: 2-node cycle
                    ArscVal::Ref(0x7f01_000b),
                    ArscVal::Ref(0x7f01_000a),
                    // 12: self-cycle
                    ArscVal::Ref(0x7f01_000c),
                    // 13: integer value (not TYPE_STRING)
                    ArscVal::Int(42),
                ],
            ),
            (
                "layout",
                &[
                    ArscVal::Str(1),
                    ArscVal::Str(2),
                    ArscVal::Str(3),
                    ArscVal::Str(4),
                    ArscVal::Str(5),
                ],
            ),
        ],
    );

    // 8 hops is allowed; 9 hops overflows MAX_REF_DEPTH.
    assert_eq!(
        arsc_label::resolve_string(&table, 0x7f01_0000).unwrap(),
        "ok"
    );
    assert!(matches!(
        arsc_label::resolve_string(&table, 0x7f01_0009),
        Err(ArscLabelError::Limit(_))
    ));

    // Cyclic TYPE_REFERENCE loops -> Err(Format(_)).
    for cyclic_id in [0x7f01_000a, 0x7f01_000c] {
        assert!(
            matches!(
                arsc_label::resolve_string(&table, cyclic_id),
                Err(ArscLabelError::Format(_))
            ),
            "expected Format error for cycle {cyclic_id:#010x}"
        );
    }
    assert!(matches!(
        arsc_label::resolve_string(&table, 0x7f01_000d),
        Err(ArscLabelError::Unsupported(_))
    ));

    // Invalid layout paths -> Err(Format(_)) on resolve_layout_path and Err(_) on apk::read_res_xml.
    for entry_idx in 0..5u32 {
        let layout_id = 0x7f02_0000 + entry_idx;
        assert!(
            matches!(
                arsc_label::resolve_layout_path(&table, layout_id),
                Err(ArscLabelError::Format(_))
            ),
            "expected Format error for invalid layout path {layout_id:#010x}"
        );
    }
    let dummy_zip = build_stored_zip(&[("res/layout/activity_main.xml", b"placeholder")]);
    for bad_path in [
        "../evil.xml",
        "res/../evil.xml",
        "layout/main.xml",
        "res/layout/main.txt",
        "res/layout/bad\\path.xml",
    ] {
        assert!(
            apk::read_res_xml(&dummy_zip, bad_path).is_err(),
            "expected read_res_xml error for {bad_path:?}"
        );
    }

    // Malformed style offsets (out-of-bounds and unaligned) -> Err(Format(_)).
    let style_span = [0u32, 0, 1, NO_ENTRY];
    let styled_table = build_arsc_table(
        &["ok"],
        &[Some(&style_span)],
        true,
        &[("string", &[ArscVal::Str(0)])],
    );
    // Global pool starts at byte 12 (TABLE header), pool header is 28, 1 string offset = 4 bytes.
    let style_offset_pos = 12 + 28 + 4;
    for bad_off in [3u32, 64u32] {
        let mut mutated = styled_table.clone();
        mutated[style_offset_pos..style_offset_pos + 4].copy_from_slice(&bad_off.to_le_bytes());
        assert!(
            matches!(
                arsc_label::resolve_string(&mutated, 0x7f01_0000),
                Err(ArscLabelError::Format(_))
            ),
            "expected Format error for malformed style offset {bad_off}"
        );
    }
}

#[test]
fn end_to_end_layout_resolution_zip_read_and_inflation_utf8_and_utf16() {
    let table = build_arsc_table(
        &["Hello F-Droid", "res/layout/activity_main.xml"],
        &[Some(&[0u32, 0, 5, NO_ENTRY])],
        true,
        &[
            ("string", &[ArscVal::Ref(0x7f01_0001), ArscVal::Str(0)]),
            ("layout", &[ArscVal::Str(1)]),
        ],
    );

    for (utf8, styled) in [(true, false), (false, true)] {
        let layout_xml = build_sample_layout_axml(utf8, styled);
        let apk_bytes = build_stored_zip(&[
            ("resources.arsc", &table),
            ("res/layout/activity_main.xml", &layout_xml),
        ]);

        let arsc_slice = apk::read_resource_table(&apk_bytes).unwrap();
        let layout_path = arsc_label::resolve_layout_path(arsc_slice, 0x7f02_0000).unwrap();
        assert_eq!(layout_path, "res/layout/activity_main.xml");

        let xml_bytes = apk::read_res_xml(&apk_bytes, &layout_path).unwrap();
        let tree: InflatedNode = axml_layout::inflate_layout(&xml_bytes, Some(arsc_slice)).unwrap();

        assert_eq!(tree.tag, "LinearLayout");
        assert_eq!(tree.id, Some(0x7f03_0001));
        assert_eq!(tree.orientation.as_deref(), Some("vertical"));
        assert_eq!(tree.layout_width.as_deref(), Some("match_parent"));
        assert_eq!(tree.layout_height.as_deref(), Some("wrap_content"));
        assert_eq!(tree.children.len(), 2);

        let tv = &tree.children[0];
        assert_eq!(tv.tag, "TextView");
        assert_eq!(tv.id, Some(0x7f03_0002));
        assert_eq!(tv.text.as_deref(), Some("Hello F-Droid"));
        assert_eq!(tv.layout_width.as_deref(), Some("16dp"));
        assert_eq!(tv.layout_height.as_deref(), Some("20sp"));

        let btn = &tree.children[1];
        assert_eq!(btn.tag, "Button");
        assert_eq!(btn.id, Some(0x7f03_0003));
        assert_eq!(btn.text, None);
        assert_eq!(btn.layout_width.as_deref(), Some("48dp"));
        assert_eq!(btn.layout_height.as_deref(), Some("wrap_content"));

        assert_eq!(tree.first_text(), Some("Hello F-Droid"));
        assert_eq!(tree.collect_texts(), vec!["Hello F-Droid"]);
    }
}

#[test]
fn guarded_live_fdroid_apk_label_if_present() {
    let path = Path::new(
        r"C:\Users\Admin\.gemini\antigravity\brain\1cc82cee-06ac-4f31-8247-6a9605367ddf\scratch\apks\F-Droid.apk",
    );
    if !path.is_file() {
        return;
    }
    let bytes = std::fs::read(path).expect("read cached F-Droid.apk");
    let (id, label) = apk_label::read_application_label(&bytes).expect("resolve F-Droid label");
    assert_eq!(id, 0x7f11_004e);
    assert_eq!(label, "F-Droid");
}

#[test]
fn non_android_namespace_attributes_do_not_overwrite_android_attributes() {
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
        "LinearLayout",
        "TextView",
        "android_text",
        "tools_text",
        "tools_width",
    ];
    let pool = make_string_pool(&strings, &[], true);
    let mut map_body = Vec::new();
    for id in [
        ATTR_ID,
        ATTR_TEXT,
        ATTR_ORIENTATION,
        ATTR_LAYOUT_WIDTH,
        ATTR_LAYOUT_HEIGHT,
    ] {
        map_body.extend_from_slice(&id.to_le_bytes());
    }
    let res_map = make_chunk(RES_XML_RESOURCE_MAP, &[], &map_body);

    let mut body = Vec::new();
    body.extend_from_slice(&pool);
    body.extend_from_slice(&res_map);
    body.extend_from_slice(&axml_start_ns(5, 6));
    body.extend_from_slice(&axml_start_ns(7, 8));
    body.extend_from_slice(&axml_start_elem(
        NO_INDEX,
        9,
        &[
            (6, 0, NO_INDEX, TYPE_REFERENCE, 0x7f03_0001),
            (8, 0, NO_INDEX, TYPE_REFERENCE, 0xdead_beef),
            (6, 2, NO_INDEX, TYPE_INT_DEC, 1),
            (8, 2, NO_INDEX, TYPE_INT_DEC, 0),
            (6, 3, NO_INDEX, TYPE_INT_DEC, (-1i32) as u32),
            (8, 3, 13, TYPE_STRING, 13),
            (6, 4, NO_INDEX, TYPE_INT_DEC, (-2i32) as u32),
            (8, 4, NO_INDEX, TYPE_INT_DEC, (-1i32) as u32),
        ],
    ));
    body.extend_from_slice(&axml_start_elem(
        NO_INDEX,
        10,
        &[
            (8, 0, NO_INDEX, TYPE_REFERENCE, 0xdead_cafe),
            (6, 1, 11, TYPE_STRING, 11),
            (8, 1, 12, TYPE_STRING, 12),
        ],
    ));
    body.extend_from_slice(&axml_end_elem(NO_INDEX, 10));
    body.extend_from_slice(&axml_end_elem(NO_INDEX, 9));
    body.extend_from_slice(&axml_end_ns(7, 8));
    body.extend_from_slice(&axml_end_ns(5, 6));
    let xml = make_chunk(RES_XML_TYPE, &[], &body);

    let tree = axml_layout::inflate_layout(&xml, None).unwrap();
    assert_eq!(tree.id, Some(0x7f03_0001));
    assert_eq!(tree.orientation.as_deref(), Some("vertical"));
    assert_eq!(tree.layout_width.as_deref(), Some("match_parent"));
    assert_eq!(tree.layout_height.as_deref(), Some("wrap_content"));
    assert_eq!(tree.children.len(), 1);
    assert_eq!(tree.children[0].id, None);
    assert_eq!(tree.children[0].text.as_deref(), Some("android_text"));
}
