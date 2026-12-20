use a64_runtime::apk_exec_probe::{ProbeReport, run_apk_probe};

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for &(name, data) in entries {
        let offset = out.len() as u32;
        let name_bytes = name.as_bytes();
        let crc = crc32(data);
        let size = data.len() as u32;
        let mut pad = 0usize;
        if name == "resources.arsc" {
            let header_end = out.len() + 30 + name_bytes.len();
            pad = (4 - (header_end % 4)) % 4;
        }
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&(pad as u16).to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.resize(out.len() + pad, 0);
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
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }
    let cd_off = out.len() as u32;
    let cd_len = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_len.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn push_uleb(out: &mut Vec<u8>, mut val: u32) {
    loop {
        let mut b = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            b |= 0x80;
        }
        out.push(b);
        if val == 0 {
            break;
        }
    }
}

struct DexMethodSpec<'a> {
    mid: u16,
    registers: u16,
    ins: u16,
    insns: &'a [u16],
}

struct DexClassSpec<'a> {
    desc: &'a str,
    super_desc: &'a str,
    direct_methods: Vec<DexMethodSpec<'a>>,
    virtual_methods: Vec<DexMethodSpec<'a>>,
}

struct DexBuilder {
    strings: Vec<String>,
    types: Vec<u32>,
    protos: Vec<(u32, u32, Vec<u16>)>,
    methods: Vec<(u16, u16, u32)>,
}

impl DexBuilder {
    fn new() -> Self {
        Self {
            strings: Vec::new(),
            types: Vec::new(),
            protos: Vec::new(),
            methods: Vec::new(),
        }
    }

    fn str_id(&mut self, s: &str) -> u32 {
        if let Some(pos) = self.strings.iter().position(|x| x == s) {
            return pos as u32;
        }
        let id = self.strings.len() as u32;
        self.strings.push(s.to_owned());
        id
    }

    fn type_id(&mut self, desc: &str) -> u16 {
        let sid = self.str_id(desc);
        if let Some(pos) = self.types.iter().position(|&x| x == sid) {
            return pos as u16;
        }
        let id = self.types.len() as u16;
        self.types.push(sid);
        id
    }

    fn proto_id(&mut self, ret: &str, params: &[&str]) -> u16 {
        let shorty = self.str_id("V");
        let ret_id = u32::from(self.type_id(ret));
        let param_ids: Vec<u16> = params.iter().map(|p| self.type_id(p)).collect();
        if let Some(pos) = self
            .protos
            .iter()
            .position(|p| p.1 == ret_id && p.2 == param_ids)
        {
            return pos as u16;
        }
        let id = self.protos.len() as u16;
        self.protos.push((shorty, ret_id, param_ids));
        id
    }

    fn method_id(&mut self, class: &str, name: &str, ret: &str, params: &[&str]) -> u16 {
        let cid = self.type_id(class);
        let pid = self.proto_id(ret, params);
        let nid = self.str_id(name);
        if let Some(pos) = self.methods.iter().position(|&m| m == (cid, pid, nid)) {
            return pos as u16;
        }
        let id = self.methods.len() as u16;
        self.methods.push((cid, pid, nid));
        id
    }

    fn build(mut self, classes: &[DexClassSpec<'_>]) -> Vec<u8> {
        for cls in classes {
            self.type_id(cls.desc);
            self.type_id(cls.super_desc);
        }
        let mut out = vec![0u8; 112];
        let string_ids_off = out.len() as u32;
        out.resize(out.len() + self.strings.len() * 4, 0);
        let type_ids_off = out.len() as u32;
        for &sid in &self.types {
            out.extend_from_slice(&sid.to_le_bytes());
        }
        let proto_ids_off = out.len() as u32;
        out.resize(out.len() + self.protos.len() * 12, 0);
        let method_ids_off = out.len() as u32;
        for &(cid, pid, nid) in &self.methods {
            out.extend_from_slice(&cid.to_le_bytes());
            out.extend_from_slice(&pid.to_le_bytes());
            out.extend_from_slice(&nid.to_le_bytes());
        }
        let class_defs_off = out.len() as u32;
        out.resize(out.len() + classes.len() * 32, 0);

        for (i, s) in self.strings.iter().enumerate() {
            let off = out.len() as u32;
            let p = string_ids_off as usize + i * 4;
            out[p..p + 4].copy_from_slice(&off.to_le_bytes());
            push_uleb(&mut out, s.encode_utf16().count() as u32);
            out.extend_from_slice(s.as_bytes());
            out.push(0);
        }
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        for (i, (shorty, ret, params)) in self.protos.iter().enumerate() {
            let params_off = if params.is_empty() {
                0u32
            } else {
                while !out.len().is_multiple_of(4) {
                    out.push(0);
                }
                let off = out.len() as u32;
                out.extend_from_slice(&(params.len() as u32).to_le_bytes());
                for &tid in params {
                    out.extend_from_slice(&tid.to_le_bytes());
                }
                off
            };
            let p = proto_ids_off as usize + i * 12;
            out[p..p + 4].copy_from_slice(&shorty.to_le_bytes());
            out[p + 4..p + 8].copy_from_slice(&ret.to_le_bytes());
            out[p + 8..p + 12].copy_from_slice(&params_off.to_le_bytes());
        }

        let mut class_code_offs: Vec<(Vec<u32>, Vec<u32>)> = Vec::new();
        for cls in classes {
            let mut d_offs = Vec::new();
            for m in &cls.direct_methods {
                while !out.len().is_multiple_of(4) {
                    out.push(0);
                }
                d_offs.push(out.len() as u32);
                out.extend_from_slice(&m.registers.to_le_bytes());
                out.extend_from_slice(&m.ins.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&(m.insns.len() as u32).to_le_bytes());
                for &u in m.insns {
                    out.extend_from_slice(&u.to_le_bytes());
                }
            }
            let mut v_offs = Vec::new();
            for m in &cls.virtual_methods {
                while !out.len().is_multiple_of(4) {
                    out.push(0);
                }
                v_offs.push(out.len() as u32);
                out.extend_from_slice(&m.registers.to_le_bytes());
                out.extend_from_slice(&m.ins.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&(m.insns.len() as u32).to_le_bytes());
                for &u in m.insns {
                    out.extend_from_slice(&u.to_le_bytes());
                }
            }
            class_code_offs.push((d_offs, v_offs));
        }

        let find_type = |desc: &str| -> u32 {
            let sid = self.strings.iter().position(|x| x == desc).unwrap() as u32;
            self.types.iter().position(|&t| t == sid).unwrap() as u32
        };

        for (i, cls) in classes.iter().enumerate() {
            let data_off = out.len() as u32;
            push_uleb(&mut out, 0);
            push_uleb(&mut out, 0);
            push_uleb(&mut out, cls.direct_methods.len() as u32);
            push_uleb(&mut out, cls.virtual_methods.len() as u32);
            let mut d_sorted: Vec<_> = cls
                .direct_methods
                .iter()
                .zip(&class_code_offs[i].0)
                .collect();
            d_sorted.sort_by_key(|(m, _)| m.mid);
            let mut prev = 0u32;
            for (m, &code_off) in d_sorted {
                let mid = u32::from(m.mid);
                push_uleb(&mut out, mid - prev);
                prev = mid;
                push_uleb(&mut out, 1);
                push_uleb(&mut out, code_off);
            }
            let mut v_sorted: Vec<_> = cls
                .virtual_methods
                .iter()
                .zip(&class_code_offs[i].1)
                .collect();
            v_sorted.sort_by_key(|(m, _)| m.mid);
            let mut prev = 0u32;
            for (m, &code_off) in v_sorted {
                let mid = u32::from(m.mid);
                push_uleb(&mut out, mid - prev);
                prev = mid;
                push_uleb(&mut out, 1);
                push_uleb(&mut out, code_off);
            }
            let p = class_defs_off as usize + i * 32;
            out[p..p + 4].copy_from_slice(&find_type(cls.desc).to_le_bytes());
            out[p + 4..p + 8].copy_from_slice(&1u32.to_le_bytes());
            out[p + 8..p + 12].copy_from_slice(&find_type(cls.super_desc).to_le_bytes());
            out[p + 24..p + 28].copy_from_slice(&data_off.to_le_bytes());
        }

        let file_size = out.len() as u32;
        out[0..8].copy_from_slice(b"dex\n035\0");
        out[32..36].copy_from_slice(&file_size.to_le_bytes());
        out[36..40].copy_from_slice(&112u32.to_le_bytes());
        out[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        out[56..60].copy_from_slice(&(self.strings.len() as u32).to_le_bytes());
        out[60..64].copy_from_slice(&string_ids_off.to_le_bytes());
        out[64..68].copy_from_slice(&(self.types.len() as u32).to_le_bytes());
        out[68..72].copy_from_slice(&type_ids_off.to_le_bytes());
        out[72..76].copy_from_slice(&(self.protos.len() as u32).to_le_bytes());
        out[76..80].copy_from_slice(&proto_ids_off.to_le_bytes());
        out[88..92].copy_from_slice(&(self.methods.len() as u32).to_le_bytes());
        out[92..96].copy_from_slice(&method_ids_off.to_le_bytes());
        out[96..100].copy_from_slice(&(classes.len() as u32).to_le_bytes());
        out[100..104].copy_from_slice(&class_defs_off.to_le_bytes());
        out
    }
}

fn axml_chunk(kind: u16, head_extra: &[u8], body: &[u8]) -> Vec<u8> {
    let head = 8 + head_extra.len();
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

fn axml_pool(strings: &[&str]) -> Vec<u8> {
    let mut offsets = Vec::new();
    let mut data = Vec::new();
    for &s in strings {
        offsets.extend_from_slice(&(data.len() as u32).to_le_bytes());
        data.push(s.encode_utf16().count() as u8);
        data.push(s.len() as u8);
        data.extend_from_slice(s.as_bytes());
        data.push(0);
    }
    while !data.len().is_multiple_of(4) {
        data.push(0);
    }
    let strings_start = 28 + strings.len() * 4;
    let mut hdr = Vec::new();
    hdr.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    hdr.extend_from_slice(&0u32.to_le_bytes());
    hdr.extend_from_slice(&0x100u32.to_le_bytes());
    hdr.extend_from_slice(&(strings_start as u32).to_le_bytes());
    hdr.extend_from_slice(&0u32.to_le_bytes());
    let mut body = offsets;
    body.extend_from_slice(&data);
    axml_chunk(0x0001, &hdr, &body)
}

fn axml_node_hdr() -> Vec<u8> {
    let mut h = Vec::with_capacity(8);
    h.extend_from_slice(&1u32.to_le_bytes());
    h.extend_from_slice(&u32::MAX.to_le_bytes());
    h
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
    axml_chunk(0x0102, &axml_node_hdr(), &b)
}

fn axml_end_elem(ns: u32, name: u32) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&ns.to_le_bytes());
    b.extend_from_slice(&name.to_le_bytes());
    axml_chunk(0x0103, &axml_node_hdr(), &b)
}

fn build_manifest_xml(package: &str, launcher: &str) -> Vec<u8> {
    let strings = [
        "package",
        "name",
        "android",
        "http://schemas.android.com/apk/res/android",
        "manifest",
        "application",
        "activity",
        "intent-filter",
        "action",
        "category",
        package,
        launcher,
        "android.intent.action.MAIN",
        "android.intent.category.LAUNCHER",
    ];
    let mut res_map = Vec::new();
    res_map.extend_from_slice(&0u32.to_le_bytes());
    res_map.extend_from_slice(&0x0101_0003u32.to_le_bytes());
    let mut ns_b = Vec::new();
    ns_b.extend_from_slice(&2u32.to_le_bytes());
    ns_b.extend_from_slice(&3u32.to_le_bytes());
    let no = u32::MAX;
    let mut body = Vec::new();
    body.extend_from_slice(&axml_pool(&strings));
    body.extend_from_slice(&axml_chunk(0x0180, &[], &res_map));
    body.extend_from_slice(&axml_chunk(0x0100, &axml_node_hdr(), &ns_b));
    body.extend_from_slice(&axml_start_elem(no, 4, &[(no, 0, 10, 3, 10)]));
    body.extend_from_slice(&axml_start_elem(no, 5, &[]));
    body.extend_from_slice(&axml_start_elem(no, 6, &[(3, 1, 11, 3, 11)]));
    body.extend_from_slice(&axml_start_elem(no, 7, &[]));
    body.extend_from_slice(&axml_start_elem(no, 8, &[(3, 1, 12, 3, 12)]));
    body.extend_from_slice(&axml_end_elem(no, 8));
    body.extend_from_slice(&axml_start_elem(no, 9, &[(3, 1, 13, 3, 13)]));
    body.extend_from_slice(&axml_end_elem(no, 9));
    body.extend_from_slice(&axml_end_elem(no, 7));
    body.extend_from_slice(&axml_end_elem(no, 6));
    body.extend_from_slice(&axml_end_elem(no, 5));
    body.extend_from_slice(&axml_end_elem(no, 4));
    body.extend_from_slice(&axml_chunk(0x0101, &axml_node_hdr(), &ns_b));
    axml_chunk(0x0003, &[], &body)
}

fn build_layout_xml(title_str_id: u32, tv_id: u32, btn_id: u32) -> Vec<u8> {
    let strings = [
        "id",
        "text",
        "orientation",
        "layout_width",
        "layout_height",
        "android",
        "http://schemas.android.com/apk/res/android",
        "LinearLayout",
        "TextView",
        "Button",
        "Action <Go>&",
    ];
    let mut res_map = Vec::new();
    for id in [
        0x0101_00d0u32,
        0x0101_014f,
        0x0101_00c4,
        0x0101_00f4,
        0x0101_00f5,
    ] {
        res_map.extend_from_slice(&id.to_le_bytes());
    }
    let mut ns_b = Vec::new();
    ns_b.extend_from_slice(&5u32.to_le_bytes());
    ns_b.extend_from_slice(&6u32.to_le_bytes());
    let no = u32::MAX;
    let mut body = Vec::new();
    body.extend_from_slice(&axml_pool(&strings));
    body.extend_from_slice(&axml_chunk(0x0180, &[], &res_map));
    body.extend_from_slice(&axml_chunk(0x0100, &axml_node_hdr(), &ns_b));
    body.extend_from_slice(&axml_start_elem(
        no,
        7,
        &[
            (6, 2, no, 0x10, 1),
            (6, 3, no, 0x10, (-1i32) as u32),
            (6, 4, no, 0x10, (-2i32) as u32),
        ],
    ));
    body.extend_from_slice(&axml_start_elem(
        no,
        8,
        &[
            (6, 0, no, 0x01, tv_id),
            (6, 1, no, 0x01, title_str_id),
            (6, 3, no, 0x05, (24u32 << 8) | 1),
            (6, 4, no, 0x10, (-2i32) as u32),
        ],
    ));
    body.extend_from_slice(&axml_end_elem(no, 8));
    body.extend_from_slice(&axml_start_elem(
        no,
        9,
        &[(6, 0, no, 0x01, btn_id), (6, 1, 10, 0x03, 10)],
    ));
    body.extend_from_slice(&axml_end_elem(no, 9));
    body.extend_from_slice(&axml_end_elem(no, 7));
    body.extend_from_slice(&axml_chunk(0x0101, &axml_node_hdr(), &ns_b));
    axml_chunk(0x0003, &[], &body)
}

fn build_arsc_string_and_layout(string_val: &str, layout_path: &str) -> Vec<u8> {
    let global_pool = axml_pool(&[string_val, layout_path]);
    let type_pool = axml_pool(&["string", "layout"]);
    let key_pool = axml_pool(&["app_title", "main"]);
    let mut pkg_hdr = vec![0u8; 280];
    pkg_hdr[0..4].copy_from_slice(&0x7fu32.to_le_bytes());
    let type_off = 288u32;
    let key_off = type_off + type_pool.len() as u32;
    pkg_hdr[268 - 8..272 - 8].copy_from_slice(&type_off.to_le_bytes());
    pkg_hdr[272 - 8..276 - 8].copy_from_slice(&2u32.to_le_bytes());
    pkg_hdr[276 - 8..280 - 8].copy_from_slice(&key_off.to_le_bytes());
    pkg_hdr[280 - 8..284 - 8].copy_from_slice(&2u32.to_le_bytes());

    let build_type = |type_id: u8, key_idx: u32, str_idx: u32| -> (Vec<u8>, Vec<u8>) {
        let spec = axml_chunk(0x0202, &[type_id, 0, 0, 0, 1, 0, 0, 0], &[0, 0, 0, 0]);
        let mut ty_hdr = vec![0u8; 40];
        ty_hdr[0] = type_id;
        ty_hdr[4..8].copy_from_slice(&1u32.to_le_bytes());
        ty_hdr[8..12].copy_from_slice(&52u32.to_le_bytes());
        ty_hdr[12..16].copy_from_slice(&28u32.to_le_bytes());
        let mut ty_body = vec![0u8; 4];
        ty_body.extend_from_slice(&8u16.to_le_bytes());
        ty_body.extend_from_slice(&0u16.to_le_bytes());
        ty_body.extend_from_slice(&key_idx.to_le_bytes());
        ty_body.extend_from_slice(&8u16.to_le_bytes());
        ty_body.push(0);
        ty_body.push(3);
        ty_body.extend_from_slice(&str_idx.to_le_bytes());
        (spec, axml_chunk(0x0201, &ty_hdr, &ty_body))
    };

    let (spec1, ty1) = build_type(1, 0, 0);
    let (spec2, ty2) = build_type(2, 1, 1);

    let mut pkg_body = Vec::new();
    pkg_body.extend_from_slice(&type_pool);
    pkg_body.extend_from_slice(&key_pool);
    pkg_body.extend_from_slice(&spec1);
    pkg_body.extend_from_slice(&ty1);
    pkg_body.extend_from_slice(&spec2);
    pkg_body.extend_from_slice(&ty2);
    let pkg = axml_chunk(0x0200, &pkg_hdr, &pkg_body);

    let mut table_body = Vec::new();
    table_body.extend_from_slice(&global_pool);
    table_body.extend_from_slice(&pkg);
    axml_chunk(0x0002, &1u32.to_le_bytes(), &table_body)
}

// Dalvik instruction encoding helpers
fn op23x(op: u8, dst: u8, left: u8, right: u8) -> [u16; 2] {
    [
        u16::from(op) | (u16::from(dst) << 8),
        u16::from(left) | (u16::from(right) << 8),
    ]
}

fn op12x(op: u8, dst: u8, src: u8) -> u16 {
    u16::from(op) | (u16::from(dst & 0xf) << 8) | (u16::from(src & 0xf) << 12)
}

fn op22s(op: u8, dst: u8, src: u8, lit: i16) -> [u16; 2] {
    [
        u16::from(op) | (u16::from(dst & 0xf) << 8) | (u16::from(src & 0xf) << 12),
        lit as u16,
    ]
}

fn op22b(op: u8, dst: u8, src: u8, lit: i8) -> [u16; 2] {
    [
        u16::from(op) | (u16::from(dst) << 8),
        u16::from(src) | (u16::from(lit as u8) << 8),
    ]
}

fn emit_const32(code: &mut Vec<u16>, reg: u8, val: i32) {
    let raw = val as u32;
    code.push(0x14 | (u16::from(reg) << 8));
    code.push(raw as u16);
    code.push((raw >> 16) as u16);
}

fn emit_const64(code: &mut Vec<u16>, reg: u8, val: i64) {
    let raw = val as u64;
    code.push(0x18 | (u16::from(reg) << 8));
    code.push(raw as u16);
    code.push((raw >> 16) as u16);
    code.push((raw >> 32) as u16);
    code.push((raw >> 48) as u16);
}

/// Asserts `regs[got] == expected` (for 32-bit int/float bits); throws `regs[err_reg]` if unequal.
fn emit_assert_eq32(code: &mut Vec<u16>, got: u8, tmp: u8, err_reg: u8, expected: i32) {
    emit_const32(code, tmp, expected);
    // if-eq got, tmp, +3 (skip throw)
    code.push(0x32 | (u16::from(got & 0xf) << 8) | (u16::from(tmp & 0xf) << 12));
    code.push(3);
    code.push(0x27 | (u16::from(err_reg) << 8));
}

/// Asserts wide pair `regs[got..=got+1] == expected` (64-bit long/double bits); throws if unequal.
fn emit_assert_eq64(code: &mut Vec<u16>, got: u8, tmp_pair: u8, err_reg: u8, expected: i64) {
    emit_const64(code, tmp_pair, expected);
    code.push(0x32 | (u16::from(got & 0xf) << 8) | (u16::from(tmp_pair & 0xf) << 12));
    code.push(3);
    code.push(0x27 | (u16::from(err_reg) << 8));
    code.push(0x32 | (u16::from((got + 1) & 0xf) << 8) | (u16::from((tmp_pair + 1) & 0xf) << 12));
    code.push(3);
    code.push(0x27 | (u16::from(err_reg) << 8));
}

fn run_single_on_create_apk(registers: u16, on_create_insns: &[u16], fuel: u64) -> ProbeReport {
    let mut b = DexBuilder::new();
    let act_super_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let act_init = b.method_id("Lcom/example/AluAct;", "<init>", "V", &[]);
    let act_on_create = b.method_id(
        "Lcom/example/AluAct;",
        "onCreate",
        "V",
        &["Landroid/os/Bundle;"],
    );
    let dex = b.build(&[DexClassSpec {
        desc: "Lcom/example/AluAct;",
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: act_init,
            registers: 1,
            ins: 1,
            insns: &[0x1070, act_super_init, 0x0000, 0x000e],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: act_on_create,
            registers,
            ins: 2,
            insns: on_create_insns,
        }],
    }]);
    let manifest_xml = build_manifest_xml("com.example.alu", "com.example.AluAct");
    let apk_bytes = build_zip(&[
        ("AndroidManifest.xml", &manifest_xml),
        ("classes.dex", &dex),
    ]);
    run_apk_probe(&apk_bytes, fuel).expect("run_apk_probe")
}

#[test]
fn layout_inflation_find_view_by_id_set_text_broadcast_receiver_and_svg() {
    let mut b = DexBuilder::new();
    let br_super_init = b.method_id("Landroid/content/BroadcastReceiver;", "<init>", "V", &[]);
    let rx_init = b.method_id("Lcom/example/MyReceiver;", "<init>", "V", &[]);
    let act_super_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let act_init = b.method_id("Lcom/example/Main;", "<init>", "V", &[]);
    let act_on_create = b.method_id(
        "Lcom/example/Main;",
        "onCreate",
        "V",
        &["Landroid/os/Bundle;"],
    );
    let set_content_view = b.method_id("Lcom/example/Main;", "setContentView", "V", &["I"]);
    let find_view = b.method_id(
        "Lcom/example/Main;",
        "findViewById",
        "Landroid/view/View;",
        &["I"],
    );
    let tv_init = b.method_id(
        "Landroid/widget/TextView;",
        "<init>",
        "V",
        &["Landroid/content/Context;"],
    );
    let tv_set_text = b.method_id(
        "Landroid/widget/TextView;",
        "setText",
        "V",
        &["Ljava/lang/CharSequence;"],
    );
    let rx_type = b.type_id("Lcom/example/MyReceiver;");
    let tv_type = b.type_id("Landroid/widget/TextView;");
    let updated_str = b.str_id("Updated <Hello>&") as u16;
    let ignored_str = b.str_id("Detached") as u16;

    // Main.<init>()V constructs MyReceiver (which chains to BroadcastReceiver.<init>()V).
    let act_init_insns = [
        0x1070,
        act_super_init,
        0x0001, // super.<init>(v1=this)
        0x0022,
        rx_type, // new-instance v0, MyReceiver
        0x1070,
        rx_init,
        0x0000, // invoke-direct {v0}, MyReceiver.<init>()V
        0x000e, // return-void
    ];

    // Registers in onCreate: v0..=v2 locals, v3=this, v4=bundle
    let on_create_insns = [
        0x0015,
        0x7f02, // const/high16 v0, 0x7f020000
        0x206e,
        set_content_view,
        0x0003, // v3.setContentView(v0)
        0x0014,
        0x0001,
        0x7f08, // const v0, 0x7f080001
        0x206e,
        find_view,
        0x0003, // v3.findViewById(v0)
        0x000c, // move-result-object v0
        0x011a,
        updated_str, // const-string v1, "Updated <Hello>&"
        0x206e,
        tv_set_text,
        0x0010, // v0.setText(v1)
        0x0014,
        0xdead,
        0x7f08, // const v0, 0x7f08dead (missing id)
        0x206e,
        find_view,
        0x0003, // v3.findViewById(v0) -> null
        0x000c, // move-result-object v0
        0x0038,
        3,      // if-eqz v0, +3 (skip throw)
        0x0027, // throw v0
        0x0022,
        tv_type, // unattached TextView
        0x2070,
        tv_init,
        0x0030, // TextView.<init>(this)
        0x011a,
        ignored_str,
        0x206e,
        tv_set_text,
        0x0010,
        0x000e, // return-void
    ];

    let dex = b.build(&[
        DexClassSpec {
            desc: "Lcom/example/MyReceiver;",
            super_desc: "Landroid/content/BroadcastReceiver;",
            direct_methods: vec![DexMethodSpec {
                mid: rx_init,
                registers: 1,
                ins: 1,
                insns: &[0x1070, br_super_init, 0x0000, 0x000e],
            }],
            virtual_methods: vec![],
        },
        DexClassSpec {
            desc: "Lcom/example/Main;",
            super_desc: "Landroid/app/Activity;",
            direct_methods: vec![DexMethodSpec {
                mid: act_init,
                registers: 2,
                ins: 1,
                insns: &act_init_insns,
            }],
            virtual_methods: vec![DexMethodSpec {
                mid: act_on_create,
                registers: 5,
                ins: 2,
                insns: &on_create_insns,
            }],
        },
    ]);

    let manifest_xml = build_manifest_xml("com.example", "com.example.Main");
    let arsc = build_arsc_string_and_layout("Initial <Title>&", "res/layout/main.xml");
    let layout_xml = build_layout_xml(0x7f01_0000, 0x7f08_0001, 0x7f08_0002);
    let apk_bytes = build_zip(&[
        ("AndroidManifest.xml", &manifest_xml),
        ("classes.dex", &dex),
        ("resources.arsc", &arsc),
        ("res/layout/main.xml", &layout_xml),
    ]);

    let report = run_apk_probe(&apk_bytes, 4096).unwrap();
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
    assert_eq!(report.layout_id, Some(0x7f02_0000));
    assert!(
        report
            .calls
            .iter()
            .any(|c| c == "hook Landroid/content/BroadcastReceiver;-><init>()V")
    );
    assert!(
        report
            .calls
            .iter()
            .any(|c| c == r#"ui setContentView(layout=0x7f020000 path="res/layout/main.xml")"#)
    );
    assert_eq!(
        report.ui_text.as_deref(),
        Some("Updated <Hello>&\nAction <Go>&")
    );
    let tree = report.ui_tree.as_ref().expect("inflated ui_tree");
    assert_eq!(tree.tag, "LinearLayout");
    assert_eq!(tree.orientation.as_deref(), Some("vertical"));
    assert_eq!(tree.layout_width.as_deref(), Some("match_parent"));
    assert_eq!(tree.layout_height.as_deref(), Some("wrap_content"));
    assert_eq!(tree.children.len(), 2);
    assert_eq!(tree.children[0].tag, "TextView");
    assert_eq!(tree.children[0].id, Some(0x7f08_0001));
    assert_eq!(tree.children[0].text.as_deref(), Some("Updated <Hello>&"));
    assert_eq!(tree.children[0].layout_width.as_deref(), Some("24dp"));
    assert_eq!(tree.children[1].tag, "Button");
    assert_eq!(tree.children[1].id, Some(0x7f08_0002));
    assert_eq!(tree.children[1].text.as_deref(), Some("Action <Go>&"));

    let svg = report
        .render_svg()
        .expect("render_svg")
        .expect("non-empty svg");
    assert!(svg.contains("<svg"));
    assert!(svg.contains("Updated &lt;Hello&gt;&amp;"));
    assert!(!svg.contains("<Hello>"));
}

#[test]
fn dalvik_alu_23x_and_2addr_all_opcodes_via_apk_probe() {
    // Registers:
    // v0..=v9: operands & results (all <= 15 for 12x / 22t instructions)
    // v10..=v11: expected wide pair, v12: err_reg, v13..=v14: high regs for move-wide/16
    let mut c = Vec::new();
    c.push(0x0c12); // const/4 v12, 0 (error sentinel for throw if check fails)

    // 1) int 23x: 0x90..=0x9a
    emit_const32(&mut c, 0, 29);
    emit_const32(&mut c, 1, 6);
    for (op, expected) in [
        (0x90u8, 35i32), // add
        (0x91, 23),      // sub
        (0x92, 174),     // mul
        (0x93, 4),       // div
        (0x94, 5),       // rem
        (0x95, 29 & 6),  // and
        (0x96, 29 | 6),  // or
        (0x97, 29 ^ 6),  // xor
    ] {
        c.extend_from_slice(&op23x(op, 2, 0, 1));
        emit_assert_eq32(&mut c, 2, 3, 12, expected);
    }
    emit_const32(&mut c, 0, -32);
    emit_const32(&mut c, 1, 2);
    for (op, expected) in [
        (0x98u8, -128i32),
        (0x99, -8),
        (0x9a, ((-32i32 as u32) >> 2) as i32),
    ] {
        c.extend_from_slice(&op23x(op, 2, 0, 1));
        emit_assert_eq32(&mut c, 2, 3, 12, expected);
    }
    // i32::MIN / -1 and % -1
    emit_const32(&mut c, 0, i32::MIN);
    emit_const32(&mut c, 1, -1);
    c.extend_from_slice(&op23x(0x93, 2, 0, 1));
    emit_assert_eq32(&mut c, 2, 3, 12, i32::MIN);
    c.extend_from_slice(&op23x(0x94, 2, 0, 1));
    emit_assert_eq32(&mut c, 2, 3, 12, 0);

    // 2) const-wide family (0x16..=0x19) & move-wide family (0x04..=0x06) + long 23x (0x9b..=0xa5)
    c.extend_from_slice(&[0x0016, (-7i16) as u16]); // const-wide/16 v0, -7
    emit_assert_eq64(&mut c, 0, 10, 12, -7);
    c.extend_from_slice(&[0x0017, 0x5678, 0x1234]); // const-wide/32 v0, 0x12345678
    emit_assert_eq64(&mut c, 0, 10, 12, 0x1234_5678);
    c.extend_from_slice(&[0x0019, 0x8000]); // const-wide/high16 v0, i64::MIN
    emit_assert_eq64(&mut c, 0, 10, 12, i64::MIN);
    // move-wide (0x04), move-wide/from16 (0x05), move-wide/16 (0x06)
    c.push(op12x(0x04, 2, 0));
    c.extend_from_slice(&[0x0d05, 2]); // move-wide/from16 v13, v2
    c.extend_from_slice(&[0x0006, 4, 13]); // move-wide/16 v4, v13
    emit_assert_eq64(&mut c, 4, 10, 12, i64::MIN);

    let la: i64 = 0x0000_0100_0000_0025;
    let lb: i64 = 7;
    emit_const64(&mut c, 0, la);
    emit_const64(&mut c, 2, lb);
    for (op, expected) in [
        (0x9bu8, la.wrapping_add(lb)),
        (0x9c, la.wrapping_sub(lb)),
        (0x9d, la.wrapping_mul(lb)),
        (0x9e, la.wrapping_div(lb)),
        (0x9f, la.wrapping_rem(lb)),
        (0xa0, la & lb),
        (0xa1, la | lb),
        (0xa2, la ^ lb),
    ] {
        c.extend_from_slice(&op23x(op, 4, 0, 2));
        emit_assert_eq64(&mut c, 4, 10, 12, expected);
    }
    emit_const64(&mut c, 0, -64);
    emit_const32(&mut c, 6, 3); // 32-bit shift count register
    for (op, expected) in [
        (0xa3u8, (-64i64).wrapping_shl(3)),
        (0xa4, (-64i64).wrapping_shr(3)),
        (0xa5, ((-64i64 as u64).wrapping_shr(3)) as i64),
    ] {
        c.extend_from_slice(&op23x(op, 4, 0, 6));
        emit_assert_eq64(&mut c, 4, 10, 12, expected);
    }

    // 3) float 23x (0xa6..=0xaa)
    let fa = 7.5f32;
    let fb = 2.0f32;
    emit_const32(&mut c, 0, fa.to_bits() as i32);
    emit_const32(&mut c, 1, fb.to_bits() as i32);
    for (op, expected) in [
        (0xa6u8, fa + fb),
        (0xa7, fa - fb),
        (0xa8, fa * fb),
        (0xa9, fa / fb),
        (0xaa, fa % fb),
    ] {
        c.extend_from_slice(&op23x(op, 2, 0, 1));
        emit_assert_eq32(&mut c, 2, 3, 12, expected.to_bits() as i32);
    }

    // 4) double 23x (0xab..=0xaf)
    let da = 11.25f64;
    let db = 2.5f64;
    emit_const64(&mut c, 0, da.to_bits() as i64);
    emit_const64(&mut c, 2, db.to_bits() as i64);
    for (op, expected) in [
        (0xabu8, da + db),
        (0xac, da - db),
        (0xad, da * db),
        (0xae, da / db),
        (0xaf, da % db),
    ] {
        c.extend_from_slice(&op23x(op, 4, 0, 2));
        emit_assert_eq64(&mut c, 4, 10, 12, expected.to_bits() as i64);
    }

    // 5) /2addr family: int (0xb0..=0xba), long (0xbb..=0xc5), float (0xc6..=0xca), double (0xcb..=0xcf)
    for (op, a, b, expected) in [
        (0xb0u8, 12i32, 5, 17),
        (0xb1, 12, 5, 7),
        (0xb2, 12, 5, 60),
        (0xb3, 12, 5, 2),
        (0xb4, 12, 5, 2),
        (0xb5, 0x3c, 0x0f, 0x0c),
        (0xb6, 0x30, 0x0f, 0x3f),
        (0xb7, 0x3c, 0x0f, 0x33),
        (0xb8, -16, 1, -32),
        (0xb9, -16, 1, -8),
        (0xba, -16, 1, ((-16i32 as u32) >> 1) as i32),
    ] {
        emit_const32(&mut c, 0, a);
        emit_const32(&mut c, 1, b);
        c.push(op12x(op, 0, 1));
        emit_assert_eq32(&mut c, 0, 3, 12, expected);
    }
    for (op, expected) in [
        (0xbbu8, la.wrapping_add(lb)),
        (0xbc, la.wrapping_sub(lb)),
        (0xbd, la.wrapping_mul(lb)),
        (0xbe, la.wrapping_div(lb)),
        (0xbf, la.wrapping_rem(lb)),
        (0xc0, la & lb),
        (0xc1, la | lb),
        (0xc2, la ^ lb),
    ] {
        emit_const64(&mut c, 0, la);
        emit_const64(&mut c, 2, lb);
        c.push(op12x(op, 0, 2));
        emit_assert_eq64(&mut c, 0, 10, 12, expected);
    }
    for (op, expected) in [
        (0xc3u8, (-64i64).wrapping_shl(3)),
        (0xc4, (-64i64).wrapping_shr(3)),
        (0xc5, ((-64i64 as u64).wrapping_shr(3)) as i64),
    ] {
        emit_const64(&mut c, 0, -64);
        emit_const32(&mut c, 6, 3);
        c.push(op12x(op, 0, 6));
        emit_assert_eq64(&mut c, 0, 10, 12, expected);
    }
    for (op, expected) in [
        (0xc6u8, fa + fb),
        (0xc7, fa - fb),
        (0xc8, fa * fb),
        (0xc9, fa / fb),
        (0xca, fa % fb),
    ] {
        emit_const32(&mut c, 0, fa.to_bits() as i32);
        emit_const32(&mut c, 1, fb.to_bits() as i32);
        c.push(op12x(op, 0, 1));
        emit_assert_eq32(&mut c, 0, 3, 12, expected.to_bits() as i32);
    }
    for (op, expected) in [
        (0xcbu8, da + db),
        (0xcc, da - db),
        (0xcd, da * db),
        (0xce, da / db),
        (0xcf, da % db),
    ] {
        emit_const64(&mut c, 0, da.to_bits() as i64);
        emit_const64(&mut c, 2, db.to_bits() as i64);
        c.push(op12x(op, 0, 2));
        emit_assert_eq64(&mut c, 0, 10, 12, expected.to_bits() as i64);
    }
    c.push(0x000e); // return-void

    let report = run_single_on_create_apk(18, &c, 4096);
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
}

#[test]
fn dalvik_alu_lit16_and_lit8_including_rsub_via_apk_probe() {
    let mut c = Vec::new();
    c.push(0x0c12); // const/4 v12, 0

    // /lit16 (0xd0..=0xd7)
    emit_const32(&mut c, 0, 42);
    for (op, lit, expected) in [
        (0xd0u8, 1000i16, 1042i32),
        (0xd1, 1000, 958), // rsub-int: lit - src = 1000 - 42
        (0xd2, -3, -126),
        (0xd3, 5, 8),
        (0xd4, 5, 2),
        (0xd5, 0x0f, 42 & 0x0f),
        (0xd6, 0x100, 42 | 0x100),
        (0xd7, 0xff, 42 ^ 0xff),
    ] {
        c.extend_from_slice(&op22s(op, 1, 0, lit));
        emit_assert_eq32(&mut c, 1, 3, 12, expected);
    }

    // /lit8 (0xd8..=0xe2)
    emit_const32(&mut c, 0, 19);
    for (op, lit, expected) in [
        (0xd8u8, -5i8, 14i32),
        (0xd9, 100, 81), // rsub-int/lit8: 100 - 19
        (0xda, -4, -76),
        (0xdb, 4, 4),
        (0xdc, 4, 3),
        (0xdd, 0x0f, 19 & 0x0f),
        (0xde, 0x20, 19 | 0x20),
        (0xdf, 0x55, 19 ^ 0x55),
    ] {
        c.extend_from_slice(&op22b(op, 1, 0, lit));
        emit_assert_eq32(&mut c, 1, 3, 12, expected);
    }
    emit_const32(&mut c, 0, -16);
    for (op, lit, expected) in [
        (0xe0u8, 2i8, -64i32),
        (0xe1, 2, -4),
        (0xe2, 2, ((-16i32 as u32) >> 2) as i32),
    ] {
        c.extend_from_slice(&op22b(op, 1, 0, lit));
        emit_assert_eq32(&mut c, 1, 3, 12, expected);
    }
    c.push(0x000e); // return-void

    let report = run_single_on_create_apk(16, &c, 4096);
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
}

#[test]
fn dalvik_div_by_zero_and_ieee754_float_double_behavior() {
    // 1) Integer and long div/rem by zero must stop cleanly with ArithmeticException.
    let int_23x_div_zero = |op: u8| {
        vec![
            0x0013,
            10,     // const/16 v0, 10
            0x0112, // const/4 v1, 0
            op23x(op, 2, 0, 1)[0],
            op23x(op, 2, 0, 1)[1],
            0x000e,
        ]
    };
    let long_23x_div_zero = |op: u8| {
        vec![
            0x0016,
            10, // const-wide/16 v0, 10
            0x0216,
            0, // const-wide/16 v2, 0
            op23x(op, 4, 0, 2)[0],
            op23x(op, 4, 0, 2)[1],
            0x000e,
        ]
    };
    let two_addr_int_zero = |op: u8| vec![0x0013, 10, 0x0112, op12x(op, 0, 1), 0x000e];
    let two_addr_long_zero = |op: u8| vec![0x0016, 10, 0x0216, 0, op12x(op, 0, 2), 0x000e];
    let lit16_zero = |op: u8| {
        let ins = op22s(op, 1, 0, 0);
        vec![0x0013, 10, ins[0], ins[1], 0x000e]
    };
    let lit8_zero = |op: u8| {
        let ins = op22b(op, 1, 0, 0);
        vec![0x0013, 10, ins[0], ins[1], 0x000e]
    };

    for (name, insns) in [
        ("div-int", int_23x_div_zero(0x93)),
        ("rem-int", int_23x_div_zero(0x94)),
        ("div-long", long_23x_div_zero(0x9e)),
        ("rem-long", long_23x_div_zero(0x9f)),
        ("div-int/2addr", two_addr_int_zero(0xb3)),
        ("rem-int/2addr", two_addr_int_zero(0xb4)),
        ("div-long/2addr", two_addr_long_zero(0xbe)),
        ("rem-long/2addr", two_addr_long_zero(0xbf)),
        ("div-int/lit16", lit16_zero(0xd3)),
        ("rem-int/lit16", lit16_zero(0xd4)),
        ("div-int/lit8", lit8_zero(0xdb)),
        ("rem-int/lit8", lit8_zero(0xdc)),
    ] {
        let report = run_single_on_create_apk(8, &insns, 4096);
        let stop = report
            .stop
            .unwrap_or_else(|| panic!("{name}: expected ArithmeticException stop"));
        assert_eq!(
            stop.reason, "ArithmeticException: divide by zero",
            "case {name}"
        );
    }

    // 2) Float and double div/rem by 0.0 follow IEEE-754 without stopping.
    let emit_assert_f32_nan = |code: &mut Vec<u16>, got: u8, tmp: u8, tmp2: u8, err_reg: u8| {
        emit_const32(code, tmp, 0x7fff_ffff);
        code.extend_from_slice(&op23x(0x95, tmp, got, tmp));
        emit_const32(code, tmp2, 0x7f80_0000);
        code.push(0x36 | (u16::from(tmp & 0xf) << 8) | (u16::from(tmp2 & 0xf) << 12));
        code.push(3); // if-gt tmp, tmp2, +3 (skip throw)
        code.push(0x27 | (u16::from(err_reg) << 8));
    };
    let emit_assert_f64_nan = |code: &mut Vec<u16>, got: u8, tmp: u8, tmp2: u8, err_reg: u8| {
        emit_const32(code, tmp, 0x7fff_ffff);
        code.extend_from_slice(&op23x(0x95, tmp, got + 1, tmp));
        emit_const32(code, tmp2, 0x7ff0_0000);
        code.push(0x36 | (u16::from(tmp & 0xf) << 8) | (u16::from(tmp2 & 0xf) << 12));
        code.push(8); // if-gt tmp, tmp2, +8 (NaN with non-zero high payload)
        code.push(0x32 | (u16::from(tmp & 0xf) << 8) | (u16::from(tmp2 & 0xf) << 12));
        code.push(3); // if-eq tmp, tmp2, +3
        code.push(0x27 | (u16::from(err_reg) << 8));
        code.push(0x39 | (u16::from(got & 0xf) << 8));
        code.push(3); // if-nez lo, +3 (NaN with non-zero low payload)
        code.push(0x27 | (u16::from(err_reg) << 8));
    };

    let mut c = Vec::new();
    c.push(0x0c12); // const/4 v12, 0
    emit_const32(&mut c, 0, 1.0f32.to_bits() as i32);
    emit_const32(&mut c, 1, 0.0f32.to_bits() as i32);
    c.extend_from_slice(&op23x(0xa9, 2, 0, 1)); // div-float 1.0 / 0.0 == +Inf
    emit_assert_eq32(&mut c, 2, 3, 12, f32::INFINITY.to_bits() as i32);
    c.extend_from_slice(&op23x(0xaa, 2, 0, 1)); // rem-float 1.0 % 0.0 == NaN
    emit_assert_f32_nan(&mut c, 2, 3, 4, 12);

    emit_const32(&mut c, 0, (-1.0f32).to_bits() as i32);
    c.push(op12x(0xc9, 0, 1)); // div-float/2addr -1.0 / 0.0 == -Inf
    emit_assert_eq32(&mut c, 0, 3, 12, f32::NEG_INFINITY.to_bits() as i32);
    emit_const32(&mut c, 0, 0.0f32.to_bits() as i32);
    c.push(op12x(0xca, 0, 1)); // rem-float/2addr 0.0 % 0.0 == NaN
    emit_assert_f32_nan(&mut c, 0, 3, 4, 12);

    emit_const64(&mut c, 0, 1.0f64.to_bits() as i64);
    emit_const64(&mut c, 2, 0.0f64.to_bits() as i64);
    c.extend_from_slice(&op23x(0xae, 4, 0, 2)); // div-double 1.0 / 0.0 == +Inf
    emit_assert_eq64(&mut c, 4, 10, 12, f64::INFINITY.to_bits() as i64);
    c.extend_from_slice(&op23x(0xaf, 4, 0, 2)); // rem-double 1.0 % 0.0 == NaN
    emit_assert_f64_nan(&mut c, 4, 6, 7, 12);

    emit_const64(&mut c, 0, (-1.0f64).to_bits() as i64);
    c.push(op12x(0xce, 0, 2)); // div-double/2addr -1.0 / 0.0 == -Inf
    emit_assert_eq64(&mut c, 0, 10, 12, f64::NEG_INFINITY.to_bits() as i64);
    emit_const64(&mut c, 0, 0.0f64.to_bits() as i64);
    c.push(op12x(0xcf, 0, 2)); // rem-double/2addr 0.0 % 0.0 == NaN
    emit_assert_f64_nan(&mut c, 0, 6, 7, 12);
    c.push(0x000e); // return-void

    let report = run_single_on_create_apk(16, &c, 4096);
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
}

#[test]
fn out_of_range_registers_in_non_alu_opcodes_stop_cleanly() {
    let run_with_mid = |build_insns: &dyn Fn(u16) -> Vec<u16>| {
        let mut b = DexBuilder::new();
        let act_super_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
        let act_init = b.method_id("Lcom/example/AluAct;", "<init>", "V", &[]);
        let act_on_create = b.method_id(
            "Lcom/example/AluAct;",
            "onCreate",
            "V",
            &["Landroid/os/Bundle;"],
        );
        let target_mid = b.method_id("Lcom/example/AluAct;", "setContentView", "V", &["I"]);
        let insns = build_insns(target_mid);
        let dex = b.build(&[DexClassSpec {
            desc: "Lcom/example/AluAct;",
            super_desc: "Landroid/app/Activity;",
            direct_methods: vec![DexMethodSpec {
                mid: act_init,
                registers: 1,
                ins: 1,
                insns: &[0x1070, act_super_init, 0x0000, 0x000e],
            }],
            virtual_methods: vec![DexMethodSpec {
                mid: act_on_create,
                registers: 2,
                ins: 2,
                insns: &insns,
            }],
        }]);
        let manifest_xml = build_manifest_xml("com.example.oob", "com.example.AluAct");
        let apk_bytes = build_zip(&[
            ("AndroidManifest.xml", &manifest_xml),
            ("classes.dex", &dex),
        ]);
        run_apk_probe(&apk_bytes, 4096).expect("run_apk_probe")
    };

    let cases: [(&str, Box<dyn Fn(u16) -> Vec<u16>>); 5] = [
        ("const/4 v15, #0", Box::new(|_| vec![0x0f12, 0x000e])),
        (
            "move/from16 v255, v0",
            Box::new(|_| vec![0xff02, 0x0000, 0x000e]),
        ),
        ("return v255", Box::new(|_| vec![0xff0f])),
        (
            "invoke-virtual {v15}",
            Box::new(|mid| vec![0x106e, mid, 0x000f, 0x000e]),
        ),
        (
            "invoke-virtual/range {v0..v4}",
            Box::new(|mid| vec![0x0574, mid, 0x0000, 0x000e]),
        ),
    ];

    for (name, builder) in &cases {
        let report = run_with_mid(builder.as_ref());
        let stop = report
            .stop
            .unwrap_or_else(|| panic!("{name}: expected ProbeStop, not clean return"));
        assert!(
            stop.reason.contains("out of range"),
            "{name}: unexpected stop reason {:?}",
            stop.reason
        );
    }
}
