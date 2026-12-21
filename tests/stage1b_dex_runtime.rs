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
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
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

fn push_sleb(out: &mut Vec<u8>, mut val: i32) {
    loop {
        let mut b = (val & 0x7f) as u8;
        val >>= 7;
        let done = (val == 0 && b & 0x40 == 0) || (val == -1 && b & 0x40 != 0);
        if !done {
            b |= 0x80;
        }
        out.push(b);
        if done {
            break;
        }
    }
}

struct TrySpec {
    start: u32,
    count: u16,
    typed: Vec<(u16, u32)>,
    catch_all: Option<u32>,
}

struct DexMethodSpec<'a> {
    mid: u16,
    registers: u16,
    ins: u16,
    insns: &'a [u16],
    tries: Vec<TrySpec>,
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

    fn emit_code(out: &mut Vec<u8>, m: &DexMethodSpec<'_>) -> u32 {
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        let code_off = out.len() as u32;
        out.extend_from_slice(&m.registers.to_le_bytes());
        out.extend_from_slice(&m.ins.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(m.tries.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(m.insns.len() as u32).to_le_bytes());
        for &u in m.insns {
            out.extend_from_slice(&u.to_le_bytes());
        }
        if !m.tries.is_empty() {
            if m.insns.len() % 2 == 1 {
                out.extend_from_slice(&0u16.to_le_bytes());
            }
            let mut handlers = Vec::new();
            push_uleb(&mut handlers, m.tries.len() as u32);
            let mut handler_offs = Vec::with_capacity(m.tries.len());
            for t in &m.tries {
                handler_offs.push(handlers.len() as u16);
                let sz = if t.catch_all.is_some() {
                    -(t.typed.len() as i32)
                } else {
                    t.typed.len() as i32
                };
                push_sleb(&mut handlers, sz);
                for &(tid, addr) in &t.typed {
                    push_uleb(&mut handlers, u32::from(tid));
                    push_uleb(&mut handlers, addr);
                }
                if let Some(ca) = t.catch_all {
                    push_uleb(&mut handlers, ca);
                }
            }
            for (t, h_off) in m.tries.iter().zip(handler_offs) {
                out.extend_from_slice(&t.start.to_le_bytes());
                out.extend_from_slice(&t.count.to_le_bytes());
                out.extend_from_slice(&h_off.to_le_bytes());
            }
            out.extend_from_slice(&handlers);
        }
        code_off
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

        let mut class_code_offs = Vec::new();
        for cls in classes {
            let d_offs: Vec<u32> = cls
                .direct_methods
                .iter()
                .map(|m| Self::emit_code(&mut out, m))
                .collect();
            let v_offs: Vec<u32> = cls
                .virtual_methods
                .iter()
                .map(|m| Self::emit_code(&mut out, m))
                .collect();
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
    let header_size = 8 + head_extra.len();
    let total = header_size + body.len();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&(header_size as u16).to_le_bytes());
    out.extend_from_slice(&(total as u32).to_le_bytes());
    out.extend_from_slice(head_extra);
    out.extend_from_slice(body);
    out
}

fn axml_pool(strings: &[&str]) -> Vec<u8> {
    let mut offsets = Vec::new();
    let mut data = Vec::new();
    for s in strings {
        offsets.push(data.len() as u32);
        let units: Vec<u16> = s.encode_utf16().collect();
        data.extend_from_slice(&(units.len() as u16).to_le_bytes());
        for u in units {
            data.extend_from_slice(&u.to_le_bytes());
        }
        data.extend_from_slice(&0u16.to_le_bytes());
    }
    while !data.len().is_multiple_of(4) {
        data.push(0);
    }
    let strings_start = 28 + strings.len() * 4;
    let mut head = Vec::new();
    head.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    head.extend_from_slice(&0u32.to_le_bytes());
    head.extend_from_slice(&0u32.to_le_bytes());
    head.extend_from_slice(&(strings_start as u32).to_le_bytes());
    head.extend_from_slice(&0u32.to_le_bytes());
    let mut body = Vec::new();
    for off in offsets {
        body.extend_from_slice(&off.to_le_bytes());
    }
    body.extend_from_slice(&data);
    axml_chunk(0x0001, &head, &body)
}

fn axml_start_elem(ns: u32, name: u32, attrs: &[(u32, u32, u32, u8, u32)]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&ns.to_le_bytes());
    body.extend_from_slice(&name.to_le_bytes());
    body.extend_from_slice(&20u16.to_le_bytes());
    body.extend_from_slice(&20u16.to_le_bytes());
    body.extend_from_slice(&(attrs.len() as u16).to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    for &(ans, aname, raw, ty, data) in attrs {
        body.extend_from_slice(&ans.to_le_bytes());
        body.extend_from_slice(&aname.to_le_bytes());
        body.extend_from_slice(&raw.to_le_bytes());
        body.extend_from_slice(&8u16.to_le_bytes());
        body.push(0);
        body.push(ty);
        body.extend_from_slice(&data.to_le_bytes());
    }
    let mut node_hdr = Vec::new();
    node_hdr.extend_from_slice(&1u32.to_le_bytes());
    node_hdr.extend_from_slice(&u32::MAX.to_le_bytes());
    axml_chunk(0x0102, &node_hdr, &body)
}

fn axml_end_elem(ns: u32, name: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&ns.to_le_bytes());
    body.extend_from_slice(&name.to_le_bytes());
    let mut node_hdr = Vec::new();
    node_hdr.extend_from_slice(&1u32.to_le_bytes());
    node_hdr.extend_from_slice(&u32::MAX.to_le_bytes());
    axml_chunk(0x0103, &node_hdr, &body)
}

fn build_manifest_xml(package: &str, launcher: &str) -> Vec<u8> {
    build_manifest_xml_with_application(package, launcher, None)
}

fn build_manifest_xml_with_application(
    package: &str,
    launcher: &str,
    application: Option<&str>,
) -> Vec<u8> {
    let mut strings = vec![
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
    if let Some(application) = application {
        strings.push(application);
    }
    let mut node_hdr = Vec::new();
    node_hdr.extend_from_slice(&1u32.to_le_bytes());
    node_hdr.extend_from_slice(&u32::MAX.to_le_bytes());
    let mut res_map = Vec::new();
    res_map.extend_from_slice(&0u32.to_le_bytes());
    res_map.extend_from_slice(&0x0101_0003u32.to_le_bytes());
    let mut ns_b = Vec::new();
    ns_b.extend_from_slice(&2u32.to_le_bytes());
    ns_b.extend_from_slice(&3u32.to_le_bytes());
    let no = u32::MAX;
    let mut body = Vec::new();
    body.extend(axml_pool(&strings));
    body.extend(axml_chunk(0x0180, &[], &res_map));
    body.extend(axml_chunk(0x0100, &node_hdr, &ns_b));
    body.extend(axml_start_elem(no, 4, &[(no, 0, 10, 3, 10)]));
    let application_attrs = [(3, 1, 14, 3, 14)];
    body.extend(axml_start_elem(
        no,
        5,
        if application.is_some() {
            &application_attrs
        } else {
            &[]
        },
    ));
    body.extend(axml_start_elem(no, 6, &[(3, 1, 11, 3, 11)]));
    body.extend(axml_start_elem(no, 7, &[]));
    body.extend(axml_start_elem(no, 8, &[(3, 1, 12, 3, 12)]));
    body.extend(axml_end_elem(no, 8));
    body.extend(axml_start_elem(no, 9, &[(3, 1, 13, 3, 13)]));
    body.extend(axml_end_elem(no, 9));
    body.extend(axml_end_elem(no, 7));
    body.extend(axml_end_elem(no, 6));
    body.extend(axml_end_elem(no, 5));
    body.extend(axml_end_elem(no, 4));
    body.extend(axml_chunk(0x0101, &node_hdr, &ns_b));
    axml_chunk(0x0003, &[], &body)
}

fn inv(op: u8, mid: u16, args: &[u8]) -> [u16; 3] {
    let mut w2 = 0u16;
    for (i, &r) in args.iter().take(4).enumerate() {
        w2 |= u16::from(r & 0xf) << (i * 4);
    }
    let g = args.get(4).copied().unwrap_or(0);
    let w0 = u16::from(op) | (u16::from(g & 0xf) << 8) | ((args.len() as u16) << 12);
    [w0, mid, w2]
}

fn probe_with_dex(package: &str, launcher: &str, dex: &[u8]) -> ProbeReport {
    let manifest = build_manifest_xml(package, launcher);
    let apk = build_zip(&[("AndroidManifest.xml", &manifest), ("classes.dex", dex)]);
    run_apk_probe(&apk, 10_000).expect("probe should not error")
}

#[test]
fn object_get_class_and_class_identity_names() {
    let act = "Lcom/example/stage1b/MainActivity;";
    let mut b = DexBuilder::new();
    let act_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let my_init = b.method_id(act, "<init>", "V", &[]);
    let my_on_create = b.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let get_class = b.method_id("Ljava/lang/Object;", "getClass", "Ljava/lang/Class;", &[]);
    let get_name = b.method_id("Ljava/lang/Class;", "getName", "Ljava/lang/String;", &[]);
    let get_simple = b.method_id(
        "Ljava/lang/Class;",
        "getSimpleName",
        "Ljava/lang/String;",
        &[],
    );
    let tv_init = b.method_id(
        "Landroid/widget/TextView;",
        "<init>",
        "V",
        &["Landroid/content/Context;"],
    );
    let tv_set = b.method_id(
        "Landroid/widget/TextView;",
        "setText",
        "V",
        &["Ljava/lang/CharSequence;"],
    );
    let set_cv = b.method_id(
        "Landroid/app/Activity;",
        "setContentView",
        "V",
        &["Landroid/view/View;"],
    );
    let tv_tid = b.type_id("Landroid/widget/TextView;");
    let cls_act_tid = b.type_id(act);

    let init_insns = [
        inv(0x70, act_init, &[0])[0],
        inv(0x70, act_init, &[0])[1],
        inv(0x70, act_init, &[0])[2],
        0x000e,
    ];
    let mut oc = Vec::new();
    // v0 = this.getClass()
    oc.extend_from_slice(&inv(0x6e, get_class, &[4]));
    oc.push(0x000c);
    // v1 = MainActivity.class; if (v0 != v1) goto return
    oc.extend_from_slice(&[0x011c, cls_act_tid]);
    let br_pos = oc.len();
    oc.extend_from_slice(&[0x1033, 0x0000]); // if-ne v0, v1, -> return-void
    // v2 = v0.getName()
    oc.extend_from_slice(&inv(0x6e, get_name, &[0]));
    oc.push(0x020c);
    // v3 = v0.getSimpleName()
    oc.extend_from_slice(&inv(0x6e, get_simple, &[0]));
    oc.push(0x030c);
    // new TextView(this), setText(v2), setContentView(tv)
    oc.extend_from_slice(&[0x0122, tv_tid]);
    oc.extend_from_slice(&inv(0x70, tv_init, &[1, 4]));
    oc.extend_from_slice(&inv(0x6e, tv_set, &[1, 2]));
    oc.extend_from_slice(&inv(0x6e, set_cv, &[4, 1]));
    let ret_pos = oc.len();
    oc.push(0x000e);
    oc[br_pos + 1] = (ret_pos - br_pos) as u16;

    let dex = b.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: my_init,
            registers: 1,
            ins: 1,
            insns: &init_insns,
            tries: vec![],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create,
            registers: 6,
            ins: 2,
            insns: &oc,
            tries: vec![],
        }],
    }]);

    let report = probe_with_dex(
        "com.example.stage1b",
        "com.example.stage1b.MainActivity",
        &dex,
    );
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
    assert_eq!(
        report.ui_text.as_deref(),
        Some("com.example.stage1b.MainActivity")
    );
    assert!(
        report
            .calls
            .iter()
            .any(|c| c.contains("Class.getSimpleName -> \"MainActivity\""))
    );
}

#[test]
fn create_package_context_self_and_name_not_found_caught() {
    let act = "Lcom/example/stage1b/PkgActivity;";
    let mut b = DexBuilder::new();
    let act_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let my_init = b.method_id(act, "<init>", "V", &[]);
    let my_on_create = b.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let create_ctx = b.method_id(
        "Landroid/content/Context;",
        "createPackageContext",
        "Landroid/content/Context;",
        &["Ljava/lang/String;", "I"],
    );
    let tv_init = b.method_id(
        "Landroid/widget/TextView;",
        "<init>",
        "V",
        &["Landroid/content/Context;"],
    );
    let tv_set = b.method_id(
        "Landroid/widget/TextView;",
        "setText",
        "V",
        &["Ljava/lang/CharSequence;"],
    );
    let set_cv = b.method_id(
        "Landroid/app/Activity;",
        "setContentView",
        "V",
        &["Landroid/view/View;"],
    );
    let tv_tid = b.type_id("Landroid/widget/TextView;");
    let nnf_tid = b.type_id("Landroid/content/pm/PackageManager$NameNotFoundException;");
    let self_pkg = b.str_id("com.example.stage1b") as u16;
    let other_pkg = b.str_id("com.other.uninstalled") as u16;
    let caught_msg = b.str_id("caught:NameNotFound") as u16;

    let init_insns = [
        inv(0x70, act_init, &[0])[0],
        inv(0x70, act_init, &[0])[1],
        inv(0x70, act_init, &[0])[2],
        0x000e,
    ];
    let mut oc = Vec::new();
    // Self package succeeds and returns this (pc 0..8).
    oc.extend_from_slice(&[0x001a, self_pkg, 0x0112]);
    oc.extend_from_slice(&inv(0x6e, create_ctx, &[4, 0, 1]));
    oc.push(0x020c);
    // Other package throws NameNotFoundException (try starts at pc 6, count 3).
    oc.extend_from_slice(&[0x001a, other_pkg]);
    let try_start = oc.len() as u32;
    oc.extend_from_slice(&inv(0x6e, create_ctx, &[4, 0, 1]));
    let try_count = (oc.len() as u32 - try_start) as u16;
    oc.push(0x000e); // unreachable if exception thrown
    // Handler catches NameNotFoundException
    let handler_pc = oc.len() as u32;
    oc.push(0x030d); // move-exception v3
    oc.extend_from_slice(&[0x001a, caught_msg]);
    oc.extend_from_slice(&[0x0122, tv_tid]);
    oc.extend_from_slice(&inv(0x70, tv_init, &[1, 4]));
    oc.extend_from_slice(&inv(0x6e, tv_set, &[1, 0]));
    oc.extend_from_slice(&inv(0x6e, set_cv, &[4, 1]));
    oc.push(0x000e);

    let dex = b.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: my_init,
            registers: 1,
            ins: 1,
            insns: &init_insns,
            tries: vec![],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create,
            registers: 6,
            ins: 2,
            insns: &oc,
            tries: vec![TrySpec {
                start: try_start,
                count: try_count,
                typed: vec![(nnf_tid, handler_pc)],
                catch_all: None,
            }],
        }],
    }]);

    let report = probe_with_dex(
        "com.example.stage1b",
        "com.example.stage1b.PkgActivity",
        &dex,
    );
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
    assert_eq!(report.ui_text.as_deref(), Some("caught:NameNotFound"));
}

#[test]
fn create_package_context_other_app_uncaught_stops_honestly() {
    let act = "Lcom/example/stage1b/UncaughtActivity;";
    let mut b = DexBuilder::new();
    let act_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let my_init = b.method_id(act, "<init>", "V", &[]);
    let my_on_create = b.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let create_ctx = b.method_id(
        "Landroid/content/Context;",
        "createPackageContext",
        "Landroid/content/Context;",
        &["Ljava/lang/String;", "I"],
    );
    let other_pkg = b.str_id("com.secret.other") as u16;
    let init_insns = [
        inv(0x70, act_init, &[0])[0],
        inv(0x70, act_init, &[0])[1],
        inv(0x70, act_init, &[0])[2],
        0x000e,
    ];
    let mut oc = Vec::new();
    oc.extend_from_slice(&[0x001a, other_pkg, 0x0112]);
    oc.extend_from_slice(&inv(0x6e, create_ctx, &[2, 0, 1]));
    oc.push(0x000e);

    let dex = b.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: my_init,
            registers: 1,
            ins: 1,
            insns: &init_insns,
            tries: vec![],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create,
            registers: 4,
            ins: 2,
            insns: &oc,
            tries: vec![],
        }],
    }]);

    let report = probe_with_dex(
        "com.example.stage1b",
        "com.example.stage1b.UncaughtActivity",
        &dex,
    );
    let stop = report.stop.expect("other package must stop unhandled");
    assert!(
        stop.reason
            .contains("Landroid/content/pm/PackageManager$NameNotFoundException;"),
        "unexpected stop reason: {}",
        stop.reason
    );
    assert!(report.ui_text.is_none());
}

#[test]
fn atomic_ref_shared_prefs_integer_and_arrays_end_to_end() {
    let act = "Lcom/example/stage1b/CoreActivity;";
    let mut b = DexBuilder::new();
    let act_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let my_init = b.method_id(act, "<init>", "V", &[]);
    let my_on_create = b.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let ar_init = b.method_id(
        "Ljava/util/concurrent/atomic/AtomicReference;",
        "<init>",
        "V",
        &["Ljava/lang/Object;"],
    );
    let ar_cas = b.method_id(
        "Ljava/util/concurrent/atomic/AtomicReference;",
        "compareAndSet",
        "Z",
        &["Ljava/lang/Object;", "Ljava/lang/Object;"],
    );
    let ar_get = b.method_id(
        "Ljava/util/concurrent/atomic/AtomicReference;",
        "get",
        "Ljava/lang/Object;",
        &[],
    );
    let get_sp = b.method_id(
        "Landroid/content/Context;",
        "getSharedPreferences",
        "Landroid/content/SharedPreferences;",
        &["Ljava/lang/String;", "I"],
    );
    let sp_edit = b.method_id(
        "Landroid/content/SharedPreferences;",
        "edit",
        "Landroid/content/SharedPreferences$Editor;",
        &[],
    );
    let ed_put_int = b.method_id(
        "Landroid/content/SharedPreferences$Editor;",
        "putInt",
        "Landroid/content/SharedPreferences$Editor;",
        &["Ljava/lang/String;", "I"],
    );
    let ed_commit = b.method_id(
        "Landroid/content/SharedPreferences$Editor;",
        "commit",
        "Z",
        &[],
    );
    let sp_get_int = b.method_id(
        "Landroid/content/SharedPreferences;",
        "getInt",
        "I",
        &["Ljava/lang/String;", "I"],
    );
    let int_nlz = b.method_id("Ljava/lang/Integer;", "numberOfLeadingZeros", "I", &["I"]);
    let int_to_str = b.method_id(
        "Ljava/lang/Integer;",
        "toString",
        "Ljava/lang/String;",
        &["I"],
    );
    let tv_init = b.method_id(
        "Landroid/widget/TextView;",
        "<init>",
        "V",
        &["Landroid/content/Context;"],
    );
    let tv_set = b.method_id(
        "Landroid/widget/TextView;",
        "setText",
        "V",
        &["Ljava/lang/CharSequence;"],
    );
    let set_cv = b.method_id(
        "Landroid/app/Activity;",
        "setContentView",
        "V",
        &["Landroid/view/View;"],
    );
    let ar_tid = b.type_id("Ljava/util/concurrent/atomic/AtomicReference;");
    let iarr_tid = b.type_id("[I");
    let tv_tid = b.type_id("Landroid/widget/TextView;");
    let s_old = b.str_id("old") as u16;
    let s_new = b.str_id("new") as u16;
    let s_prefs = b.str_id("cfg") as u16;
    let s_key = b.str_id("val") as u16;

    let init_insns = [
        inv(0x70, act_init, &[0])[0],
        inv(0x70, act_init, &[0])[1],
        inv(0x70, act_init, &[0])[2],
        0x000e,
    ];
    let mut oc = Vec::new();
    // AtomicReference("old"), compareAndSet("old", "new") -> true, get() -> "new"
    oc.extend_from_slice(&[0x0022, ar_tid, 0x011a, s_old, 0x021a, s_new]);
    oc.extend_from_slice(&inv(0x70, ar_init, &[0, 1]));
    oc.extend_from_slice(&inv(0x6e, ar_cas, &[0, 1, 2]));
    oc.push(0x030a);
    oc.extend_from_slice(&inv(0x6e, ar_get, &[0]));
    oc.push(0x010c);
    // int[] arr = new int[2]; arr[0] = Integer.numberOfLeadingZeros(1) (=31); v3 = arr.length (2)
    oc.extend_from_slice(&[0x2312, 0x3323, iarr_tid]); // v3=2, new-array v3, v3, [I
    oc.extend_from_slice(&[0x0012, 0x1012]); // v0=0, v1=1
    oc.extend_from_slice(&inv(0x71, int_nlz, &[1])); // 31
    oc.push(0x020a); // v2 = 31
    oc.extend_from_slice(&[0x024b, 0x0003]); // aput v2, v3, v0
    oc.extend_from_slice(&[0x0244, 0x0003]); // aget v2, v3, v0 (31)
    oc.push(0x3021); // array-length v0, v3 (2)
    oc.push(0x02b0); // add-int/2addr v2, v0 -> 33
    // SharedPreferences("cfg", 0).edit().putInt("val", 33).commit(); read back -> 33
    oc.extend_from_slice(&[0x001a, s_prefs, 0x0112]);
    oc.extend_from_slice(&inv(0x6e, get_sp, &[6, 0, 1]));
    oc.push(0x040c);
    oc.extend_from_slice(&inv(0x6e, sp_edit, &[4]));
    oc.push(0x050c);
    oc.extend_from_slice(&[0x001a, s_key]);
    oc.extend_from_slice(&inv(0x6e, ed_put_int, &[5, 0, 2]));
    oc.extend_from_slice(&inv(0x6e, ed_commit, &[5]));
    oc.extend_from_slice(&inv(0x6e, sp_get_int, &[4, 0, 1]));
    oc.push(0x020a); // v2 = 33
    oc.extend_from_slice(&inv(0x71, int_to_str, &[2]));
    oc.push(0x000c);
    oc.extend_from_slice(&[0x0122, tv_tid]);
    oc.extend_from_slice(&inv(0x70, tv_init, &[1, 6]));
    oc.extend_from_slice(&inv(0x6e, tv_set, &[1, 0]));
    oc.extend_from_slice(&inv(0x6e, set_cv, &[6, 1]));
    oc.push(0x000e);

    let dex = b.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: my_init,
            registers: 1,
            ins: 1,
            insns: &init_insns,
            tries: vec![],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create,
            registers: 8,
            ins: 2,
            insns: &oc,
            tries: vec![],
        }],
    }]);

    let report = probe_with_dex(
        "com.example.stage1b",
        "com.example.stage1b.CoreActivity",
        &dex,
    );
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
    assert_eq!(report.ui_text.as_deref(), Some("33"));
    assert!(
        report
            .calls
            .iter()
            .any(|c| c.contains("Context.getSharedPreferences(\"cfg\")"))
    );
}

#[test]
fn fill_array_data_and_oob_caught_and_fail_closed_api() {
    let act = "Lcom/example/stage1b/ArrActivity;";
    let mut b = DexBuilder::new();
    let act_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let my_init = b.method_id(act, "<init>", "V", &[]);
    let my_on_create = b.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let int_to_str = b.method_id(
        "Ljava/lang/Integer;",
        "toString",
        "Ljava/lang/String;",
        &["I"],
    );
    let tv_init = b.method_id(
        "Landroid/widget/TextView;",
        "<init>",
        "V",
        &["Landroid/content/Context;"],
    );
    let tv_set = b.method_id(
        "Landroid/widget/TextView;",
        "setText",
        "V",
        &["Ljava/lang/CharSequence;"],
    );
    let set_cv = b.method_id(
        "Landroid/app/Activity;",
        "setContentView",
        "V",
        &["Landroid/view/View;"],
    );
    let iarr_tid = b.type_id("[I");
    let tv_tid = b.type_id("Landroid/widget/TextView;");
    let oob_tid = b.type_id("Ljava/lang/ArrayIndexOutOfBoundsException;");

    let init_insns = [
        inv(0x70, act_init, &[0])[0],
        inv(0x70, act_init, &[0])[1],
        inv(0x70, act_init, &[0])[2],
        0x000e,
    ];
    let mut oc = Vec::new();
    // v0 = new int[3]; fill-array-data v0, payload [10, 20, 30]
    oc.extend_from_slice(&[0x3012, 0x0023, iarr_tid]); // v0=3, new-array v0, v0, [I
    let fill_pos = oc.len();
    oc.extend_from_slice(&[0x0026, 0x0000, 0x0000]);
    // v1 = v0[0] + v0[1] + v0[2] = 60
    oc.extend_from_slice(&[0x0112, 0x0244, 0x0100]); // v1=0; aget v2, v0, v1 (10)
    oc.extend_from_slice(&[0x1112, 0x0344, 0x0100]); // v1=1; aget v3, v0, v1 (20)
    oc.push(0x32b0); // v2 += v3 (30)
    oc.extend_from_slice(&[0x2112, 0x0344, 0x0100]); // v1=2; aget v3, v0, v1 (30)
    oc.push(0x32b0); // v2 += v3 (60)
    // Try out-of-bounds read v0[5] -> caught by ArrayIndexOutOfBoundsException -> v2 += 7 (67)
    oc.push(0x5112); // v1 = 5
    let try_start = oc.len() as u32;
    oc.extend_from_slice(&[0x0344, 0x0100]); // aget v3, v0, v1
    let try_count = (oc.len() as u32 - try_start) as u16;
    oc.push(0x000e); // unreachable
    let handler_pc = oc.len() as u32;
    oc.push(0x030d); // move-exception v3
    oc.extend_from_slice(&[0x7112, 0x12b0]); // v1=7; v2 += v1 (67)
    oc.extend_from_slice(&inv(0x71, int_to_str, &[2]));
    oc.push(0x010c);
    oc.extend_from_slice(&[0x0322, tv_tid]);
    oc.extend_from_slice(&inv(0x70, tv_init, &[3, 5]));
    oc.extend_from_slice(&inv(0x6e, tv_set, &[3, 1]));
    oc.extend_from_slice(&inv(0x6e, set_cv, &[5, 3]));
    oc.push(0x000e);
    // payload (array-data ident=0x0300, width=4, count=3, [10, 20, 30])
    let pay_pos = oc.len();
    let rel = (pay_pos - fill_pos) as i32;
    oc[fill_pos + 1] = (rel as u32 & 0xffff) as u16;
    oc[fill_pos + 2] = ((rel as u32) >> 16) as u16;
    oc.extend_from_slice(&[0x0300, 4, 3, 0, 10, 0, 20, 0, 30, 0]);

    let dex = b.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: my_init,
            registers: 1,
            ins: 1,
            insns: &init_insns,
            tries: vec![],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create,
            registers: 6,
            ins: 2,
            insns: &oc,
            tries: vec![TrySpec {
                start: try_start,
                count: try_count,
                typed: vec![(oob_tid, handler_pc)],
                catch_all: None,
            }],
        }],
    }]);

    let report = probe_with_dex(
        "com.example.stage1b",
        "com.example.stage1b.ArrActivity",
        &dex,
    );
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
    assert_eq!(report.ui_text.as_deref(), Some("67"));

    // Fail-closed test: unsupported API stops explicitly without fabricating UI.
    let mut b2 = DexBuilder::new();
    let act_init2 = b2.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let my_init2 = b2.method_id(act, "<init>", "V", &[]);
    let my_on_create2 = b2.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let mystery = b2.method_id("Lcom/android/secret/Unimpl;", "magic", "V", &[]);
    let init2 = [
        inv(0x70, act_init2, &[0])[0],
        inv(0x70, act_init2, &[0])[1],
        inv(0x70, act_init2, &[0])[2],
        0x000e,
    ];
    let oc2 = [
        inv(0x71, mystery, &[])[0],
        inv(0x71, mystery, &[])[1],
        inv(0x71, mystery, &[])[2],
        0x000e,
    ];
    let dex2 = b2.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: my_init2,
            registers: 1,
            ins: 1,
            insns: &init2,
            tries: vec![],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create2,
            registers: 2,
            ins: 2,
            insns: &oc2,
            tries: vec![],
        }],
    }]);
    let stop_report = probe_with_dex(
        "com.example.stage1b",
        "com.example.stage1b.ArrActivity",
        &dex2,
    );
    let stop = stop_report.stop.expect("must stop on unsupported API");
    assert!(stop.reason.contains("unsupported API"));
    assert!(stop_report.ui_text.is_none());
}

#[test]
fn class_is_instance_assignable_and_parse_int_exception() {
    let act = "Lcom/example/stage1b/MetaActivity;";
    let mut b = DexBuilder::new();
    let act_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let my_init = b.method_id(act, "<init>", "V", &[]);
    let my_on_create = b.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let is_inst = b.method_id(
        "Ljava/lang/Class;",
        "isInstance",
        "Z",
        &["Ljava/lang/Object;"],
    );
    let is_assign = b.method_id(
        "Ljava/lang/Class;",
        "isAssignableFrom",
        "Z",
        &["Ljava/lang/Class;"],
    );
    let parse_int = b.method_id(
        "Ljava/lang/Integer;",
        "parseInt",
        "I",
        &["Ljava/lang/String;"],
    );
    let int_to_str = b.method_id(
        "Ljava/lang/Integer;",
        "toString",
        "Ljava/lang/String;",
        &["I"],
    );
    let tv_init = b.method_id(
        "Landroid/widget/TextView;",
        "<init>",
        "V",
        &["Landroid/content/Context;"],
    );
    let tv_set = b.method_id(
        "Landroid/widget/TextView;",
        "setText",
        "V",
        &["Ljava/lang/CharSequence;"],
    );
    let set_cv = b.method_id(
        "Landroid/app/Activity;",
        "setContentView",
        "V",
        &["Landroid/view/View;"],
    );
    let ctx_tid = b.type_id("Landroid/content/Context;");
    let act_tid = b.type_id(act);
    let exc_tid = b.type_id("Ljava/lang/Exception;");
    let tv_tid = b.type_id("Landroid/widget/TextView;");
    let s_42 = b.str_id("42") as u16;
    let s_bad = b.str_id("not-a-num") as u16;

    let init_insns = [
        inv(0x70, act_init, &[0])[0],
        inv(0x70, act_init, &[0])[1],
        inv(0x70, act_init, &[0])[2],
        0x000e,
    ];
    let mut oc = Vec::new();
    // Context.class.isInstance(this) (1) + Context.class.isAssignableFrom(MetaActivity.class) (1)
    oc.extend_from_slice(&[0x001c, ctx_tid, 0x011c, act_tid]);
    oc.extend_from_slice(&inv(0x6e, is_inst, &[0, 5]));
    oc.push(0x020a);
    oc.extend_from_slice(&inv(0x6e, is_assign, &[0, 1]));
    oc.push(0x030a);
    oc.push(0x32b0); // v2 = 2
    // parseInt("42") -> 42; v2 = 44
    oc.extend_from_slice(&[0x001a, s_42]);
    oc.extend_from_slice(&inv(0x71, parse_int, &[0]));
    oc.push(0x030a);
    oc.push(0x32b0); // v2 = 44
    // parseInt("not-a-num") throws NumberFormatException, caught as Exception -> v2 += 1 (45)
    oc.extend_from_slice(&[0x001a, s_bad]);
    let try_start = oc.len() as u32;
    oc.extend_from_slice(&inv(0x71, parse_int, &[0]));
    let try_count = (oc.len() as u32 - try_start) as u16;
    oc.push(0x000e);
    let handler_pc = oc.len() as u32;
    oc.push(0x030d); // move-exception
    oc.extend_from_slice(&[0x1312, 0x32b0]); // v3=1; v2 += v3 (45)
    oc.extend_from_slice(&inv(0x71, int_to_str, &[2]));
    oc.push(0x000c);
    oc.extend_from_slice(&[0x0122, tv_tid]);
    oc.extend_from_slice(&inv(0x70, tv_init, &[1, 5]));
    oc.extend_from_slice(&inv(0x6e, tv_set, &[1, 0]));
    oc.extend_from_slice(&inv(0x6e, set_cv, &[5, 1]));
    oc.push(0x000e);

    let dex = b.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: my_init,
            registers: 1,
            ins: 1,
            insns: &init_insns,
            tries: vec![],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create,
            registers: 7,
            ins: 2,
            insns: &oc,
            tries: vec![TrySpec {
                start: try_start,
                count: try_count,
                typed: vec![(exc_tid, handler_pc)],
                catch_all: None,
            }],
        }],
    }]);

    let report = probe_with_dex(
        "com.example.stage1b",
        "com.example.stage1b.MetaActivity",
        &dex,
    );
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
    assert_eq!(report.ui_text.as_deref(), Some("45"));
}

#[test]
fn fill_array_data_char_unsigned_bad_offset_and_math_round() {
    let act = "Lcom/example/stage1b/EdgeActivity;";
    let mut b = DexBuilder::new();
    let act_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let my_init = b.method_id(act, "<init>", "V", &[]);
    let my_on_create = b.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let math_round = b.method_id("Ljava/lang/Math;", "round", "I", &["F"]);
    let int_to_str = b.method_id(
        "Ljava/lang/Integer;",
        "toString",
        "Ljava/lang/String;",
        &["I"],
    );
    let tv_init = b.method_id(
        "Landroid/widget/TextView;",
        "<init>",
        "V",
        &["Landroid/content/Context;"],
    );
    let tv_set = b.method_id(
        "Landroid/widget/TextView;",
        "setText",
        "V",
        &["Ljava/lang/CharSequence;"],
    );
    let set_cv = b.method_id(
        "Landroid/app/Activity;",
        "setContentView",
        "V",
        &["Landroid/view/View;"],
    );
    let carr_tid = b.type_id("[C");
    let tv_tid = b.type_id("Landroid/widget/TextView;");

    let init_insns = [
        inv(0x70, act_init, &[0])[0],
        inv(0x70, act_init, &[0])[1],
        inv(0x70, act_init, &[0])[2],
        0x000e,
    ];
    let mut oc = Vec::new();
    // char[] c = new char[2]; fill-array-data c, [0x8000, 0xffff]
    oc.extend_from_slice(&[0x2012, 0x0023, carr_tid]);
    let fill_pos = oc.len();
    oc.extend_from_slice(&[0x0026, 0x0000, 0x0000]);
    // v2 = c[0] + c[1] = 32768 + 65535 = 98303 (proves unsigned zero-extension)
    oc.extend_from_slice(&[0x0112, 0x0249, 0x0100]); // v1=0; aget-char v2, v0, v1
    oc.extend_from_slice(&[0x1112, 0x0349, 0x0100]); // v1=1; aget-char v3, v0, v1
    oc.push(0x32b0);
    // v3 = Math.round(0.49999997f) (bits 0x3effffff) -> MUST be 0 per Java spec
    oc.extend_from_slice(&[0x0314, 0xffff, 0x3eff]);
    oc.extend_from_slice(&inv(0x71, math_round, &[3]));
    oc.push(0x030a);
    oc.push(0x32b0); // v2 = 98303 + 0 = 98303
    oc.extend_from_slice(&inv(0x71, int_to_str, &[2]));
    oc.push(0x010c);
    oc.extend_from_slice(&[0x0322, tv_tid]);
    oc.extend_from_slice(&inv(0x70, tv_init, &[3, 5]));
    oc.extend_from_slice(&inv(0x6e, tv_set, &[3, 1]));
    oc.extend_from_slice(&inv(0x6e, set_cv, &[5, 3]));
    oc.push(0x000e);
    let pay_pos = oc.len();
    let rel = (pay_pos - fill_pos) as i32;
    oc[fill_pos + 1] = (rel as u32 & 0xffff) as u16;
    oc[fill_pos + 2] = ((rel as u32) >> 16) as u16;
    // ident=0x0300, elem_width=2, count=2, elements=[0x8000, 0xffff]
    oc.extend_from_slice(&[0x0300, 2, 2, 0, 0x8000, 0xffff]);

    let dex = b.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: my_init,
            registers: 1,
            ins: 1,
            insns: &init_insns,
            tries: vec![],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create,
            registers: 6,
            ins: 2,
            insns: &oc,
            tries: vec![],
        }],
    }]);

    let report = probe_with_dex(
        "com.example.stage1b",
        "com.example.stage1b.EdgeActivity",
        &dex,
    );
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
    assert_eq!(report.ui_text.as_deref(), Some("98303"));

    // Malformed fill-array-data with huge negative relative offset must fail cleanly, never panic.
    let mut b2 = DexBuilder::new();
    let act_init2 = b2.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let my_init2 = b2.method_id(act, "<init>", "V", &[]);
    let my_on_create2 = b2.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let iarr_tid2 = b2.type_id("[I");
    let init2 = [
        inv(0x70, act_init2, &[0])[0],
        inv(0x70, act_init2, &[0])[1],
        inv(0x70, act_init2, &[0])[2],
        0x000e,
    ];
    let oc2 = [0x1012, 0x0023, iarr_tid2, 0x0026, 0x0000, 0x8000, 0x000e];
    let dex2 = b2.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: my_init2,
            registers: 1,
            ins: 1,
            insns: &init2,
            tries: vec![],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create2,
            registers: 3,
            ins: 2,
            insns: &oc2,
            tries: vec![],
        }],
    }]);
    let manifest = build_manifest_xml("com.example.stage1b", "com.example.stage1b.EdgeActivity");
    let apk = build_zip(&[("AndroidManifest.xml", &manifest), ("classes.dex", &dex2)]);
    let err = run_apk_probe(&apk, 10_000).expect_err("bad fill-array-data offset must fail");
    assert!(
        err.to_string().contains("fill-array-data"),
        "unexpected error: {err}"
    );
}

#[test]
fn arrays_fill_long_range_copy_of_and_arraycopy_overlap() {
    let act = "Lcom/example/stage1b/ArraysWave2Activity;";
    let mut b = DexBuilder::new();
    let act_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let my_init = b.method_id(act, "<init>", "V", &[]);
    let my_on_create = b.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let fill_long_range = b.method_id("Ljava/util/Arrays;", "fill", "V", &["[J", "I", "I", "J"]);
    let copy_of = b.method_id("Ljava/util/Arrays;", "copyOf", "[I", &["[I", "I"]);
    let copy_of_range = b.method_id("Ljava/util/Arrays;", "copyOfRange", "[I", &["[I", "I", "I"]);
    let arraycopy = b.method_id(
        "Ljava/lang/System;",
        "arraycopy",
        "V",
        &["Ljava/lang/Object;", "I", "Ljava/lang/Object;", "I", "I"],
    );
    let int_to_str = b.method_id(
        "Ljava/lang/Integer;",
        "toString",
        "Ljava/lang/String;",
        &["I"],
    );
    let tv_init = b.method_id(
        "Landroid/widget/TextView;",
        "<init>",
        "V",
        &["Landroid/content/Context;"],
    );
    let tv_set = b.method_id(
        "Landroid/widget/TextView;",
        "setText",
        "V",
        &["Ljava/lang/CharSequence;"],
    );
    let set_cv = b.method_id(
        "Landroid/app/Activity;",
        "setContentView",
        "V",
        &["Landroid/view/View;"],
    );
    let jarr_tid = b.type_id("[J");
    let iarr_tid = b.type_id("[I");
    let tv_tid = b.type_id("Landroid/widget/TextView;");
    let iae_tid = b.type_id("Ljava/lang/IllegalArgumentException;");

    let init_insns = [
        inv(0x70, act_init, &[0])[0],
        inv(0x70, act_init, &[0])[1],
        inv(0x70, act_init, &[0])[2],
        0x000e,
    ];
    let mut oc = Vec::new();
    // long[] j = new long[4]; Arrays.fill(j, 1, 3, 0x0000_0001_0000_0005L)
    oc.extend_from_slice(&[0x4012, 0x0023, jarr_tid]); // v0 = new long[4]
    oc.extend_from_slice(&[0x1112, 0x3212, 0x0313, 5, 0x0413, 1]); // v1=1, v2=3, (v3,v4)=(5,1)
    oc.extend_from_slice(&inv(0x71, fill_long_range, &[0, 1, 2, 3, 4]));
    // aget-wide v5, v0, v1 -> lo=5 (v5), hi=1 (v6)
    oc.extend_from_slice(&[0x0545, 0x0100]);
    // v5 + v6 = 6 -> store in v7
    oc.push(0x5701); // move v7, v5
    oc.push(0x67b0); // v7 += v6 (6)
    // Invalid range fill(j, 3, 1, ...) -> IllegalArgumentException caught -> v7 += 10 (16)
    let try_start = oc.len() as u32;
    oc.extend_from_slice(&inv(0x71, fill_long_range, &[0, 2, 1, 3, 4]));
    let try_count = (oc.len() as u32 - try_start) as u16;
    oc.push(0x000e);
    let handler_pc = oc.len() as u32;
    oc.push(0x010d); // move-exception
    oc.extend_from_slice(&[0x0113, 10, 0x17b0]); // v7 = 16
    // int[] a = [1, 2, 3, 0]; System.arraycopy(a, 0, a, 1, 3) -> [1, 1, 2, 3]
    oc.extend_from_slice(&[0x4012, 0x0023, iarr_tid]);
    let fill_pos = oc.len();
    oc.extend_from_slice(&[0x0026, 0x0000, 0x0000]);
    oc.extend_from_slice(&[0x0112, 0x1212, 0x3312]); // v1=0, v2=1, v3=3
    oc.extend_from_slice(&inv(0x71, arraycopy, &[0, 1, 0, 2, 3]));
    // b = Arrays.copyOf(a, 5); c = Arrays.copyOfRange(b, 2, 4) -> [2, 3]
    oc.extend_from_slice(&[0x5112]); // v1 = 5
    oc.extend_from_slice(&inv(0x71, copy_of, &[0, 1]));
    oc.push(0x000c);
    oc.extend_from_slice(&[0x2112, 0x4212]); // v1=2, v2=4
    oc.extend_from_slice(&inv(0x71, copy_of_range, &[0, 1, 2]));
    oc.push(0x000c);
    // v7 += c[0] + c[1] = 16 + 2 + 3 = 21
    oc.extend_from_slice(&[0x0112, 0x0244, 0x0100]); // v2 = c[0] (2)
    oc.push(0x27b0);
    oc.extend_from_slice(&[0x1112, 0x0244, 0x0100]); // v2 = c[1] (3)
    oc.push(0x27b0);
    oc.extend_from_slice(&inv(0x71, int_to_str, &[7]));
    oc.push(0x010c);
    oc.extend_from_slice(&[0x0222, tv_tid]);
    oc.extend_from_slice(&inv(0x70, tv_init, &[2, 9]));
    oc.extend_from_slice(&inv(0x6e, tv_set, &[2, 1]));
    oc.extend_from_slice(&inv(0x6e, set_cv, &[9, 2]));
    oc.push(0x000e);
    let pay_pos = oc.len();
    let rel = (pay_pos - fill_pos) as i32;
    oc[fill_pos + 1] = (rel as u32 & 0xffff) as u16;
    oc[fill_pos + 2] = ((rel as u32) >> 16) as u16;
    oc.extend_from_slice(&[0x0300, 4, 4, 0, 1, 0, 2, 0, 3, 0, 0, 0]);

    let dex = b.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: my_init,
            registers: 1,
            ins: 1,
            insns: &init_insns,
            tries: vec![],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create,
            registers: 11,
            ins: 2,
            insns: &oc,
            tries: vec![TrySpec {
                start: try_start,
                count: try_count,
                typed: vec![(iae_tid, handler_pc)],
                catch_all: None,
            }],
        }],
    }]);

    let report = probe_with_dex(
        "com.example.stage1b",
        "com.example.stage1b.ArraysWave2Activity",
        &dex,
    );
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
    assert_eq!(report.ui_text.as_deref(), Some("21"));
}

#[test]
fn string_builder_and_string_methods_and_oob_caught() {
    let act = "Lcom/example/stage1b/StrWave2Activity;";
    let mut b = DexBuilder::new();
    let act_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let my_init = b.method_id(act, "<init>", "V", &[]);
    let my_on_create = b.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let sb_init = b.method_id(
        "Ljava/lang/StringBuilder;",
        "<init>",
        "V",
        &["Ljava/lang/String;"],
    );
    let sb_app_s = b.method_id(
        "Ljava/lang/StringBuilder;",
        "append",
        "Ljava/lang/StringBuilder;",
        &["Ljava/lang/String;"],
    );
    let sb_app_i = b.method_id(
        "Ljava/lang/StringBuilder;",
        "append",
        "Ljava/lang/StringBuilder;",
        &["I"],
    );
    let sb_app_z = b.method_id(
        "Ljava/lang/StringBuilder;",
        "append",
        "Ljava/lang/StringBuilder;",
        &["Z"],
    );
    let sb_to_s = b.method_id(
        "Ljava/lang/StringBuilder;",
        "toString",
        "Ljava/lang/String;",
        &[],
    );
    let s_sub = b.method_id(
        "Ljava/lang/String;",
        "substring",
        "Ljava/lang/String;",
        &["I", "I"],
    );
    let s_char_at = b.method_id("Ljava/lang/String;", "charAt", "C", &["I"]);
    let s_starts = b.method_id(
        "Ljava/lang/String;",
        "startsWith",
        "Z",
        &["Ljava/lang/String;"],
    );
    let tv_init = b.method_id(
        "Landroid/widget/TextView;",
        "<init>",
        "V",
        &["Landroid/content/Context;"],
    );
    let tv_set = b.method_id(
        "Landroid/widget/TextView;",
        "setText",
        "V",
        &["Ljava/lang/CharSequence;"],
    );
    let set_cv = b.method_id(
        "Landroid/app/Activity;",
        "setContentView",
        "V",
        &["Landroid/view/View;"],
    );
    let sb_tid = b.type_id("Ljava/lang/StringBuilder;");
    let tv_tid = b.type_id("Landroid/widget/TextView;");
    let ioob_tid = b.type_id("Ljava/lang/IndexOutOfBoundsException;");
    let s_hi = b.str_id("hi:") as u16;
    let s_ok = b.str_id("-ok") as u16;
    let s_pref = b.str_id("42") as u16;

    let init_insns = [
        inv(0x70, act_init, &[0])[0],
        inv(0x70, act_init, &[0])[1],
        inv(0x70, act_init, &[0])[2],
        0x000e,
    ];
    let mut oc = Vec::new();
    // sb = new StringBuilder("hi:").append(42).append(true).append("-ok") -> "hi:42true-ok"
    oc.extend_from_slice(&[0x0022, sb_tid, 0x011a, s_hi]);
    oc.extend_from_slice(&inv(0x70, sb_init, &[0, 1]));
    oc.extend_from_slice(&[0x0113, 42]);
    oc.extend_from_slice(&inv(0x6e, sb_app_i, &[0, 1]));
    oc.extend_from_slice(&[0x1112]);
    oc.extend_from_slice(&inv(0x6e, sb_app_z, &[0, 1]));
    oc.extend_from_slice(&[0x011a, s_ok]);
    oc.extend_from_slice(&inv(0x6e, sb_app_s, &[0, 1]));
    oc.extend_from_slice(&inv(0x6e, sb_to_s, &[0]));
    oc.push(0x020c); // v2 = "hi:42true-ok"
    // v3 = v2.substring(3, 5) -> "42"; check startsWith("42")
    oc.extend_from_slice(&[0x3112, 0x5412]);
    oc.extend_from_slice(&inv(0x6e, s_sub, &[2, 1, 4]));
    oc.push(0x030c);
    oc.extend_from_slice(&[0x011a, s_pref]);
    oc.extend_from_slice(&inv(0x6e, s_starts, &[3, 1]));
    oc.push(0x040a);
    let br_pos = oc.len();
    oc.extend_from_slice(&[0x0438, 0x0000]); // if-eqz v4, return
    // Catch String.charAt(99) as IndexOutOfBoundsException -> append ":caught"
    oc.extend_from_slice(&[0x0113, 99]);
    let try_start = oc.len() as u32;
    oc.extend_from_slice(&inv(0x6e, s_char_at, &[2, 1]));
    let try_count = (oc.len() as u32 - try_start) as u16;
    oc.push(0x000e);
    let handler_pc = oc.len() as u32;
    oc.push(0x040d); // move-exception
    oc.extend_from_slice(&[0x0122, tv_tid]);
    oc.extend_from_slice(&inv(0x70, tv_init, &[1, 6]));
    oc.extend_from_slice(&inv(0x6e, tv_set, &[1, 2]));
    oc.extend_from_slice(&inv(0x6e, set_cv, &[6, 1]));
    let ret_pos = oc.len();
    oc.push(0x000e);
    oc[br_pos + 1] = (ret_pos - br_pos) as u16;

    let dex = b.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: my_init,
            registers: 1,
            ins: 1,
            insns: &init_insns,
            tries: vec![],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create,
            registers: 8,
            ins: 2,
            insns: &oc,
            tries: vec![TrySpec {
                start: try_start,
                count: try_count,
                typed: vec![(ioob_tid, handler_pc)],
                catch_all: None,
            }],
        }],
    }]);

    let report = probe_with_dex(
        "com.example.stage1b",
        "com.example.stage1b.StrWave2Activity",
        &dex,
    );
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
    assert_eq!(report.ui_text.as_deref(), Some("hi:42true-ok"));
}

#[test]
fn resources_display_metrics_and_typed_value_apply_dimension() {
    let act = "Lcom/example/stage1b/DmActivity;";
    let mut b = DexBuilder::new();
    let act_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let my_init = b.method_id(act, "<init>", "V", &[]);
    let my_on_create = b.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let get_res = b.method_id(
        "Landroid/content/Context;",
        "getResources",
        "Landroid/content/res/Resources;",
        &[],
    );
    let get_dm = b.method_id(
        "Landroid/content/res/Resources;",
        "getDisplayMetrics",
        "Landroid/util/DisplayMetrics;",
        &[],
    );
    let apply_dim = b.method_id(
        "Landroid/util/TypedValue;",
        "applyDimension",
        "F",
        &["I", "F", "Landroid/util/DisplayMetrics;"],
    );
    let math_round = b.method_id("Ljava/lang/Math;", "round", "I", &["F"]);
    let int_to_str = b.method_id(
        "Ljava/lang/Integer;",
        "toString",
        "Ljava/lang/String;",
        &["I"],
    );
    let tv_init = b.method_id(
        "Landroid/widget/TextView;",
        "<init>",
        "V",
        &["Landroid/content/Context;"],
    );
    let tv_set = b.method_id(
        "Landroid/widget/TextView;",
        "setText",
        "V",
        &["Ljava/lang/CharSequence;"],
    );
    let set_cv = b.method_id(
        "Landroid/app/Activity;",
        "setContentView",
        "V",
        &["Landroid/view/View;"],
    );
    let tv_tid = b.type_id("Landroid/widget/TextView;");

    let init_insns = [
        inv(0x70, act_init, &[0])[0],
        inv(0x70, act_init, &[0])[1],
        inv(0x70, act_init, &[0])[2],
        0x000e,
    ];
    let mut oc = Vec::new();
    // dm = this.getResources().getDisplayMetrics()
    oc.extend_from_slice(&inv(0x6e, get_res, &[4]));
    oc.push(0x000c);
    oc.extend_from_slice(&inv(0x6e, get_dm, &[0]));
    oc.push(0x000c);
    // px = applyDimension(COMPLEX_UNIT_PT=3, 72.0f, dm) -> 72 * 160 / 72 = 160.0f
    let f72 = 72.0f32.to_bits();
    oc.extend_from_slice(&[0x3112, 0x0214, (f72 & 0xffff) as u16, (f72 >> 16) as u16]);
    oc.extend_from_slice(&inv(0x71, apply_dim, &[1, 2, 0]));
    oc.push(0x020a);
    oc.extend_from_slice(&inv(0x71, math_round, &[2]));
    oc.push(0x020a);
    oc.extend_from_slice(&inv(0x71, int_to_str, &[2]));
    oc.push(0x020c);
    oc.extend_from_slice(&[0x0322, tv_tid]);
    oc.extend_from_slice(&inv(0x70, tv_init, &[3, 4]));
    oc.extend_from_slice(&inv(0x6e, tv_set, &[3, 2]));
    oc.extend_from_slice(&inv(0x6e, set_cv, &[4, 3]));
    oc.push(0x000e);

    let dex = b.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: my_init,
            registers: 1,
            ins: 1,
            insns: &init_insns,
            tries: vec![],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create,
            registers: 6,
            ins: 2,
            insns: &oc,
            tries: vec![],
        }],
    }]);

    let report = probe_with_dex(
        "com.example.stage1b",
        "com.example.stage1b.DmActivity",
        &dex,
    );
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
    assert_eq!(report.ui_text.as_deref(), Some("160"));
    assert!(report.calls.iter().any(|c| c.contains("360x640, 160dpi")));
}

#[test]
fn unary_and_primitive_conversion_opcodes_0x7b_to_0x8f() {
    let act = "Lcom/example/stage1b/ConvActivity;";
    let mut b = DexBuilder::new();
    let act_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let my_init = b.method_id(act, "<init>", "V", &[]);
    let my_on_create = b.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let int_to_str = b.method_id(
        "Ljava/lang/Integer;",
        "toString",
        "Ljava/lang/String;",
        &["I"],
    );
    let tv_init = b.method_id(
        "Landroid/widget/TextView;",
        "<init>",
        "V",
        &["Landroid/content/Context;"],
    );
    let tv_set = b.method_id(
        "Landroid/widget/TextView;",
        "setText",
        "V",
        &["Ljava/lang/CharSequence;"],
    );
    let set_cv = b.method_id(
        "Landroid/app/Activity;",
        "setContentView",
        "V",
        &["Landroid/view/View;"],
    );
    let tv_tid = b.type_id("Landroid/widget/TextView;");

    let init_insns = [
        inv(0x70, act_init, &[0])[0],
        inv(0x70, act_init, &[0])[1],
        inv(0x70, act_init, &[0])[2],
        0x000e,
    ];
    let mut oc = Vec::new();
    // v0 = 7 -> neg-int -> -7; not-int(-7) = 6
    oc.extend_from_slice(&[0x7012, 0x007b, 0x007c]);
    // v1 = int-to-float(6) = 6.0f -> float-to-int(6.0f) = 6; v0 += v1 -> 12
    oc.extend_from_slice(&[0x0182, 0x1187, 0x10b0]);
    // float-to-int(NaN) == 0 -> v0 += 0 (12)
    oc.extend_from_slice(&[0x0114, 0x0000, 0x7fc0, 0x1187, 0x10b0]);
    // not-long(0L) -> -1L (lo=-1, hi=-1); long-to-int -> -1; v0 += -1 -> 11
    oc.extend_from_slice(&[0x0216, 0x0000, 0x227e, 0x2184, 0x10b0]);
    // int-to-byte(255) = -1; v0 += -1 -> 10
    oc.extend_from_slice(&[0x0113, 255, 0x118d, 0x10b0]);
    // int-to-char(-1) = 65535; int-to-short(0x8000) = -32768; 65535 + -32768 = 32767; v0 += 32767 -> 32777
    oc.extend_from_slice(&[
        0xf112, 0x118e, 0x0414, 0x8000, 0x0000, 0x448f, 0x41b0, 0x10b0,
    ]);
    oc.extend_from_slice(&inv(0x71, int_to_str, &[0]));
    oc.push(0x010c);
    oc.extend_from_slice(&[0x0222, tv_tid]);
    oc.extend_from_slice(&inv(0x70, tv_init, &[2, 6]));
    oc.extend_from_slice(&inv(0x6e, tv_set, &[2, 1]));
    oc.extend_from_slice(&inv(0x6e, set_cv, &[6, 2]));
    oc.push(0x000e);

    let dex = b.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: my_init,
            registers: 8,
            ins: 1,
            insns: &init_insns,
            tries: vec![],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create,
            registers: 8,
            ins: 2,
            insns: &oc,
            tries: vec![],
        }],
    }]);

    let report = probe_with_dex(
        "com.example.stage1b",
        "com.example.stage1b.ConvActivity",
        &dex,
    );
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
    assert_eq!(report.ui_text.as_deref(), Some("32777"));
}

#[test]
fn collections_arraylist_hashmap_hashset_iterator_and_intrinsics() {
    let act = "Lcom/example/stage1b/CollActivity;";
    let mut b = DexBuilder::new();
    let act_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let my_init = b.method_id(act, "<init>", "V", &[]);
    let my_on_create = b.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let al_init = b.method_id("Ljava/util/ArrayList;", "<init>", "V", &[]);
    let al_add = b.method_id("Ljava/util/List;", "add", "Z", &["Ljava/lang/Object;"]);
    let al_add_at = b.method_id("Ljava/util/List;", "add", "V", &["I", "Ljava/lang/Object;"]);
    let al_get = b.method_id("Ljava/util/List;", "get", "Ljava/lang/Object;", &["I"]);
    let al_size = b.method_id("Ljava/util/List;", "size", "I", &[]);
    let al_iter = b.method_id("Ljava/util/List;", "iterator", "Ljava/util/Iterator;", &[]);
    let it_has = b.method_id("Ljava/util/Iterator;", "hasNext", "Z", &[]);
    let it_next = b.method_id("Ljava/util/Iterator;", "next", "Ljava/lang/Object;", &[]);
    let it_rem = b.method_id("Ljava/util/Iterator;", "remove", "V", &[]);
    let hm_init = b.method_id("Ljava/util/LinkedHashMap;", "<init>", "V", &[]);
    let hm_put = b.method_id(
        "Ljava/util/Map;",
        "put",
        "Ljava/lang/Object;",
        &["Ljava/lang/Object;", "Ljava/lang/Object;"],
    );
    let hm_get = b.method_id(
        "Ljava/util/Map;",
        "get",
        "Ljava/lang/Object;",
        &["Ljava/lang/Object;"],
    );
    let hm_entries = b.method_id("Ljava/util/Map;", "entrySet", "Ljava/util/Set;", &[]);
    let hs_init = b.method_id("Ljava/util/HashSet;", "<init>", "V", &[]);
    let hs_add = b.method_id("Ljava/util/Set;", "add", "Z", &["Ljava/lang/Object;"]);
    let hs_size = b.method_id("Ljava/util/Set;", "size", "I", &[]);
    let req_nn = b.method_id(
        "Ljava/util/Objects;",
        "requireNonNull",
        "Ljava/lang/Object;",
        &["Ljava/lang/Object;"],
    );
    let kt_nn = b.method_id(
        "Lkotlin/jvm/internal/Intrinsics;",
        "checkNotNullParameter",
        "V",
        &["Ljava/lang/Object;", "Ljava/lang/String;"],
    );
    let kt_eq = b.method_id(
        "Lkotlin/jvm/internal/Intrinsics;",
        "areEqual",
        "Z",
        &["Ljava/lang/Object;", "Ljava/lang/Object;"],
    );
    let int_to_str = b.method_id(
        "Ljava/lang/Integer;",
        "toString",
        "Ljava/lang/String;",
        &["I"],
    );
    let tv_init = b.method_id(
        "Landroid/widget/TextView;",
        "<init>",
        "V",
        &["Landroid/content/Context;"],
    );
    let tv_set = b.method_id(
        "Landroid/widget/TextView;",
        "setText",
        "V",
        &["Ljava/lang/CharSequence;"],
    );
    let set_cv = b.method_id(
        "Landroid/app/Activity;",
        "setContentView",
        "V",
        &["Landroid/view/View;"],
    );
    let al_tid = b.type_id("Ljava/util/ArrayList;");
    let hm_tid = b.type_id("Ljava/util/LinkedHashMap;");
    let hs_tid = b.type_id("Ljava/util/HashSet;");
    let tv_tid = b.type_id("Landroid/widget/TextView;");
    let npe_tid = b.type_id("Ljava/lang/NullPointerException;");
    let s_a = b.str_id("a") as u16;
    let s_b = b.str_id("b") as u16;
    let s_k = b.str_id("k") as u16;
    let s_p = b.str_id("param") as u16;

    let init_insns = [
        inv(0x70, act_init, &[0])[0],
        inv(0x70, act_init, &[0])[1],
        inv(0x70, act_init, &[0])[2],
        0x000e,
    ];
    let mut oc = Vec::new();
    // list = ["a", "b"]; list.add(0, "k") -> ["k", "a", "b"]; iter.next(); iter.remove() -> ["a", "b"] (size=2)
    oc.extend_from_slice(&[0x0022, al_tid]);
    oc.extend_from_slice(&inv(0x70, al_init, &[0]));
    oc.extend_from_slice(&[0x011a, s_a, 0x021a, s_b, 0x031a, s_k]);
    oc.extend_from_slice(&inv(0x72, al_add, &[0, 1]));
    oc.extend_from_slice(&inv(0x72, al_add, &[0, 2]));
    oc.extend_from_slice(&[0x0412]);
    oc.extend_from_slice(&inv(0x72, al_add_at, &[0, 4, 3]));
    oc.extend_from_slice(&inv(0x72, al_iter, &[0]));
    oc.push(0x040c); // v4 = iterator
    oc.extend_from_slice(&inv(0x72, it_has, &[4]));
    oc.extend_from_slice(&inv(0x72, it_next, &[4]));
    oc.extend_from_slice(&inv(0x72, it_rem, &[4]));
    oc.extend_from_slice(&inv(0x72, al_size, &[0]));
    oc.push(0x050a); // v5 = 2
    // map.put("k", list.get(0) = "a"); entries.size() = 1; check Intrinsics.areEqual(map.get("k"), "a") == 1
    oc.extend_from_slice(&[0x0412]);
    oc.extend_from_slice(&inv(0x72, al_get, &[0, 4]));
    oc.push(0x040c); // v4 = "a"
    oc.extend_from_slice(&[0x0022, hm_tid]);
    oc.extend_from_slice(&inv(0x70, hm_init, &[0]));
    oc.extend_from_slice(&inv(0x72, hm_put, &[0, 3, 4]));
    oc.extend_from_slice(&inv(0x72, hm_get, &[0, 3]));
    oc.push(0x040c); // v4 = "a"
    oc.extend_from_slice(&inv(0x71, kt_eq, &[4, 1]));
    oc.push(0x060a); // v6 = 1
    oc.push(0x65b0); // v5 = 3
    oc.extend_from_slice(&inv(0x72, hm_entries, &[0]));
    oc.push(0x000c);
    oc.extend_from_slice(&inv(0x72, hs_size, &[0]));
    oc.push(0x060a); // v6 = 1
    oc.push(0x65b0); // v5 = 4
    // set.add("a") -> true, set.add("a") -> false, set.size() = 1 -> v5 = 5
    oc.extend_from_slice(&[0x0022, hs_tid]);
    oc.extend_from_slice(&inv(0x70, hs_init, &[0]));
    oc.extend_from_slice(&inv(0x72, hs_add, &[0, 1]));
    oc.extend_from_slice(&inv(0x72, hs_add, &[0, 1]));
    oc.extend_from_slice(&inv(0x72, hs_size, &[0]));
    oc.push(0x060a);
    oc.push(0x65b0); // v5 = 5
    // Objects.requireNonNull("a") ok; Intrinsics.checkNotNullParameter(null, "param") throws NPE caught -> v5 += 10 (15)
    oc.extend_from_slice(&inv(0x71, req_nn, &[1]));
    oc.extend_from_slice(&[0x0412, 0x011a, s_p]);
    let try_start = oc.len() as u32;
    oc.extend_from_slice(&inv(0x71, kt_nn, &[4, 1]));
    let try_count = (oc.len() as u32 - try_start) as u16;
    oc.push(0x000e);
    let handler_pc = oc.len() as u32;
    oc.push(0x040d);
    oc.extend_from_slice(&[0x0413, 10, 0x45b0]); // v5 = 15
    oc.extend_from_slice(&inv(0x71, int_to_str, &[5]));
    oc.push(0x010c);
    oc.extend_from_slice(&[0x0222, tv_tid]);
    oc.extend_from_slice(&inv(0x70, tv_init, &[2, 8]));
    oc.extend_from_slice(&inv(0x6e, tv_set, &[2, 1]));
    oc.extend_from_slice(&inv(0x6e, set_cv, &[8, 2]));
    oc.push(0x000e);

    let dex = b.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: my_init,
            registers: 1,
            ins: 1,
            insns: &init_insns,
            tries: vec![],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create,
            registers: 10,
            ins: 2,
            insns: &oc,
            tries: vec![TrySpec {
                start: try_start,
                count: try_count,
                typed: vec![(npe_tid, handler_pc)],
                catch_all: None,
            }],
        }],
    }]);

    let report = probe_with_dex(
        "com.example.stage1b",
        "com.example.stage1b.CollActivity",
        &dex,
    );
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
    assert_eq!(report.ui_text.as_deref(), Some("15"));
}

#[test]
fn thread_lifecycle_queues_honestly_without_spawning_host_thread() {
    let act = "Lcom/example/stage1b/ThreadActivity;";
    let mut b = DexBuilder::new();
    let act_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let my_init = b.method_id(act, "<init>", "V", &[]);
    let my_on_create = b.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let th_init = b.method_id("Ljava/lang/Thread;", "<init>", "V", &[]);
    let th_set_name = b.method_id(
        "Ljava/lang/Thread;",
        "setName",
        "V",
        &["Ljava/lang/String;"],
    );
    let th_get_name = b.method_id("Ljava/lang/Thread;", "getName", "Ljava/lang/String;", &[]);
    let th_set_daemon = b.method_id("Ljava/lang/Thread;", "setDaemon", "V", &["Z"]);
    let th_is_alive = b.method_id("Ljava/lang/Thread;", "isAlive", "Z", &[]);
    let th_start = b.method_id("Ljava/lang/Thread;", "start", "V", &[]);
    let th_cur = b.method_id(
        "Ljava/lang/Thread;",
        "currentThread",
        "Ljava/lang/Thread;",
        &[],
    );
    let tv_init = b.method_id(
        "Landroid/widget/TextView;",
        "<init>",
        "V",
        &["Landroid/content/Context;"],
    );
    let tv_set = b.method_id(
        "Landroid/widget/TextView;",
        "setText",
        "V",
        &["Ljava/lang/CharSequence;"],
    );
    let set_cv = b.method_id(
        "Landroid/app/Activity;",
        "setContentView",
        "V",
        &["Landroid/view/View;"],
    );
    let th_tid = b.type_id("Ljava/lang/Thread;");
    let tv_tid = b.type_id("Landroid/widget/TextView;");
    let s_name = b.str_id("worker-1") as u16;

    let init_insns = [
        inv(0x70, act_init, &[0])[0],
        inv(0x70, act_init, &[0])[1],
        inv(0x70, act_init, &[0])[2],
        0x000e,
    ];
    let mut oc = Vec::new();
    // cur = Thread.currentThread() (must be non-null)
    oc.extend_from_slice(&inv(0x71, th_cur, &[]));
    oc.push(0x000c);
    // t = new Thread(); t.setName("worker-1"); t.setDaemon(true); t.start(); assert !t.isAlive()
    oc.extend_from_slice(&[0x0022, th_tid]);
    oc.extend_from_slice(&inv(0x70, th_init, &[0]));
    oc.extend_from_slice(&[0x011a, s_name]);
    oc.extend_from_slice(&inv(0x6e, th_set_name, &[0, 1]));
    oc.extend_from_slice(&[0x1112]);
    oc.extend_from_slice(&inv(0x6e, th_set_daemon, &[0, 1]));
    oc.extend_from_slice(&inv(0x6e, th_start, &[0]));
    oc.extend_from_slice(&inv(0x6e, th_is_alive, &[0]));
    oc.push(0x020a);
    let br_pos = oc.len();
    oc.extend_from_slice(&[0x0239, 0x0000]); // if-nez v2, return (isAlive must stay false)
    oc.extend_from_slice(&inv(0x6e, th_get_name, &[0]));
    oc.push(0x010c);
    oc.extend_from_slice(&[0x0322, tv_tid]);
    oc.extend_from_slice(&inv(0x70, tv_init, &[3, 5]));
    oc.extend_from_slice(&inv(0x6e, tv_set, &[3, 1]));
    oc.extend_from_slice(&inv(0x6e, set_cv, &[5, 3]));
    let ret_pos = oc.len();
    oc.push(0x000e);
    oc[br_pos + 1] = (ret_pos - br_pos) as u16;

    let dex = b.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: my_init,
            registers: 1,
            ins: 1,
            insns: &init_insns,
            tries: vec![],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create,
            registers: 7,
            ins: 2,
            insns: &oc,
            tries: vec![],
        }],
    }]);

    let report = probe_with_dex(
        "com.example.stage1b",
        "com.example.stage1b.ThreadActivity",
        &dex,
    );
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
    assert_eq!(report.ui_text.as_deref(), Some("worker-1"));
    assert!(
        report
            .calls
            .iter()
            .any(|c| c.contains("queued (pending=1)"))
    );
}

#[test]
fn concurrent_collections_and_atomic_int_bool_long() {
    let act = "Lcom/example/stage1b/ConcActivity;";
    let mut b = DexBuilder::new();
    let act_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let my_init = b.method_id(act, "<init>", "V", &[]);
    let my_on_create = b.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let cow_set_init = b.method_id(
        "Ljava/util/concurrent/CopyOnWriteArraySet;",
        "<init>",
        "V",
        &[],
    );
    let cow_list_init = b.method_id(
        "Ljava/util/concurrent/CopyOnWriteArrayList;",
        "<init>",
        "V",
        &[],
    );
    let chm_init = b.method_id(
        "Ljava/util/concurrent/ConcurrentHashMap;",
        "<init>",
        "V",
        &[],
    );
    let set_add = b.method_id("Ljava/util/Set;", "add", "Z", &["Ljava/lang/Object;"]);
    let set_size = b.method_id("Ljava/util/Set;", "size", "I", &[]);
    let list_add = b.method_id("Ljava/util/List;", "add", "Z", &["Ljava/lang/Object;"]);
    let list_size = b.method_id("Ljava/util/List;", "size", "I", &[]);
    let map_pia = b.method_id(
        "Ljava/util/concurrent/ConcurrentHashMap;",
        "putIfAbsent",
        "Ljava/lang/Object;",
        &["Ljava/lang/Object;", "Ljava/lang/Object;"],
    );
    let ai_init = b.method_id(
        "Ljava/util/concurrent/atomic/AtomicInteger;",
        "<init>",
        "V",
        &["I"],
    );
    let ai_inc = b.method_id(
        "Ljava/util/concurrent/atomic/AtomicInteger;",
        "incrementAndGet",
        "I",
        &[],
    );
    let ai_cas = b.method_id(
        "Ljava/util/concurrent/atomic/AtomicInteger;",
        "compareAndSet",
        "Z",
        &["I", "I"],
    );
    let ab_init = b.method_id(
        "Ljava/util/concurrent/atomic/AtomicBoolean;",
        "<init>",
        "V",
        &["Z"],
    );
    let ab_cas = b.method_id(
        "Ljava/util/concurrent/atomic/AtomicBoolean;",
        "compareAndSet",
        "Z",
        &["Z", "Z"],
    );
    let al_init = b.method_id(
        "Ljava/util/concurrent/atomic/AtomicLong;",
        "<init>",
        "V",
        &["J"],
    );
    let al_inc = b.method_id(
        "Ljava/util/concurrent/atomic/AtomicLong;",
        "incrementAndGet",
        "J",
        &[],
    );
    let int_to_str = b.method_id(
        "Ljava/lang/Integer;",
        "toString",
        "Ljava/lang/String;",
        &["I"],
    );
    let tv_init = b.method_id(
        "Landroid/widget/TextView;",
        "<init>",
        "V",
        &["Landroid/content/Context;"],
    );
    let tv_set = b.method_id(
        "Landroid/widget/TextView;",
        "setText",
        "V",
        &["Ljava/lang/CharSequence;"],
    );
    let set_cv = b.method_id(
        "Landroid/app/Activity;",
        "setContentView",
        "V",
        &["Landroid/view/View;"],
    );
    let cows_tid = b.type_id("Ljava/util/concurrent/CopyOnWriteArraySet;");
    let cowl_tid = b.type_id("Ljava/util/concurrent/CopyOnWriteArrayList;");
    let chm_tid = b.type_id("Ljava/util/concurrent/ConcurrentHashMap;");
    let ai_tid = b.type_id("Ljava/util/concurrent/atomic/AtomicInteger;");
    let ab_tid = b.type_id("Ljava/util/concurrent/atomic/AtomicBoolean;");
    let al_tid = b.type_id("Ljava/util/concurrent/atomic/AtomicLong;");
    let tv_tid = b.type_id("Landroid/widget/TextView;");
    let s_x = b.str_id("x") as u16;
    let s_y = b.str_id("y") as u16;

    let init_insns = [
        inv(0x70, act_init, &[0])[0],
        inv(0x70, act_init, &[0])[1],
        inv(0x70, act_init, &[0])[2],
        0x000e,
    ];
    let mut oc = Vec::new();
    // CopyOnWriteArraySet: add("x"), add("x") -> size 1 (v5 = 1)
    oc.extend_from_slice(&[0x0022, cows_tid]);
    oc.extend_from_slice(&inv(0x70, cow_set_init, &[0]));
    oc.extend_from_slice(&[0x011a, s_x, 0x021a, s_y]);
    oc.extend_from_slice(&inv(0x72, set_add, &[0, 1]));
    oc.extend_from_slice(&inv(0x72, set_add, &[0, 1]));
    oc.extend_from_slice(&inv(0x72, set_size, &[0]));
    oc.push(0x050a); // v5 = 1
    // CopyOnWriteArrayList: add("x"), add("x") -> size 2 (v5 = 3)
    oc.extend_from_slice(&[0x0022, cowl_tid]);
    oc.extend_from_slice(&inv(0x70, cow_list_init, &[0]));
    oc.extend_from_slice(&inv(0x72, list_add, &[0, 1]));
    oc.extend_from_slice(&inv(0x72, list_add, &[0, 1]));
    oc.extend_from_slice(&inv(0x72, list_size, &[0]));
    oc.push(0x030a);
    oc.push(0x35b0); // v5 = 3
    // ConcurrentHashMap: putIfAbsent("x","x") -> null; putIfAbsent("x","y") -> "x"
    oc.extend_from_slice(&[0x0022, chm_tid]);
    oc.extend_from_slice(&inv(0x70, chm_init, &[0]));
    oc.extend_from_slice(&inv(0x6e, map_pia, &[0, 1, 1]));
    oc.extend_from_slice(&inv(0x6e, map_pia, &[0, 1, 2]));
    oc.push(0x030c);
    oc.extend_from_slice(&[0x1333, 0x0003]); // if-ne v3, v1 skip
    oc.extend_from_slice(&[0x1312, 0x35b0]); // v5 = 4
    // AtomicInteger(10): inc -> 11; cas(11, 20) -> 1 (v5 = 16)
    oc.extend_from_slice(&[0x0022, ai_tid, 0x0313, 10]);
    oc.extend_from_slice(&inv(0x70, ai_init, &[0, 3]));
    oc.extend_from_slice(&inv(0x6e, ai_inc, &[0]));
    oc.push(0x030a); // v3 = 11
    oc.push(0x35b0); // v5 = 15
    oc.extend_from_slice(&[0x0413, 20]);
    oc.extend_from_slice(&inv(0x6e, ai_cas, &[0, 3, 4]));
    oc.push(0x030a); // v3 = 1
    oc.push(0x35b0); // v5 = 16
    // AtomicBoolean(false): cas(false, true) -> 1 (v5 = 17)
    oc.extend_from_slice(&[0x0022, ab_tid, 0x0312, 0x1412]);
    oc.extend_from_slice(&inv(0x70, ab_init, &[0, 3]));
    oc.extend_from_slice(&inv(0x6e, ab_cas, &[0, 3, 4]));
    oc.push(0x030a);
    oc.push(0x35b0); // v5 = 17
    // AtomicLong(0x0000_0002_0000_0005L): incrementAndGet() -> lo=6 (v6), hi=2 (v7); v5 += 6 + 2 = 25
    oc.extend_from_slice(&[0x0022, al_tid, 0x0313, 5, 0x0413, 2]);
    oc.extend_from_slice(&inv(0x70, al_init, &[0, 3, 4]));
    oc.extend_from_slice(&inv(0x6e, al_inc, &[0]));
    oc.push(0x060b); // move-result-wide v6
    oc.push(0x65b0); // v5 = 23
    oc.push(0x75b0); // v5 = 25
    oc.extend_from_slice(&inv(0x71, int_to_str, &[5]));
    oc.push(0x010c);
    oc.extend_from_slice(&[0x0222, tv_tid]);
    oc.extend_from_slice(&inv(0x70, tv_init, &[2, 9]));
    oc.extend_from_slice(&inv(0x6e, tv_set, &[2, 1]));
    oc.extend_from_slice(&inv(0x6e, set_cv, &[9, 2]));
    oc.push(0x000e);

    let dex = b.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: my_init,
            registers: 1,
            ins: 1,
            insns: &init_insns,
            tries: vec![],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create,
            registers: 11,
            ins: 2,
            insns: &oc,
            tries: vec![],
        }],
    }]);

    let report = probe_with_dex(
        "com.example.stage1b",
        "com.example.stage1b.ConcActivity",
        &dex,
    );
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
    assert_eq!(report.ui_text.as_deref(), Some("25"));
}

#[test]
fn sandboxed_file_and_context_dirs_never_touch_host_fs() {
    let act = "Lcom/example/stage1b/FileActivity;";
    let mut b = DexBuilder::new();
    let act_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let my_init = b.method_id(act, "<init>", "V", &[]);
    let my_on_create = b.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let get_pkg = b.method_id(
        "Landroid/content/Context;",
        "getPackageName",
        "Ljava/lang/String;",
        &[],
    );
    let get_files = b.method_id(
        "Landroid/content/Context;",
        "getFilesDir",
        "Ljava/io/File;",
        &[],
    );
    let get_cache = b.method_id(
        "Landroid/content/Context;",
        "getCacheDir",
        "Ljava/io/File;",
        &[],
    );
    let get_app = b.method_id(
        "Landroid/content/Context;",
        "getApplicationContext",
        "Landroid/content/Context;",
        &[],
    );
    let f_init = b.method_id(
        "Ljava/io/File;",
        "<init>",
        "V",
        &["Ljava/io/File;", "Ljava/lang/String;"],
    );
    let f_path = b.method_id("Ljava/io/File;", "getPath", "Ljava/lang/String;", &[]);
    let f_name = b.method_id("Ljava/io/File;", "getName", "Ljava/lang/String;", &[]);
    let f_exists = b.method_id("Ljava/io/File;", "exists", "Z", &[]);
    let f_mkdirs = b.method_id("Ljava/io/File;", "mkdirs", "Z", &[]);
    let f_del = b.method_id("Ljava/io/File;", "delete", "Z", &[]);
    let f_len = b.method_id("Ljava/io/File;", "length", "J", &[]);
    let s_eq = b.method_id("Ljava/lang/String;", "equals", "Z", &["Ljava/lang/Object;"]);
    let tv_init = b.method_id(
        "Landroid/widget/TextView;",
        "<init>",
        "V",
        &["Landroid/content/Context;"],
    );
    let tv_set = b.method_id(
        "Landroid/widget/TextView;",
        "setText",
        "V",
        &["Ljava/lang/CharSequence;"],
    );
    let set_cv = b.method_id(
        "Landroid/app/Activity;",
        "setContentView",
        "V",
        &["Landroid/view/View;"],
    );
    let f_tid = b.type_id("Ljava/io/File;");
    let tv_tid = b.type_id("Landroid/widget/TextView;");
    let s_sub = b.str_id("sub/cfg.txt") as u16;
    let s_cfg = b.str_id("cfg.txt") as u16;
    let s_pkg = b.str_id("com.example.stage1b") as u16;

    let init_insns = [
        inv(0x70, act_init, &[0])[0],
        inv(0x70, act_init, &[0])[1],
        inv(0x70, act_init, &[0])[2],
        0x000e,
    ];
    let mut oc = Vec::new();
    // Verify getPackageName(), getApplicationContext(), getFilesDir(), getCacheDir()
    oc.extend_from_slice(&inv(0x6e, get_pkg, &[6]));
    oc.push(0x000c);
    oc.extend_from_slice(&[0x011a, s_pkg]);
    oc.extend_from_slice(&inv(0x6e, s_eq, &[0, 1]));
    oc.push(0x000a);
    let br_pkg = oc.len();
    oc.extend_from_slice(&[0x0038, 0x0000]); // if-eqz return
    oc.extend_from_slice(&inv(0x6e, get_app, &[6]));
    oc.extend_from_slice(&inv(0x6e, get_cache, &[6]));
    oc.extend_from_slice(&inv(0x6e, get_files, &[6]));
    oc.push(0x000c);
    // f = new File(filesDir, "sub/cfg.txt")
    oc.extend_from_slice(&[0x0122, f_tid, 0x021a, s_sub]);
    oc.extend_from_slice(&inv(0x70, f_init, &[1, 0, 2]));
    // exists/mkdirs/delete MUST all return false (0); length() MUST return 0L
    oc.extend_from_slice(&inv(0x6e, f_exists, &[1]));
    oc.push(0x000a);
    oc.extend_from_slice(&inv(0x6e, f_mkdirs, &[1]));
    oc.push(0x020a);
    oc.push(0x20b6); // or-int/2addr v0, v2
    oc.extend_from_slice(&inv(0x6e, f_del, &[1]));
    oc.push(0x020a);
    oc.push(0x20b6);
    oc.extend_from_slice(&inv(0x6e, f_len, &[1]));
    oc.push(0x020b); // move-result-wide v2 (0L)
    oc.push(0x20b6);
    let br_fs = oc.len();
    oc.extend_from_slice(&[0x0039, 0x0000]); // if-nez return (must stay 0)
    // Check getName() == "cfg.txt"
    oc.extend_from_slice(&inv(0x6e, f_name, &[1]));
    oc.push(0x000c);
    oc.extend_from_slice(&[0x021a, s_cfg]);
    oc.extend_from_slice(&inv(0x6e, s_eq, &[0, 2]));
    oc.push(0x000a);
    let br_nm = oc.len();
    oc.extend_from_slice(&[0x0038, 0x0000]); // if-eqz return
    // Display f.getPath()
    oc.extend_from_slice(&inv(0x6e, f_path, &[1]));
    oc.push(0x000c);
    oc.extend_from_slice(&[0x0222, tv_tid]);
    oc.extend_from_slice(&inv(0x70, tv_init, &[2, 6]));
    oc.extend_from_slice(&inv(0x6e, tv_set, &[2, 0]));
    oc.extend_from_slice(&inv(0x6e, set_cv, &[6, 2]));
    let ret_pos = oc.len();
    oc.push(0x000e);
    oc[br_pkg + 1] = (ret_pos - br_pkg) as u16;
    oc[br_fs + 1] = (ret_pos - br_fs) as u16;
    oc[br_nm + 1] = (ret_pos - br_nm) as u16;

    let dex = b.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: my_init,
            registers: 1,
            ins: 1,
            insns: &init_insns,
            tries: vec![],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create,
            registers: 8,
            ins: 2,
            insns: &oc,
            tries: vec![],
        }],
    }]);

    let report = probe_with_dex(
        "com.example.stage1b",
        "com.example.stage1b.FileActivity",
        &dex,
    );
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
    assert_eq!(
        report.ui_text.as_deref(),
        Some("/data/user/0/com.example.stage1b/files/sub/cfg.txt")
    );
}

#[test]
fn system_clock_looper_and_handler_queue_honestly() {
    let act = "Lcom/example/stage1b/ClockActivity;";
    let mut b = DexBuilder::new();
    let act_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let my_init = b.method_id(act, "<init>", "V", &[]);
    let my_on_create = b.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let sc_up = b.method_id("Landroid/os/SystemClock;", "uptimeMillis", "J", &[]);
    let looper_main = b.method_id(
        "Landroid/os/Looper;",
        "getMainLooper",
        "Landroid/os/Looper;",
        &[],
    );
    let looper_my = b.method_id(
        "Landroid/os/Looper;",
        "myLooper",
        "Landroid/os/Looper;",
        &[],
    );
    let h_init = b.method_id(
        "Landroid/os/Handler;",
        "<init>",
        "V",
        &["Landroid/os/Looper;"],
    );
    let h_post = b.method_id(
        "Landroid/os/Handler;",
        "post",
        "Z",
        &["Ljava/lang/Runnable;"],
    );
    let h_rem = b.method_id(
        "Landroid/os/Handler;",
        "removeCallbacks",
        "V",
        &["Ljava/lang/Runnable;"],
    );
    let long_to_s = b.method_id("Ljava/lang/Long;", "toString", "Ljava/lang/String;", &["J"]);
    let tv_init = b.method_id(
        "Landroid/widget/TextView;",
        "<init>",
        "V",
        &["Landroid/content/Context;"],
    );
    let tv_set = b.method_id(
        "Landroid/widget/TextView;",
        "setText",
        "V",
        &["Ljava/lang/CharSequence;"],
    );
    let set_cv = b.method_id(
        "Landroid/app/Activity;",
        "setContentView",
        "V",
        &["Landroid/view/View;"],
    );
    let h_tid = b.type_id("Landroid/os/Handler;");
    let tv_tid = b.type_id("Landroid/widget/TextView;");

    let init_insns = [
        inv(0x70, act_init, &[0])[0],
        inv(0x70, act_init, &[0])[1],
        inv(0x70, act_init, &[0])[2],
        0x000e,
    ];
    let mut oc = Vec::new();
    // t1 = uptimeMillis(); t2 = uptimeMillis(); verify t2 > t1 (monotonic deterministic clock)
    oc.extend_from_slice(&inv(0x71, sc_up, &[]));
    oc.push(0x000b); // v0,v1 = t1
    oc.extend_from_slice(&inv(0x71, sc_up, &[]));
    oc.push(0x020b); // v2,v3 = t2
    oc.push(0x029c); // sub-long v2, v2, v0 -> wait: 23x is 0x9c sub-long v2, v2, v0
    oc.push(0x0002);
    // looper main == myLooper
    oc.extend_from_slice(&inv(0x71, looper_main, &[]));
    oc.push(0x040c);
    oc.extend_from_slice(&inv(0x71, looper_my, &[]));
    oc.push(0x050c);
    let br_lp = oc.len();
    oc.extend_from_slice(&[0x5433, 0x0000]); // if-ne v4, v5, return
    // h = new Handler(main); h.post(this); h.removeCallbacks(this)
    oc.extend_from_slice(&[0x0522, h_tid]);
    oc.extend_from_slice(&inv(0x70, h_init, &[5, 4]));
    oc.extend_from_slice(&inv(0x6e, h_post, &[5, 6]));
    oc.push(0x040a); // v4 = 1
    let br_post = oc.len();
    oc.extend_from_slice(&[0x0438, 0x0000]); // if-eqz return
    oc.extend_from_slice(&inv(0x6e, h_rem, &[5, 6]));
    // Display (t2 - t1) as string (strictly > 0)
    oc.extend_from_slice(&inv(0x71, long_to_s, &[2, 3]));
    oc.push(0x000c);
    oc.extend_from_slice(&[0x0122, tv_tid]);
    oc.extend_from_slice(&inv(0x70, tv_init, &[1, 6]));
    oc.extend_from_slice(&inv(0x6e, tv_set, &[1, 0]));
    oc.extend_from_slice(&inv(0x6e, set_cv, &[6, 1]));
    let ret_pos = oc.len();
    oc.push(0x000e);
    oc[br_lp + 1] = (ret_pos - br_lp) as u16;
    oc[br_post + 1] = (ret_pos - br_post) as u16;

    let dex = b.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: my_init,
            registers: 1,
            ins: 1,
            insns: &init_insns,
            tries: vec![],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create,
            registers: 8,
            ins: 2,
            insns: &oc,
            tries: vec![],
        }],
    }]);

    let report = probe_with_dex(
        "com.example.stage1b",
        "com.example.stage1b.ClockActivity",
        &dex,
    );
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
    let delta: i64 = report
        .ui_text
        .as_deref()
        .expect("missing delta text")
        .parse()
        .expect("delta must be int");
    assert!(delta > 0, "uptimeMillis must advance, got delta={delta}");
    assert!(
        report
            .calls
            .iter()
            .any(|c| c.contains("Handler.post queued (pending=1)"))
    );
}

#[test]
fn arrays_tostring_equals_hash_aslist_file_listfiles_and_radix() {
    let act = "Lcom/example/stage1b/ArrFmtActivity;";
    let mut b = DexBuilder::new();
    let act_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let my_init = b.method_id(act, "<init>", "V", &[]);
    let my_on_create = b.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let f_init = b.method_id("Ljava/io/File;", "<init>", "V", &["Ljava/lang/String;"]);
    let f_list = b.method_id("Ljava/io/File;", "listFiles", "[Ljava/io/File;", &[]);
    let arr_tos = b.method_id(
        "Ljava/util/Arrays;",
        "toString",
        "Ljava/lang/String;",
        &["[Ljava/lang/Object;"],
    );
    let arr_eq = b.method_id("Ljava/util/Arrays;", "equals", "Z", &["[I", "[I"]);
    let arr_hc = b.method_id("Ljava/util/Arrays;", "hashCode", "I", &["[I"]);
    let arr_as_list = b.method_id(
        "Ljava/util/Arrays;",
        "asList",
        "Ljava/util/List;",
        &["[Ljava/lang/Object;"],
    );
    let list_size = b.method_id("Ljava/util/List;", "size", "I", &[]);
    let int_hex = b.method_id(
        "Ljava/lang/Integer;",
        "toHexString",
        "Ljava/lang/String;",
        &["I"],
    );
    let long_hex = b.method_id(
        "Ljava/lang/Long;",
        "toHexString",
        "Ljava/lang/String;",
        &["J"],
    );
    let sb_init = b.method_id("Ljava/lang/StringBuilder;", "<init>", "V", &[]);
    let sb_app_s = b.method_id(
        "Ljava/lang/StringBuilder;",
        "append",
        "Ljava/lang/StringBuilder;",
        &["Ljava/lang/String;"],
    );
    let sb_app_i = b.method_id(
        "Ljava/lang/StringBuilder;",
        "append",
        "Ljava/lang/StringBuilder;",
        &["I"],
    );
    let sb_to_s = b.method_id(
        "Ljava/lang/StringBuilder;",
        "toString",
        "Ljava/lang/String;",
        &[],
    );
    let tv_init = b.method_id(
        "Landroid/widget/TextView;",
        "<init>",
        "V",
        &["Landroid/content/Context;"],
    );
    let tv_set = b.method_id(
        "Landroid/widget/TextView;",
        "setText",
        "V",
        &["Ljava/lang/CharSequence;"],
    );
    let set_cv = b.method_id(
        "Landroid/app/Activity;",
        "setContentView",
        "V",
        &["Landroid/view/View;"],
    );
    let f_tid = b.type_id("Ljava/io/File;");
    let oarr_tid = b.type_id("[Ljava/lang/Object;");
    let iarr_tid = b.type_id("[I");
    let sb_tid = b.type_id("Ljava/lang/StringBuilder;");
    let tv_tid = b.type_id("Landroid/widget/TextView;");
    let s_path = b.str_id("/data/a") as u16;
    let s_hi = b.str_id("hi") as u16;
    let s_sep = b.str_id("|") as u16;

    let init_insns = [
        inv(0x70, act_init, &[0])[0],
        inv(0x70, act_init, &[0])[1],
        inv(0x70, act_init, &[0])[2],
        0x000e,
    ];
    let mut oc = Vec::new();
    // f = new File("/data/a"); assert f.listFiles().length == 0
    oc.extend_from_slice(&[0x0022, f_tid, 0x011a, s_path]);
    oc.extend_from_slice(&inv(0x70, f_init, &[0, 1]));
    oc.extend_from_slice(&inv(0x6e, f_list, &[0]));
    oc.push(0x010c);
    oc.push(0x1121); // array-length v1, v1
    let br_lf = oc.len();
    oc.extend_from_slice(&[0x0139, 0x0000]); // if-nez return
    // Object[] arr = [f, "hi"]
    oc.extend_from_slice(&[0x2112, 0x1123, oarr_tid]);
    oc.extend_from_slice(&[0x0212, 0x004d, 0x0201]); // aput-object f, arr, 0
    oc.extend_from_slice(&[0x1212, 0x031a, s_hi, 0x034d, 0x0201]); // aput-object "hi", arr, 1
    // v2 = Arrays.toString(arr) -> "[/data/a, hi]"
    oc.extend_from_slice(&inv(0x71, arr_tos, &[1]));
    oc.push(0x020c);
    // v3 = Arrays.asList(arr).size() -> 2
    oc.extend_from_slice(&inv(0x71, arr_as_list, &[1]));
    oc.push(0x010c);
    oc.extend_from_slice(&inv(0x72, list_size, &[1]));
    oc.push(0x030a);
    // int[] i1 = [7], i2 = [7]; check Arrays.equals(i1, i2) == 1 && hashCode(i1) == hashCode(i2)
    oc.extend_from_slice(&[0x1012, 0x0023, iarr_tid, 0x0123, iarr_tid]);
    oc.extend_from_slice(&[0x0412, 0x7512, 0x054b, 0x0400, 0x054b, 0x0401]);
    oc.extend_from_slice(&inv(0x71, arr_eq, &[0, 1]));
    oc.push(0x040a);
    let br_eq = oc.len();
    oc.extend_from_slice(&[0x0438, 0x0000]);
    oc.extend_from_slice(&inv(0x71, arr_hc, &[0]));
    oc.push(0x040a);
    oc.extend_from_slice(&inv(0x71, arr_hc, &[1]));
    oc.push(0x050a);
    let br_hc = oc.len();
    oc.extend_from_slice(&[0x5433, 0x0000]);
    // sb = "[/data/a, hi]|2|dead|10000000a"
    oc.extend_from_slice(&[0x0022, sb_tid]);
    oc.extend_from_slice(&inv(0x70, sb_init, &[0]));
    oc.extend_from_slice(&inv(0x6e, sb_app_s, &[0, 2]));
    oc.extend_from_slice(&[0x011a, s_sep]);
    oc.extend_from_slice(&inv(0x6e, sb_app_s, &[0, 1]));
    oc.extend_from_slice(&inv(0x6e, sb_app_i, &[0, 3]));
    oc.extend_from_slice(&inv(0x6e, sb_app_s, &[0, 1]));
    oc.extend_from_slice(&[0x0414, 0xdead, 0x0000]);
    oc.extend_from_slice(&inv(0x71, int_hex, &[4]));
    oc.push(0x040c);
    oc.extend_from_slice(&inv(0x6e, sb_app_s, &[0, 4]));
    oc.extend_from_slice(&inv(0x6e, sb_app_s, &[0, 1]));
    oc.extend_from_slice(&[0x0413, 0x000a, 0x0512 | (1 << 12)]); // v4=0x0a, v5=1 -> 0x1_0000_000a
    oc.extend_from_slice(&inv(0x71, long_hex, &[4, 5]));
    oc.push(0x040c);
    oc.extend_from_slice(&inv(0x6e, sb_app_s, &[0, 4]));
    oc.extend_from_slice(&inv(0x6e, sb_to_s, &[0]));
    oc.push(0x020c);
    oc.extend_from_slice(&[0x0422, tv_tid]);
    oc.extend_from_slice(&inv(0x70, tv_init, &[4, 7]));
    oc.extend_from_slice(&inv(0x6e, tv_set, &[4, 2]));
    oc.extend_from_slice(&inv(0x6e, set_cv, &[7, 4]));
    let ret_pos = oc.len();
    oc.push(0x000e);
    oc[br_lf + 1] = (ret_pos - br_lf) as u16;
    oc[br_eq + 1] = (ret_pos - br_eq) as u16;
    oc[br_hc + 1] = (ret_pos - br_hc) as u16;

    let dex = b.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: my_init,
            registers: 1,
            ins: 1,
            insns: &init_insns,
            tries: vec![],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create,
            registers: 9,
            ins: 2,
            insns: &oc,
            tries: vec![],
        }],
    }]);

    let report = probe_with_dex(
        "com.example.stage1b",
        "com.example.stage1b.ArrFmtActivity",
        &dex,
    );
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
    assert_eq!(
        report.ui_text.as_deref(),
        Some("[/data/a, hi]|2|dead|10000000a")
    );
}

#[test]
fn bundle_typed_put_get_copy_keyset_and_remove() {
    let act = "Lcom/example/stage1b/BundleActivity;";
    let mut b = DexBuilder::new();
    let act_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let my_init = b.method_id(act, "<init>", "V", &[]);
    let my_on_create = b.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let b_init = b.method_id("Landroid/os/Bundle;", "<init>", "V", &[]);
    let b_copy = b.method_id(
        "Landroid/os/Bundle;",
        "<init>",
        "V",
        &["Landroid/os/Bundle;"],
    );
    let b_put_i = b.method_id(
        "Landroid/os/Bundle;",
        "putInt",
        "V",
        &["Ljava/lang/String;", "I"],
    );
    let b_put_l = b.method_id(
        "Landroid/os/Bundle;",
        "putLong",
        "V",
        &["Ljava/lang/String;", "J"],
    );
    let b_put_s = b.method_id(
        "Landroid/os/Bundle;",
        "putString",
        "V",
        &["Ljava/lang/String;", "Ljava/lang/String;"],
    );
    let b_get_i = b.method_id(
        "Landroid/os/Bundle;",
        "getInt",
        "I",
        &["Ljava/lang/String;", "I"],
    );
    let b_get_l = b.method_id(
        "Landroid/os/Bundle;",
        "getLong",
        "J",
        &["Ljava/lang/String;", "J"],
    );
    let b_get_s = b.method_id(
        "Landroid/os/Bundle;",
        "getString",
        "Ljava/lang/String;",
        &["Ljava/lang/String;"],
    );
    let b_keys = b.method_id("Landroid/os/Bundle;", "keySet", "Ljava/util/Set;", &[]);
    let b_rem = b.method_id(
        "Landroid/os/Bundle;",
        "remove",
        "V",
        &["Ljava/lang/String;"],
    );
    let b_size = b.method_id("Landroid/os/Bundle;", "size", "I", &[]);
    let b_clear = b.method_id("Landroid/os/Bundle;", "clear", "V", &[]);
    let b_empty = b.method_id("Landroid/os/Bundle;", "isEmpty", "Z", &[]);
    let set_size = b.method_id("Ljava/util/Set;", "size", "I", &[]);
    let int_to_s = b.method_id(
        "Ljava/lang/Integer;",
        "toString",
        "Ljava/lang/String;",
        &["I"],
    );
    let s_eq = b.method_id("Ljava/lang/String;", "equals", "Z", &["Ljava/lang/Object;"]);
    let tv_init = b.method_id(
        "Landroid/widget/TextView;",
        "<init>",
        "V",
        &["Landroid/content/Context;"],
    );
    let tv_set = b.method_id(
        "Landroid/widget/TextView;",
        "setText",
        "V",
        &["Ljava/lang/CharSequence;"],
    );
    let set_cv = b.method_id(
        "Landroid/app/Activity;",
        "setContentView",
        "V",
        &["Landroid/view/View;"],
    );
    let b_tid = b.type_id("Landroid/os/Bundle;");
    let tv_tid = b.type_id("Landroid/widget/TextView;");
    let s_ki = b.str_id("n") as u16;
    let s_kl = b.str_id("t") as u16;
    let s_ks = b.str_id("s") as u16;
    let s_vs = b.str_id("ok") as u16;

    let init_insns = [
        inv(0x70, act_init, &[0])[0],
        inv(0x70, act_init, &[0])[1],
        inv(0x70, act_init, &[0])[2],
        0x000e,
    ];
    let mut oc = Vec::new();
    // b1 = new Bundle(); putInt("n", 10); putLong("t", 0x2_0000_0005L); putString("s", "ok")
    oc.extend_from_slice(&[0x0022, b_tid]);
    oc.extend_from_slice(&inv(0x70, b_init, &[0]));
    oc.extend_from_slice(&[0x011a, s_ki, 0x0213, 10]);
    oc.extend_from_slice(&inv(0x6e, b_put_i, &[0, 1, 2]));
    oc.extend_from_slice(&[0x011a, s_kl, 0x0213, 5, 0x0312 | (2 << 12)]);
    oc.extend_from_slice(&inv(0x6e, b_put_l, &[0, 1, 2, 3]));
    oc.extend_from_slice(&[0x011a, s_ks, 0x021a, s_vs]);
    oc.extend_from_slice(&inv(0x6e, b_put_s, &[0, 1, 2]));
    // b2 = new Bundle(b1); verify size==3, keySet().size()==3, getInt==10, getLong==5+2, getString=="ok"
    oc.extend_from_slice(&[0x0422, b_tid]);
    oc.extend_from_slice(&inv(0x70, b_copy, &[4, 0]));
    oc.extend_from_slice(&inv(0x6e, b_get_s, &[4, 1]));
    oc.push(0x050c);
    oc.extend_from_slice(&inv(0x6e, s_eq, &[5, 2]));
    oc.push(0x050a);
    let br_s = oc.len();
    oc.extend_from_slice(&[0x0538, 0x0000]);
    oc.extend_from_slice(&[0x011a, s_ki, 0x0212]);
    oc.extend_from_slice(&inv(0x6e, b_get_i, &[4, 1, 2]));
    oc.push(0x050a); // v5 = 10
    oc.extend_from_slice(&[0x011a, s_kl, 0x0212, 0x0312]);
    oc.extend_from_slice(&inv(0x6e, b_get_l, &[4, 1, 2, 3]));
    oc.push(0x020b); // v2=5, v3=2
    oc.push(0x25b0); // v5 = 15
    oc.push(0x35b0); // v5 = 17
    oc.extend_from_slice(&inv(0x6e, b_keys, &[4]));
    oc.push(0x010c);
    oc.extend_from_slice(&inv(0x72, set_size, &[1]));
    oc.push(0x010a); // 3
    oc.push(0x15b0); // v5 = 20
    oc.extend_from_slice(&[0x011a, s_ki]);
    oc.extend_from_slice(&inv(0x6e, b_rem, &[4, 1]));
    oc.extend_from_slice(&inv(0x6e, b_size, &[4]));
    oc.push(0x010a); // 2
    oc.push(0x15b0); // v5 = 22
    oc.extend_from_slice(&inv(0x6e, b_clear, &[4]));
    oc.extend_from_slice(&inv(0x6e, b_empty, &[4]));
    oc.push(0x010a); // 1
    oc.push(0x15b0); // v5 = 23
    oc.extend_from_slice(&inv(0x71, int_to_s, &[5]));
    oc.push(0x010c);
    oc.extend_from_slice(&[0x0222, tv_tid]);
    oc.extend_from_slice(&inv(0x70, tv_init, &[2, 8]));
    oc.extend_from_slice(&inv(0x6e, tv_set, &[2, 1]));
    oc.extend_from_slice(&inv(0x6e, set_cv, &[8, 2]));
    let ret_pos = oc.len();
    oc.push(0x000e);
    oc[br_s + 1] = (ret_pos - br_s) as u16;

    let dex = b.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: my_init,
            registers: 1,
            ins: 1,
            insns: &init_insns,
            tries: vec![],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create,
            registers: 10,
            ins: 2,
            insns: &oc,
            tries: vec![],
        }],
    }]);

    let report = probe_with_dex(
        "com.example.stage1b",
        "com.example.stage1b.BundleActivity",
        &dex,
    );
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
    assert_eq!(report.ui_text.as_deref(), Some("23"));
}

#[test]
fn properties_and_sandboxed_file_input_stream_throws_fnf() {
    let act = "Lcom/example/stage1b/PropsActivity;";
    let mut b = DexBuilder::new();
    let act_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let my_init = b.method_id(act, "<init>", "V", &[]);
    let my_on_create = b.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let p_init = b.method_id("Ljava/util/Properties;", "<init>", "V", &[]);
    let p_set = b.method_id(
        "Ljava/util/Properties;",
        "setProperty",
        "Ljava/lang/Object;",
        &["Ljava/lang/String;", "Ljava/lang/String;"],
    );
    let p_get = b.method_id(
        "Ljava/util/Properties;",
        "getProperty",
        "Ljava/lang/String;",
        &["Ljava/lang/String;"],
    );
    let p_get_def = b.method_id(
        "Ljava/util/Properties;",
        "getProperty",
        "Ljava/lang/String;",
        &["Ljava/lang/String;", "Ljava/lang/String;"],
    );
    let p_names = b.method_id(
        "Ljava/util/Properties;",
        "stringPropertyNames",
        "Ljava/util/Set;",
        &[],
    );
    let set_size = b.method_id("Ljava/util/Set;", "size", "I", &[]);
    let f_init = b.method_id("Ljava/io/File;", "<init>", "V", &["Ljava/lang/String;"]);
    let fis_init = b.method_id(
        "Ljava/io/FileInputStream;",
        "<init>",
        "V",
        &["Ljava/io/File;"],
    );
    let s_eq = b.method_id("Ljava/lang/String;", "equals", "Z", &["Ljava/lang/Object;"]);
    let tv_init = b.method_id(
        "Landroid/widget/TextView;",
        "<init>",
        "V",
        &["Landroid/content/Context;"],
    );
    let tv_set = b.method_id(
        "Landroid/widget/TextView;",
        "setText",
        "V",
        &["Ljava/lang/CharSequence;"],
    );
    let set_cv = b.method_id(
        "Landroid/app/Activity;",
        "setContentView",
        "V",
        &["Landroid/view/View;"],
    );
    let p_tid = b.type_id("Ljava/util/Properties;");
    let f_tid = b.type_id("Ljava/io/File;");
    let fis_tid = b.type_id("Ljava/io/FileInputStream;");
    let ioe_tid = b.type_id("Ljava/io/IOException;");
    let tv_tid = b.type_id("Landroid/widget/TextView;");
    let s_k = b.str_id("host") as u16;
    let s_v = b.str_id("sandbox") as u16;
    let s_miss = b.str_id("missing") as u16;
    let s_def = b.str_id("fallback") as u16;
    let s_path = b.str_id("/etc/passwd") as u16;
    let s_fnf = b.str_id("fnf-caught") as u16;

    let init_insns = [
        inv(0x70, act_init, &[0])[0],
        inv(0x70, act_init, &[0])[1],
        inv(0x70, act_init, &[0])[2],
        0x000e,
    ];
    let mut oc = Vec::new();
    // Properties: setProperty("host", "sandbox"), getProperty("host")=="sandbox", default=="fallback", names.size()==1
    oc.extend_from_slice(&[0x0022, p_tid]);
    oc.extend_from_slice(&inv(0x70, p_init, &[0]));
    oc.extend_from_slice(&[0x011a, s_k, 0x021a, s_v]);
    oc.extend_from_slice(&inv(0x6e, p_set, &[0, 1, 2]));
    oc.extend_from_slice(&inv(0x6e, p_get, &[0, 1]));
    oc.push(0x030c);
    oc.extend_from_slice(&inv(0x6e, s_eq, &[3, 2]));
    oc.push(0x030a);
    let br_p = oc.len();
    oc.extend_from_slice(&[0x0338, 0x0000]);
    oc.extend_from_slice(&[0x011a, s_miss, 0x021a, s_def]);
    oc.extend_from_slice(&inv(0x6e, p_get_def, &[0, 1, 2]));
    oc.push(0x030c);
    oc.extend_from_slice(&inv(0x6e, s_eq, &[3, 2]));
    oc.push(0x030a);
    let br_d = oc.len();
    oc.extend_from_slice(&[0x0338, 0x0000]);
    oc.extend_from_slice(&inv(0x6e, p_names, &[0]));
    oc.push(0x030c);
    oc.extend_from_slice(&inv(0x72, set_size, &[3]));
    oc.push(0x030a);
    oc.extend_from_slice(&[0x1412]); // v4 = 1
    let br_n = oc.len();
    oc.extend_from_slice(&[0x4333, 0x0000]); // if-ne v3, v4, return
    // new FileInputStream(new File("/etc/passwd")) MUST throw FileNotFoundException (caught as IOException)
    oc.extend_from_slice(&[0x0022, f_tid, 0x011a, s_path]);
    oc.extend_from_slice(&inv(0x70, f_init, &[0, 1]));
    oc.extend_from_slice(&[0x0222, fis_tid]);
    let try_start = oc.len() as u32;
    oc.extend_from_slice(&inv(0x70, fis_init, &[2, 0]));
    let try_count = (oc.len() as u32 - try_start) as u16;
    oc.push(0x000e);
    let handler_pc = oc.len() as u32;
    oc.push(0x030d); // move-exception
    oc.extend_from_slice(&[0x011a, s_fnf]);
    oc.extend_from_slice(&[0x0222, tv_tid]);
    oc.extend_from_slice(&inv(0x70, tv_init, &[2, 6]));
    oc.extend_from_slice(&inv(0x6e, tv_set, &[2, 1]));
    oc.extend_from_slice(&inv(0x6e, set_cv, &[6, 2]));
    let ret_pos = oc.len();
    oc.push(0x000e);
    oc[br_p + 1] = (ret_pos - br_p) as u16;
    oc[br_d + 1] = (ret_pos - br_d) as u16;
    oc[br_n + 1] = (ret_pos - br_n) as u16;

    let dex = b.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: my_init,
            registers: 1,
            ins: 1,
            insns: &init_insns,
            tries: vec![],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create,
            registers: 8,
            ins: 2,
            insns: &oc,
            tries: vec![TrySpec {
                start: try_start,
                count: try_count,
                typed: vec![(ioe_tid, handler_pc)],
                catch_all: None,
            }],
        }],
    }]);

    let report = probe_with_dex(
        "com.example.stage1b",
        "com.example.stage1b.PropsActivity",
        &dex,
    );
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
    assert_eq!(report.ui_text.as_deref(), Some("fnf-caught"));
}

#[test]
fn packed_sparse_switch_instance_of_and_cmp_ops() {
    let act = "Lcom/example/stage1b/SwitchActivity;";
    let mut b = DexBuilder::new();
    let act_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let my_init = b.method_id(act, "<init>", "V", &[]);
    let my_on_create = b.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let int_to_s = b.method_id(
        "Ljava/lang/Integer;",
        "toString",
        "Ljava/lang/String;",
        &["I"],
    );
    let tv_init = b.method_id(
        "Landroid/widget/TextView;",
        "<init>",
        "V",
        &["Landroid/content/Context;"],
    );
    let tv_set = b.method_id(
        "Landroid/widget/TextView;",
        "setText",
        "V",
        &["Ljava/lang/CharSequence;"],
    );
    let set_cv = b.method_id(
        "Landroid/app/Activity;",
        "setContentView",
        "V",
        &["Landroid/view/View;"],
    );
    let ctx_tid = b.type_id("Landroid/content/Context;");
    let tv_tid = b.type_id("Landroid/widget/TextView;");

    let init_insns = [
        inv(0x70, act_init, &[0])[0],
        inv(0x70, act_init, &[0])[1],
        inv(0x70, act_init, &[0])[2],
        0x000e,
    ];
    let mut oc = Vec::new();
    // v5 = 0; instance-of this, Context -> 1 (v5 = 1); instance-of null, Context -> 0
    oc.extend_from_slice(&[0x0512, 0x7020, ctx_tid]); // v0 = (v7 instanceof Context) = 1
    oc.push(0x05b0); // v5 = 1
    oc.extend_from_slice(&[0x0112, 0x1020, ctx_tid]); // v0 = (null instanceof Context) = 0
    oc.push(0x05b0); // v5 = 1
    // cmpl-float(NaN, 1.0) = -1; cmpg-float(NaN, 1.0) = +1; accumulate into v5 before reusing v2/v3
    oc.extend_from_slice(&[0x0014, 0x0000, 0x7fc0, 0x0114, 0x0000, 0x3f80]);
    oc.extend_from_slice(&[0x022d, 0x0100]); // cmpl-float v2, v0, v1 -> -1
    oc.extend_from_slice(&[0x032e, 0x0100]); // cmpg-float v3, v0, v1 -> +1
    oc.extend_from_slice(&[0x25b0, 0x35b0]); // v5 = 1 + (-1) + 1 = 1
    oc.extend_from_slice(&[0x0016, 5, 0x0216, 9]);
    oc.extend_from_slice(&[0x0431, 0x0200]); // cmp-long v4, v0, v2 -> -1
    oc.push(0x45b0); // v5 = 1 + (-1) = 0
    // packed-switch v0=11 over [10, 11] -> target[1] adds 20 (v5 = 20)
    oc.extend_from_slice(&[0x0013, 11]);
    let ps_pc = oc.len();
    oc.extend_from_slice(&[0x002b, 0x0000, 0x0000]);
    oc.push(0x000e); // default fallthrough (unused)
    let ps_case0 = oc.len();
    oc.extend_from_slice(&[0x0113, 99, 0x000e]);
    let ps_case1 = oc.len();
    oc.extend_from_slice(&[0x0113, 20, 0x15b0]); // v5 = 20
    // sparse-switch v0=1000 over [50, 1000] -> target[1] adds 7 (v5 = 27)
    oc.extend_from_slice(&[0x0013, 1000]);
    let ss_pc = oc.len();
    oc.extend_from_slice(&[0x002c, 0x0000, 0x0000]);
    oc.push(0x000e); // default fallthrough (unused)
    let ss_case0 = oc.len();
    oc.extend_from_slice(&[0x0113, 88, 0x000e]);
    let ss_case1 = oc.len();
    oc.extend_from_slice(&[0x0113, 7, 0x15b0]); // v5 = 27
    oc.extend_from_slice(&inv(0x71, int_to_s, &[5]));
    oc.push(0x010c);
    oc.extend_from_slice(&[0x0222, tv_tid]);
    oc.extend_from_slice(&inv(0x70, tv_init, &[2, 7]));
    oc.extend_from_slice(&inv(0x6e, tv_set, &[2, 1]));
    oc.extend_from_slice(&inv(0x6e, set_cv, &[7, 2]));
    oc.push(0x000e);
    // packed-switch payload (ident=0x0100, size=2, first_key=10, targets rel to ps_pc)
    let ps_pay = oc.len();
    let ps_rel = (ps_pay - ps_pc) as i32;
    oc[ps_pc + 1] = (ps_rel as u32 & 0xffff) as u16;
    oc[ps_pc + 2] = ((ps_rel as u32) >> 16) as u16;
    let t0 = (ps_case0 as isize - ps_pc as isize) as i32 as u32;
    let t1 = (ps_case1 as isize - ps_pc as isize) as i32 as u32;
    oc.extend_from_slice(&[
        0x0100,
        2,
        10,
        0,
        t0 as u16,
        (t0 >> 16) as u16,
        t1 as u16,
        (t1 >> 16) as u16,
    ]);
    // sparse-switch payload (ident=0x0200, size=2, keys=[50, 1000], targets rel to ss_pc)
    let ss_pay = oc.len();
    let ss_rel = (ss_pay - ss_pc) as i32;
    oc[ss_pc + 1] = (ss_rel as u32 & 0xffff) as u16;
    oc[ss_pc + 2] = ((ss_rel as u32) >> 16) as u16;
    let s0 = (ss_case0 as isize - ss_pc as isize) as i32 as u32;
    let s1 = (ss_case1 as isize - ss_pc as isize) as i32 as u32;
    oc.extend_from_slice(&[
        0x0200,
        2,
        50,
        0,
        1000,
        0,
        s0 as u16,
        (s0 >> 16) as u16,
        s1 as u16,
        (s1 >> 16) as u16,
    ]);

    let dex = b.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: my_init,
            registers: 1,
            ins: 1,
            insns: &init_insns,
            tries: vec![],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create,
            registers: 9,
            ins: 2,
            insns: &oc,
            tries: vec![],
        }],
    }]);

    let report = probe_with_dex(
        "com.example.stage1b",
        "com.example.stage1b.SwitchActivity",
        &dex,
    );
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
    assert_eq!(report.ui_text.as_deref(), Some("27"));

    // Malformed sparse-switch with huge negative offset must error cleanly without panicking.
    let mut b2 = DexBuilder::new();
    let act_init2 = b2.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let my_init2 = b2.method_id(act, "<init>", "V", &[]);
    let my_on_create2 = b2.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let init2 = [
        inv(0x70, act_init2, &[0])[0],
        inv(0x70, act_init2, &[0])[1],
        inv(0x70, act_init2, &[0])[2],
        0x000e,
    ];
    let oc2 = [0x0012, 0x002c, 0x0000, 0x8000, 0x000e];
    let dex2 = b2.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: my_init2,
            registers: 1,
            ins: 1,
            insns: &init2,
            tries: vec![],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create2,
            registers: 2,
            ins: 2,
            insns: &oc2,
            tries: vec![],
        }],
    }]);
    let manifest = build_manifest_xml("com.example.stage1b", "com.example.stage1b.SwitchActivity");
    let apk = build_zip(&[("AndroidManifest.xml", &manifest), ("classes.dex", &dex2)]);
    let err = run_apk_probe(&apk, 10_000).expect_err("bad sparse-switch offset must fail");
    assert!(
        err.to_string().contains("sparse-switch"),
        "unexpected error: {err}"
    );
}

#[test]
fn executors_queue_tasks_honestly_and_reject_after_shutdown() {
    let act = "Lcom/example/stage1b/ExecActivity;";
    let mut b = DexBuilder::new();
    let act_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let my_init = b.method_id(act, "<init>", "V", &[]);
    let my_on_create = b.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let new_pool = b.method_id(
        "Ljava/util/concurrent/Executors;",
        "newFixedThreadPool",
        "Ljava/util/concurrent/ExecutorService;",
        &["I", "Ljava/util/concurrent/ThreadFactory;"],
    );
    let exec_fn = b.method_id(
        "Ljava/util/concurrent/ExecutorService;",
        "execute",
        "V",
        &["Ljava/lang/Runnable;"],
    );
    let submit_fn = b.method_id(
        "Ljava/util/concurrent/ExecutorService;",
        "submit",
        "Ljava/util/concurrent/Future;",
        &["Ljava/lang/Runnable;"],
    );
    let shutdown_fn = b.method_id(
        "Ljava/util/concurrent/ExecutorService;",
        "shutdown",
        "V",
        &[],
    );
    let is_shut = b.method_id(
        "Ljava/util/concurrent/ExecutorService;",
        "isShutdown",
        "Z",
        &[],
    );
    let tv_init = b.method_id(
        "Landroid/widget/TextView;",
        "<init>",
        "V",
        &["Landroid/content/Context;"],
    );
    let tv_set = b.method_id(
        "Landroid/widget/TextView;",
        "setText",
        "V",
        &["Ljava/lang/CharSequence;"],
    );
    let set_cv = b.method_id(
        "Landroid/app/Activity;",
        "setContentView",
        "V",
        &["Landroid/view/View;"],
    );
    let ree_tid = b.type_id("Ljava/util/concurrent/RejectedExecutionException;");
    let tv_tid = b.type_id("Landroid/widget/TextView;");
    let s_ok = b.str_id("rejected-after-shutdown") as u16;

    let init_insns = [
        inv(0x70, act_init, &[0])[0],
        inv(0x70, act_init, &[0])[1],
        inv(0x70, act_init, &[0])[2],
        0x000e,
    ];
    let mut oc = Vec::new();
    // exec = Executors.newFixedThreadPool(2, null)
    oc.extend_from_slice(&[0x2012, 0x0112]);
    oc.extend_from_slice(&inv(0x71, new_pool, &[0, 1]));
    oc.push(0x000c);
    // exec.execute(this); exec.submit(this); exec.shutdown(); assert exec.isShutdown() == 1
    oc.extend_from_slice(&inv(0x72, exec_fn, &[0, 4]));
    oc.extend_from_slice(&inv(0x72, submit_fn, &[0, 4]));
    oc.extend_from_slice(&inv(0x72, shutdown_fn, &[0]));
    oc.extend_from_slice(&inv(0x72, is_shut, &[0]));
    oc.push(0x010a);
    let br_s = oc.len();
    oc.extend_from_slice(&[0x0138, 0x0000]);
    // exec.execute(this) after shutdown MUST throw RejectedExecutionException
    let try_start = oc.len() as u32;
    oc.extend_from_slice(&inv(0x72, exec_fn, &[0, 4]));
    let try_count = (oc.len() as u32 - try_start) as u16;
    oc.push(0x000e);
    let handler_pc = oc.len() as u32;
    oc.push(0x010d);
    oc.extend_from_slice(&[0x011a, s_ok]);
    oc.extend_from_slice(&[0x0222, tv_tid]);
    oc.extend_from_slice(&inv(0x70, tv_init, &[2, 4]));
    oc.extend_from_slice(&inv(0x6e, tv_set, &[2, 1]));
    oc.extend_from_slice(&inv(0x6e, set_cv, &[4, 2]));
    let ret_pos = oc.len();
    oc.push(0x000e);
    oc[br_s + 1] = (ret_pos - br_s) as u16;

    let dex = b.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: my_init,
            registers: 1,
            ins: 1,
            insns: &init_insns,
            tries: vec![],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create,
            registers: 6,
            ins: 2,
            insns: &oc,
            tries: vec![TrySpec {
                start: try_start,
                count: try_count,
                typed: vec![(ree_tid, handler_pc)],
                catch_all: None,
            }],
        }],
    }]);

    let report = probe_with_dex(
        "com.example.stage1b",
        "com.example.stage1b.ExecActivity",
        &dex,
    );
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
    assert_eq!(report.ui_text.as_deref(), Some("rejected-after-shutdown"));
    assert!(
        report
            .calls
            .iter()
            .any(|c| c.contains("ExecutorService.execute") && c.contains("queued (pending=1)"))
    );
    assert!(
        report
            .calls
            .iter()
            .any(|c| c.contains("ExecutorService.submit") && c.contains("queued (pending=2)"))
    );
}

#[test]
fn looper_get_thread_and_collection_equals_hash_tostring() {
    let act = "Lcom/example/stage1b/EqActivity;";
    let mut b = DexBuilder::new();
    let act_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let my_init = b.method_id(act, "<init>", "V", &[]);
    let my_on_create = b.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let lp_main = b.method_id(
        "Landroid/os/Looper;",
        "getMainLooper",
        "Landroid/os/Looper;",
        &[],
    );
    let lp_thr = b.method_id(
        "Landroid/os/Looper;",
        "getThread",
        "Ljava/lang/Thread;",
        &[],
    );
    let th_cur = b.method_id(
        "Ljava/lang/Thread;",
        "currentThread",
        "Ljava/lang/Thread;",
        &[],
    );
    let hm_init = b.method_id("Ljava/util/HashMap;", "<init>", "V", &[]);
    let hm_put = b.method_id(
        "Ljava/util/HashMap;",
        "put",
        "Ljava/lang/Object;",
        &["Ljava/lang/Object;", "Ljava/lang/Object;"],
    );
    let hm_eq = b.method_id(
        "Ljava/util/HashMap;",
        "equals",
        "Z",
        &["Ljava/lang/Object;"],
    );
    let hm_hc = b.method_id("Ljava/util/HashMap;", "hashCode", "I", &[]);
    let al_init = b.method_id("Ljava/util/ArrayList;", "<init>", "V", &[]);
    let al_add = b.method_id("Ljava/util/ArrayList;", "add", "Z", &["Ljava/lang/Object;"]);
    let al_eq = b.method_id(
        "Ljava/util/ArrayList;",
        "equals",
        "Z",
        &["Ljava/lang/Object;"],
    );
    let al_tos = b.method_id(
        "Ljava/util/ArrayList;",
        "toString",
        "Ljava/lang/String;",
        &[],
    );
    let hs_init = b.method_id("Ljava/util/HashSet;", "<init>", "V", &[]);
    let hs_add = b.method_id("Ljava/util/HashSet;", "add", "Z", &["Ljava/lang/Object;"]);
    let hs_eq = b.method_id(
        "Ljava/util/HashSet;",
        "equals",
        "Z",
        &["Ljava/lang/Object;"],
    );
    let sync_map = b.method_id(
        "Ljava/util/Collections;",
        "synchronizedMap",
        "Ljava/util/Map;",
        &["Ljava/util/Map;"],
    );
    let tv_init = b.method_id(
        "Landroid/widget/TextView;",
        "<init>",
        "V",
        &["Landroid/content/Context;"],
    );
    let tv_set = b.method_id(
        "Landroid/widget/TextView;",
        "setText",
        "V",
        &["Ljava/lang/CharSequence;"],
    );
    let set_cv = b.method_id(
        "Landroid/app/Activity;",
        "setContentView",
        "V",
        &["Landroid/view/View;"],
    );
    let hm_tid = b.type_id("Ljava/util/HashMap;");
    let al_tid = b.type_id("Ljava/util/ArrayList;");
    let hs_tid = b.type_id("Ljava/util/HashSet;");
    let tv_tid = b.type_id("Landroid/widget/TextView;");
    let s_a = b.str_id("a") as u16;
    let s_b = b.str_id("b") as u16;
    let s_1 = b.str_id("1") as u16;
    let s_2 = b.str_id("2") as u16;

    let init_insns = [
        inv(0x70, act_init, &[0])[0],
        inv(0x70, act_init, &[0])[1],
        inv(0x70, act_init, &[0])[2],
        0x000e,
    ];
    let mut oc = Vec::new();
    // Looper.getMainLooper().getThread() == Thread.currentThread()
    oc.extend_from_slice(&inv(0x71, lp_main, &[]));
    oc.push(0x000c);
    oc.extend_from_slice(&inv(0x6e, lp_thr, &[0]));
    oc.push(0x000c);
    oc.extend_from_slice(&inv(0x71, th_cur, &[]));
    oc.push(0x010c);
    let br_t = oc.len();
    oc.extend_from_slice(&[0x1033, 0x0000]);
    // HashMap order-independent equals + hashCode: {"a":"1","b":"2"} == {"b":"2","a":"1"}
    oc.extend_from_slice(&[0x0022, hm_tid, 0x0122, hm_tid]);
    oc.extend_from_slice(&inv(0x70, hm_init, &[0]));
    oc.extend_from_slice(&inv(0x70, hm_init, &[1]));
    oc.extend_from_slice(&[0x021a, s_a, 0x031a, s_1, 0x041a, s_b, 0x051a, s_2]);
    oc.extend_from_slice(&inv(0x6e, hm_put, &[0, 2, 3]));
    oc.extend_from_slice(&inv(0x6e, hm_put, &[0, 4, 5]));
    oc.extend_from_slice(&inv(0x6e, hm_put, &[1, 4, 5]));
    oc.extend_from_slice(&inv(0x6e, hm_put, &[1, 2, 3]));
    oc.extend_from_slice(&inv(0x71, sync_map, &[1]));
    oc.push(0x010c);
    oc.extend_from_slice(&inv(0x6e, hm_eq, &[0, 1]));
    oc.push(0x060a);
    let br_meq = oc.len();
    oc.extend_from_slice(&[0x0638, 0x0000]);
    oc.extend_from_slice(&inv(0x6e, hm_hc, &[0]));
    oc.push(0x060a);
    oc.extend_from_slice(&inv(0x6e, hm_hc, &[1]));
    oc.push(0x070a);
    let br_mhc = oc.len();
    oc.extend_from_slice(&[0x7633, 0x0000]);
    // HashSet order-independent equals: {"a","b"} == {"b","a"}
    oc.extend_from_slice(&[0x0022, hs_tid, 0x0122, hs_tid]);
    oc.extend_from_slice(&inv(0x70, hs_init, &[0]));
    oc.extend_from_slice(&inv(0x70, hs_init, &[1]));
    oc.extend_from_slice(&inv(0x6e, hs_add, &[0, 2]));
    oc.extend_from_slice(&inv(0x6e, hs_add, &[0, 4]));
    oc.extend_from_slice(&inv(0x6e, hs_add, &[1, 4]));
    oc.extend_from_slice(&inv(0x6e, hs_add, &[1, 2]));
    oc.extend_from_slice(&inv(0x6e, hs_eq, &[0, 1]));
    oc.push(0x060a);
    let br_seq = oc.len();
    oc.extend_from_slice(&[0x0638, 0x0000]);
    // ArrayList order-sensitive equals: ["a","b"] != ["b","a"]; toString -> "[a, b]"
    oc.extend_from_slice(&[0x0022, al_tid, 0x0122, al_tid]);
    oc.extend_from_slice(&inv(0x70, al_init, &[0]));
    oc.extend_from_slice(&inv(0x70, al_init, &[1]));
    oc.extend_from_slice(&inv(0x6e, al_add, &[0, 2]));
    oc.extend_from_slice(&inv(0x6e, al_add, &[0, 4]));
    oc.extend_from_slice(&inv(0x6e, al_add, &[1, 4]));
    oc.extend_from_slice(&inv(0x6e, al_add, &[1, 2]));
    oc.extend_from_slice(&inv(0x6e, al_eq, &[0, 1]));
    oc.push(0x060a);
    let br_leq = oc.len();
    oc.extend_from_slice(&[0x0639, 0x0000]); // MUST be false (0)
    oc.extend_from_slice(&inv(0x6e, al_tos, &[0]));
    oc.push(0x060c);
    oc.extend_from_slice(&[0x0722, tv_tid]);
    oc.extend_from_slice(&inv(0x70, tv_init, &[7, 9]));
    oc.extend_from_slice(&inv(0x6e, tv_set, &[7, 6]));
    oc.extend_from_slice(&inv(0x6e, set_cv, &[9, 7]));
    let ret_pos = oc.len();
    oc.push(0x000e);
    oc[br_t + 1] = (ret_pos - br_t) as u16;
    oc[br_meq + 1] = (ret_pos - br_meq) as u16;
    oc[br_mhc + 1] = (ret_pos - br_mhc) as u16;
    oc[br_seq + 1] = (ret_pos - br_seq) as u16;
    oc[br_leq + 1] = (ret_pos - br_leq) as u16;

    let dex = b.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: my_init,
            registers: 1,
            ins: 1,
            insns: &init_insns,
            tries: vec![],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create,
            registers: 11,
            ins: 2,
            insns: &oc,
            tries: vec![],
        }],
    }]);

    let report = probe_with_dex(
        "com.example.stage1b",
        "com.example.stage1b.EqActivity",
        &dex,
    );
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
    assert_eq!(report.ui_text.as_deref(), Some("[a, b]"));
}

#[test]
fn lazy_clinit_reentrancy_enum_entry_field_updater_and_tail_trace() {
    let act = "Lcom/example/stage1b/ClinitActivity;";
    let mut b = DexBuilder::new();
    let act_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let my_init = b.method_id(act, "<init>", "V", &[]);
    let my_clinit = b.method_id(act, "<clinit>", "V", &[]);
    let my_on_create = b.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let helper = b.method_id(act, "helper", "I", &["I"]);
    let enum_init = b.method_id(
        "Ljava/lang/Enum;",
        "<init>",
        "V",
        &["Ljava/lang/String;", "I"],
    );
    let enum_ord = b.method_id("Ljava/lang/Enum;", "ordinal", "I", &[]);
    let entry_init = b.method_id(
        "Ljava/util/AbstractMap$SimpleImmutableEntry;",
        "<init>",
        "V",
        &["Ljava/lang/Object;", "Ljava/lang/Object;"],
    );
    let entry_val = b.method_id(
        "Ljava/util/AbstractMap$SimpleImmutableEntry;",
        "getValue",
        "Ljava/lang/Object;",
        &[],
    );
    let upd_new = b.method_id(
        "Ljava/util/concurrent/atomic/AtomicReferenceFieldUpdater;",
        "newUpdater",
        "Ljava/util/concurrent/atomic/AtomicReferenceFieldUpdater;",
        &[
            "Ljava/lang/Class;",
            "Ljava/lang/Class;",
            "Ljava/lang/String;",
        ],
    );
    let upd_cas = b.method_id(
        "Ljava/util/concurrent/atomic/AtomicReferenceFieldUpdater;",
        "compareAndSet",
        "Z",
        &[
            "Ljava/lang/Object;",
            "Ljava/lang/Object;",
            "Ljava/lang/Object;",
        ],
    );
    let upd_get = b.method_id(
        "Ljava/util/concurrent/atomic/AtomicReferenceFieldUpdater;",
        "get",
        "Ljava/lang/Object;",
        &["Ljava/lang/Object;"],
    );
    let obj_hc = b.method_id("Ljava/lang/Object;", "hashCode", "I", &[]);
    let int_to_s = b.method_id(
        "Ljava/lang/Integer;",
        "toString",
        "Ljava/lang/String;",
        &["I"],
    );
    let tv_init = b.method_id(
        "Landroid/widget/TextView;",
        "<init>",
        "V",
        &["Landroid/content/Context;"],
    );
    let tv_set = b.method_id(
        "Landroid/widget/TextView;",
        "setText",
        "V",
        &["Ljava/lang/CharSequence;"],
    );
    let set_cv = b.method_id(
        "Landroid/app/Activity;",
        "setContentView",
        "V",
        &["Landroid/view/View;"],
    );
    let act_tid = b.type_id(act);
    let obj_tid = b.type_id("Ljava/lang/Object;");
    let enum_tid = b.type_id("Ljava/lang/Enum;");
    let entry_tid = b.type_id("Ljava/util/AbstractMap$SimpleImmutableEntry;");
    let tv_tid = b.type_id("Landroid/widget/TextView;");
    let s_state = b.str_id("READY") as u16;
    let s_k = b.str_id("k") as u16;
    let s_v = b.str_id("v") as u16;
    let s_fn = b.str_id("ref") as u16;

    // <clinit> calls helper(10) which triggers re-entrant check on act (must NOT recurse infinitely!).
    // Call helper 40 times in a loop so ProbeReport.calls triggers head+omitted+tail compaction.
    let mut clinit_insns = Vec::new();
    clinit_insns.extend_from_slice(&[0x0013, 10]);
    clinit_insns.extend_from_slice(&inv(0x71, helper, &[0]));
    clinit_insns.push(0x000e);

    let init_insns = [
        inv(0x70, act_init, &[0])[0],
        inv(0x70, act_init, &[0])[1],
        inv(0x70, act_init, &[0])[2],
        0x000e,
    ];
    let helper_insns = [0x000f]; // return v0

    let mut oc = Vec::new();
    // Test Enum.<init>("READY", 3) -> ordinal() == 3 (v5 = 3)
    oc.extend_from_slice(&[0x0022, enum_tid, 0x011a, s_state, 0x3212]);
    oc.extend_from_slice(&inv(0x70, enum_init, &[0, 1, 2]));
    oc.extend_from_slice(&inv(0x6e, enum_ord, &[0]));
    oc.push(0x050a); // v5 = 3
    // Test SimpleImmutableEntry("k", "v").getValue() -> hashCode != 0
    oc.extend_from_slice(&[0x0022, entry_tid, 0x011a, s_k, 0x021a, s_v]);
    oc.extend_from_slice(&inv(0x70, entry_init, &[0, 1, 2]));
    oc.extend_from_slice(&inv(0x6e, entry_val, &[0]));
    oc.push(0x000c);
    oc.extend_from_slice(&inv(0x6e, obj_hc, &[0]));
    oc.push(0x000a);
    let br_hc = oc.len();
    oc.extend_from_slice(&[0x0038, 0x0000]);
    // Test AtomicReferenceFieldUpdater: cas(this, null, "v") -> 1; get(this) == "v"
    oc.extend_from_slice(&[0x001c, act_tid, 0x011c, obj_tid, 0x021a, s_fn]);
    oc.extend_from_slice(&inv(0x71, upd_new, &[0, 1, 2]));
    oc.push(0x000c);
    oc.extend_from_slice(&[0x0112, 0x021a, s_v]);
    oc.extend_from_slice(&inv(0x6e, upd_cas, &[0, 7, 1, 2]));
    oc.push(0x030a);
    oc.push(0x35b0); // v5 = 4
    oc.extend_from_slice(&inv(0x6e, upd_get, &[0, 7]));
    oc.push(0x030c);
    let br_ug = oc.len();
    oc.extend_from_slice(&[0x2333, 0x0000]); // if-ne v3, "v" return
    // Loop calling helper 70 times to prove head+omitted+tail compaction in ProbeReport.calls
    oc.extend_from_slice(&[0x0013, 70]);
    let loop_pc = oc.len();
    oc.extend_from_slice(&inv(0x71, helper, &[0]));
    oc.extend_from_slice(&[0x00d8, 0xff << 8]); // add-int/lit8 v0, v0, -1
    let off = (loop_pc as isize - oc.len() as isize) as i16 as u16;
    oc.extend_from_slice(&[0x0039, off]); // if-nez v0, loop_pc
    oc.extend_from_slice(&inv(0x71, int_to_s, &[5]));
    oc.push(0x010c);
    oc.extend_from_slice(&[0x0222, tv_tid]);
    oc.extend_from_slice(&inv(0x70, tv_init, &[2, 7]));
    oc.extend_from_slice(&inv(0x6e, tv_set, &[2, 1]));
    oc.extend_from_slice(&inv(0x6e, set_cv, &[7, 2]));
    let ret_pos = oc.len();
    oc.push(0x000e);
    oc[br_hc + 1] = (ret_pos - br_hc) as u16;
    oc[br_ug + 1] = (ret_pos - br_ug) as u16;

    let dex = b.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![
            DexMethodSpec {
                mid: my_clinit,
                registers: 2,
                ins: 0,
                insns: &clinit_insns,
                tries: vec![],
            },
            DexMethodSpec {
                mid: my_init,
                registers: 1,
                ins: 1,
                insns: &init_insns,
                tries: vec![],
            },
            DexMethodSpec {
                mid: helper,
                registers: 1,
                ins: 1,
                insns: &helper_insns,
                tries: vec![],
            },
        ],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create,
            registers: 9,
            ins: 2,
            insns: &oc,
            tries: vec![],
        }],
    }]);

    let report = probe_with_dex(
        "com.example.stage1b",
        "com.example.stage1b.ClinitActivity",
        &dex,
    );
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
    assert_eq!(report.ui_text.as_deref(), Some("4"));
    assert!(
        report.calls.iter().any(|c| c.contains("clinit ")),
        "expected <clinit> trace entry"
    );
    assert!(
        report.calls.iter().any(|c| c.contains("calls omitted")),
        "expected head+tail trace omission marker"
    );
    assert!(
        report
            .calls
            .last()
            .is_some_and(|c| c.contains("setContentView")),
        "expected tail trace to retain final call, got {:?}",
        report.calls.last()
    );
}

#[test]
fn weak_hash_map_long_bit_ops_and_exception_constructors() {
    let act = "Lcom/example/stage1b/Wave10Activity;";
    let mut b = DexBuilder::new();
    let act_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let my_init = b.method_id(act, "<init>", "V", &[]);
    let my_on_create = b.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let whm_init = b.method_id("Ljava/util/WeakHashMap;", "<init>", "V", &[]);
    let whm_put = b.method_id(
        "Ljava/util/WeakHashMap;",
        "put",
        "Ljava/lang/Object;",
        &["Ljava/lang/Object;", "Ljava/lang/Object;"],
    );
    let whm_get = b.method_id(
        "Ljava/util/WeakHashMap;",
        "get",
        "Ljava/lang/Object;",
        &["Ljava/lang/Object;"],
    );
    let l_ntz = b.method_id("Ljava/lang/Long;", "numberOfTrailingZeros", "I", &["J"]);
    let l_nlz = b.method_id("Ljava/lang/Long;", "numberOfLeadingZeros", "I", &["J"]);
    let l_bc = b.method_id("Ljava/lang/Long;", "bitCount", "I", &["J"]);
    let npe_init = b.method_id(
        "Ljava/lang/NullPointerException;",
        "<init>",
        "V",
        &["Ljava/lang/String;"],
    );
    let ise_init = b.method_id(
        "Ljava/lang/IllegalStateException;",
        "<init>",
        "V",
        &["Ljava/lang/String;", "Ljava/lang/Throwable;"],
    );
    let thr_msg = b.method_id(
        "Ljava/lang/Throwable;",
        "getMessage",
        "Ljava/lang/String;",
        &[],
    );
    let thr_cause = b.method_id(
        "Ljava/lang/Throwable;",
        "getCause",
        "Ljava/lang/Throwable;",
        &[],
    );
    let int_to_s = b.method_id(
        "Ljava/lang/Integer;",
        "toString",
        "Ljava/lang/String;",
        &["I"],
    );
    let s_eq = b.method_id("Ljava/lang/String;", "equals", "Z", &["Ljava/lang/Object;"]);
    let tv_init = b.method_id(
        "Landroid/widget/TextView;",
        "<init>",
        "V",
        &["Landroid/content/Context;"],
    );
    let tv_set = b.method_id(
        "Landroid/widget/TextView;",
        "setText",
        "V",
        &["Ljava/lang/CharSequence;"],
    );
    let set_cv = b.method_id(
        "Landroid/app/Activity;",
        "setContentView",
        "V",
        &["Landroid/view/View;"],
    );
    let whm_tid = b.type_id("Ljava/util/WeakHashMap;");
    let npe_tid = b.type_id("Ljava/lang/NullPointerException;");
    let ise_tid = b.type_id("Ljava/lang/IllegalStateException;");
    let tv_tid = b.type_id("Landroid/widget/TextView;");
    let s_k = b.str_id("k") as u16;
    let s_v = b.str_id("v") as u16;
    let s_npe = b.str_id("boom") as u16;
    let s_ise = b.str_id("wrapped") as u16;

    let init_insns = [
        inv(0x70, act_init, &[0])[0],
        inv(0x70, act_init, &[0])[1],
        inv(0x70, act_init, &[0])[2],
        0x000e,
    ];
    let mut oc = Vec::new();
    // WeakHashMap: put("k", "v"), get("k") == "v"
    oc.extend_from_slice(&[0x0022, whm_tid, 0x011a, s_k, 0x021a, s_v]);
    oc.extend_from_slice(&inv(0x70, whm_init, &[0]));
    oc.extend_from_slice(&inv(0x6e, whm_put, &[0, 1, 2]));
    oc.extend_from_slice(&inv(0x6e, whm_get, &[0, 1]));
    oc.push(0x030c);
    oc.extend_from_slice(&inv(0x6e, s_eq, &[3, 2]));
    oc.push(0x030a);
    let br_w = oc.len();
    oc.extend_from_slice(&[0x0338, 0x0000]);
    // Long bit ops on 0x0000_0001_0000_0000L (1L << 32): ntz=32, nlz=31, bitCount=1 -> sum=64
    oc.extend_from_slice(&[0x0012, 0x1112]); // v0=0, v1=1
    oc.extend_from_slice(&inv(0x71, l_ntz, &[0, 1]));
    oc.push(0x050a); // v5 = 32
    oc.extend_from_slice(&inv(0x71, l_nlz, &[0, 1]));
    oc.push(0x030a); // v3 = 31
    oc.push(0x35b0); // v5 = 63
    oc.extend_from_slice(&inv(0x71, l_bc, &[0, 1]));
    oc.push(0x030a); // v3 = 1
    oc.push(0x35b0); // v5 = 64
    // NPE("boom") wrapped in IllegalStateException("wrapped", npe); verify getMessage/getCause
    oc.extend_from_slice(&[0x0022, npe_tid, 0x011a, s_npe]);
    oc.extend_from_slice(&inv(0x70, npe_init, &[0, 1]));
    oc.extend_from_slice(&[0x0222, ise_tid, 0x031a, s_ise]);
    oc.extend_from_slice(&inv(0x70, ise_init, &[2, 3, 0]));
    oc.extend_from_slice(&inv(0x6e, thr_msg, &[2]));
    oc.push(0x040c);
    oc.extend_from_slice(&inv(0x6e, s_eq, &[4, 3]));
    oc.push(0x040a);
    let br_m = oc.len();
    oc.extend_from_slice(&[0x0438, 0x0000]);
    oc.extend_from_slice(&inv(0x6e, thr_cause, &[2]));
    oc.push(0x040c);
    let br_c = oc.len();
    oc.extend_from_slice(&[0x0433, 0x0000]); // if-ne v4, v0, return
    oc.extend_from_slice(&inv(0x71, int_to_s, &[5]));
    oc.push(0x010c);
    oc.extend_from_slice(&[0x0222, tv_tid]);
    oc.extend_from_slice(&inv(0x70, tv_init, &[2, 8]));
    oc.extend_from_slice(&inv(0x6e, tv_set, &[2, 1]));
    oc.extend_from_slice(&inv(0x6e, set_cv, &[8, 2]));
    let ret_pos = oc.len();
    oc.push(0x000e);
    oc[br_w + 1] = (ret_pos - br_w) as u16;
    oc[br_m + 1] = (ret_pos - br_m) as u16;
    oc[br_c + 1] = (ret_pos - br_c) as u16;

    let dex = b.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: my_init,
            registers: 1,
            ins: 1,
            insns: &init_insns,
            tries: vec![],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create,
            registers: 10,
            ins: 2,
            insns: &oc,
            tries: vec![],
        }],
    }]);

    let report = probe_with_dex(
        "com.example.stage1b",
        "com.example.stage1b.Wave10Activity",
        &dex,
    );
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
    assert_eq!(report.ui_text.as_deref(), Some("64"));
}

#[test]
fn wave11_array_deque_boolean_string_index_of_and_intent() {
    let mut b = DexBuilder::new();
    let act = "Lcom/example/stage1b/Wave11Activity;";
    let my_init = b.method_id(act, "<init>", "V", &[]);
    let my_on_create = b.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let act_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let act_get_intent = b.method_id(
        "Landroid/app/Activity;",
        "getIntent",
        "Landroid/content/Intent;",
        &[],
    );
    let in_get_action = b.method_id(
        "Landroid/content/Intent;",
        "getAction",
        "Ljava/lang/String;",
        &[],
    );
    let in_add_flags = b.method_id(
        "Landroid/content/Intent;",
        "addFlags",
        "Landroid/content/Intent;",
        &["I"],
    );
    let in_get_flags = b.method_id("Landroid/content/Intent;", "getFlags", "I", &[]);
    let in_put_i = b.method_id(
        "Landroid/content/Intent;",
        "putExtra",
        "Landroid/content/Intent;",
        &["Ljava/lang/String;", "I"],
    );
    let in_get_i = b.method_id(
        "Landroid/content/Intent;",
        "getIntExtra",
        "I",
        &["Ljava/lang/String;", "I"],
    );
    let in_has = b.method_id(
        "Landroid/content/Intent;",
        "hasExtra",
        "Z",
        &["Ljava/lang/String;"],
    );
    let dq_init = b.method_id("Ljava/util/ArrayDeque;", "<init>", "V", &[]);
    let dq_add = b.method_id(
        "Ljava/util/ArrayDeque;",
        "add",
        "Z",
        &["Ljava/lang/Object;"],
    );
    let dq_add_first = b.method_id(
        "Ljava/util/ArrayDeque;",
        "addFirst",
        "V",
        &["Ljava/lang/Object;"],
    );
    let dq_push = b.method_id(
        "Ljava/util/ArrayDeque;",
        "push",
        "V",
        &["Ljava/lang/Object;"],
    );
    let dq_poll_first = b.method_id(
        "Ljava/util/ArrayDeque;",
        "pollFirst",
        "Ljava/lang/Object;",
        &[],
    );
    let dq_poll_last = b.method_id(
        "Ljava/util/ArrayDeque;",
        "pollLast",
        "Ljava/lang/Object;",
        &[],
    );
    let dq_peek = b.method_id("Ljava/util/ArrayDeque;", "peek", "Ljava/lang/Object;", &[]);
    let dq_size = b.method_id("Ljava/util/ArrayDeque;", "size", "I", &[]);
    let dq_contains = b.method_id(
        "Ljava/util/ArrayDeque;",
        "contains",
        "Z",
        &["Ljava/lang/Object;"],
    );
    let dq_iter = b.method_id(
        "Ljava/util/ArrayDeque;",
        "iterator",
        "Ljava/util/Iterator;",
        &[],
    );
    let it_has_next = b.method_id("Ljava/util/Iterator;", "hasNext", "Z", &[]);
    let it_next = b.method_id("Ljava/util/Iterator;", "next", "Ljava/lang/Object;", &[]);
    let dq_remove_first = b.method_id(
        "Ljava/util/ArrayDeque;",
        "removeFirst",
        "Ljava/lang/Object;",
        &[],
    );
    let b_value_of = b.method_id(
        "Ljava/lang/Boolean;",
        "valueOf",
        "Ljava/lang/Boolean;",
        &["Z"],
    );
    let b_val = b.method_id("Ljava/lang/Boolean;", "booleanValue", "Z", &[]);
    let b_hash = b.method_id("Ljava/lang/Boolean;", "hashCode", "I", &[]);
    let b_parse = b.method_id(
        "Ljava/lang/Boolean;",
        "parseBoolean",
        "Z",
        &["Ljava/lang/String;"],
    );
    let s_idx = b.method_id(
        "Ljava/lang/String;",
        "indexOf",
        "I",
        &["Ljava/lang/String;", "I"],
    );
    let s_lidx = b.method_id(
        "Ljava/lang/String;",
        "lastIndexOf",
        "I",
        &["Ljava/lang/String;"],
    );
    let s_eq = b.method_id("Ljava/lang/String;", "equals", "Z", &["Ljava/lang/Object;"]);
    let c_is_prim = b.method_id("Ljava/lang/Class;", "isPrimitive", "Z", &[]);
    let c_is_arr = b.method_id("Ljava/lang/Class;", "isArray", "Z", &[]);
    let int_to_s = b.method_id(
        "Ljava/lang/Integer;",
        "toString",
        "Ljava/lang/String;",
        &["I"],
    );
    let tv_init = b.method_id(
        "Landroid/widget/TextView;",
        "<init>",
        "V",
        &["Landroid/content/Context;"],
    );
    let tv_set = b.method_id(
        "Landroid/widget/TextView;",
        "setText",
        "V",
        &["Ljava/lang/CharSequence;"],
    );
    let set_cv = b.method_id(
        "Landroid/app/Activity;",
        "setContentView",
        "V",
        &["Landroid/view/View;"],
    );
    let dq_tid = b.type_id("Ljava/util/ArrayDeque;");
    let int_prim_tid = b.type_id("I");
    let str_arr_tid = b.type_id("[Ljava/lang/String;");
    let nsee_tid = b.type_id("Ljava/util/NoSuchElementException;");
    let npe_tid = b.type_id("Ljava/lang/NullPointerException;");
    let tv_tid = b.type_id("Landroid/widget/TextView;");
    let s_a = b.str_id("a") as u16;
    let s_b = b.str_id("b") as u16;
    let s_c = b.str_id("c") as u16;
    let s_true = b.str_id("TrUe") as u16;
    let s_hay = b.str_id("ab_ab_c") as u16;
    let s_ab = b.str_id("ab") as u16;
    let s_main = b.str_id("android.intent.action.MAIN") as u16;
    let s_key = b.str_id("k") as u16;

    let init_insns = [
        inv(0x70, act_init, &[0])[0],
        inv(0x70, act_init, &[0])[1],
        inv(0x70, act_init, &[0])[2],
        0x000e,
    ];
    let mut oc = Vec::new();
    let mut fail_branches = Vec::new();
    // 1. ArrayDeque: add("b"), addFirst("a"), push("c") => ["c", "a", "b"]
    oc.extend_from_slice(&[0x0022, dq_tid, 0x011a, s_a, 0x021a, s_b, 0x031a, s_c]);
    oc.extend_from_slice(&inv(0x70, dq_init, &[0]));
    oc.extend_from_slice(&inv(0x6e, dq_add, &[0, 2]));
    oc.extend_from_slice(&inv(0x6e, dq_add_first, &[0, 1]));
    oc.extend_from_slice(&inv(0x6e, dq_push, &[0, 3]));
    oc.extend_from_slice(&inv(0x6e, dq_size, &[0]));
    oc.push(0x040a); // v4 = 3
    oc.extend_from_slice(&inv(0x6e, dq_contains, &[0, 1]));
    oc.push(0x050a); // v5 = 1
    oc.push(0x54b0); // v4 = 4
    // Iterator first element == "c"
    oc.extend_from_slice(&inv(0x6e, dq_iter, &[0]));
    oc.push(0x060c);
    oc.extend_from_slice(&inv(0x6e, it_has_next, &[6]));
    oc.push(0x050a);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x0538, 0x0000]);
    oc.extend_from_slice(&inv(0x6e, it_next, &[6]));
    oc.push(0x050c);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x3533, 0x0000]);
    // pollFirst == "c", pollLast == "b", peek == "a", pollFirst == "a", pollFirst == null
    oc.extend_from_slice(&inv(0x6e, dq_poll_first, &[0]));
    oc.push(0x050c);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x3533, 0x0000]);
    oc.extend_from_slice(&inv(0x6e, dq_poll_last, &[0]));
    oc.push(0x050c);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x2533, 0x0000]);
    oc.extend_from_slice(&inv(0x6e, dq_peek, &[0]));
    oc.push(0x050c);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x1533, 0x0000]);
    oc.extend_from_slice(&inv(0x6e, dq_poll_first, &[0]));
    oc.extend_from_slice(&inv(0x6e, dq_poll_first, &[0]));
    oc.push(0x050c);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x0539, 0x0000]); // if-nez v5, fail
    // Empty removeFirst throws NoSuchElementException (caught -> v4 += 10)
    let try1_start = oc.len();
    oc.extend_from_slice(&inv(0x6e, dq_remove_first, &[0]));
    let try1_end = oc.len();
    let skip1 = oc.len();
    oc.extend_from_slice(&[0x0028]);
    let catch1 = oc.len();
    oc.push(0x050d);
    oc.extend_from_slice(&[0x0513, 10]);
    oc.push(0x54b0); // v4 = 14
    let after1 = oc.len();
    oc[skip1] = 0x0028 | (((after1 - skip1) as u16) << 8);
    // Null add throws NullPointerException (caught -> v4 += 20)
    oc.push(0x0512); // v5 = null (0)
    let try2_start = oc.len();
    oc.extend_from_slice(&inv(0x6e, dq_add, &[0, 5]));
    let try2_end = oc.len();
    let skip2 = oc.len();
    oc.extend_from_slice(&[0x0028]);
    let catch2 = oc.len();
    oc.push(0x050d);
    oc.extend_from_slice(&[0x0513, 20]);
    oc.push(0x54b0); // v4 = 34
    let after2 = oc.len();
    oc[skip2] = 0x0028 | (((after2 - skip2) as u16) << 8);
    // 2. Boolean.valueOf singleton identity / booleanValue / hashCode / parseBoolean
    oc.extend_from_slice(&[0x1512]);
    oc.extend_from_slice(&inv(0x71, b_value_of, &[5]));
    oc.push(0x010c); // v1 = Boolean.valueOf(true)
    oc.extend_from_slice(&[0x0512]);
    oc.extend_from_slice(&inv(0x71, b_value_of, &[5]));
    oc.push(0x020c); // v2 = Boolean.valueOf(false)
    oc.extend_from_slice(&[0x1512]);
    oc.extend_from_slice(&inv(0x71, b_value_of, &[5]));
    oc.push(0x060c);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x1633, 0x0000]); // valueOf(true) returns canonical singleton
    oc.extend_from_slice(&inv(0x6e, b_val, &[1]));
    oc.push(0x050a);
    oc.push(0x54b0); // v4 = 35
    oc.extend_from_slice(&inv(0x6e, b_hash, &[2]));
    oc.push(0x050a);
    oc.extend_from_slice(&[0x0613, 1237]);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x6533, 0x0000]);
    oc.extend_from_slice(&[0x051a, s_true]);
    oc.extend_from_slice(&inv(0x71, b_parse, &[5]));
    oc.push(0x050a);
    oc.push(0x54b0); // v4 = 36
    // 3. String.indexOf("ab", 1) == 3, lastIndexOf("ab") == 3
    oc.extend_from_slice(&[0x011a, s_hay, 0x021a, s_ab, 0x1512]);
    oc.extend_from_slice(&inv(0x6e, s_idx, &[1, 2, 5]));
    oc.push(0x050a);
    oc.push(0x54b0); // v4 = 39
    oc.extend_from_slice(&inv(0x6e, s_lidx, &[1, 2]));
    oc.push(0x050a);
    oc.push(0x54b0); // v4 = 42
    // 4. Class.isPrimitive / isArray
    oc.extend_from_slice(&[0x011c, int_prim_tid, 0x021c, str_arr_tid]);
    oc.extend_from_slice(&inv(0x6e, c_is_prim, &[1]));
    oc.push(0x050a);
    oc.push(0x54b0); // v4 = 43
    oc.extend_from_slice(&inv(0x6e, c_is_arr, &[2]));
    oc.push(0x050a);
    oc.push(0x54b0); // v4 = 44
    // 5. Activity.getIntent() + Intent flags/extras
    oc.extend_from_slice(&inv(0x6e, act_get_intent, &[8]));
    oc.push(0x010c);
    oc.extend_from_slice(&inv(0x6e, in_get_action, &[1]));
    oc.push(0x020c);
    oc.extend_from_slice(&[0x031a, s_main]);
    oc.extend_from_slice(&inv(0x6e, s_eq, &[2, 3]));
    oc.push(0x020a);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x0238, 0x0000]);
    oc.extend_from_slice(&[0x5512]);
    oc.extend_from_slice(&inv(0x6e, in_add_flags, &[1, 5]));
    oc.extend_from_slice(&inv(0x6e, in_get_flags, &[1]));
    oc.push(0x050a);
    oc.push(0x54b0); // v4 = 49
    oc.extend_from_slice(&[0x021a, s_key, 0x0313, 15]);
    oc.extend_from_slice(&inv(0x6e, in_put_i, &[1, 2, 3]));
    oc.extend_from_slice(&inv(0x6e, in_has, &[1, 2]));
    oc.push(0x050a);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x0538, 0x0000]);
    oc.extend_from_slice(&[0x0312]);
    oc.extend_from_slice(&inv(0x6e, in_get_i, &[1, 2, 3]));
    oc.push(0x050a);
    oc.push(0x54b0); // v4 = 64
    // Render "64" to TextView
    oc.extend_from_slice(&inv(0x71, int_to_s, &[4]));
    oc.push(0x010c);
    oc.extend_from_slice(&[0x0222, tv_tid]);
    oc.extend_from_slice(&inv(0x70, tv_init, &[2, 8]));
    oc.extend_from_slice(&inv(0x6e, tv_set, &[2, 1]));
    oc.extend_from_slice(&inv(0x6e, set_cv, &[8, 2]));
    let ret_pos = oc.len();
    oc.push(0x000e);
    for br in fail_branches {
        oc[br + 1] = (ret_pos - br) as u16;
    }

    let dex = b.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: my_init,
            registers: 1,
            ins: 1,
            insns: &init_insns,
            tries: vec![],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create,
            registers: 10,
            ins: 2,
            insns: &oc,
            tries: vec![
                TrySpec {
                    start: try1_start as u32,
                    count: (try1_end - try1_start) as u16,
                    typed: vec![(nsee_tid, catch1 as u32)],
                    catch_all: None,
                },
                TrySpec {
                    start: try2_start as u32,
                    count: (try2_end - try2_start) as u16,
                    typed: vec![(npe_tid, catch2 as u32)],
                    catch_all: None,
                },
            ],
        }],
    }]);

    let report = probe_with_dex(
        "com.example.stage1b",
        "com.example.stage1b.Wave11Activity",
        &dex,
    );
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
    assert_eq!(report.ui_text.as_deref(), Some("64"));
}

#[test]
fn wave12_linked_blocking_queue_properties_class_loader_and_config() {
    let mut b = DexBuilder::new();
    let act = "Lcom/example/stage1b/Wave12Activity;";
    let my_init = b.method_id(act, "<init>", "V", &[]);
    let my_on_create = b.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let act_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let act_res = b.method_id(
        "Landroid/content/Context;",
        "getResources",
        "Landroid/content/res/Resources;",
        &[],
    );
    let res_cfg = b.method_id(
        "Landroid/content/res/Resources;",
        "getConfiguration",
        "Landroid/content/res/Configuration;",
        &[],
    );
    let lbq_init_cap = b.method_id(
        "Ljava/util/concurrent/LinkedBlockingQueue;",
        "<init>",
        "V",
        &["I"],
    );
    let lbq_offer = b.method_id(
        "Ljava/util/concurrent/LinkedBlockingQueue;",
        "offer",
        "Z",
        &["Ljava/lang/Object;"],
    );
    let lbq_add = b.method_id(
        "Ljava/util/concurrent/LinkedBlockingQueue;",
        "add",
        "Z",
        &["Ljava/lang/Object;"],
    );
    let lbq_rem_cap = b.method_id(
        "Ljava/util/concurrent/LinkedBlockingQueue;",
        "remainingCapacity",
        "I",
        &[],
    );
    let lbq_drain = b.method_id(
        "Ljava/util/concurrent/LinkedBlockingQueue;",
        "drainTo",
        "I",
        &["Ljava/util/Collection;", "I"],
    );
    let lbq_take = b.method_id(
        "Ljava/util/concurrent/LinkedBlockingQueue;",
        "take",
        "Ljava/lang/Object;",
        &[],
    );
    let lbq_size = b.method_id(
        "Ljava/util/concurrent/LinkedBlockingQueue;",
        "size",
        "I",
        &[],
    );
    let al_init = b.method_id("Ljava/util/ArrayList;", "<init>", "V", &[]);
    let prop_init = b.method_id("Ljava/util/Properties;", "<init>", "V", &[]);
    let prop_set = b.method_id(
        "Ljava/util/Properties;",
        "setProperty",
        "Ljava/lang/Object;",
        &["Ljava/lang/String;", "Ljava/lang/String;"],
    );
    let prop_rem = b.method_id(
        "Ljava/util/Properties;",
        "remove",
        "Ljava/lang/Object;",
        &["Ljava/lang/Object;"],
    );
    let prop_put = b.method_id(
        "Ljava/util/Properties;",
        "put",
        "Ljava/lang/Object;",
        &["Ljava/lang/Object;", "Ljava/lang/Object;"],
    );
    let prop_get = b.method_id(
        "Ljava/util/Properties;",
        "get",
        "Ljava/lang/Object;",
        &["Ljava/lang/Object;"],
    );
    let c_get_cl = b.method_id(
        "Ljava/lang/Class;",
        "getClassLoader",
        "Ljava/lang/ClassLoader;",
        &[],
    );
    let cl_load = b.method_id(
        "Ljava/lang/ClassLoader;",
        "loadClass",
        "Ljava/lang/Class;",
        &["Ljava/lang/String;"],
    );
    let cl_res = b.method_id(
        "Ljava/lang/ClassLoader;",
        "getResourceAsStream",
        "Ljava/io/InputStream;",
        &["Ljava/lang/String;"],
    );
    let bun_init = b.method_id("Landroid/os/Bundle;", "<init>", "V", &[]);
    let bun_set_cl = b.method_id(
        "Landroid/os/Bundle;",
        "setClassLoader",
        "V",
        &["Ljava/lang/ClassLoader;"],
    );
    let bun_get_cl = b.method_id(
        "Landroid/os/Bundle;",
        "getClassLoader",
        "Ljava/lang/ClassLoader;",
        &[],
    );
    let tl_init = b.method_id("Ljava/lang/ThreadLocal;", "<init>", "V", &[]);
    let tl_set = b.method_id(
        "Ljava/lang/ThreadLocal;",
        "set",
        "V",
        &["Ljava/lang/Object;"],
    );
    let tl_get = b.method_id("Ljava/lang/ThreadLocal;", "get", "Ljava/lang/Object;", &[]);
    let tl_rem = b.method_id("Ljava/lang/ThreadLocal;", "remove", "V", &[]);
    let int_to_s = b.method_id(
        "Ljava/lang/Integer;",
        "toString",
        "Ljava/lang/String;",
        &["I"],
    );
    let tv_init = b.method_id(
        "Landroid/widget/TextView;",
        "<init>",
        "V",
        &["Landroid/content/Context;"],
    );
    let tv_set = b.method_id(
        "Landroid/widget/TextView;",
        "setText",
        "V",
        &["Ljava/lang/CharSequence;"],
    );
    let set_cv = b.method_id(
        "Landroid/app/Activity;",
        "setContentView",
        "V",
        &["Landroid/view/View;"],
    );
    let lbq_tid = b.type_id("Ljava/util/concurrent/LinkedBlockingQueue;");
    let al_tid = b.type_id("Ljava/util/ArrayList;");
    let prop_tid = b.type_id("Ljava/util/Properties;");
    let bun_tid = b.type_id("Landroid/os/Bundle;");
    let tl_tid = b.type_id("Ljava/lang/ThreadLocal;");
    let int_prim_tid = b.type_id("I");
    let str_tid = b.type_id("Ljava/lang/String;");
    let ise_tid = b.type_id("Ljava/lang/IllegalStateException;");
    let cnfe_tid = b.type_id("Ljava/lang/ClassNotFoundException;");
    let tv_tid = b.type_id("Landroid/widget/TextView;");
    let s_a = b.str_id("a") as u16;
    let s_b = b.str_id("b") as u16;
    let s_c = b.str_id("c") as u16;
    let s_str_name = b.str_id("java.lang.String") as u16;
    let s_missing = b.str_id("no.such.Class") as u16;

    let init_insns = [
        inv(0x70, act_init, &[0])[0],
        inv(0x70, act_init, &[0])[1],
        inv(0x70, act_init, &[0])[2],
        0x000e,
    ];
    let mut oc = Vec::new();
    let mut fail_branches = Vec::new();
    // 1. LinkedBlockingQueue(2): offer(a)=1, offer(b)=1, offer(c)=0, remainingCapacity=0
    oc.extend_from_slice(&[0x0022, lbq_tid, 0x2112]);
    oc.extend_from_slice(&inv(0x70, lbq_init_cap, &[0, 1]));
    oc.extend_from_slice(&[0x011a, s_a, 0x021a, s_b, 0x031a, s_c]);
    oc.extend_from_slice(&inv(0x6e, lbq_offer, &[0, 1]));
    oc.push(0x040a); // v4 = 1
    oc.extend_from_slice(&inv(0x6e, lbq_offer, &[0, 2]));
    oc.push(0x050a);
    oc.push(0x54b0); // v4 = 2
    oc.extend_from_slice(&inv(0x6e, lbq_offer, &[0, 3]));
    oc.push(0x050a);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x0539, 0x0000]); // full offer must return false
    oc.extend_from_slice(&inv(0x6e, lbq_rem_cap, &[0]));
    oc.push(0x050a);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x0539, 0x0000]);
    // add on full throws IllegalStateException -> v4 += 10
    let try1_start = oc.len();
    oc.extend_from_slice(&inv(0x6e, lbq_add, &[0, 3]));
    let try1_end = oc.len();
    let skip1 = oc.len();
    oc.extend_from_slice(&[0x0028]);
    let catch1 = oc.len();
    oc.push(0x050d);
    oc.extend_from_slice(&[0x0513, 10]);
    oc.push(0x54b0); // v4 = 12
    let after1 = oc.len();
    oc[skip1] = 0x0028 | (((after1 - skip1) as u16) << 8);
    // drainTo(list, 1) == 1, take() == "b", size() == 0
    oc.extend_from_slice(&[0x0522, al_tid]);
    oc.extend_from_slice(&inv(0x70, al_init, &[5]));
    oc.extend_from_slice(&[0x1612]);
    oc.extend_from_slice(&inv(0x6e, lbq_drain, &[0, 5, 6]));
    oc.push(0x050a);
    oc.push(0x54b0); // v4 = 13
    oc.extend_from_slice(&inv(0x6e, lbq_take, &[0]));
    oc.push(0x050c);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x2533, 0x0000]);
    oc.extend_from_slice(&inv(0x6e, lbq_size, &[0]));
    oc.push(0x050a);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x0539, 0x0000]);
    // 2. Properties: setProperty("a","b"), remove("a")=="b", put("a","c"), get("a")=="c"
    oc.extend_from_slice(&[0x0022, prop_tid]);
    oc.extend_from_slice(&inv(0x70, prop_init, &[0]));
    oc.extend_from_slice(&inv(0x6e, prop_set, &[0, 1, 2]));
    oc.extend_from_slice(&inv(0x6e, prop_rem, &[0, 1]));
    oc.push(0x050c);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x2533, 0x0000]);
    oc.extend_from_slice(&inv(0x6e, prop_put, &[0, 1, 3]));
    oc.extend_from_slice(&inv(0x6e, prop_get, &[0, 1]));
    oc.push(0x050c);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x3533, 0x0000]);
    // 3. Class.getClassLoader(): primitive==null, String!=null; loadClass("java.lang.String")==String.class
    oc.extend_from_slice(&[0x001c, int_prim_tid, 0x011c, str_tid]);
    oc.extend_from_slice(&inv(0x6e, c_get_cl, &[0]));
    oc.push(0x050c);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x0539, 0x0000]);
    oc.extend_from_slice(&inv(0x6e, c_get_cl, &[1]));
    oc.push(0x000c); // v0 = ClassLoader
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x0038, 0x0000]);
    oc.extend_from_slice(&[0x051a, s_str_name]);
    oc.extend_from_slice(&inv(0x6e, cl_load, &[0, 5]));
    oc.push(0x050c);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x1533, 0x0000]);
    oc.extend_from_slice(&[0x051a, s_missing]);
    oc.extend_from_slice(&inv(0x6e, cl_res, &[0, 5]));
    oc.push(0x060c);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x0639, 0x0000]);
    // loadClass missing throws ClassNotFoundException -> v4 += 20
    let try2_start = oc.len();
    oc.extend_from_slice(&inv(0x6e, cl_load, &[0, 5]));
    let try2_end = oc.len();
    let skip2 = oc.len();
    oc.extend_from_slice(&[0x0028]);
    let catch2 = oc.len();
    oc.push(0x050d);
    oc.extend_from_slice(&[0x0513, 20]);
    oc.push(0x54b0); // v4 = 33
    let after2 = oc.len();
    oc[skip2] = 0x0028 | (((after2 - skip2) as u16) << 8);
    // 4. Bundle setClassLoader / getClassLoader round-trip
    oc.extend_from_slice(&[0x0522, bun_tid]);
    oc.extend_from_slice(&inv(0x70, bun_init, &[5]));
    oc.extend_from_slice(&inv(0x6e, bun_set_cl, &[5, 0]));
    oc.extend_from_slice(&inv(0x6e, bun_get_cl, &[5]));
    oc.push(0x060c);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x0633, 0x0000]);
    // 5. ThreadLocal set/get/remove
    oc.extend_from_slice(&[0x0522, tl_tid]);
    oc.extend_from_slice(&inv(0x70, tl_init, &[5]));
    oc.extend_from_slice(&inv(0x6e, tl_set, &[5, 2]));
    oc.extend_from_slice(&inv(0x6e, tl_get, &[5]));
    oc.push(0x060c);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x2633, 0x0000]);
    oc.extend_from_slice(&inv(0x6e, tl_rem, &[5]));
    oc.extend_from_slice(&inv(0x6e, tl_get, &[5]));
    oc.push(0x060c);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x0639, 0x0000]);
    // 6. Resources.getConfiguration() non-null
    oc.extend_from_slice(&inv(0x6e, act_res, &[8]));
    oc.push(0x050c);
    oc.extend_from_slice(&inv(0x6e, res_cfg, &[5]));
    oc.push(0x050c);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x0538, 0x0000]);
    // Render "33" to TextView
    oc.extend_from_slice(&inv(0x71, int_to_s, &[4]));
    oc.push(0x010c);
    oc.extend_from_slice(&[0x0222, tv_tid]);
    oc.extend_from_slice(&inv(0x70, tv_init, &[2, 8]));
    oc.extend_from_slice(&inv(0x6e, tv_set, &[2, 1]));
    oc.extend_from_slice(&inv(0x6e, set_cv, &[8, 2]));
    let ret_pos = oc.len();
    oc.push(0x000e);
    for br in fail_branches {
        oc[br + 1] = (ret_pos - br) as u16;
    }

    let dex = b.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: my_init,
            registers: 1,
            ins: 1,
            insns: &init_insns,
            tries: vec![],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create,
            registers: 10,
            ins: 2,
            insns: &oc,
            tries: vec![
                TrySpec {
                    start: try1_start as u32,
                    count: (try1_end - try1_start) as u16,
                    typed: vec![(ise_tid, catch1 as u32)],
                    catch_all: None,
                },
                TrySpec {
                    start: try2_start as u32,
                    count: (try2_end - try2_start) as u16,
                    typed: vec![(cnfe_tid, catch2 as u32)],
                    catch_all: None,
                },
            ],
        }],
    }]);

    let report = probe_with_dex(
        "com.example.stage1b",
        "com.example.stage1b.Wave12Activity",
        &dex,
    );
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
    assert_eq!(report.ui_text.as_deref(), Some("33"));
}

#[test]
fn wave13_optional_runtime_timeunit_atomic_updaters_and_ref_array() {
    let mut b = DexBuilder::new();
    let act = "Lcom/example/stage1b/Wave13Activity;";
    let my_init = b.method_id(act, "<init>", "V", &[]);
    let my_on_create = b.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let act_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let itl_init = b.method_id("Ljava/lang/InheritableThreadLocal;", "<init>", "V", &[]);
    let itl_set = b.method_id(
        "Ljava/lang/InheritableThreadLocal;",
        "set",
        "V",
        &["Ljava/lang/Object;"],
    );
    let itl_get = b.method_id(
        "Ljava/lang/InheritableThreadLocal;",
        "get",
        "Ljava/lang/Object;",
        &[],
    );
    let ac_init = b.method_id("Ljava/util/AbstractCollection;", "<init>", "V", &[]);
    let opt_empty = b.method_id("Ljava/util/Optional;", "empty", "Ljava/util/Optional;", &[]);
    let opt_of = b.method_id(
        "Ljava/util/Optional;",
        "of",
        "Ljava/util/Optional;",
        &["Ljava/lang/Object;"],
    );
    let opt_is_present = b.method_id("Ljava/util/Optional;", "isPresent", "Z", &[]);
    let opt_is_empty = b.method_id("Ljava/util/Optional;", "isEmpty", "Z", &[]);
    let opt_get = b.method_id("Ljava/util/Optional;", "get", "Ljava/lang/Object;", &[]);
    let opt_or_else = b.method_id(
        "Ljava/util/Optional;",
        "orElse",
        "Ljava/lang/Object;",
        &["Ljava/lang/Object;"],
    );
    let rt_get = b.method_id(
        "Ljava/lang/Runtime;",
        "getRuntime",
        "Ljava/lang/Runtime;",
        &[],
    );
    let rt_procs = b.method_id("Ljava/lang/Runtime;", "availableProcessors", "I", &[]);
    let sys_prop = b.method_id(
        "Ljava/lang/System;",
        "getProperty",
        "Ljava/lang/String;",
        &["Ljava/lang/String;", "Ljava/lang/String;"],
    );
    let long_get = b.method_id(
        "Ljava/lang/Long;",
        "getLong",
        "Ljava/lang/Long;",
        &["Ljava/lang/String;", "J"],
    );
    let long_val = b.method_id("Ljava/lang/Long;", "longValue", "J", &[]);
    let ara_init = b.method_id(
        "Ljava/util/concurrent/atomic/AtomicReferenceArray;",
        "<init>",
        "V",
        &["I"],
    );
    let ara_len = b.method_id(
        "Ljava/util/concurrent/atomic/AtomicReferenceArray;",
        "length",
        "I",
        &[],
    );
    let ara_cas = b.method_id(
        "Ljava/util/concurrent/atomic/AtomicReferenceArray;",
        "compareAndSet",
        "Z",
        &["I", "Ljava/lang/Object;", "Ljava/lang/Object;"],
    );
    let ara_get = b.method_id(
        "Ljava/util/concurrent/atomic/AtomicReferenceArray;",
        "get",
        "Ljava/lang/Object;",
        &["I"],
    );
    let aifu_new = b.method_id(
        "Ljava/util/concurrent/atomic/AtomicIntegerFieldUpdater;",
        "newUpdater",
        "Ljava/util/concurrent/atomic/AtomicIntegerFieldUpdater;",
        &["Ljava/lang/Class;", "Ljava/lang/String;"],
    );
    let aifu_inc = b.method_id(
        "Ljava/util/concurrent/atomic/AtomicIntegerFieldUpdater;",
        "incrementAndGet",
        "I",
        &["Ljava/lang/Object;"],
    );
    let alfu_new = b.method_id(
        "Ljava/util/concurrent/atomic/AtomicLongFieldUpdater;",
        "newUpdater",
        "Ljava/util/concurrent/atomic/AtomicLongFieldUpdater;",
        &["Ljava/lang/Class;", "Ljava/lang/String;"],
    );
    let alfu_add = b.method_id(
        "Ljava/util/concurrent/atomic/AtomicLongFieldUpdater;",
        "addAndGet",
        "J",
        &["Ljava/lang/Object;", "J"],
    );
    let in_init = b.method_id("Landroid/content/Intent;", "<init>", "V", &[]);
    let in_get_ser = b.method_id(
        "Landroid/content/Intent;",
        "getSerializableExtra",
        "Ljava/io/Serializable;",
        &["Ljava/lang/String;", "Ljava/lang/Class;"],
    );
    let s_eq = b.method_id("Ljava/lang/String;", "equals", "Z", &["Ljava/lang/Object;"]);
    let int_to_s = b.method_id(
        "Ljava/lang/Integer;",
        "toString",
        "Ljava/lang/String;",
        &["I"],
    );
    let tv_init = b.method_id(
        "Landroid/widget/TextView;",
        "<init>",
        "V",
        &["Landroid/content/Context;"],
    );
    let tv_set = b.method_id(
        "Landroid/widget/TextView;",
        "setText",
        "V",
        &["Ljava/lang/CharSequence;"],
    );
    let set_cv = b.method_id(
        "Landroid/app/Activity;",
        "setContentView",
        "V",
        &["Landroid/view/View;"],
    );

    let itl_tid = b.type_id("Ljava/lang/InheritableThreadLocal;");
    let ac_tid = b.type_id("Ljava/util/AbstractCollection;");
    let ara_tid = b.type_id("Ljava/util/concurrent/atomic/AtomicReferenceArray;");
    let in_tid = b.type_id("Landroid/content/Intent;");
    let act_tid = b.type_id(act);
    let str_tid = b.type_id("Ljava/lang/String;");
    let tv_tid = b.type_id("Landroid/widget/TextView;");
    let s_x = b.str_id("x") as u16;
    let s_def = b.str_id("def") as u16;
    let s_cnt = b.str_id("cnt") as u16;
    let s_lcnt = b.str_id("lcnt") as u16;

    let init_insns = [
        inv(0x70, act_init, &[0])[0],
        inv(0x70, act_init, &[0])[1],
        inv(0x70, act_init, &[0])[2],
        0x000e,
    ];
    let mut oc = Vec::new();
    let mut fail_branches = Vec::new();
    // 1. InheritableThreadLocal set/get & AbstractCollection.<init>
    oc.extend_from_slice(&[0x0022, itl_tid, 0x011a, s_x]);
    oc.extend_from_slice(&inv(0x70, itl_init, &[0]));
    oc.extend_from_slice(&inv(0x6e, itl_set, &[0, 1]));
    oc.extend_from_slice(&inv(0x6e, itl_get, &[0]));
    oc.push(0x020c);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x1233, 0x0000]);
    oc.extend_from_slice(&[0x0022, ac_tid]);
    oc.extend_from_slice(&inv(0x70, ac_init, &[0]));
    // 2. Optional.empty() / of("x") / isEmpty / isPresent / get / orElse
    oc.extend_from_slice(&inv(0x71, opt_empty, &[]));
    oc.push(0x000c);
    oc.extend_from_slice(&inv(0x6e, opt_is_empty, &[0]));
    oc.push(0x040a); // v4 = 1
    oc.extend_from_slice(&[0x021a, s_def]);
    oc.extend_from_slice(&inv(0x6e, opt_or_else, &[0, 2]));
    oc.push(0x030c);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x2333, 0x0000]);
    oc.extend_from_slice(&inv(0x71, opt_of, &[1]));
    oc.push(0x000c);
    oc.extend_from_slice(&inv(0x6e, opt_is_present, &[0]));
    oc.push(0x050a);
    oc.push(0x54b0); // v4 = 2
    oc.extend_from_slice(&inv(0x6e, opt_get, &[0]));
    oc.push(0x030c);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x1333, 0x0000]);
    // 3. Runtime.getRuntime().availableProcessors() == 1
    oc.extend_from_slice(&inv(0x71, rt_get, &[]));
    oc.push(0x000c);
    oc.extend_from_slice(&inv(0x6e, rt_procs, &[0]));
    oc.push(0x050a);
    oc.push(0x54b0); // v4 = 3
    // 4. System.getProperty("x", "def") == "def"
    oc.extend_from_slice(&inv(0x71, sys_prop, &[1, 2]));
    oc.push(0x030c);
    oc.extend_from_slice(&inv(0x6e, s_eq, &[3, 2]));
    oc.push(0x050a);
    oc.push(0x54b0); // v4 = 4
    // 5. Long.getLong("x", 10L) == 10L
    oc.extend_from_slice(&[0x0516, 10]); // v5:v6 = 10L
    oc.extend_from_slice(&inv(0x71, long_get, &[1, 5, 6]));
    oc.push(0x000c);
    oc.extend_from_slice(&inv(0x6e, long_val, &[0]));
    oc.push(0x050b); // v5:v6 = 10L
    oc.push(0x54b0); // v4 = 14
    // 6. AtomicReferenceArray(4): length=4, CAS(0, null, "x")=1, get(0)=="x"
    oc.extend_from_slice(&[0x0022, ara_tid, 0x4512]);
    oc.extend_from_slice(&inv(0x70, ara_init, &[0, 5]));
    oc.extend_from_slice(&inv(0x6e, ara_len, &[0]));
    oc.push(0x050a);
    oc.push(0x54b0); // v4 = 18
    oc.extend_from_slice(&[0x0512, 0x0612]);
    oc.extend_from_slice(&inv(0x6e, ara_cas, &[0, 5, 6, 1]));
    oc.push(0x050a);
    oc.push(0x54b0); // v4 = 19
    oc.extend_from_slice(&[0x0512]);
    oc.extend_from_slice(&inv(0x6e, ara_get, &[0, 5]));
    oc.push(0x030c);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x1333, 0x0000]);
    // 7. AtomicIntegerFieldUpdater.incrementAndGet(this) == 1
    oc.extend_from_slice(&[0x001c, act_tid, 0x021a, s_cnt]);
    oc.extend_from_slice(&inv(0x71, aifu_new, &[0, 2]));
    oc.push(0x000c);
    oc.extend_from_slice(&inv(0x6e, aifu_inc, &[0, 8]));
    oc.push(0x050a);
    oc.push(0x54b0); // v4 = 20
    // 8. AtomicLongFieldUpdater.addAndGet(this, 12L) == 12L
    oc.extend_from_slice(&[0x001c, act_tid, 0x021a, s_lcnt]);
    oc.extend_from_slice(&inv(0x71, alfu_new, &[0, 2]));
    oc.push(0x000c);
    oc.extend_from_slice(&[0x0516, 12]);
    oc.extend_from_slice(&inv(0x6e, alfu_add, &[0, 8, 5, 6]));
    oc.push(0x050b);
    oc.push(0x54b0); // v4 = 32
    // 9. Intent.getSerializableExtra("x", String.class) == null
    oc.extend_from_slice(&[0x0022, in_tid]);
    oc.extend_from_slice(&inv(0x70, in_init, &[0]));
    oc.extend_from_slice(&[0x021c, str_tid]);
    oc.extend_from_slice(&inv(0x6e, in_get_ser, &[0, 1, 2]));
    oc.push(0x030c);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x0339, 0x0000]);
    // Render "32" to TextView
    oc.extend_from_slice(&inv(0x71, int_to_s, &[4]));
    oc.push(0x010c);
    oc.extend_from_slice(&[0x0222, tv_tid]);
    oc.extend_from_slice(&inv(0x70, tv_init, &[2, 8]));
    oc.extend_from_slice(&inv(0x6e, tv_set, &[2, 1]));
    oc.extend_from_slice(&inv(0x6e, set_cv, &[8, 2]));
    let ret_pos = oc.len();
    oc.push(0x000e);
    for br in fail_branches {
        oc[br + 1] = (ret_pos - br) as u16;
    }

    let dex = b.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: my_init,
            registers: 1,
            ins: 1,
            insns: &init_insns,
            tries: vec![],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create,
            registers: 10,
            ins: 2,
            insns: &oc,
            tries: vec![],
        }],
    }]);

    let report = probe_with_dex(
        "com.example.stage1b",
        "com.example.stage1b.Wave13Activity",
        &dex,
    );
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
    assert_eq!(report.ui_text.as_deref(), Some("32"));
}

#[test]
fn wave14_system_nanotime_and_thread_context_class_loader_stack_trace() {
    let mut b = DexBuilder::new();
    let act = "Lcom/example/stage1b/Wave14Activity;";
    let my_init = b.method_id(act, "<init>", "V", &[]);
    let my_on_create = b.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let act_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let sys_nano = b.method_id("Ljava/lang/System;", "nanoTime", "J", &[]);
    let sys_ms = b.method_id("Ljava/lang/System;", "currentTimeMillis", "J", &[]);
    let thr_cur = b.method_id(
        "Ljava/lang/Thread;",
        "currentThread",
        "Ljava/lang/Thread;",
        &[],
    );
    let thr_set_cl = b.method_id(
        "Ljava/lang/Thread;",
        "setContextClassLoader",
        "V",
        &["Ljava/lang/ClassLoader;"],
    );
    let thr_get_cl = b.method_id(
        "Ljava/lang/Thread;",
        "getContextClassLoader",
        "Ljava/lang/ClassLoader;",
        &[],
    );
    let thr_st = b.method_id(
        "Ljava/lang/Thread;",
        "getStackTrace",
        "[Ljava/lang/StackTraceElement;",
        &[],
    );
    let c_get_cl = b.method_id(
        "Ljava/lang/Class;",
        "getClassLoader",
        "Ljava/lang/ClassLoader;",
        &[],
    );
    let int_to_s = b.method_id(
        "Ljava/lang/Integer;",
        "toString",
        "Ljava/lang/String;",
        &["I"],
    );
    let tv_init = b.method_id(
        "Landroid/widget/TextView;",
        "<init>",
        "V",
        &["Landroid/content/Context;"],
    );
    let tv_set = b.method_id(
        "Landroid/widget/TextView;",
        "setText",
        "V",
        &["Ljava/lang/CharSequence;"],
    );
    let set_cv = b.method_id(
        "Landroid/app/Activity;",
        "setContentView",
        "V",
        &["Landroid/view/View;"],
    );
    let str_tid = b.type_id("Ljava/lang/String;");
    let tv_tid = b.type_id("Landroid/widget/TextView;");

    let init_insns = [
        inv(0x70, act_init, &[0])[0],
        inv(0x70, act_init, &[0])[1],
        inv(0x70, act_init, &[0])[2],
        0x000e,
    ];
    let mut oc = Vec::new();
    let mut fail_branches = Vec::new();
    // 1. System.nanoTime(): t2 > t1 > 0
    oc.extend_from_slice(&inv(0x71, sys_nano, &[]));
    oc.push(0x000b); // v0:v1 = t1
    oc.extend_from_slice(&inv(0x71, sys_nano, &[]));
    oc.push(0x020b); // v2:v3 = t2
    oc.extend_from_slice(&[0x0531, 0x0002]); // cmp-long v5, v2, v0 (v2 > v0 => +1)
    oc.extend_from_slice(&[0x0412]); // v4 = 0
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x053d, 0x0000]); // if-lez v5, fail
    oc.push(0x54b0); // v4 = 1
    // 2. System.currentTimeMillis(): m2 >= m1 > 0
    oc.extend_from_slice(&inv(0x71, sys_ms, &[]));
    oc.push(0x000b);
    oc.extend_from_slice(&inv(0x71, sys_ms, &[]));
    oc.push(0x020b);
    oc.extend_from_slice(&[0x0531, 0x0002]);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x053a, 0x0000]); // if-ltz v5, fail
    oc.push(0x1512); // v5 = 1
    oc.push(0x54b0); // v4 = 2
    // 3. Thread.setContextClassLoader / getContextClassLoader round-trip
    oc.extend_from_slice(&inv(0x71, thr_cur, &[]));
    oc.push(0x000c);
    oc.extend_from_slice(&[0x011c, str_tid]);
    oc.extend_from_slice(&inv(0x6e, c_get_cl, &[1]));
    oc.push(0x010c);
    oc.extend_from_slice(&inv(0x6e, thr_set_cl, &[0, 1]));
    oc.extend_from_slice(&inv(0x6e, thr_get_cl, &[0]));
    oc.push(0x020c);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x1233, 0x0000]);
    oc.push(0x1512); // v5 = 1
    oc.push(0x54b0); // v4 = 3
    // 4. Thread.getStackTrace(): non-null empty array (length == 0)
    oc.extend_from_slice(&inv(0x6e, thr_st, &[0]));
    oc.push(0x020c);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x0238, 0x0000]);
    oc.push(0x2521); // array-length v5, v2
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x0539, 0x0000]);
    oc.extend_from_slice(&[0x0513, 10]);
    oc.push(0x54b0); // v4 = 13
    // Render "13" to TextView
    oc.extend_from_slice(&inv(0x71, int_to_s, &[4]));
    oc.push(0x010c);
    oc.extend_from_slice(&[0x0222, tv_tid]);
    oc.extend_from_slice(&inv(0x70, tv_init, &[2, 8]));
    oc.extend_from_slice(&inv(0x6e, tv_set, &[2, 1]));
    oc.extend_from_slice(&inv(0x6e, set_cv, &[8, 2]));
    let ret_pos = oc.len();
    oc.push(0x000e);
    for br in fail_branches {
        oc[br + 1] = (ret_pos - br) as u16;
    }

    let dex = b.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: my_init,
            registers: 1,
            ins: 1,
            insns: &init_insns,
            tries: vec![],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create,
            registers: 10,
            ins: 2,
            insns: &oc,
            tries: vec![],
        }],
    }]);

    let report = probe_with_dex(
        "com.example.stage1b",
        "com.example.stage1b.Wave14Activity",
        &dex,
    );
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
    assert_eq!(report.ui_text.as_deref(), Some("13"));
}

#[test]
fn wave15_regex_pattern_matcher_and_android_log() {
    let mut b = DexBuilder::new();
    let act = "Lcom/example/stage1b/Wave15Activity;";
    let my_init = b.method_id(act, "<init>", "V", &[]);
    let my_on_create = b.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let act_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let p_compile_f = b.method_id(
        "Ljava/util/regex/Pattern;",
        "compile",
        "Ljava/util/regex/Pattern;",
        &["Ljava/lang/String;", "I"],
    );
    let p_compile = b.method_id(
        "Ljava/util/regex/Pattern;",
        "compile",
        "Ljava/util/regex/Pattern;",
        &["Ljava/lang/String;"],
    );
    let p_matcher = b.method_id(
        "Ljava/util/regex/Pattern;",
        "matcher",
        "Ljava/util/regex/Matcher;",
        &["Ljava/lang/CharSequence;"],
    );
    let p_split = b.method_id(
        "Ljava/util/regex/Pattern;",
        "split",
        "[Ljava/lang/String;",
        &["Ljava/lang/CharSequence;"],
    );
    let m_matches = b.method_id("Ljava/util/regex/Matcher;", "matches", "Z", &[]);
    let m_find = b.method_id("Ljava/util/regex/Matcher;", "find", "Z", &[]);
    let m_group = b.method_id(
        "Ljava/util/regex/Matcher;",
        "group",
        "Ljava/lang/String;",
        &["I"],
    );
    let m_start = b.method_id("Ljava/util/regex/Matcher;", "start", "I", &[]);
    let m_end = b.method_id("Ljava/util/regex/Matcher;", "end", "I", &[]);
    let m_rep_all = b.method_id(
        "Ljava/util/regex/Matcher;",
        "replaceAll",
        "Ljava/lang/String;",
        &["Ljava/lang/String;"],
    );
    let log_i = b.method_id(
        "Landroid/util/Log;",
        "i",
        "I",
        &["Ljava/lang/String;", "Ljava/lang/String;"],
    );
    let s_eq = b.method_id("Ljava/lang/String;", "equals", "Z", &["Ljava/lang/Object;"]);
    let int_to_s = b.method_id(
        "Ljava/lang/Integer;",
        "toString",
        "Ljava/lang/String;",
        &["I"],
    );
    let tv_init = b.method_id(
        "Landroid/widget/TextView;",
        "<init>",
        "V",
        &["Landroid/content/Context;"],
    );
    let tv_set = b.method_id(
        "Landroid/widget/TextView;",
        "setText",
        "V",
        &["Ljava/lang/CharSequence;"],
    );
    let set_cv = b.method_id(
        "Landroid/app/Activity;",
        "setContentView",
        "V",
        &["Landroid/view/View;"],
    );

    let pse_tid = b.type_id("Ljava/util/regex/PatternSyntaxException;");
    let tv_tid = b.type_id("Landroid/widget/TextView;");
    let s_pat = b.str_id(r"([a-z]+)-(\d+)") as u16;
    let s_in = b.str_id("FOO-42! BAR-9") as u16;
    let s_foo = b.str_id("FOO") as u16;
    let s_42 = b.str_id("42") as u16;
    let s_hash = b.str_id("#") as u16;
    let s_rep_exp = b.str_id("#! #") as u16;
    let s_sep = b.str_id(r"[,\s]+") as u16;
    let s_csv = b.str_id("a, b  c") as u16;
    let s_bad = b.str_id("[unclosed") as u16;

    let init_insns = [
        inv(0x70, act_init, &[0])[0],
        inv(0x70, act_init, &[0])[1],
        inv(0x70, act_init, &[0])[2],
        0x000e,
    ];
    let mut oc = Vec::new();
    let mut fail_branches = Vec::new();
    // 1. Pattern.compile("([a-z]+)-(\\d+)", CASE_INSENSITIVE=2)
    oc.extend_from_slice(&[0x001a, s_pat, 0x2112]);
    oc.extend_from_slice(&inv(0x71, p_compile_f, &[0, 1]));
    oc.push(0x000c);
    oc.extend_from_slice(&[0x011a, s_in]);
    oc.extend_from_slice(&inv(0x6e, p_matcher, &[0, 1]));
    oc.push(0x020c); // v2 = Matcher
    // matches() == false
    oc.extend_from_slice(&inv(0x6e, m_matches, &[2]));
    oc.push(0x040a);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x0439, 0x0000]);
    // find() == true, group(1)=="FOO", group(2)=="42", start()==0, end()==6
    oc.extend_from_slice(&inv(0x6e, m_find, &[2]));
    oc.push(0x040a); // v4 = 1
    oc.extend_from_slice(&[0x1512]);
    oc.extend_from_slice(&inv(0x6e, m_group, &[2, 5]));
    oc.push(0x030c);
    oc.extend_from_slice(&[0x061a, s_foo]);
    oc.extend_from_slice(&inv(0x6e, s_eq, &[3, 6]));
    oc.push(0x050a);
    oc.push(0x54b0); // v4 = 2
    oc.extend_from_slice(&[0x2512]);
    oc.extend_from_slice(&inv(0x6e, m_group, &[2, 5]));
    oc.push(0x030c);
    oc.extend_from_slice(&[0x061a, s_42]);
    oc.extend_from_slice(&inv(0x6e, s_eq, &[3, 6]));
    oc.push(0x050a);
    oc.push(0x54b0); // v4 = 3
    oc.extend_from_slice(&inv(0x6e, m_start, &[2]));
    oc.push(0x050a);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x0539, 0x0000]);
    oc.extend_from_slice(&inv(0x6e, m_end, &[2]));
    oc.push(0x050a);
    oc.push(0x54b0); // v4 = 9
    // replaceAll("#") == "#! #"
    oc.extend_from_slice(&[0x031a, s_hash, 0x061a, s_rep_exp]);
    oc.extend_from_slice(&inv(0x6e, m_rep_all, &[2, 3]));
    oc.push(0x030c);
    oc.extend_from_slice(&inv(0x6e, s_eq, &[3, 6]));
    oc.push(0x050a);
    oc.push(0x54b0); // v4 = 10
    // 2. Pattern.compile("[,\\s]+").split("a, b  c").length == 3
    oc.extend_from_slice(&[0x001a, s_sep, 0x011a, s_csv]);
    oc.extend_from_slice(&inv(0x71, p_compile, &[0]));
    oc.push(0x000c);
    oc.extend_from_slice(&inv(0x6e, p_split, &[0, 1]));
    oc.push(0x000c);
    oc.push(0x0521); // array-length v5, v0 => 3
    oc.push(0x54b0); // v4 = 13
    // 3. Invalid pattern throws PatternSyntaxException -> v4 += 10
    oc.extend_from_slice(&[0x001a, s_bad]);
    let try_start = oc.len();
    oc.extend_from_slice(&inv(0x71, p_compile, &[0]));
    let try_end = oc.len();
    let skip = oc.len();
    oc.extend_from_slice(&[0x0028]);
    let catch_pos = oc.len();
    oc.push(0x050d);
    oc.extend_from_slice(&[0x0513, 10]);
    oc.push(0x54b0); // v4 = 23
    let after = oc.len();
    oc[skip] = 0x0028 | (((after - skip) as u16) << 8);
    // 4. android.util.Log.i("FOO", "42") == 0
    oc.extend_from_slice(&[0x001a, s_foo, 0x011a, s_42]);
    oc.extend_from_slice(&inv(0x71, log_i, &[0, 1]));
    oc.push(0x050a);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x0539, 0x0000]);
    // Render "23" to TextView
    oc.extend_from_slice(&inv(0x71, int_to_s, &[4]));
    oc.push(0x010c);
    oc.extend_from_slice(&[0x0222, tv_tid]);
    oc.extend_from_slice(&inv(0x70, tv_init, &[2, 8]));
    oc.extend_from_slice(&inv(0x6e, tv_set, &[2, 1]));
    oc.extend_from_slice(&inv(0x6e, set_cv, &[8, 2]));
    let ret_pos = oc.len();
    oc.push(0x000e);
    for br in fail_branches {
        oc[br + 1] = (ret_pos - br) as u16;
    }

    let dex = b.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: my_init,
            registers: 1,
            ins: 1,
            insns: &init_insns,
            tries: vec![],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create,
            registers: 10,
            ins: 2,
            insns: &oc,
            tries: vec![TrySpec {
                start: try_start as u32,
                count: (try_end - try_start) as u16,
                typed: vec![(pse_tid, catch_pos as u32)],
                catch_all: None,
            }],
        }],
    }]);

    let report = probe_with_dex(
        "com.example.stage1b",
        "com.example.stage1b.Wave15Activity",
        &dex,
    );
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
    assert_eq!(report.ui_text.as_deref(), Some("23"));
}

#[test]
fn wave16_content_resolver_and_settings_no_spoofing() {
    let mut b = DexBuilder::new();
    let act = "Lcom/example/stage1b/Wave16Activity;";
    let my_init = b.method_id(act, "<init>", "V", &[]);
    let my_on_create = b.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let act_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let ctx_cr = b.method_id(
        "Landroid/content/Context;",
        "getContentResolver",
        "Landroid/content/ContentResolver;",
        &[],
    );
    let sec_str = b.method_id(
        "Landroid/provider/Settings$Secure;",
        "getString",
        "Ljava/lang/String;",
        &["Landroid/content/ContentResolver;", "Ljava/lang/String;"],
    );
    let glb_int_def = b.method_id(
        "Landroid/provider/Settings$Global;",
        "getInt",
        "I",
        &[
            "Landroid/content/ContentResolver;",
            "Ljava/lang/String;",
            "I",
        ],
    );
    let sys_long_def = b.method_id(
        "Landroid/provider/Settings$System;",
        "getLong",
        "J",
        &[
            "Landroid/content/ContentResolver;",
            "Ljava/lang/String;",
            "J",
        ],
    );
    let glb_int_req = b.method_id(
        "Landroid/provider/Settings$Global;",
        "getInt",
        "I",
        &["Landroid/content/ContentResolver;", "Ljava/lang/String;"],
    );
    let int_to_s = b.method_id(
        "Ljava/lang/Integer;",
        "toString",
        "Ljava/lang/String;",
        &["I"],
    );
    let tv_init = b.method_id(
        "Landroid/widget/TextView;",
        "<init>",
        "V",
        &["Landroid/content/Context;"],
    );
    let tv_set = b.method_id(
        "Landroid/widget/TextView;",
        "setText",
        "V",
        &["Ljava/lang/CharSequence;"],
    );
    let set_cv = b.method_id(
        "Landroid/app/Activity;",
        "setContentView",
        "V",
        &["Landroid/view/View;"],
    );
    let snfe_tid = b.type_id("Landroid/provider/Settings$SettingNotFoundException;");
    let tv_tid = b.type_id("Landroid/widget/TextView;");
    let s_aid = b.str_id("android_id") as u16;
    let s_k = b.str_id("k") as u16;

    let init_insns = [
        inv(0x70, act_init, &[0])[0],
        inv(0x70, act_init, &[0])[1],
        inv(0x70, act_init, &[0])[2],
        0x000e,
    ];
    let mut oc = Vec::new();
    let mut fail_branches = Vec::new();
    // 1. getContentResolver() cached singleton non-null
    oc.extend_from_slice(&inv(0x6e, ctx_cr, &[8]));
    oc.push(0x000c);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x0038, 0x0000]);
    oc.extend_from_slice(&inv(0x6e, ctx_cr, &[8]));
    oc.push(0x010c);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x1033, 0x0000]);
    // 2. Settings$Secure.getString(cr, "android_id") == null (never spoofed!)
    oc.extend_from_slice(&[0x011a, s_aid]);
    oc.extend_from_slice(&inv(0x71, sec_str, &[0, 1]));
    oc.push(0x020c);
    fail_branches.push(oc.len());
    oc.extend_from_slice(&[0x0239, 0x0000]);
    // 3. Settings$Global.getInt(cr, "k", 42) == 42
    oc.extend_from_slice(&[0x011a, s_k, 0x0213, 42]);
    oc.extend_from_slice(&inv(0x71, glb_int_def, &[0, 1, 2]));
    oc.push(0x040a); // v4 = 42
    // 4. Settings$System.getLong(cr, "k", 7L) == 7L
    oc.extend_from_slice(&[0x0216, 7]);
    oc.extend_from_slice(&inv(0x71, sys_long_def, &[0, 1, 2, 3]));
    oc.push(0x020b);
    oc.push(0x24b0); // v4 = 49
    // 5. Settings$Global.getInt(cr, "k") throws SettingNotFoundException -> v4 += 10
    let try_start = oc.len();
    oc.extend_from_slice(&inv(0x71, glb_int_req, &[0, 1]));
    let try_end = oc.len();
    let skip = oc.len();
    oc.extend_from_slice(&[0x0028]);
    let catch_pos = oc.len();
    oc.push(0x050d);
    oc.extend_from_slice(&[0x0513, 10]);
    oc.push(0x54b0); // v4 = 59
    let after = oc.len();
    oc[skip] = 0x0028 | (((after - skip) as u16) << 8);
    // Render "59" to TextView
    oc.extend_from_slice(&inv(0x71, int_to_s, &[4]));
    oc.push(0x010c);
    oc.extend_from_slice(&[0x0222, tv_tid]);
    oc.extend_from_slice(&inv(0x70, tv_init, &[2, 8]));
    oc.extend_from_slice(&inv(0x6e, tv_set, &[2, 1]));
    oc.extend_from_slice(&inv(0x6e, set_cv, &[8, 2]));
    let ret_pos = oc.len();
    oc.push(0x000e);
    for br in fail_branches {
        oc[br + 1] = (ret_pos - br) as u16;
    }

    let dex = b.build(&[DexClassSpec {
        desc: act,
        super_desc: "Landroid/app/Activity;",
        direct_methods: vec![DexMethodSpec {
            mid: my_init,
            registers: 1,
            ins: 1,
            insns: &init_insns,
            tries: vec![],
        }],
        virtual_methods: vec![DexMethodSpec {
            mid: my_on_create,
            registers: 10,
            ins: 2,
            insns: &oc,
            tries: vec![TrySpec {
                start: try_start as u32,
                count: (try_end - try_start) as u16,
                typed: vec![(snfe_tid, catch_pos as u32)],
                catch_all: None,
            }],
        }],
    }]);

    let report = probe_with_dex(
        "com.example.stage1b",
        "com.example.stage1b.Wave16Activity",
        &dex,
    );
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
    assert_eq!(report.ui_text.as_deref(), Some("59"));
}

#[test]
fn wave17_native_settings_stub_and_class_new_instance() {
    let mut b = DexBuilder::new();
    let act = "Lcom/example/stage1b/Wave17Activity;";
    let my_init = b.method_id(act, "<init>", "V", &[]);
    let my_on_create = b.method_id(act, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let helper = "Lcom/example/stage1b/Wave17Helper;";
    let h_init = b.method_id(helper, "<init>", "V", &[]);
    let h_val = b.method_id(helper, "value", "I", &[]);
    let act_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
    let obj_init = b.method_id("Ljava/lang/Object;", "<init>", "V", &[]);
    let ns_base = b.method_id(
        "Lcom/roblox/engine/jni/NativeSettingsInterface;",
        "nativeSetBaseUrl",
        "V",
        &["Ljava/lang/String;", "Ljava/lang/String;"],
    );
    let ns_ch = b.method_id(
        "Lcom/roblox/engine/jni/NativeSettingsInterface;",
        "nativeSetRobloxChannel",
        "V",
        &["Ljava/lang/String;"],
    );
    let c_new = b.method_id(
        "Ljava/lang/Class;",
        "newInstance",
        "Ljava/lang/Object;",
        &[],
    );
    let int_to_s = b.method_id(
        "Ljava/lang/Integer;",
        "toString",
        "Ljava/lang/String;",
        &["I"],
    );
    let tv_init = b.method_id(
        "Landroid/widget/TextView;",
        "<init>",
        "V",
        &["Landroid/content/Context;"],
    );
    let tv_set = b.method_id(
        "Landroid/widget/TextView;",
        "setText",
        "V",
        &["Ljava/lang/CharSequence;"],
    );
    let set_cv = b.method_id(
        "Landroid/app/Activity;",
        "setContentView",
        "V",
        &["Landroid/view/View;"],
    );

    let h_tid = b.type_id(helper);
    let str_tid = b.type_id("Ljava/lang/String;");
    let ie_tid = b.type_id("Ljava/lang/InstantiationException;");
    let tv_tid = b.type_id("Landroid/widget/TextView;");
    let s_base = b.str_id("https://example.test") as u16;
    let s_empty = b.str_id("") as u16;
    let s_ch = b.str_id("prod") as u16;

    let init_insns = [
        inv(0x70, act_init, &[0])[0],
        inv(0x70, act_init, &[0])[1],
        inv(0x70, act_init, &[0])[2],
        0x000e,
    ];
    let h_init_insns = [
        inv(0x70, obj_init, &[0])[0],
        inv(0x70, obj_init, &[0])[1],
        inv(0x70, obj_init, &[0])[2],
        0x000e,
    ];
    let h_val_insns = [0x0013, 37, 0x000f];
    let mut oc = Vec::new();
    // 1. NativeSettingsInterface setup stubs (must log [native-stub]).
    oc.extend_from_slice(&[0x001a, s_base, 0x011a, s_empty, 0x021a, s_ch]);
    oc.extend_from_slice(&inv(0x71, ns_base, &[0, 1]));
    oc.extend_from_slice(&inv(0x71, ns_ch, &[2]));
    // 2. Class.newInstance() invokes real guest Wave17Helper.<init>() -> value() == 37
    oc.extend_from_slice(&[0x001c, h_tid]);
    oc.extend_from_slice(&inv(0x6e, c_new, &[0]));
    oc.push(0x000c);
    oc.extend_from_slice(&inv(0x6e, h_val, &[0]));
    oc.push(0x040a); // v4 = 37
    // 3. Class.newInstance() on non-guest String.class throws InstantiationException -> +10
    oc.extend_from_slice(&[0x001c, str_tid]);
    let try_start = oc.len();
    oc.extend_from_slice(&inv(0x6e, c_new, &[0]));
    let try_end = oc.len();
    let skip = oc.len();
    oc.extend_from_slice(&[0x0028]);
    let catch_pos = oc.len();
    oc.push(0x050d);
    oc.extend_from_slice(&[0x0513, 10]);
    oc.push(0x54b0); // v4 = 47
    let after = oc.len();
    oc[skip] = 0x0028 | (((after - skip) as u16) << 8);
    // Render "47" to TextView
    oc.extend_from_slice(&inv(0x71, int_to_s, &[4]));
    oc.push(0x010c);
    oc.extend_from_slice(&[0x0222, tv_tid]);
    oc.extend_from_slice(&inv(0x70, tv_init, &[2, 8]));
    oc.extend_from_slice(&inv(0x6e, tv_set, &[2, 1]));
    oc.extend_from_slice(&inv(0x6e, set_cv, &[8, 2]));
    oc.push(0x000e);

    let dex = b.build(&[
        DexClassSpec {
            desc: act,
            super_desc: "Landroid/app/Activity;",
            direct_methods: vec![DexMethodSpec {
                mid: my_init,
                registers: 1,
                ins: 1,
                insns: &init_insns,
                tries: vec![],
            }],
            virtual_methods: vec![DexMethodSpec {
                mid: my_on_create,
                registers: 10,
                ins: 2,
                insns: &oc,
                tries: vec![TrySpec {
                    start: try_start as u32,
                    count: (try_end - try_start) as u16,
                    typed: vec![(ie_tid, catch_pos as u32)],
                    catch_all: None,
                }],
            }],
        },
        DexClassSpec {
            desc: helper,
            super_desc: "Ljava/lang/Object;",
            direct_methods: vec![DexMethodSpec {
                mid: h_init,
                registers: 1,
                ins: 1,
                insns: &h_init_insns,
                tries: vec![],
            }],
            virtual_methods: vec![DexMethodSpec {
                mid: h_val,
                registers: 1,
                ins: 1,
                insns: &h_val_insns,
                tries: vec![],
            }],
        },
    ]);

    let report = probe_with_dex(
        "com.example.stage1b",
        "com.example.stage1b.Wave17Activity",
        &dex,
    );
    assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
    assert_eq!(report.ui_text.as_deref(), Some("47"));
    assert!(
        report
            .calls
            .iter()
            .any(|c| c.contains("nativeSetBaseUrl") && c.contains("[native-stub]"))
    );
    assert!(
        report
            .calls
            .iter()
            .any(|c| c.contains("nativeSetRobloxChannel") && c.contains("[native-stub]"))
    );
}

#[test]
fn application_lifecycle_precedes_activity_in_probe_cli() {
    const APP: &str = "Lcom/example/lifecycle/OwnedApp;";
    const ACT: &str = "Lcom/example/lifecycle/MainActivity;";
    const APP_BASE: &str = "Landroid/app/Application;";
    const ACT_BASE: &str = "Landroid/app/Activity;";
    let mut b = DexBuilder::new();
    let base_app_init = b.method_id(APP_BASE, "<init>", "V", &[]);
    let app_init = b.method_id(APP, "<init>", "V", &[]);
    let base_act_init = b.method_id(ACT_BASE, "<init>", "V", &[]);
    let act_init = b.method_id(ACT, "<init>", "V", &[]);
    let act_on_create = b.method_id(ACT, "onCreate", "V", &["Landroid/os/Bundle;"]);
    let get_application = b.method_id(ACT_BASE, "getApplication", APP_BASE, &[]);

    let mut app_ctor = inv(0x70, base_app_init, &[0]).to_vec();
    app_ctor.push(0x000e);
    let mut act_ctor = inv(0x70, base_act_init, &[0]).to_vec();
    act_ctor.push(0x000e);
    let mut act_body = inv(0x6e, get_application, &[1]).to_vec();
    // Read the returned application's runtime class; a null receiver stops the probe.
    act_body.push(0x000c);
    let get_class = b.method_id("Ljava/lang/Object;", "getClass", "Ljava/lang/Class;", &[]);
    act_body.extend_from_slice(&inv(0x6e, get_class, &[0]));
    act_body.push(0x000e);
    let dex = b.build(&[
        DexClassSpec {
            desc: APP,
            super_desc: APP_BASE,
            direct_methods: vec![DexMethodSpec {
                mid: app_init,
                registers: 1,
                ins: 1,
                insns: &app_ctor,
                tries: vec![],
            }],
            virtual_methods: vec![],
        },
        DexClassSpec {
            desc: ACT,
            super_desc: ACT_BASE,
            direct_methods: vec![DexMethodSpec {
                mid: act_init,
                registers: 1,
                ins: 1,
                insns: &act_ctor,
                tries: vec![],
            }],
            virtual_methods: vec![DexMethodSpec {
                mid: act_on_create,
                registers: 3,
                ins: 2,
                insns: &act_body,
                tries: vec![],
            }],
        },
    ]);
    let manifest = build_manifest_xml_with_application(
        "com.example.lifecycle",
        ".MainActivity",
        Some(".OwnedApp"),
    );
    let apk = build_zip(&[("AndroidManifest.xml", &manifest), ("classes.dex", &dex)]);
    let path = std::env::temp_dir().join(format!("a64-owned-lifecycle-{}.apk", std::process::id()));
    std::fs::write(&path, apk).unwrap();
    let outcome = std::process::Command::new(env!("CARGO_BIN_EXE_a64_runtime"))
        .arg("apk-run-probe")
        .arg(&path)
        .output();
    std::fs::remove_file(&path).unwrap();
    let output = outcome.unwrap();
    let trace = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(trace.contains("status=COMPLETED"), "{trace}");
    let app = trace
        .find("hook android.app.Application.onCreate()")
        .unwrap_or_else(|| panic!("{trace}"));
    let act = trace
        .find("MainActivity;-><init>")
        .unwrap_or_else(|| panic!("{trace}"));
    assert!(app < act, "{trace}");
    assert!(trace.contains(&format!("hook Object.getClass -> {APP}")), "{trace}");
}
