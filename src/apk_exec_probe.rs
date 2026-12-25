//! Bounded multi-DEX Activity bytecode and UI execution probe.
//!
//! Runs real Dalvik instructions for the manifest launcher's `<init>` and `onCreate`
//! across canonical DEX units (`classes.dex`, `classes2.dex`, ...), modeling only
//! explicit core Activity/TextView/Button/resource calls. Never executes host code,
//! never extracts files, and stops explicitly at the first unsupported class, API,
//! exception, or opcode without fabricating UI output.

use crate::{apk, arsc_label, axml_layout, classpath::DexSet, manifest, text_frame};
use std::collections::{HashMap, VecDeque};
use std::fmt;

#[cfg(test)]
#[path = "../fixtures/owned_jni_long/linked_test.rs"]
mod owned_garden_jlong;

#[cfg(test)]
type ProbeConfig = Option<owned_garden_jlong::Binding>;
#[cfg(not(test))]
type ProbeConfig = ();

const MAX_CODE_UNITS: usize = 65_536;
const MAX_CALL_DEPTH: usize = 32;
const MAX_TRACE_HEAD: usize = 32;
const MAX_TRACE_TAIL: usize = 32;
const MAX_HEAP: usize = 16_384;
const MAX_ARRAYS: usize = 512;
const MAX_ARRAY_LEN: usize = 16_384;
const MAX_COLLECTION_ITEMS: usize = 1_024;
const MAX_STRING_BYTES: usize = 65_536;
pub const MAX_FUEL: u64 = 100_000;
const ACC_NATIVE: u32 = 0x0100;
const ACC_ABSTRACT: u32 = 0x0400;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeStop {
    pub class: String,
    pub method: String,
    pub pc: usize,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeReport {
    pub package: String,
    pub launcher: String,
    pub dex_units: usize,
    pub launcher_unit: u32,
    pub super_chain: Vec<String>,
    pub executed_steps: u64,
    pub calls: Vec<String>,
    pub ui_text: Option<String>,
    pub ui_tree: Option<axml_layout::InflatedNode>,
    pub layout_id: Option<u32>,
    pub stop: Option<ProbeStop>,
}

impl ProbeReport {
    pub fn render_svg(&self) -> Result<Option<String>, String> {
        let Some(text) = self.ui_text.as_deref() else {
            return Ok(None);
        };
        let svg = text_frame::render_text_frame("APK Probe", text)
            .map_err(|e| format!("SVG frame rejected: {e}"))?;
        Ok(Some(svg))
    }
}

#[derive(Debug)]
pub struct ProbeError(pub String);
impl fmt::Display for ProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for ProbeError {}

fn err<T>(msg: impl Into<String>) -> Result<T, ProbeError> {
    Err(ProbeError(msg.into()))
}

fn u16_at(b: &[u8], off: usize) -> Result<u16, ProbeError> {
    let end = off
        .checked_add(2)
        .ok_or_else(|| ProbeError("DEX overflow".into()))?;
    let s = b
        .get(off..end)
        .ok_or_else(|| ProbeError("DEX truncated".into()))?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn u32_at(b: &[u8], off: usize) -> Result<u32, ProbeError> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| ProbeError("DEX overflow".into()))?;
    let s = b
        .get(off..end)
        .ok_or_else(|| ProbeError("DEX truncated".into()))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn uleb128(b: &[u8], p: &mut usize) -> Result<u32, ProbeError> {
    let mut val = 0u32;
    let mut shift = 0u32;
    for _ in 0..5 {
        let byte = *b
            .get(*p)
            .ok_or_else(|| ProbeError("truncated ULEB128".into()))?;
        *p += 1;
        let bits = u32::from(byte & 0x7f);
        if shift == 28 && bits > 0x0f {
            return err("ULEB128 overflow");
        }
        val |= bits << shift;
        if byte & 0x80 == 0 {
            return Ok(val);
        }
        shift += 7;
    }
    err("overlong ULEB128")
}

fn sleb128(b: &[u8], p: &mut usize) -> Result<i32, ProbeError> {
    let mut val = 0i32;
    let mut shift = 0u32;
    let mut byte = 0u8;
    for _ in 0..5 {
        byte = *b
            .get(*p)
            .ok_or_else(|| ProbeError("truncated SLEB128".into()))?;
        *p += 1;
        val |= i32::from(byte & 0x7f) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            if shift < 32 && (byte & 0x40) != 0 {
                val |= !0i32 << shift;
            }
            return Ok(val);
        }
    }
    let _ = byte;
    err("overlong SLEB128")
}

fn decode_mutf8(bytes: &[u8]) -> Result<String, ProbeError> {
    let mut units = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i];
        if b0 < 0x80 {
            units.push(u16::from(b0));
            i += 1;
        } else if b0 & 0xe0 == 0xc0 {
            let b1 = *bytes
                .get(i + 1)
                .ok_or_else(|| ProbeError("bad MUTF-8".into()))?;
            if b1 & 0xc0 != 0x80 {
                return err("bad MUTF-8");
            }
            units.push((u16::from(b0 & 0x1f) << 6) | u16::from(b1 & 0x3f));
            i += 2;
        } else if b0 & 0xf0 == 0xe0 {
            let b1 = *bytes
                .get(i + 1)
                .ok_or_else(|| ProbeError("bad MUTF-8".into()))?;
            let b2 = *bytes
                .get(i + 2)
                .ok_or_else(|| ProbeError("bad MUTF-8".into()))?;
            if b1 & 0xc0 != 0x80 || b2 & 0xc0 != 0x80 {
                return err("bad MUTF-8");
            }
            units.push(
                (u16::from(b0 & 0x0f) << 12) | (u16::from(b1 & 0x3f) << 6) | u16::from(b2 & 0x3f),
            );
            i += 3;
        } else {
            return err("invalid MUTF-8 lead byte");
        }
    }
    String::from_utf16(&units).map_err(|_| ProbeError("invalid UTF-16 from MUTF-8".into()))
}

struct DexImage<'a> {
    ordinal: u32,
    b: &'a [u8],
    string_ids_off: usize,
    string_ids_size: usize,
    type_ids_off: usize,
    type_ids_size: usize,
    proto_ids_off: usize,
    proto_ids_size: usize,
    field_ids_off: usize,
    field_ids_size: usize,
    method_ids_off: usize,
    method_ids_size: usize,
    classes: HashMap<String, ClassMeta>,
}

struct ClassMeta {
    superclass: Option<String>,
    interfaces: Vec<String>,
    class_data_off: usize,
}

#[derive(Clone)]
struct MethodSig {
    class: String,
    name: String,
    proto: String,
}

#[derive(Clone)]
struct FieldSig {
    class: String,
    name: String,
    ty: String,
}

#[derive(Clone)]
struct TryItem {
    start_addr: usize,
    end_addr: usize,
    handlers: Vec<(Option<String>, usize)>,
}

struct CodeItem {
    registers: usize,
    ins: usize,
    insns_off: usize,
    insns_len: usize,
    has_tries: bool,
    tries: Vec<TryItem>,
}

impl<'a> DexImage<'a> {
    fn parse(ordinal: u32, b: &'a [u8]) -> Result<Self, ProbeError> {
        if b.len() < 112 {
            return err("DEX too short");
        }
        if !matches!(
            &b[..8],
            b"dex\n035\0" | b"dex\n037\0" | b"dex\n038\0" | b"dex\n039\0"
        ) {
            return err("unsupported DEX version");
        }
        if u32_at(b, 32)? as usize != b.len() || u32_at(b, 36)? != 112 {
            return err("inconsistent DEX header size");
        }
        if u32_at(b, 40)? != 0x1234_5678 {
            return err("unsupported DEX endian tag");
        }
        let img = Self {
            ordinal,
            b,
            string_ids_size: u32_at(b, 56)? as usize,
            string_ids_off: u32_at(b, 60)? as usize,
            type_ids_size: u32_at(b, 64)? as usize,
            type_ids_off: u32_at(b, 68)? as usize,
            proto_ids_size: u32_at(b, 72)? as usize,
            proto_ids_off: u32_at(b, 76)? as usize,
            field_ids_size: u32_at(b, 80)? as usize,
            field_ids_off: u32_at(b, 84)? as usize,
            method_ids_size: u32_at(b, 88)? as usize,
            method_ids_off: u32_at(b, 92)? as usize,
            classes: HashMap::new(),
        };
        let class_size = u32_at(b, 96)? as usize;
        let class_off = u32_at(b, 100)? as usize;
        let mut classes = HashMap::with_capacity(class_size.min(16_384));
        for i in 0..class_size {
            let p = class_off
                .checked_add(i * 32)
                .ok_or_else(|| ProbeError("class_def overflow".into()))?;
            let class_idx = u32_at(b, p)? as usize;
            let super_idx = u32_at(b, p + 8)?;
            let ifaces_off = u32_at(b, p + 12)? as usize;
            let class_data_off = u32_at(b, p + 24)? as usize;
            let name = img.type_name(class_idx)?;
            let superclass = if super_idx == u32::MAX {
                None
            } else {
                Some(img.type_name(super_idx as usize)?)
            };
            let mut interfaces = Vec::new();
            if ifaces_off != 0 {
                let n = u32_at(b, ifaces_off)? as usize;
                if n > 256 {
                    return err("too many implemented interfaces");
                }
                interfaces.reserve(n);
                for j in 0..n {
                    let tid = u16_at(b, ifaces_off + 4 + j * 2)? as usize;
                    interfaces.push(img.type_name(tid)?);
                }
            }
            classes.insert(
                name,
                ClassMeta {
                    superclass,
                    interfaces,
                    class_data_off,
                },
            );
        }
        Ok(Self { classes, ..img })
    }

    fn string(&self, idx: usize) -> Result<String, ProbeError> {
        if idx >= self.string_ids_size {
            return err("string index out of range");
        }
        let mut p = u32_at(self.b, self.string_ids_off + idx * 4)? as usize;
        let _utf16_len = uleb128(self.b, &mut p)?;
        let rest = self
            .b
            .get(p..)
            .ok_or_else(|| ProbeError("string offset out of range".into()))?;
        let nul = rest
            .iter()
            .position(|&c| c == 0)
            .ok_or_else(|| ProbeError("unterminated DEX string".into()))?;
        if nul > MAX_STRING_BYTES {
            return err("DEX string exceeds limit");
        }
        decode_mutf8(&rest[..nul])
    }

    fn type_name(&self, idx: usize) -> Result<String, ProbeError> {
        if idx >= self.type_ids_size {
            return err("type index out of range");
        }
        let sid = u32_at(self.b, self.type_ids_off + idx * 4)? as usize;
        self.string(sid)
    }

    fn proto(&self, idx: usize) -> Result<String, ProbeError> {
        if idx >= self.proto_ids_size {
            return err("proto index out of range");
        }
        let p = self.proto_ids_off + idx * 12;
        let ret = self.type_name(u32_at(self.b, p + 4)? as usize)?;
        let params_off = u32_at(self.b, p + 8)? as usize;
        let mut desc = String::from("(");
        if params_off != 0 {
            let n = u32_at(self.b, params_off)? as usize;
            if n > 256 {
                return err("too many method parameters");
            }
            for i in 0..n {
                let tid = u16_at(self.b, params_off + 4 + i * 2)? as usize;
                desc.push_str(&self.type_name(tid)?);
            }
        }
        desc.push(')');
        desc.push_str(&ret);
        Ok(desc)
    }

    fn method_sig(&self, idx: usize) -> Result<MethodSig, ProbeError> {
        if idx >= self.method_ids_size {
            return err("method index out of range");
        }
        let p = self.method_ids_off + idx * 8;
        let class = self.type_name(u16_at(self.b, p)? as usize)?;
        let proto = self.proto(u16_at(self.b, p + 2)? as usize)?;
        let name = self.string(u32_at(self.b, p + 4)? as usize)?;
        Ok(MethodSig { class, name, proto })
    }

    fn field_sig(&self, idx: usize) -> Result<FieldSig, ProbeError> {
        if idx >= self.field_ids_size {
            return err("field index out of range");
        }
        let p = self.field_ids_off + idx * 8;
        let class = self.type_name(u16_at(self.b, p)? as usize)?;
        let ty = self.type_name(u16_at(self.b, p + 2)? as usize)?;
        let name = self.string(u32_at(self.b, p + 4)? as usize)?;
        Ok(FieldSig { class, name, ty })
    }

    fn find_method(
        &self,
        class: &str,
        name: &str,
        proto: &str,
    ) -> Result<Option<(u32, Option<CodeItem>)>, ProbeError> {
        let Some(meta) = self.classes.get(class) else {
            return Ok(None);
        };
        if meta.class_data_off == 0 {
            return Ok(None);
        }
        let mut p = meta.class_data_off;
        let sf = uleb128(self.b, &mut p)? as usize;
        let inf = uleb128(self.b, &mut p)? as usize;
        let dm = uleb128(self.b, &mut p)? as usize;
        let vm = uleb128(self.b, &mut p)? as usize;
        for _ in 0..(sf + inf) {
            let _ = uleb128(self.b, &mut p)?;
            let _ = uleb128(self.b, &mut p)?;
        }
        for count in [dm, vm] {
            let mut mid = 0u32;
            for _ in 0..count {
                mid = mid
                    .checked_add(uleb128(self.b, &mut p)?)
                    .ok_or_else(|| ProbeError("method_idx overflow".into()))?;
                let access = uleb128(self.b, &mut p)?;
                let code_off = uleb128(self.b, &mut p)? as usize;
                let sig = self.method_sig(mid as usize)?;
                if sig.name == name && sig.proto == proto {
                    let code = if code_off == 0 {
                        None
                    } else {
                        let registers = u16_at(self.b, code_off)? as usize;
                        let ins = u16_at(self.b, code_off + 2)? as usize;
                        let tries = u16_at(self.b, code_off + 6)?;
                        let insns_len = u32_at(self.b, code_off + 12)? as usize;
                        if insns_len > MAX_CODE_UNITS {
                            return err("method exceeds code-unit limit");
                        }
                        let insns_off = code_off + 16;
                        let end = insns_off
                            .checked_add(insns_len * 2)
                            .ok_or_else(|| ProbeError("code offset overflow".into()))?;
                        if end > self.b.len() {
                            return err("method bytecode truncated");
                        }
                        let mut try_items = Vec::new();
                        if tries != 0 {
                            let pad = if insns_len % 2 == 1 { 2 } else { 0 };
                            let tries_off = end
                                .checked_add(pad)
                                .ok_or_else(|| ProbeError("try table offset overflow".into()))?;
                            let tries_bytes = usize::from(tries)
                                .checked_mul(8)
                                .ok_or_else(|| ProbeError("try table size overflow".into()))?;
                            let handlers_base = tries_off
                                .checked_add(tries_bytes)
                                .ok_or_else(|| ProbeError("handlers offset overflow".into()))?;
                            if handlers_base > self.b.len() {
                                return err("try table truncated");
                            }
                            let mut hp = handlers_base;
                            let _list_size = uleb128(self.b, &mut hp)?;
                            try_items.reserve(usize::from(tries));
                            for t in 0..usize::from(tries) {
                                let tp = tries_off + t * 8;
                                let start_addr = u32_at(self.b, tp)? as usize;
                                let insn_count = u16_at(self.b, tp + 4)? as usize;
                                let handler_off = u16_at(self.b, tp + 6)? as usize;
                                let end_addr = start_addr
                                    .checked_add(insn_count)
                                    .ok_or_else(|| ProbeError("try range overflow".into()))?;
                                let mut cp = handlers_base
                                    .checked_add(handler_off)
                                    .ok_or_else(|| ProbeError("catch handler overflow".into()))?;
                                let size = sleb128(self.b, &mut cp)?;
                                let typed_count = size.unsigned_abs() as usize;
                                if typed_count > 256 {
                                    return err("too many catch handlers");
                                }
                                let mut handlers =
                                    Vec::with_capacity(typed_count + usize::from(size <= 0));
                                for _ in 0..typed_count {
                                    let tid = uleb128(self.b, &mut cp)? as usize;
                                    let addr = uleb128(self.b, &mut cp)? as usize;
                                    handlers.push((Some(self.type_name(tid)?), addr));
                                }
                                if size <= 0 {
                                    let catch_all = uleb128(self.b, &mut cp)? as usize;
                                    handlers.push((None, catch_all));
                                }
                                try_items.push(TryItem {
                                    start_addr,
                                    end_addr,
                                    handlers,
                                });
                            }
                        }
                        Some(CodeItem {
                            registers,
                            ins,
                            insns_off,
                            insns_len,
                            has_tries: tries != 0,
                            tries: try_items,
                        })
                    };
                    return Ok(Some((access, code)));
                }
            }
        }
        Ok(None)
    }
}

#[derive(Clone, Debug)]
enum Value {
    Null,
    Int(i32),
    Wide(u64),
    Str(String),
    Class(String),
    Obj(usize),
    Arr(usize),
}

impl Default for Value {
    fn default() -> Self {
        Self::Int(0)
    }
}

impl Value {
    fn as_i32(&self) -> i32 {
        match self {
            Self::Int(v) => *v,
            Self::Wide(w) => *w as i32,
            Self::Null => 0,
            Self::Obj(_) | Self::Str(_) | Self::Class(_) | Self::Arr(_) => 1,
        }
    }
    fn is_zero(&self) -> bool {
        matches!(self, Self::Null | Self::Int(0) | Self::Wide(0))
    }
    fn is_null_ref(&self) -> bool {
        matches!(self, Self::Null | Self::Int(0))
    }
    fn same_ref(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Null, Self::Null) => true,
            (Self::Int(a), Self::Int(b)) => a == b,
            (Self::Wide(a), Self::Wide(b)) => a == b,
            (Self::Obj(a), Self::Obj(b)) => a == b,
            (Self::Arr(a), Self::Arr(b)) => a == b,
            (Self::Str(a), Self::Str(b)) => a == b,
            (Self::Class(a), Self::Class(b)) => a == b,
            (Self::Null, Self::Int(0)) | (Self::Int(0), Self::Null) => true,
            _ => false,
        }
    }
}

struct HeapArr {
    desc: String,
    is_wide: bool,
    wide_items: Vec<u64>,
    items: Vec<Value>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ViewKind {
    None,
    TextView,
    Button,
    ViewGroup,
    View,
}

fn view_kind_for_class(class: &str) -> ViewKind {
    match class {
        "Landroid/widget/TextView;" | "Landroidx/appcompat/widget/AppCompatTextView;" => {
            ViewKind::TextView
        }
        "Landroid/widget/Button;" | "Landroidx/appcompat/widget/AppCompatButton;" => {
            ViewKind::Button
        }
        "Landroid/view/View;" => ViewKind::View,
        "Landroid/view/ViewGroup;"
        | "Landroid/widget/LinearLayout;"
        | "Landroid/widget/FrameLayout;"
        | "Landroid/widget/RelativeLayout;"
        | "Landroidx/constraintlayout/widget/ConstraintLayout;" => ViewKind::ViewGroup,
        _ => ViewKind::None,
    }
}

fn view_kind_for_tag(tag: &str) -> ViewKind {
    let short = tag.rsplit('.').next().unwrap_or(tag);
    match short {
        "TextView" | "AppCompatTextView" => ViewKind::TextView,
        "Button" | "AppCompatButton" => ViewKind::Button,
        "LinearLayout" | "FrameLayout" | "RelativeLayout" | "ConstraintLayout"
        | "CoordinatorLayout" | "ScrollView" | "ViewGroup" | "Toolbar" => ViewKind::ViewGroup,
        _ if short.ends_with("Layout") || short.ends_with("ViewGroup") => ViewKind::ViewGroup,
        _ => ViewKind::View,
    }
}

fn class_desc_for_tag(tag: &str) -> String {
    if tag.contains('.') {
        format!("L{};", tag.replace('.', "/"))
    } else {
        match tag {
            "View" | "ViewStub" | "SurfaceView" | "TextureView" => {
                format!("Landroid/view/{tag};")
            }
            "ViewGroup" => "Landroid/view/ViewGroup;".to_owned(),
            _ => format!("Landroid/widget/{tag};"),
        }
    }
}

fn node_at_path_mut<'t>(
    mut node: &'t mut axml_layout::InflatedNode,
    path: &[usize],
) -> Option<&'t mut axml_layout::InflatedNode> {
    for &idx in path {
        node = node.children.get_mut(idx)?;
    }
    Some(node)
}

struct HeapObj {
    class: String,
    view: ViewKind,
    text: Option<String>,
    listener: Option<usize>,
    attached: bool,
    tree_path: Option<Vec<usize>>,
    fields: HashMap<(String, String), Value>,
}

const MAX_REGEX_LEN: usize = 1_024;
const MAX_REGEX_GROUPS: usize = 32;
const MAX_REGEX_STEPS: usize = 50_000;
const REGEX_CASE_INSENSITIVE: i32 = 0x02;
const REGEX_MULTILINE: i32 = 0x08;
const REGEX_DOTALL: i32 = 0x20;

#[derive(Clone)]
enum CharClassItem {
    Single(char),
    Range(char, char),
    Digit,
    Word,
    Space,
    NotDigit,
    NotWord,
    NotSpace,
}

#[derive(Clone)]
enum RegexNode {
    Lit(char),
    Dot,
    AnchorStart,
    AnchorEnd,
    Class {
        negated: bool,
        items: Vec<CharClassItem>,
    },
    Seq(Vec<RegexNode>),
    Alt(Vec<RegexNode>),
    Group {
        idx: usize,
        inner: Box<RegexNode>,
    },
    Repeat {
        inner: Box<RegexNode>,
        min: usize,
        max: Option<usize>,
        greedy: bool,
    },
    Lookahead {
        positive: bool,
        inner: Box<RegexNode>,
    },
}

#[derive(Clone)]
struct CompiledRegex {
    pattern: String,
    flags: i32,
    group_count: usize,
    root: RegexNode,
}

struct MatcherState {
    pattern_id: usize,
    input: String,
    search_pos: usize,
    last_groups: Option<Vec<Option<(usize, usize)>>>,
}

fn char_to_utf16_idx(s: &str, char_idx: usize) -> usize {
    s.chars().take(char_idx).map(char::len_utf16).sum()
}

fn utf16_to_char_idx(s: &str, u16_idx: usize) -> usize {
    let mut u = 0usize;
    for (ci, ch) in s.chars().enumerate() {
        if u >= u16_idx {
            return ci;
        }
        u += ch.len_utf16();
    }
    s.chars().count()
}

fn regex_chars_eq(a: char, b: char, ci: bool) -> bool {
    if !ci {
        a == b
    } else {
        a.to_ascii_lowercase() == b.to_ascii_lowercase()
    }
}

fn match_class_item(ch: char, item: &CharClassItem, ci: bool) -> bool {
    match *item {
        CharClassItem::Single(c) => regex_chars_eq(ch, c, ci),
        CharClassItem::Range(lo, hi) => {
            if ci {
                let lc = ch.to_ascii_lowercase();
                lc >= lo.to_ascii_lowercase() && lc <= hi.to_ascii_lowercase()
            } else {
                ch >= lo && ch <= hi
            }
        }
        CharClassItem::Digit => ch.is_ascii_digit(),
        CharClassItem::Word => ch.is_ascii_alphanumeric() || ch == '_',
        CharClassItem::Space => matches!(ch, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c'),
        CharClassItem::NotDigit => !ch.is_ascii_digit(),
        CharClassItem::NotWord => !(ch.is_ascii_alphanumeric() || ch == '_'),
        CharClassItem::NotSpace => !matches!(ch, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c'),
    }
}

struct RegexParser {
    chars: Vec<char>,
    pos: usize,
    group_count: usize,
}

impl RegexParser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<char> {
        let ch = self.chars.get(self.pos).copied()?;
        self.pos += 1;
        Some(ch)
    }

    fn parse_alt(&mut self) -> Result<RegexNode, String> {
        let mut alts = vec![self.parse_seq()?];
        while self.peek() == Some('|') {
            self.pos += 1;
            alts.push(self.parse_seq()?);
        }
        Ok(if alts.len() == 1 {
            alts.pop().unwrap()
        } else {
            RegexNode::Alt(alts)
        })
    }

    fn parse_seq(&mut self) -> Result<RegexNode, String> {
        let mut seq = Vec::new();
        while let Some(ch) = self.peek() {
            if ch == '|' || ch == ')' {
                break;
            }
            seq.push(self.parse_repeat()?);
        }
        Ok(if seq.len() == 1 {
            seq.pop().unwrap()
        } else {
            RegexNode::Seq(seq)
        })
    }

    fn parse_repeat(&mut self) -> Result<RegexNode, String> {
        let atom = self.parse_atom()?;
        let (min, max) = match self.peek() {
            Some('*') => {
                self.pos += 1;
                (0, None)
            }
            Some('+') => {
                self.pos += 1;
                (1, None)
            }
            Some('?') => {
                self.pos += 1;
                (0, Some(1))
            }
            Some('{') => {
                let save = self.pos;
                self.pos += 1;
                if let Some((lo, hi)) = self.parse_brace_bounds() {
                    (lo, hi)
                } else {
                    self.pos = save;
                    return Ok(atom);
                }
            }
            _ => return Ok(atom),
        };
        let greedy = if self.peek() == Some('?') {
            self.pos += 1;
            false
        } else {
            true
        };
        Ok(RegexNode::Repeat {
            inner: Box::new(atom),
            min,
            max,
            greedy,
        })
    }

    fn parse_brace_bounds(&mut self) -> Option<(usize, Option<usize>)> {
        let mut lo_s = String::new();
        while let Some(c) = self.peek()
            && c.is_ascii_digit()
        {
            lo_s.push(c);
            self.pos += 1;
        }
        let lo: usize = lo_s.parse().ok()?;
        match self.next()? {
            '}' => Some((lo, Some(lo))),
            ',' => {
                if self.peek() == Some('}') {
                    self.pos += 1;
                    return Some((lo, None));
                }
                let mut hi_s = String::new();
                while let Some(c) = self.peek()
                    && c.is_ascii_digit()
                {
                    hi_s.push(c);
                    self.pos += 1;
                }
                let hi: usize = hi_s.parse().ok()?;
                if self.next()? != '}' || hi < lo {
                    return None;
                }
                Some((lo, Some(hi)))
            }
            _ => None,
        }
    }

    fn parse_escape_class(&mut self, c: char) -> Result<CharClassItem, String> {
        Ok(match c {
            'd' => CharClassItem::Digit,
            'D' => CharClassItem::NotDigit,
            'w' => CharClassItem::Word,
            'W' => CharClassItem::NotWord,
            's' => CharClassItem::Space,
            'S' => CharClassItem::NotSpace,
            'n' => CharClassItem::Single('\n'),
            'r' => CharClassItem::Single('\r'),
            't' => CharClassItem::Single('\t'),
            other => CharClassItem::Single(other),
        })
    }

    fn parse_char_class(&mut self) -> Result<RegexNode, String> {
        let negated = if self.peek() == Some('^') {
            self.pos += 1;
            true
        } else {
            false
        };
        let mut items = Vec::new();
        let mut first = true;
        while let Some(c) = self.next() {
            if c == ']' && !first {
                return Ok(RegexNode::Class { negated, items });
            }
            first = false;
            let item = if c == '\\' {
                let esc = self
                    .next()
                    .ok_or_else(|| "dangling escape in char class".to_owned())?;
                self.parse_escape_class(esc)?
            } else {
                CharClassItem::Single(c)
            };
            if let CharClassItem::Single(lo) = item
                && self.peek() == Some('-')
                && self.chars.get(self.pos + 1).is_some_and(|&n| n != ']')
            {
                self.pos += 1;
                let hi_raw = self.next().ok_or_else(|| "incomplete range".to_owned())?;
                let hi = if hi_raw == '\\' {
                    let esc = self
                        .next()
                        .ok_or_else(|| "dangling escape in range".to_owned())?;
                    match esc {
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        other => other,
                    }
                } else {
                    hi_raw
                };
                if hi < lo {
                    return Err("invalid character range".into());
                }
                items.push(CharClassItem::Range(lo, hi));
            } else {
                items.push(item);
            }
        }
        Err("unclosed character class".into())
    }

    fn parse_atom(&mut self) -> Result<RegexNode, String> {
        let ch = self
            .next()
            .ok_or_else(|| "unexpected end of pattern".to_owned())?;
        match ch {
            '.' => Ok(RegexNode::Dot),
            '^' => Ok(RegexNode::AnchorStart),
            '$' => Ok(RegexNode::AnchorEnd),
            '[' => self.parse_char_class(),
            '(' => {
                if self.peek() == Some('?') && self.chars.get(self.pos + 1) == Some(&':') {
                    self.pos += 2;
                    let inner = self.parse_alt()?;
                    if self.next() != Some(')') {
                        return Err("unclosed non-capturing group".into());
                    }
                    Ok(inner)
                } else if self.peek() == Some('?')
                    && matches!(self.chars.get(self.pos + 1), Some('=' | '!'))
                {
                    let positive = self.chars[self.pos + 1] == '=';
                    self.pos += 2;
                    let inner = self.parse_alt()?;
                    if self.next() != Some(')') {
                        return Err("unclosed lookahead group".into());
                    }
                    Ok(RegexNode::Lookahead {
                        positive,
                        inner: Box::new(inner),
                    })
                } else {
                    if self.group_count >= MAX_REGEX_GROUPS {
                        return Err("too many capturing groups".into());
                    }
                    self.group_count += 1;
                    let idx = self.group_count;
                    let inner = self.parse_alt()?;
                    if self.next() != Some(')') {
                        return Err("unclosed group".into());
                    }
                    Ok(RegexNode::Group {
                        idx,
                        inner: Box::new(inner),
                    })
                }
            }
            '\\' => {
                let esc = self.next().ok_or_else(|| "dangling backslash".to_owned())?;
                match esc {
                    'd' | 'D' | 'w' | 'W' | 's' | 'S' => Ok(RegexNode::Class {
                        negated: false,
                        items: vec![self.parse_escape_class(esc)?],
                    }),
                    'n' => Ok(RegexNode::Lit('\n')),
                    'r' => Ok(RegexNode::Lit('\r')),
                    't' => Ok(RegexNode::Lit('\t')),
                    'Q' => {
                        let mut seq = Vec::new();
                        while let Some(c) = self.next() {
                            if c == '\\' && self.peek() == Some('E') {
                                self.pos += 1;
                                break;
                            }
                            seq.push(RegexNode::Lit(c));
                        }
                        Ok(RegexNode::Seq(seq))
                    }
                    other => Ok(RegexNode::Lit(other)),
                }
            }
            other => Ok(RegexNode::Lit(other)),
        }
    }
}

impl CompiledRegex {
    fn compile(pattern: &str, flags: i32) -> Result<Self, String> {
        if pattern.len() > MAX_REGEX_LEN {
            return Err("regex pattern exceeds limit".into());
        }
        let mut p = RegexParser {
            chars: pattern.chars().collect(),
            pos: 0,
            group_count: 0,
        };
        let root = p.parse_alt()?;
        if p.pos != p.chars.len() {
            return Err("unexpected trailing regex syntax".into());
        }
        Ok(Self {
            pattern: pattern.to_owned(),
            flags,
            group_count: p.group_count,
            root,
        })
    }

    fn exec_node<'c>(
        &self,
        node: &RegexNode,
        chars: &'c [char],
        pos: usize,
        groups: &mut [Option<(usize, usize)>],
        steps: &mut usize,
        cont: &dyn Fn(usize, &mut [Option<(usize, usize)>], &mut usize) -> bool,
    ) -> bool {
        if *steps >= MAX_REGEX_STEPS {
            return false;
        }
        *steps += 1;
        let ci = (self.flags & REGEX_CASE_INSENSITIVE) != 0;
        let ml = (self.flags & REGEX_MULTILINE) != 0;
        let dotall = (self.flags & REGEX_DOTALL) != 0;
        match node {
            RegexNode::Lit(c) => {
                pos < chars.len()
                    && regex_chars_eq(chars[pos], *c, ci)
                    && cont(pos + 1, groups, steps)
            }
            RegexNode::Dot => {
                pos < chars.len()
                    && (dotall || !matches!(chars[pos], '\n' | '\r'))
                    && cont(pos + 1, groups, steps)
            }
            RegexNode::AnchorStart => {
                (pos == 0 || (ml && chars.get(pos - 1) == Some(&'\n'))) && cont(pos, groups, steps)
            }
            RegexNode::AnchorEnd => {
                (pos == chars.len() || (ml && chars.get(pos) == Some(&'\n')))
                    && cont(pos, groups, steps)
            }
            RegexNode::Class { negated, items } => {
                if pos >= chars.len() {
                    return false;
                }
                let hit = items.iter().any(|it| match_class_item(chars[pos], it, ci));
                (hit != *negated) && cont(pos + 1, groups, steps)
            }
            RegexNode::Seq(items) => self.exec_seq(items, chars, pos, groups, steps, cont),
            RegexNode::Alt(alts) => {
                let snap = groups.to_vec();
                for alt in alts {
                    groups.copy_from_slice(&snap);
                    if self.exec_node(alt, chars, pos, groups, steps, cont) {
                        return true;
                    }
                }
                groups.copy_from_slice(&snap);
                false
            }
            RegexNode::Group { idx, inner } => {
                let start = pos;
                let idx = *idx;
                let prev = groups[idx];
                let ok = self.exec_node(inner, chars, pos, groups, steps, &|p2, gs, st| {
                    let save = gs[idx];
                    gs[idx] = Some((start, p2));
                    if cont(p2, gs, st) {
                        true
                    } else {
                        gs[idx] = save;
                        false
                    }
                });
                if !ok {
                    groups[idx] = prev;
                }
                ok
            }
            RegexNode::Repeat {
                inner,
                min,
                max,
                greedy,
            } => self.exec_repeat(
                inner, *min, *max, *greedy, 0, chars, pos, groups, steps, cont,
            ),
            RegexNode::Lookahead { positive, inner } => {
                let snap = groups.to_vec();
                let matched = self.exec_node(inner, chars, pos, groups, steps, &|_, _, _| true);
                groups.copy_from_slice(&snap);
                (matched == *positive) && cont(pos, groups, steps)
            }
        }
    }

    fn exec_seq(
        &self,
        items: &[RegexNode],
        chars: &[char],
        pos: usize,
        groups: &mut [Option<(usize, usize)>],
        steps: &mut usize,
        cont: &dyn Fn(usize, &mut [Option<(usize, usize)>], &mut usize) -> bool,
    ) -> bool {
        let Some((first, rest)) = items.split_first() else {
            return cont(pos, groups, steps);
        };
        self.exec_node(first, chars, pos, groups, steps, &|p2, gs, st| {
            self.exec_seq(rest, chars, p2, gs, st, cont)
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_repeat(
        &self,
        inner: &RegexNode,
        min: usize,
        max: Option<usize>,
        greedy: bool,
        count: usize,
        chars: &[char],
        pos: usize,
        groups: &mut [Option<(usize, usize)>],
        steps: &mut usize,
        cont: &dyn Fn(usize, &mut [Option<(usize, usize)>], &mut usize) -> bool,
    ) -> bool {
        if *steps >= MAX_REGEX_STEPS {
            return false;
        }
        let can_more = max.is_none_or(|m| count < m);
        if count < min {
            return self.exec_node(inner, chars, pos, groups, steps, &|p2, gs, st| {
                self.exec_repeat(inner, min, max, greedy, count + 1, chars, p2, gs, st, cont)
            });
        }
        if !can_more {
            return cont(pos, groups, steps);
        }
        let snap = groups.to_vec();
        if greedy {
            if self.exec_node(inner, chars, pos, groups, steps, &|p2, gs, st| {
                if p2 == pos {
                    return false;
                }
                self.exec_repeat(inner, min, max, greedy, count + 1, chars, p2, gs, st, cont)
            }) {
                return true;
            }
            groups.copy_from_slice(&snap);
            cont(pos, groups, steps)
        } else {
            if cont(pos, groups, steps) {
                return true;
            }
            groups.copy_from_slice(&snap);
            self.exec_node(inner, chars, pos, groups, steps, &|p2, gs, st| {
                if p2 == pos {
                    return false;
                }
                self.exec_repeat(inner, min, max, greedy, count + 1, chars, p2, gs, st, cont)
            })
        }
    }

    fn match_at(&self, input: &str, start: usize) -> Option<Vec<Option<(usize, usize)>>> {
        let chars: Vec<char> = input.chars().collect();
        if start > chars.len() {
            return None;
        }
        let mut groups = vec![None; self.group_count + 1];
        let mut steps = 0usize;
        let ok = self.exec_node(
            &self.root,
            &chars,
            start,
            &mut groups,
            &mut steps,
            &|end, gs, _| {
                gs[0] = Some((start, end));
                true
            },
        );
        ok.then_some(groups)
    }

    fn full_match(&self, input: &str) -> Option<Vec<Option<(usize, usize)>>> {
        let chars: Vec<char> = input.chars().collect();
        let len = chars.len();
        let mut groups = vec![None; self.group_count + 1];
        let mut steps = 0usize;
        let ok = self.exec_node(
            &self.root,
            &chars,
            0,
            &mut groups,
            &mut steps,
            &|end, gs, _| {
                if end == len {
                    gs[0] = Some((0, end));
                    true
                } else {
                    false
                }
            },
        );
        ok.then_some(groups)
    }

    fn find_from(&self, input: &str, start: usize) -> Option<Vec<Option<(usize, usize)>>> {
        let len = input.chars().count();
        for pos in start..=len {
            if let Some(gs) = self.match_at(input, pos) {
                return Some(gs);
            }
        }
        None
    }

    fn replace(&self, input: &str, rep: &str, all: bool) -> String {
        let chars: Vec<char> = input.chars().collect();
        let mut out = String::new();
        let mut cur = 0usize;
        while cur <= chars.len() {
            let Some(gs) = self.find_from(input, cur) else {
                break;
            };
            let Some((s, e)) = gs[0] else {
                break;
            };
            out.extend(&chars[cur..s]);
            out.push_str(rep);
            if !all {
                out.extend(&chars[e..]);
                return out;
            }
            if e == s {
                if e < chars.len() {
                    out.push(chars[e]);
                }
                cur = e + 1;
            } else {
                cur = e;
            }
        }
        if cur <= chars.len() {
            out.extend(&chars[cur..]);
        }
        out
    }

    fn split(&self, input: &str, limit: i32) -> Vec<String> {
        let chars: Vec<char> = input.chars().collect();
        let mut out = Vec::new();
        let mut cur = 0usize;
        let max_parts = if limit > 0 {
            limit as usize
        } else {
            usize::MAX
        };
        while out.len() + 1 < max_parts && cur <= chars.len() {
            let Some(gs) = self.find_from(input, cur) else {
                break;
            };
            let Some((s, e)) = gs[0] else {
                break;
            };
            if s == 0 && e == 0 && chars.is_empty() {
                break;
            }
            out.push(chars[cur..s].iter().collect());
            cur = if e == s { e + 1 } else { e };
        }
        if cur <= chars.len() {
            out.push(chars[cur..].iter().collect());
        } else {
            out.push(String::new());
        }
        if limit == 0 {
            while out.len() > 1 && out.last().is_some_and(String::is_empty) {
                out.pop();
            }
        }
        out
    }
}

#[derive(Clone, Copy)]
enum IterKind {
    List(usize),
    Set(usize),
    Deque(usize),
}

struct IterState {
    kind: IterKind,
    next_idx: usize,
    last_returned: Option<usize>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ClinitState {
    Initializing,
    Initialized,
}

// The generic probe models only these two symbols from a fixed Locale.ROOT
// FORMAT default. This is not a host/user locale or a general Locale provider.
const DECIMAL_SYMBOLS_CLASS: &str = "Ljava/text/DecimalFormatSymbols;";

#[derive(Clone, Copy)]
struct DecimalSymbols {
    decimal: u16,
    grouping: u16,
}

impl DecimalSymbols {
    const ROOT: Self = Self { decimal: b'.' as u16, grouping: b',' as u16 };
}

struct Vm<'a> {
    package: String,
    archive: &'a [u8],
    images: &'a [DexImage<'a>],
    #[cfg(test)]
    owned_garden_jlong: ProbeConfig,
    class_owner: HashMap<String, usize>,
    clinit_state: HashMap<String, ClinitState>,
    resources: Option<&'a [u8]>,
    heap: Vec<HeapObj>,
    arrays: Vec<HeapArr>,
    statics: HashMap<(String, String), Value>,
    resources_obj: Option<usize>,
    shared_prefs: HashMap<String, HashMap<String, Value>>,
    prefs_obj_by_name: HashMap<String, usize>,
    prefs_name_by_obj: HashMap<usize, String>,
    editor_state: HashMap<usize, (String, bool, Vec<(String, Option<Value>)>)>,
    lists: HashMap<usize, Vec<Value>>,
    maps: HashMap<usize, Vec<(Value, Value)>>,
    sets: HashMap<usize, Vec<Value>>,
    deques: HashMap<usize, VecDeque<Value>>,
    blocking_queue_caps: HashMap<usize, usize>,
    regex_patterns: HashMap<usize, CompiledRegex>,
    regex_matchers: HashMap<usize, MatcherState>,
    decimal_symbols: HashMap<usize, DecimalSymbols>,
    iterators: HashMap<usize, IterState>,
    boolean_true_obj: usize,
    boolean_false_obj: usize,
    pending_threads: Vec<usize>,
    main_thread_obj: Option<usize>,
    main_looper_obj: Option<usize>,
    launcher_intent_obj: Option<usize>,
    class_loader_obj: Option<usize>,
    optional_empty_obj: Option<usize>,
    runtime_obj: Option<usize>,
    content_resolver_obj: Option<usize>,
    pending_runnables: Vec<Value>,
    executors: HashMap<usize, bool>,
    steps: u64,
    fuel: u64,
    calls_head: Vec<String>,
    calls_tail: std::collections::VecDeque<String>,
    calls_omitted: usize,
    ui_text: Option<String>,
    ui_tree: Option<axml_layout::InflatedNode>,
    id_map: HashMap<u32, usize>,
    layout_id: Option<u32>,
    activity_obj: Option<usize>,
    application_obj: Option<usize>,
    pending_exception: Option<Value>,
    stop: Option<ProbeStop>,
}

enum CallOutcome {
    Returned(Option<Value>),
    Thrown(Value),
    Stopped,
}

impl<'a> Vm<'a> {
    fn new(
        package: String,
        archive: &'a [u8],
        images: &'a [DexImage<'a>],
        resources: Option<&'a [u8]>,
        fuel: u64,
    ) -> Result<Self, ProbeError> {
        let mut class_owner = HashMap::new();
        for (idx, img) in images.iter().enumerate() {
            for cls in img.classes.keys() {
                if class_owner.insert(cls.clone(), idx).is_some() {
                    return err(format!("duplicate class definition: {cls}"));
                }
            }
        }
        let mut statics = HashMap::new();
        let mut heap = Vec::new();
        // Canonical boxed Boolean singletons (Boolean.TRUE / Boolean.FALSE).
        let boolean_true_obj = heap.len();
        let mut true_fields = HashMap::new();
        true_fields.insert(
            ("Ljava/lang/Boolean;".to_owned(), "value".to_owned()),
            Value::Int(1),
        );
        heap.push(HeapObj {
            class: "Ljava/lang/Boolean;".to_owned(),
            view: ViewKind::None,
            text: None,
            listener: None,
            attached: false,
            tree_path: None,
            fields: true_fields,
        });
        let boolean_false_obj = heap.len();
        let mut false_fields = HashMap::new();
        false_fields.insert(
            ("Ljava/lang/Boolean;".to_owned(), "value".to_owned()),
            Value::Int(0),
        );
        heap.push(HeapObj {
            class: "Ljava/lang/Boolean;".to_owned(),
            view: ViewKind::None,
            text: None,
            listener: None,
            attached: false,
            tree_path: None,
            fields: false_fields,
        });
        statics.insert(
            ("Ljava/lang/Boolean;".to_owned(), "TRUE".to_owned()),
            Value::Obj(boolean_true_obj),
        );
        statics.insert(
            ("Ljava/lang/Boolean;".to_owned(), "FALSE".to_owned()),
            Value::Obj(boolean_false_obj),
        );
        // Canonical java.util.concurrent.TimeUnit enum singletons.
        for (ord, (tu_name, mult)) in [
            ("NANOSECONDS", 1u64),
            ("MICROSECONDS", 1_000),
            ("MILLISECONDS", 1_000_000),
            ("SECONDS", 1_000_000_000),
            ("MINUTES", 60_000_000_000),
            ("HOURS", 3_600_000_000_000),
            ("DAYS", 86_400_000_000_000),
        ]
        .into_iter()
        .enumerate()
        {
            let tid = heap.len();
            let mut fields = HashMap::new();
            let ecls = "Ljava/lang/Enum;".to_owned();
            fields.insert((ecls.clone(), "name".into()), Value::Str(tu_name.into()));
            fields.insert((ecls, "ordinal".into()), Value::Int(ord as i32));
            fields.insert(
                ("Ljava/util/concurrent/TimeUnit;".to_owned(), "nanos".into()),
                Value::Wide(mult),
            );
            heap.push(HeapObj {
                class: "Ljava/util/concurrent/TimeUnit;".to_owned(),
                view: ViewKind::None,
                text: None,
                listener: None,
                attached: false,
                tree_path: None,
                fields,
            });
            statics.insert(
                ("Ljava/util/concurrent/TimeUnit;".to_owned(), tu_name.into()),
                Value::Obj(tid),
            );
        }
        // Modeled API-level constants (does not claim full Android OS/framework support).
        statics.insert(
            (
                "Landroid/os/Build$VERSION;".to_owned(),
                "SDK_INT".to_owned(),
            ),
            Value::Int(34),
        );
        statics.insert(
            (
                "Landroid/os/Build$VERSION;".to_owned(),
                "RELEASE".to_owned(),
            ),
            Value::Str("14".to_owned()),
        );
        Ok(Self {
            package,
            archive,
            images,
            #[cfg(test)]
            owned_garden_jlong: None,
            class_owner,
            clinit_state: HashMap::new(),
            resources,
            heap,
            arrays: Vec::new(),
            statics,
            resources_obj: None,
            shared_prefs: HashMap::new(),
            prefs_obj_by_name: HashMap::new(),
            prefs_name_by_obj: HashMap::new(),
            editor_state: HashMap::new(),
            lists: HashMap::new(),
            maps: HashMap::new(),
            sets: HashMap::new(),
            deques: HashMap::new(),
            blocking_queue_caps: HashMap::new(),
            regex_patterns: HashMap::new(),
            regex_matchers: HashMap::new(),
            decimal_symbols: HashMap::new(),
            iterators: HashMap::new(),
            boolean_true_obj,
            boolean_false_obj,
            pending_threads: Vec::new(),
            main_thread_obj: None,
            main_looper_obj: None,
            launcher_intent_obj: None,
            class_loader_obj: None,
            optional_empty_obj: None,
            runtime_obj: None,
            content_resolver_obj: None,
            pending_runnables: Vec::new(),
            executors: HashMap::new(),
            steps: 0,
            fuel,
            calls_head: Vec::new(),
            calls_tail: std::collections::VecDeque::new(),
            calls_omitted: 0,
            ui_text: None,
            ui_tree: None,
            id_map: HashMap::new(),
            layout_id: None,
            activity_obj: None,
            application_obj: None,
            pending_exception: None,
            stop: None,
        })
    }

    fn record_call(&mut self, entry: String) {
        if self.calls_head.len() < MAX_TRACE_HEAD {
            self.calls_head.push(entry);
            return;
        }
        if self.calls_tail.len() == MAX_TRACE_TAIL {
            self.calls_tail.pop_front();
            self.calls_omitted += 1;
        }
        self.calls_tail.push_back(entry);
    }

    fn take_calls(&mut self) -> Vec<String> {
        let mut out = std::mem::take(&mut self.calls_head);
        if self.calls_omitted > 0 {
            out.push(format!("... ({} calls omitted) ...", self.calls_omitted));
        }
        out.extend(self.calls_tail.drain(..));
        out
    }

    fn ensure_clinit(
        &mut self,
        class: &str,
        caller_class: &str,
        caller_method: &str,
        caller_pc: usize,
        depth: usize,
    ) -> Result<CallOutcome, ProbeError> {
        let Some(&owner) = self.class_owner.get(class) else {
            return Ok(CallOutcome::Returned(None));
        };
        if self.clinit_state.contains_key(class) {
            return Ok(CallOutcome::Returned(None));
        }
        if depth >= MAX_CALL_DEPTH {
            self.stop_at(caller_class, caller_method, caller_pc, "call depth limit");
            return Ok(CallOutcome::Stopped);
        }
        self.clinit_state
            .insert(class.to_owned(), ClinitState::Initializing);
        if let Some(sup) = self.superclass_of(class)
            && self.class_owner.contains_key(sup)
        {
            match self.ensure_clinit(sup, caller_class, caller_method, caller_pc, depth + 1)? {
                CallOutcome::Returned(_) => {}
                other => return Ok(other),
            }
        }
        if let Some((access, Some(code))) =
            self.images[owner].find_method(class, "<clinit>", "()V")?
            && access & (ACC_NATIVE | ACC_ABSTRACT) == 0
        {
            self.record_call(format!("clinit {class}"));
            match self.exec_code(owner, class, "<clinit>", "()V", code, &[], depth + 1)? {
                CallOutcome::Returned(_) => {}
                other => return Ok(other),
            }
        }
        self.clinit_state
            .insert(class.to_owned(), ClinitState::Initialized);
        Ok(CallOutcome::Returned(None))
    }

    fn stop_at(&mut self, class: &str, method: &str, pc: usize, reason: impl Into<String>) {
        if self.stop.is_none() {
            self.stop = Some(ProbeStop {
                class: class.to_owned(),
                method: method.to_owned(),
                pc,
                reason: reason.into(),
            });
        }
    }

    fn alloc(&mut self, class: &str) -> Result<usize, ProbeError> {
        if self.heap.len() >= MAX_HEAP {
            return err("probe heap limit reached");
        }
        let id = self.heap.len();
        self.heap.push(HeapObj {
            class: class.to_owned(),
            view: view_kind_for_class(class),
            text: None,
            listener: None,
            attached: false,
            tree_path: None,
            fields: HashMap::new(),
        });
        Ok(id)
    }

    fn alloc_inflated_tree(
        &mut self,
        node: &axml_layout::InflatedNode,
        tree_path: &mut Vec<usize>,
    ) -> Result<(), ProbeError> {
        if self.heap.len() >= MAX_HEAP {
            return err("probe heap limit reached");
        }
        let obj_id = self.heap.len();
        self.heap.push(HeapObj {
            class: class_desc_for_tag(&node.tag),
            view: view_kind_for_tag(&node.tag),
            text: node.text.clone(),
            listener: None,
            attached: true,
            tree_path: Some(tree_path.clone()),
            fields: HashMap::new(),
        });
        if let Some(rid) = node.id {
            self.id_map.entry(rid).or_insert(obj_id);
        }
        for (idx, child) in node.children.iter().enumerate() {
            tree_path.push(idx);
            let res = self.alloc_inflated_tree(child, tree_path);
            tree_path.pop();
            res?;
        }
        Ok(())
    }

    fn superclass_of(&self, class: &str) -> Option<&'a str> {
        let owner = *self.class_owner.get(class)?;
        self.images[owner].classes.get(class)?.superclass.as_deref()
    }

    fn framework_superclass(class: &str) -> Option<&'static str> {
        match class {
            "Ljava/lang/Object;" => None,
            "Ljava/lang/String;"
            | "Ljava/lang/Class;"
            | "Ljava/lang/Throwable;"
            | "Ljava/lang/Integer;"
            | "Ljava/lang/Long;"
            | "Ljava/lang/Boolean;"
            | "Ljava/lang/Number;"
            | "Ljava/lang/StringBuilder;"
            | "Landroid/content/Context;"
            | "Landroid/view/View;" => Some("Ljava/lang/Object;"),
            "Ljava/lang/Exception;" | "Ljava/lang/Error;" => Some("Ljava/lang/Throwable;"),
            "Ljava/lang/LinkageError;" => Some("Ljava/lang/Error;"),
            "Ljava/lang/IncompatibleClassChangeError;" => Some("Ljava/lang/LinkageError;"),
            "Ljava/lang/NoSuchFieldError;" | "Ljava/lang/NoSuchMethodError;" => {
                Some("Ljava/lang/IncompatibleClassChangeError;")
            }
            "Ljava/lang/ClassNotFoundException;" | "Ljava/lang/InstantiationException;" => {
                Some("Ljava/lang/Exception;")
            }
            "Ljava/lang/RuntimeException;"
            | "Ljava/io/IOException;"
            | "Landroid/util/AndroidException;" => Some("Ljava/lang/Exception;"),
            "Ljava/lang/NullPointerException;"
            | "Ljava/lang/IllegalArgumentException;"
            | "Ljava/lang/IllegalStateException;"
            | "Ljava/lang/ClassCastException;"
            | "Ljava/lang/IndexOutOfBoundsException;"
            | "Ljava/lang/NegativeArraySizeException;"
            | "Ljava/lang/ArithmeticException;"
            | "Ljava/lang/SecurityException;"
            | "Ljava/lang/UnsupportedOperationException;" => Some("Ljava/lang/RuntimeException;"),
            "Ljava/lang/ArrayIndexOutOfBoundsException;" => {
                Some("Ljava/lang/IndexOutOfBoundsException;")
            }
            "Ljava/lang/StringIndexOutOfBoundsException;" => {
                Some("Ljava/lang/IndexOutOfBoundsException;")
            }
            "Ljava/lang/ArrayStoreException;" => Some("Ljava/lang/RuntimeException;"),
            "Ljava/util/concurrent/RejectedExecutionException;" => {
                Some("Ljava/lang/RuntimeException;")
            }
            "Ljava/util/NoSuchElementException;" => Some("Ljava/lang/RuntimeException;"),
            "Ljava/io/FileNotFoundException;" => Some("Ljava/io/IOException;"),
            "Ljava/lang/NumberFormatException;" | "Ljava/util/regex/PatternSyntaxException;" => {
                Some("Ljava/lang/IllegalArgumentException;")
            }
            "Ljava/lang/Thread;"
            | "Ljava/lang/ThreadLocal;"
            | "Ljava/util/AbstractCollection;"
            | "Ljava/lang/Enum;" => Some("Ljava/lang/Object;"),
            "Ljava/lang/InheritableThreadLocal;" => Some("Ljava/lang/ThreadLocal;"),
            "Landroid/content/pm/PackageManager$NameNotFoundException;"
            | "Landroid/provider/Settings$SettingNotFoundException;" => {
                Some("Landroid/util/AndroidException;")
            }
            "Landroid/content/ContextWrapper;" => Some("Landroid/content/Context;"),
            "Landroid/view/ContextThemeWrapper;" => Some("Landroid/content/ContextWrapper;"),
            "Landroid/app/Activity;" | "Landroid/app/Application;" | "Landroid/app/Service;" => {
                Some("Landroid/view/ContextThemeWrapper;")
            }
            "Landroid/view/ViewGroup;" | "Landroid/widget/TextView;" => Some("Landroid/view/View;"),
            "Landroid/widget/Button;" => Some("Landroid/widget/TextView;"),
            _ => None,
        }
    }

    fn alloc_array(&mut self, desc: &str, len: usize) -> Result<usize, ProbeError> {
        if self.arrays.len() >= MAX_ARRAYS {
            return err("probe array heap limit reached");
        }
        if len > MAX_ARRAY_LEN {
            return err(format!("array length {len} exceeds limit {MAX_ARRAY_LEN}"));
        }
        let elem = desc.strip_prefix('[').unwrap_or("I");
        let is_wide = matches!(elem, "J" | "D");
        let is_ref = elem.starts_with('L') || elem.starts_with('[');
        let id = self.arrays.len();
        self.arrays.push(HeapArr {
            desc: desc.to_owned(),
            is_wide,
            wide_items: if is_wide { vec![0u64; len] } else { Vec::new() },
            items: if is_wide {
                Vec::new()
            } else {
                vec![if is_ref { Value::Null } else { Value::Int(0) }; len]
            },
        });
        Ok(id)
    }

    fn value_class_desc(&self, val: &Value) -> Option<String> {
        match val {
            Value::Null => None,
            Value::Obj(id) => self.heap.get(*id).map(|o| o.class.clone()),
            Value::Arr(id) => self.arrays.get(*id).map(|a| a.desc.clone()),
            Value::Str(_) => Some("Ljava/lang/String;".to_owned()),
            Value::Class(_) => Some("Ljava/lang/Class;".to_owned()),
            Value::Int(_) | Value::Wide(_) => None,
        }
    }

    fn is_assignable_to(&self, sub: &str, target: &str) -> bool {
        if sub == target || target == "Ljava/lang/Object;" {
            return true;
        }
        if sub == "Ljava/lang/String;" && target == "Ljava/lang/CharSequence;" {
            return true;
        }
        if sub == "Ljava/util/concurrent/ConcurrentLinkedQueue;"
            && matches!(
                target,
                "Ljava/util/Queue;" | "Ljava/util/Collection;" | "Ljava/lang/Iterable;"
            )
        {
            return true;
        }
        if sub == "Landroid/util/ArrayMap;" && target == "Ljava/util/Map;" {
            return true;
        }
        if sub == "Landroid/util/ArraySet;"
            && matches!(
                target,
                "Ljava/util/Set;" | "Ljava/util/Collection;" | "Ljava/lang/Iterable;"
            )
        {
            return true;
        }
        if matches!(
            sub,
            "Ljava/util/concurrent/LinkedBlockingQueue;"
                | "Ljava/util/concurrent/ArrayBlockingQueue;"
        )
            && matches!(
                target,
                "Ljava/util/concurrent/BlockingQueue;"
                    | "Ljava/util/Queue;"
                    | "Ljava/util/Collection;"
                    | "Ljava/lang/Iterable;"
            )
        {
            return true;
        }
        if sub == "Ljava/util/concurrent/LinkedBlockingDeque;"
            && matches!(
                target,
                "Ljava/util/concurrent/BlockingDeque;"
                    | "Ljava/util/concurrent/BlockingQueue;"
                    | "Ljava/util/Deque;"
                    | "Ljava/util/Queue;"
                    | "Ljava/util/Collection;"
                    | "Ljava/lang/Iterable;"
            )
        {
            return true;
        }
        if sub == "Ljava/util/ArrayDeque;"
            && matches!(
                target,
                "Ljava/util/Deque;"
                    | "Ljava/util/Queue;"
                    | "Ljava/util/Collection;"
                    | "Ljava/lang/Iterable;"
            )
        {
            return true;
        }
        let mut queue = vec![sub.to_owned()];
        let mut visited = Vec::<String>::new();
        while let Some(cur) = queue.pop() {
            if visited.len() >= 128 || visited.iter().any(|v| v == &cur) {
                continue;
            }
            if cur == target {
                return true;
            }
            visited.push(cur.clone());
            if let Some(&owner) = self.class_owner.get(&cur)
                && let Some(meta) = self.images[owner].classes.get(&cur)
            {
                if let Some(sup) = &meta.superclass {
                    queue.push(sup.clone());
                }
                for iface in &meta.interfaces {
                    queue.push(iface.clone());
                }
            } else if let Some(sup) = Self::framework_superclass(&cur) {
                queue.push(sup.to_owned());
            }
        }
        false
    }

    fn alloc_exception(&mut self, class: &str, msg: &str) -> Result<Value, ProbeError> {
        let id = self.alloc(class)?;
        if let Some(obj) = self.heap.get_mut(id) {
            obj.fields.insert(
                (
                    "Ljava/lang/Throwable;".to_owned(),
                    "detailMessage".to_owned(),
                ),
                Value::Str(msg.to_owned()),
            );
        }
        Ok(Value::Obj(id))
    }

    fn find_catch_handler(&self, tries: &[TryItem], pc: usize, exc: &Value) -> Option<usize> {
        let exc_class = self.value_class_desc(exc)?;
        for item in tries {
            if pc >= item.start_addr && pc < item.end_addr {
                for (catch_ty, addr) in &item.handlers {
                    match catch_ty {
                        None => return Some(*addr),
                        Some(ty) if self.is_assignable_to(&exc_class, ty) => return Some(*addr),
                        _ => {}
                    }
                }
            }
        }
        None
    }

    fn handle_get_class(
        &mut self,
        caller_class: &str,
        caller_method: &str,
        caller_pc: usize,
        args: &[Value],
    ) -> Result<CallOutcome, ProbeError> {
        let Some(recv) = args.first() else {
            self.stop_at(
                caller_class,
                caller_method,
                caller_pc,
                "getClass missing receiver",
            );
            return Ok(CallOutcome::Stopped);
        };
        if let Some(desc) = self.value_class_desc(recv) {
            self.record_call(format!("hook Object.getClass -> {desc}"));
            Ok(CallOutcome::Returned(Some(Value::Class(desc))))
        } else {
            let exc =
                self.alloc_exception("Ljava/lang/NullPointerException;", "getClass on null")?;
            Ok(CallOutcome::Thrown(exc))
        }
    }

    fn handle_create_package_context(
        &mut self,
        caller_class: &str,
        caller_method: &str,
        caller_pc: usize,
        args: &[Value],
    ) -> Result<CallOutcome, ProbeError> {
        let Some(Value::Obj(ctx_id)) = args.first() else {
            let exc = self.alloc_exception(
                "Ljava/lang/NullPointerException;",
                "createPackageContext on null Context",
            )?;
            return Ok(CallOutcome::Thrown(exc));
        };
        let pkg = match args.get(1) {
            Some(Value::Str(s)) => s.clone(),
            Some(Value::Null) => {
                let exc = self.alloc_exception(
                    "Ljava/lang/NullPointerException;",
                    "createPackageContext(null)",
                )?;
                return Ok(CallOutcome::Thrown(exc));
            }
            _ => {
                self.stop_at(
                    caller_class,
                    caller_method,
                    caller_pc,
                    "createPackageContext expects (String, int)",
                );
                return Ok(CallOutcome::Stopped);
            }
        };
        if !self.package.is_empty() && pkg == self.package {
            self.record_call(format!(
                "hook Context.createPackageContext({pkg:?}) -> self"
            ));
            Ok(CallOutcome::Returned(Some(Value::Obj(*ctx_id))))
        } else {
            // Do not spoof other installed apps in this isolated runtime.
            self.record_call(format!(
                "hook Context.createPackageContext({pkg:?}) -> NameNotFoundException"
            ));
            let exc = self.alloc_exception(
                "Landroid/content/pm/PackageManager$NameNotFoundException;",
                &pkg,
            )?;
            Ok(CallOutcome::Thrown(exc))
        }
    }

    fn handle_get_resources(&mut self) -> Result<CallOutcome, ProbeError> {
        let id = if let Some(existing) = self.resources_obj {
            existing
        } else {
            let new_id = self.alloc("Landroid/content/res/Resources;")?;
            self.resources_obj = Some(new_id);
            new_id
        };
        self.record_call(format!("hook Context.getResources() -> obj#{id}"));
        Ok(CallOutcome::Returned(Some(Value::Obj(id))))
    }

    fn handle_get_display_metrics(&mut self) -> Result<CallOutcome, ProbeError> {
        // Default baseline metrics aligned with the text_frame viewport (360x640, mdpi 160 dpi).
        let id = self.alloc("Landroid/util/DisplayMetrics;")?;
        if let Some(obj) = self.heap.get_mut(id) {
            let cls = "Landroid/util/DisplayMetrics;".to_owned();
            obj.fields
                .insert((cls.clone(), "widthPixels".into()), Value::Int(360));
            obj.fields
                .insert((cls.clone(), "heightPixels".into()), Value::Int(640));
            obj.fields.insert(
                (cls.clone(), "density".into()),
                Value::Int(1.0f32.to_bits() as i32),
            );
            obj.fields.insert(
                (cls.clone(), "scaledDensity".into()),
                Value::Int(1.0f32.to_bits() as i32),
            );
            obj.fields
                .insert((cls.clone(), "densityDpi".into()), Value::Int(160));
            obj.fields.insert(
                (cls.clone(), "xdpi".into()),
                Value::Int(160.0f32.to_bits() as i32),
            );
            obj.fields
                .insert((cls, "ydpi".into()), Value::Int(160.0f32.to_bits() as i32));
        }
        self.record_call(format!(
            "hook Resources.getDisplayMetrics() -> obj#{id} (360x640, 160dpi)"
        ));
        Ok(CallOutcome::Returned(Some(Value::Obj(id))))
    }

    fn handle_arrays_fill(
        &mut self,
        caller_class: &str,
        caller_method: &str,
        caller_pc: usize,
        proto: &str,
        args: &[Value],
    ) -> Result<CallOutcome, ProbeError> {
        let Some(Value::Arr(id)) = args.first() else {
            let exc =
                self.alloc_exception("Ljava/lang/NullPointerException;", "Arrays.fill null")?;
            return Ok(CallOutcome::Thrown(exc));
        };
        let is_wide_arg = proto.starts_with("([J") || proto.starts_with("([D");
        let is_range = if is_wide_arg {
            args.len() >= 5
        } else {
            args.len() >= 4
        };
        let (arr_len, arr_desc) = match self.arrays.get(*id) {
            Some(a) => (
                if a.is_wide {
                    a.wide_items.len()
                } else {
                    a.items.len()
                },
                a.desc.clone(),
            ),
            None => {
                self.stop_at(
                    caller_class,
                    caller_method,
                    caller_pc,
                    "invalid array handle",
                );
                return Ok(CallOutcome::Stopped);
            }
        };
        let (from, to, val_idx) = if is_range {
            let f = args.get(1).map_or(0, Value::as_i32);
            let t = args.get(2).map_or(0, Value::as_i32);
            if f > t {
                let exc = self.alloc_exception(
                    "Ljava/lang/IllegalArgumentException;",
                    &format!("fromIndex({f}) > toIndex({t})"),
                )?;
                return Ok(CallOutcome::Thrown(exc));
            }
            if f < 0 || (t as usize) > arr_len {
                let exc = self.alloc_exception(
                    "Ljava/lang/ArrayIndexOutOfBoundsException;",
                    &format!("range [{f}, {t}) out of bounds for length {arr_len}"),
                )?;
                return Ok(CallOutcome::Thrown(exc));
            }
            (f as usize, t as usize, 3usize)
        } else {
            (0usize, arr_len, 1usize)
        };
        let Some(arr) = self.arrays.get_mut(*id) else {
            return Ok(CallOutcome::Stopped);
        };
        if arr.is_wide {
            if !is_wide_arg {
                self.stop_at(
                    caller_class,
                    caller_method,
                    caller_pc,
                    "Arrays.fill wide/narrow mismatch",
                );
                return Ok(CallOutcome::Stopped);
            }
            let w = arg_wide(args, val_idx);
            for slot in &mut arr.wide_items[from..to] {
                *slot = w;
            }
        } else {
            let raw = args.get(val_idx).cloned().unwrap_or(Value::Null);
            let fill_val = match arr_desc.as_str() {
                "[Z" => Value::Int(i32::from(raw.as_i32() != 0)),
                "[B" => Value::Int(i32::from(raw.as_i32() as i8)),
                "[C" => Value::Int(i32::from(raw.as_i32() as u16)),
                "[S" => Value::Int(i32::from(raw.as_i32() as i16)),
                _ => raw,
            };
            for slot in &mut arr.items[from..to] {
                *slot = fill_val.clone();
            }
        }
        self.record_call(format!("hook Arrays.fill({arr_desc}[{from}..{to}])"));
        Ok(CallOutcome::Returned(None))
    }

    fn format_array(&self, id: usize, deep: bool, depth: usize) -> String {
        if depth > 8 {
            return "[...]".into();
        }
        let Some(arr) = self.arrays.get(id) else {
            return "null".into();
        };
        let mut out = String::from("[");
        let n = if arr.is_wide {
            arr.wide_items.len()
        } else {
            arr.items.len()
        };
        for i in 0..n {
            if i > 0 {
                out.push_str(", ");
            }
            let part = if arr.is_wide {
                let w = arr.wide_items[i];
                if arr.desc == "[D" {
                    f64::from_bits(w).to_string()
                } else {
                    (w as i64).to_string()
                }
            } else {
                let item = &arr.items[i];
                if deep && let Value::Arr(sub) = item {
                    self.format_array(*sub, true, depth + 1)
                } else if arr.desc == "[Z" {
                    if item.as_i32() != 0 {
                        "true".into()
                    } else {
                        "false".into()
                    }
                } else if arr.desc == "[C" {
                    char::from_u32(item.as_i32() as u16 as u32)
                        .unwrap_or('\u{fffd}')
                        .to_string()
                } else if arr.desc == "[F" {
                    f32::from_bits(item.as_i32() as u32).to_string()
                } else {
                    self.value_to_java_string(item)
                }
            };
            if out.len().saturating_add(part.len()) >= MAX_STRING_BYTES {
                out.push_str("...]");
                return out;
            }
            out.push_str(&part);
        }
        out.push(']');
        out
    }

    fn handle_arrays_equals(&self, args: &[Value]) -> CallOutcome {
        let (a, b) = (
            args.first().unwrap_or(&Value::Null),
            args.get(1).unwrap_or(&Value::Null),
        );
        if a.is_null_ref() && b.is_null_ref() {
            return CallOutcome::Returned(Some(Value::Int(1)));
        }
        let (Value::Arr(ai), Value::Arr(bi)) = (a, b) else {
            return CallOutcome::Returned(Some(Value::Int(0)));
        };
        if ai == bi {
            return CallOutcome::Returned(Some(Value::Int(1)));
        }
        let (Some(aa), Some(bb)) = (self.arrays.get(*ai), self.arrays.get(*bi)) else {
            return CallOutcome::Returned(Some(Value::Int(0)));
        };
        let eq = if aa.is_wide != bb.is_wide {
            false
        } else if aa.is_wide {
            aa.wide_items == bb.wide_items
        } else {
            aa.items.len() == bb.items.len()
                && aa.items.iter().zip(&bb.items).all(|(x, y)| x.same_ref(y))
        };
        CallOutcome::Returned(Some(Value::Int(i32::from(eq))))
    }

    fn handle_arrays_hash(&self, args: &[Value]) -> CallOutcome {
        let Some(Value::Arr(id)) = args.first() else {
            return CallOutcome::Returned(Some(Value::Int(0)));
        };
        let Some(arr) = self.arrays.get(*id) else {
            return CallOutcome::Returned(Some(Value::Int(0)));
        };
        let mut h = 1i32;
        if arr.is_wide {
            for &w in &arr.wide_items {
                let eh = (w ^ (w >> 32)) as i32;
                h = h.wrapping_mul(31).wrapping_add(eh);
            }
        } else {
            for item in &arr.items {
                let eh = match item {
                    Value::Null => 0,
                    Value::Int(i) => *i,
                    Value::Wide(w) => (*w ^ (*w >> 32)) as i32,
                    Value::Str(s) => java_string_hash(s),
                    Value::Class(c) => java_string_hash(c),
                    Value::Obj(oid) | Value::Arr(oid) => *oid as i32,
                };
                h = h.wrapping_mul(31).wrapping_add(eh);
            }
        }
        CallOutcome::Returned(Some(Value::Int(h)))
    }

    fn handle_arrays_copy_of(
        &mut self,
        caller_class: &str,
        caller_method: &str,
        caller_pc: usize,
        args: &[Value],
        is_range: bool,
    ) -> Result<CallOutcome, ProbeError> {
        let Some(Value::Arr(src_id)) = args.first() else {
            let exc =
                self.alloc_exception("Ljava/lang/NullPointerException;", "Arrays.copyOf null")?;
            return Ok(CallOutcome::Thrown(exc));
        };
        let (src_len, src_desc, src_is_wide) = match self.arrays.get(*src_id) {
            Some(a) => (
                if a.is_wide {
                    a.wide_items.len()
                } else {
                    a.items.len()
                },
                a.desc.clone(),
                a.is_wide,
            ),
            None => {
                self.stop_at(
                    caller_class,
                    caller_method,
                    caller_pc,
                    "invalid array handle",
                );
                return Ok(CallOutcome::Stopped);
            }
        };
        let (from, new_len, dst_desc) = if is_range {
            let f = args.get(1).map_or(0, Value::as_i32);
            let t = args.get(2).map_or(0, Value::as_i32);
            if f > t {
                let exc = self.alloc_exception(
                    "Ljava/lang/IllegalArgumentException;",
                    &format!("{f} > {t}"),
                )?;
                return Ok(CallOutcome::Thrown(exc));
            }
            if f < 0 || (f as usize) > src_len {
                let exc = self.alloc_exception(
                    "Ljava/lang/ArrayIndexOutOfBoundsException;",
                    &format!("from={f} length={src_len}"),
                )?;
                return Ok(CallOutcome::Thrown(exc));
            }
            let desc = match args.get(3) {
                Some(Value::Class(c)) => c.clone(),
                _ => src_desc,
            };
            (f as usize, (t - f) as usize, desc)
        } else {
            let nl = args.get(1).map_or(0, Value::as_i32);
            if nl < 0 {
                let exc = self
                    .alloc_exception("Ljava/lang/NegativeArraySizeException;", &format!("{nl}"))?;
                return Ok(CallOutcome::Thrown(exc));
            }
            let desc = match args.get(2) {
                Some(Value::Class(c)) => c.clone(),
                _ => src_desc,
            };
            (0usize, nl as usize, desc)
        };
        let copy_len = src_len.saturating_sub(from).min(new_len);
        let dst_id = self.alloc_array(&dst_desc, new_len)?;
        if src_is_wide != self.arrays[dst_id].is_wide {
            self.stop_at(
                caller_class,
                caller_method,
                caller_pc,
                "Arrays.copyOf wide/narrow mismatch",
            );
            return Ok(CallOutcome::Stopped);
        }
        if src_is_wide {
            let snap: Vec<u64> = self.arrays[*src_id].wide_items[from..from + copy_len].to_vec();
            self.arrays[dst_id].wide_items[..copy_len].copy_from_slice(&snap);
        } else {
            let snap: Vec<Value> = self.arrays[*src_id].items[from..from + copy_len].to_vec();
            for (i, v) in snap.into_iter().enumerate() {
                self.arrays[dst_id].items[i] = v;
            }
        }
        Ok(CallOutcome::Returned(Some(Value::Arr(dst_id))))
    }

    fn handle_system_arraycopy(
        &mut self,
        caller_class: &str,
        caller_method: &str,
        caller_pc: usize,
        args: &[Value],
    ) -> Result<CallOutcome, ProbeError> {
        let (Some(Value::Arr(src_id)), Some(Value::Arr(dst_id))) = (args.first(), args.get(2))
        else {
            let exc =
                self.alloc_exception("Ljava/lang/NullPointerException;", "System.arraycopy null")?;
            return Ok(CallOutcome::Thrown(exc));
        };
        let src_pos = args.get(1).map_or(0, Value::as_i32);
        let dst_pos = args.get(3).map_or(0, Value::as_i32);
        let length = args.get(4).map_or(0, Value::as_i32);
        let (Some(src), Some(dst)) = (self.arrays.get(*src_id), self.arrays.get(*dst_id)) else {
            self.stop_at(
                caller_class,
                caller_method,
                caller_pc,
                "invalid array handle",
            );
            return Ok(CallOutcome::Stopped);
        };
        if src.is_wide != dst.is_wide {
            let exc = self.alloc_exception(
                "Ljava/lang/ArrayStoreException;",
                "System.arraycopy type mismatch",
            )?;
            return Ok(CallOutcome::Thrown(exc));
        }
        let src_len = if src.is_wide {
            src.wide_items.len()
        } else {
            src.items.len()
        };
        let dst_len = if dst.is_wide {
            dst.wide_items.len()
        } else {
            dst.items.len()
        };
        if src_pos < 0
            || dst_pos < 0
            || length < 0
            || (src_pos as usize)
                .checked_add(length as usize)
                .is_none_or(|e| e > src_len)
            || (dst_pos as usize)
                .checked_add(length as usize)
                .is_none_or(|e| e > dst_len)
        {
            let exc = self.alloc_exception(
                "Ljava/lang/ArrayIndexOutOfBoundsException;",
                "System.arraycopy out of bounds",
            )?;
            return Ok(CallOutcome::Thrown(exc));
        }
        let sp = src_pos as usize;
        let dp = dst_pos as usize;
        let n = length as usize;
        if src.is_wide {
            let snap = self.arrays[*src_id].wide_items[sp..sp + n].to_vec();
            self.arrays[*dst_id].wide_items[dp..dp + n].copy_from_slice(&snap);
        } else {
            let snap = self.arrays[*src_id].items[sp..sp + n].to_vec();
            for (i, v) in snap.into_iter().enumerate() {
                self.arrays[*dst_id].items[dp + i] = v;
            }
        }
        Ok(CallOutcome::Returned(None))
    }

    fn value_to_java_string(&self, v: &Value) -> String {
        match v {
            Value::Null => "null".into(),
            Value::Int(i) => i.to_string(),
            Value::Wide(w) => (*w as i64).to_string(),
            Value::Str(s) => s.clone(),
            Value::Class(d) => format!("class {}", class_name_dotted(d)),
            Value::Obj(id) => self.heap.get(*id).map_or_else(
                || "null".into(),
                |o| {
                    if o.class == "Ljava/io/File;"
                        && let Some(Value::Str(p)) = o
                            .fields
                            .get(&("Ljava/io/File;".to_owned(), "path".to_owned()))
                    {
                        return p.clone();
                    }
                    if o.class == "Ljava/lang/Boolean;"
                        && let Some(Value::Int(b)) = o
                            .fields
                            .get(&("Ljava/lang/Boolean;".to_owned(), "value".to_owned()))
                    {
                        return if *b != 0 { "true" } else { "false" }.to_owned();
                    }
                    format!("{}@{id:x}", class_name_dotted(&o.class))
                },
            ),
            Value::Arr(id) => self
                .arrays
                .get(*id)
                .map_or_else(|| "null".into(), |a| format!("{}@{id:x}", a.desc)),
        }
    }

    fn ensure_main_thread(&mut self) -> Result<usize, ProbeError> {
        if let Some(existing) = self.main_thread_obj {
            return Ok(existing);
        }
        let cls = "Ljava/lang/Thread;".to_owned();
        let tid = self.alloc(&cls)?;
        if let Some(obj) = self.heap.get_mut(tid) {
            obj.fields
                .insert((cls.clone(), "name".into()), Value::Str("main".into()));
            obj.fields.insert((cls, "daemon".into()), Value::Int(0));
        }
        self.main_thread_obj = Some(tid);
        Ok(tid)
    }

    fn values_equal(&self, a: &Value, b: &Value, depth: usize) -> bool {
        if depth > 8 {
            return a.same_ref(b);
        }
        if a.same_ref(b) {
            return true;
        }
        let (Value::Obj(ai), Value::Obj(bi)) = (a, b) else {
            return false;
        };
        if let (Some(la), Some(lb)) = (self.lists.get(ai), self.lists.get(bi)) {
            return la.len() == lb.len()
                && la
                    .iter()
                    .zip(lb)
                    .all(|(x, y)| self.values_equal(x, y, depth + 1));
        }
        if let (Some(sa), Some(sb)) = (self.sets.get(ai), self.sets.get(bi)) {
            return sa.len() == sb.len()
                && sa
                    .iter()
                    .all(|x| sb.iter().any(|y| self.values_equal(x, y, depth + 1)));
        }
        if let (Some(ma), Some(mb)) = (self.maps.get(ai), self.maps.get(bi)) {
            return ma.len() == mb.len()
                && ma.iter().all(|(ka, va)| {
                    mb.iter().any(|(kb, vb)| {
                        self.values_equal(ka, kb, depth + 1) && self.values_equal(va, vb, depth + 1)
                    })
                });
        }
        false
    }

    fn value_hash(&self, v: &Value, depth: usize) -> i32 {
        if depth > 8 {
            return 0;
        }
        match v {
            Value::Null => 0,
            Value::Int(i) => *i,
            Value::Wide(w) => (*w ^ (*w >> 32)) as i32,
            Value::Str(s) => java_string_hash(s),
            Value::Class(c) => java_string_hash(c),
            Value::Arr(id) => *id as i32,
            Value::Obj(id) => {
                if let Some(list) = self.lists.get(id) {
                    let mut h = 1i32;
                    for e in list {
                        h = h
                            .wrapping_mul(31)
                            .wrapping_add(self.value_hash(e, depth + 1));
                    }
                    h
                } else if let Some(set) = self.sets.get(id) {
                    let mut h = 0i32;
                    for e in set {
                        h = h.wrapping_add(self.value_hash(e, depth + 1));
                    }
                    h
                } else if let Some(map) = self.maps.get(id) {
                    let mut h = 0i32;
                    for (k, val) in map {
                        h = h.wrapping_add(
                            self.value_hash(k, depth + 1) ^ self.value_hash(val, depth + 1),
                        );
                    }
                    h
                } else {
                    *id as i32
                }
            }
        }
    }

    fn format_collection_value(&self, v: &Value, depth: usize) -> String {
        if depth > 8 {
            return "...".into();
        }
        if let Value::Obj(id) = v {
            if let Some(list) = self.lists.get(id) {
                let mut out = String::from("[");
                for (i, e) in list.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    let part = self.format_collection_value(e, depth + 1);
                    if out.len().saturating_add(part.len()) >= MAX_STRING_BYTES {
                        out.push_str("...]");
                        return out;
                    }
                    out.push_str(&part);
                }
                out.push(']');
                return out;
            }
            if let Some(set) = self.sets.get(id) {
                let mut out = String::from("[");
                for (i, e) in set.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    let part = self.format_collection_value(e, depth + 1);
                    if out.len().saturating_add(part.len()) >= MAX_STRING_BYTES {
                        out.push_str("...]");
                        return out;
                    }
                    out.push_str(&part);
                }
                out.push(']');
                return out;
            }
            if let Some(deque) = self.deques.get(id) {
                let mut out = String::from("[");
                for (i, e) in deque.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    let part = self.format_collection_value(e, depth + 1);
                    if out.len().saturating_add(part.len()) >= MAX_STRING_BYTES {
                        out.push_str("...]");
                        return out;
                    }
                    out.push_str(&part);
                }
                out.push(']');
                return out;
            }
            if let Some(map) = self.maps.get(id) {
                let mut out = String::from("{");
                for (i, (k, val)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    let part = format!(
                        "{}={}",
                        self.format_collection_value(k, depth + 1),
                        self.format_collection_value(val, depth + 1)
                    );
                    if out.len().saturating_add(part.len()) >= MAX_STRING_BYTES {
                        out.push_str("...}");
                        return out;
                    }
                    out.push_str(&part);
                }
                out.push('}');
                return out;
            }
        }
        self.value_to_java_string(v)
    }

    fn handle_thread_op(
        &mut self,
        caller_class: &str,
        caller_method: &str,
        caller_pc: usize,
        name: &str,
        proto: &str,
        args: &[Value],
    ) -> Result<CallOutcome, ProbeError> {
        let cls = "Ljava/lang/Thread;".to_owned();
        if name == "currentThread" && proto == "()Ljava/lang/Thread;" {
            let id = self.ensure_main_thread()?;
            return Ok(CallOutcome::Returned(Some(Value::Obj(id))));
        }
        let Some(Value::Obj(id)) = args.first() else {
            let exc = self.alloc_exception("Ljava/lang/NullPointerException;", "Thread null")?;
            return Ok(CallOutcome::Thrown(exc));
        };
        match (name, proto) {
            ("<init>", "()V") => {
                let default_name = format!("Thread-{id}");
                if let Some(obj) = self.heap.get_mut(*id) {
                    obj.fields
                        .insert((cls.clone(), "name".into()), Value::Str(default_name));
                    obj.fields.insert((cls, "daemon".into()), Value::Int(0));
                }
                self.record_call(format!("hook Thread.<init>() -> obj#{id}"));
                Ok(CallOutcome::Returned(None))
            }
            ("<init>", "(Ljava/lang/Runnable;)V") => {
                let target = args.get(1).cloned().unwrap_or(Value::Null);
                let default_name = format!("Thread-{id}");
                if let Some(obj) = self.heap.get_mut(*id) {
                    obj.fields
                        .insert((cls.clone(), "name".into()), Value::Str(default_name));
                    obj.fields.insert((cls.clone(), "target".into()), target);
                    obj.fields.insert((cls, "daemon".into()), Value::Int(0));
                }
                self.record_call(format!("hook Thread.<init>(Runnable) -> obj#{id}"));
                Ok(CallOutcome::Returned(None))
            }
            ("<init>", "(Ljava/lang/String;)V") => {
                let tname = args
                    .get(1)
                    .cloned()
                    .unwrap_or_else(|| Value::Str(format!("Thread-{id}")));
                if let Some(obj) = self.heap.get_mut(*id) {
                    obj.fields.insert((cls.clone(), "name".into()), tname);
                    obj.fields.insert((cls, "daemon".into()), Value::Int(0));
                }
                self.record_call(format!("hook Thread.<init>(String) -> obj#{id}"));
                Ok(CallOutcome::Returned(None))
            }
            ("<init>", "(Ljava/lang/Runnable;Ljava/lang/String;)V") => {
                let target = args.get(1).cloned().unwrap_or(Value::Null);
                let tname = args
                    .get(2)
                    .cloned()
                    .unwrap_or_else(|| Value::Str(format!("Thread-{id}")));
                if let Some(obj) = self.heap.get_mut(*id) {
                    obj.fields.insert((cls.clone(), "name".into()), tname);
                    obj.fields.insert((cls.clone(), "target".into()), target);
                    obj.fields.insert((cls, "daemon".into()), Value::Int(0));
                }
                self.record_call(format!("hook Thread.<init>(Runnable, String) -> obj#{id}"));
                Ok(CallOutcome::Returned(None))
            }
            ("setName", "(Ljava/lang/String;)V") => {
                if let Some(v) = args.get(1).cloned()
                    && let Some(obj) = self.heap.get_mut(*id)
                {
                    obj.fields.insert((cls, "name".into()), v);
                }
                Ok(CallOutcome::Returned(None))
            }
            ("getName", "()Ljava/lang/String;") => {
                let val = self
                    .heap
                    .get(*id)
                    .and_then(|o| o.fields.get(&(cls, "name".into())))
                    .cloned()
                    .unwrap_or_else(|| Value::Str(format!("Thread-{id}")));
                Ok(CallOutcome::Returned(Some(val)))
            }
            ("setDaemon", "(Z)V") => {
                let d = i32::from(args.get(1).map_or(0, Value::as_i32) != 0);
                if let Some(obj) = self.heap.get_mut(*id) {
                    obj.fields.insert((cls, "daemon".into()), Value::Int(d));
                }
                Ok(CallOutcome::Returned(None))
            }
            ("isDaemon", "()Z") => {
                let d = self
                    .heap
                    .get(*id)
                    .and_then(|o| o.fields.get(&(cls, "daemon".into())))
                    .map_or(0, Value::as_i32);
                Ok(CallOutcome::Returned(Some(Value::Int(i32::from(d != 0)))))
            }
            ("isAlive", "()Z") => Ok(CallOutcome::Returned(Some(Value::Int(0)))),
            ("getStackTrace", "()[Ljava/lang/StackTraceElement;") => {
                let aid = self.alloc_array("[Ljava/lang/StackTraceElement;", 0)?;
                Ok(CallOutcome::Returned(Some(Value::Arr(aid))))
            }
            ("setContextClassLoader", "(Ljava/lang/ClassLoader;)V") => {
                let cl = args.get(1).cloned().unwrap_or(Value::Null);
                if let Some(obj) = self.heap.get_mut(*id) {
                    obj.fields.insert((cls, "contextClassLoader".into()), cl);
                }
                Ok(CallOutcome::Returned(None))
            }
            ("getContextClassLoader", "()Ljava/lang/ClassLoader;") => {
                let cl = self
                    .heap
                    .get(*id)
                    .and_then(|o| o.fields.get(&(cls, "contextClassLoader".into())))
                    .cloned()
                    .unwrap_or(Value::Null);
                Ok(CallOutcome::Returned(Some(cl)))
            }
            ("start", "()V") => {
                // Queue honestly without spawning unsandboxed host OS threads executing APK code.
                if !self.pending_threads.contains(id) {
                    self.pending_threads.push(*id);
                }
                let tname = self
                    .heap
                    .get(*id)
                    .and_then(|o| o.fields.get(&(cls, "name".into())))
                    .map_or_else(|| format!("Thread-{id}"), |v| self.value_to_java_string(v));
                self.record_call(format!(
                    "hook Thread.start(obj#{id} name={tname:?}) queued (pending={})",
                    self.pending_threads.len()
                ));
                Ok(CallOutcome::Returned(None))
            }
            _ => {
                self.stop_at(
                    caller_class,
                    caller_method,
                    caller_pc,
                    format!("unsupported API Ljava/lang/Thread;->{name}{proto}"),
                );
                Ok(CallOutcome::Stopped)
            }
        }
    }

    fn alloc_application_info(&mut self) -> Result<usize, ProbeError> {
        let cls = "Landroid/content/pm/ApplicationInfo;".to_owned();
        let id = self.alloc(&cls)?;
        let pkg = self.package.clone();
        if let Some(obj) = self.heap.get_mut(id) {
            obj.fields.insert((cls.clone(), "packageName".into()), Value::Str(pkg.clone()));
            obj.fields.insert((cls.clone(), "processName".into()), Value::Str(pkg.clone()));
            obj.fields.insert(
                (cls.clone(), "dataDir".into()),
                Value::Str(format!("/data/user/0/{pkg}")),
            );
            obj.fields.insert(
                (cls.clone(), "nativeLibraryDir".into()),
                Value::Str(format!("/data/app/{pkg}/lib/arm64")),
            );
            obj.fields.insert(
                (cls.clone(), "sourceDir".into()),
                Value::Str(format!("/data/app/{pkg}/base.apk")),
            );
            obj.fields.insert(
                (cls.clone(), "publicSourceDir".into()),
                Value::Str(format!("/data/app/{pkg}/base.apk")),
            );
            obj.fields.insert((cls, "flags".into()), Value::Int(0));
        }
        Ok(id)
    }

    fn alloc_sandboxed_file(&mut self, path: &str) -> Result<usize, ProbeError> {
        let id = self.alloc("Ljava/io/File;")?;
        if let Some(obj) = self.heap.get_mut(id) {
            obj.fields.insert(
                ("Ljava/io/File;".to_owned(), "path".to_owned()),
                Value::Str(path.to_owned()),
            );
        }
        Ok(id)
    }

    fn handle_bundle_op(
        &mut self,
        caller_class: &str,
        caller_method: &str,
        caller_pc: usize,
        class: &str,
        name: &str,
        proto: &str,
        args: &[Value],
    ) -> Result<CallOutcome, ProbeError> {
        let Some(Value::Obj(id)) = args.first() else {
            let exc = self.alloc_exception("Ljava/lang/NullPointerException;", "Bundle null")?;
            return Ok(CallOutcome::Thrown(exc));
        };
        let id = *id;
        let put_val = |maps: &mut HashMap<usize, Vec<(Value, Value)>>,
                       bid: usize,
                       k: Value,
                       v: Value|
         -> Result<(), ProbeError> {
            let m = maps.entry(bid).or_default();
            if let Some((_, existing)) = m.iter_mut().find(|(ek, _)| ek.same_ref(&k)) {
                *existing = v;
            } else if m.len() < MAX_COLLECTION_ITEMS {
                m.push((k, v));
            } else {
                return err("Bundle exceeds item limit");
            }
            Ok(())
        };
        let get_val = |maps: &HashMap<usize, Vec<(Value, Value)>>, bid: usize, k: &Value| {
            maps.get(&bid)
                .and_then(|m| m.iter().find(|(ek, _)| ek.same_ref(k)))
                .map(|(_, v)| v.clone())
        };
        match (name, proto) {
            ("<init>", "()V" | "(I)V" | "(Ljava/lang/ClassLoader;)V") => {
                self.maps.entry(id).or_default();
                self.record_call(format!("hook Bundle.<init>() -> obj#{id}"));
                Ok(CallOutcome::Returned(None))
            }
            ("<init>", "(Landroid/os/Bundle;)V" | "(Landroid/os/PersistableBundle;)V") => {
                let copied = match args.get(1) {
                    Some(Value::Obj(src)) => self.maps.get(src).cloned().unwrap_or_default(),
                    _ => Vec::new(),
                };
                self.maps.insert(id, copied);
                self.record_call(format!("hook Bundle.<init>(copy) -> obj#{id}"));
                Ok(CallOutcome::Returned(None))
            }
            ("putInt" | "putBoolean" | "putFloat", _) => {
                let k = args.get(1).cloned().unwrap_or(Value::Null);
                let v = Value::Int(args.get(2).map_or(0, Value::as_i32));
                put_val(&mut self.maps, id, k, v)?;
                Ok(CallOutcome::Returned(None))
            }
            ("putLong" | "putDouble", _) => {
                let k = args.get(1).cloned().unwrap_or(Value::Null);
                let v = Value::Wide(arg_wide(args, 2));
                put_val(&mut self.maps, id, k, v)?;
                Ok(CallOutcome::Returned(None))
            }
            (
                "putString" | "putCharSequence" | "putBundle" | "putStringArrayList"
                | "putParcelable" | "putSerializable" | "putStringArray" | "putIntArray",
                _,
            ) => {
                let k = args.get(1).cloned().unwrap_or(Value::Null);
                let v = args.get(2).cloned().unwrap_or(Value::Null);
                put_val(&mut self.maps, id, k, v)?;
                Ok(CallOutcome::Returned(None))
            }
            ("putAll", "(Landroid/os/Bundle;)V" | "(Landroid/os/PersistableBundle;)V") => {
                if let Some(Value::Obj(src)) = args.get(1)
                    && let Some(entries) = self.maps.get(src).cloned()
                {
                    for (k, v) in entries {
                        put_val(&mut self.maps, id, k, v)?;
                    }
                }
                Ok(CallOutcome::Returned(None))
            }
            ("getInt" | "getBoolean" | "getFloat", _) => {
                let k = args.get(1).unwrap_or(&Value::Null);
                let def = args.get(2).map_or(0, Value::as_i32);
                let val = get_val(&self.maps, id, k).map_or(def, |v| v.as_i32());
                Ok(CallOutcome::Returned(Some(Value::Int(val))))
            }
            ("getLong" | "getDouble", _) => {
                let k = args.get(1).unwrap_or(&Value::Null);
                let def = if args.len() >= 4 {
                    arg_wide(args, 2)
                } else {
                    0
                };
                let val = get_val(&self.maps, id, k).map_or(def, |v| match v {
                    Value::Wide(w) => w,
                    _ => v.as_i32() as u32 as u64,
                });
                Ok(CallOutcome::Returned(Some(Value::Wide(val))))
            }
            (
                "getString" | "getCharSequence",
                "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;"
                | "(Ljava/lang/String;Ljava/lang/CharSequence;)Ljava/lang/CharSequence;",
            ) => {
                let k = args.get(1).unwrap_or(&Value::Null);
                let def = args.get(2).cloned().unwrap_or(Value::Null);
                let val = get_val(&self.maps, id, k).unwrap_or(def);
                Ok(CallOutcome::Returned(Some(val)))
            }
            (
                "getString" | "getCharSequence" | "getBundle" | "getStringArrayList"
                | "getParcelable" | "getSerializable" | "getStringArray" | "getIntArray" | "get",
                _,
            ) => {
                let k = args.get(1).unwrap_or(&Value::Null);
                let val = get_val(&self.maps, id, k).unwrap_or(Value::Null);
                Ok(CallOutcome::Returned(Some(val)))
            }
            ("containsKey", "(Ljava/lang/String;)Z") => {
                let k = args.get(1).unwrap_or(&Value::Null);
                let has = get_val(&self.maps, id, k).is_some();
                Ok(CallOutcome::Returned(Some(Value::Int(i32::from(has)))))
            }
            ("remove", "(Ljava/lang/String;)V") => {
                let k = args.get(1).unwrap_or(&Value::Null);
                if let Some(m) = self.maps.get_mut(&id) {
                    m.retain(|(ek, _)| !ek.same_ref(k));
                }
                Ok(CallOutcome::Returned(None))
            }
            ("clear", "()V") => {
                if let Some(m) = self.maps.get_mut(&id) {
                    m.clear();
                }
                Ok(CallOutcome::Returned(None))
            }
            ("size", "()I") => {
                let n = self.maps.get(&id).map_or(0, Vec::len) as i32;
                Ok(CallOutcome::Returned(Some(Value::Int(n))))
            }
            ("isEmpty", "()Z") => {
                let empty = self.maps.get(&id).is_none_or(Vec::is_empty);
                Ok(CallOutcome::Returned(Some(Value::Int(i32::from(empty)))))
            }
            ("keySet", "()Ljava/util/Set;") => {
                let keys: Vec<Value> = self
                    .maps
                    .get(&id)
                    .map_or_else(Vec::new, |m| m.iter().map(|(k, _)| k.clone()).collect());
                let sid = self.alloc("Ljava/util/HashSet;")?;
                self.sets.insert(sid, keys);
                Ok(CallOutcome::Returned(Some(Value::Obj(sid))))
            }
            ("setClassLoader", "(Ljava/lang/ClassLoader;)V") => {
                let cl = args.get(1).cloned().unwrap_or(Value::Null);
                if let Some(obj) = self.heap.get_mut(id) {
                    obj.fields
                        .insert(("Landroid/os/Bundle;".to_owned(), "classLoader".into()), cl);
                }
                Ok(CallOutcome::Returned(None))
            }
            ("getClassLoader", "()Ljava/lang/ClassLoader;") => {
                let cl = self
                    .heap
                    .get(id)
                    .and_then(|o| {
                        o.fields
                            .get(&("Landroid/os/Bundle;".to_owned(), "classLoader".into()))
                    })
                    .cloned()
                    .unwrap_or(Value::Null);
                Ok(CallOutcome::Returned(Some(cl)))
            }
            _ => {
                self.stop_at(
                    caller_class,
                    caller_method,
                    caller_pc,
                    format!("unsupported API {class}->{name}{proto}"),
                );
                Ok(CallOutcome::Stopped)
            }
        }
    }

    fn handle_properties_op(
        &mut self,
        caller_class: &str,
        caller_method: &str,
        caller_pc: usize,
        name: &str,
        proto: &str,
        args: &[Value],
    ) -> Result<CallOutcome, ProbeError> {
        let Some(Value::Obj(id)) = args.first() else {
            let exc =
                self.alloc_exception("Ljava/lang/NullPointerException;", "Properties null")?;
            return Ok(CallOutcome::Thrown(exc));
        };
        let id = *id;
        match (name, proto) {
            ("<init>", "()V") => {
                self.maps.entry(id).or_default();
                self.record_call(format!("hook Properties.<init>() -> obj#{id}"));
                Ok(CallOutcome::Returned(None))
            }
            ("<init>", "(Ljava/util/Properties;)V") => {
                let copied = match args.get(1) {
                    Some(Value::Obj(src)) => self.maps.get(src).cloned().unwrap_or_default(),
                    _ => Vec::new(),
                };
                self.maps.insert(id, copied);
                self.record_call(format!("hook Properties.<init>(defaults) -> obj#{id}"));
                Ok(CallOutcome::Returned(None))
            }
            ("setProperty", "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/Object;") => {
                let k = args.get(1).cloned().unwrap_or(Value::Null);
                let v = args.get(2).cloned().unwrap_or(Value::Null);
                let m = self.maps.entry(id).or_default();
                if let Some((_, existing)) = m.iter_mut().find(|(ek, _)| ek.same_ref(&k)) {
                    let prev = std::mem::replace(existing, v);
                    return Ok(CallOutcome::Returned(Some(prev)));
                }
                if m.len() >= MAX_COLLECTION_ITEMS {
                    return err("Properties exceeds item limit");
                }
                m.push((k, v));
                Ok(CallOutcome::Returned(Some(Value::Null)))
            }
            ("getProperty", "(Ljava/lang/String;)Ljava/lang/String;") => {
                let k = args.get(1).unwrap_or(&Value::Null);
                let val = self
                    .maps
                    .get(&id)
                    .and_then(|m| m.iter().find(|(ek, _)| ek.same_ref(k)))
                    .map_or(Value::Null, |(_, v)| v.clone());
                Ok(CallOutcome::Returned(Some(val)))
            }
            ("getProperty", "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;") => {
                let k = args.get(1).unwrap_or(&Value::Null);
                let def = args.get(2).cloned().unwrap_or(Value::Null);
                let val = self
                    .maps
                    .get(&id)
                    .and_then(|m| m.iter().find(|(ek, _)| ek.same_ref(k)))
                    .map_or(def, |(_, v)| v.clone());
                Ok(CallOutcome::Returned(Some(val)))
            }
            ("stringPropertyNames", "()Ljava/util/Set;") => {
                let keys: Vec<Value> = self
                    .maps
                    .get(&id)
                    .map_or_else(Vec::new, |m| m.iter().map(|(k, _)| k.clone()).collect());
                let sid = self.alloc("Ljava/util/HashSet;")?;
                self.sets.insert(sid, keys);
                Ok(CallOutcome::Returned(Some(Value::Obj(sid))))
            }
            ("load", "(Ljava/io/InputStream;)V" | "(Ljava/io/Reader;)V") => {
                // No host FS streams exist in this sandboxed probe; honest no-op on empty/null.
                let exc = self.alloc_exception(
                    "Ljava/io/IOException;",
                    "Properties.load unsupported stream in sandboxed probe",
                )?;
                Ok(CallOutcome::Thrown(exc))
            }
            ("clear", "()V") => {
                if let Some(m) = self.maps.get_mut(&id) {
                    m.clear();
                }
                Ok(CallOutcome::Returned(None))
            }
            ("size", "()I") => {
                let n = self.maps.get(&id).map_or(0, Vec::len) as i32;
                Ok(CallOutcome::Returned(Some(Value::Int(n))))
            }
            ("isEmpty", "()Z") => {
                let empty = self.maps.get(&id).is_none_or(Vec::is_empty);
                Ok(CallOutcome::Returned(Some(Value::Int(i32::from(empty)))))
            }
            _ => {
                self.maps.entry(id).or_default();
                if let Some(outcome) = self.handle_collection_op(
                    caller_class,
                    caller_method,
                    caller_pc,
                    "Ljava/util/Properties;",
                    name,
                    proto,
                    args,
                )? {
                    return Ok(outcome);
                }
                self.stop_at(
                    caller_class,
                    caller_method,
                    caller_pc,
                    format!("unsupported API Ljava/util/Properties;->{name}{proto}"),
                );
                Ok(CallOutcome::Stopped)
            }
        }
    }

    fn handle_file_op(
        &mut self,
        caller_class: &str,
        caller_method: &str,
        caller_pc: usize,
        name: &str,
        proto: &str,
        args: &[Value],
    ) -> Result<CallOutcome, ProbeError> {
        let cls = "Ljava/io/File;".to_owned();
        let Some(Value::Obj(id)) = args.first() else {
            let exc = self.alloc_exception("Ljava/lang/NullPointerException;", "File null")?;
            return Ok(CallOutcome::Thrown(exc));
        };
        let get_path = |heap: &[HeapObj], oid: usize| -> String {
            heap.get(oid)
                .and_then(|o| o.fields.get(&(cls.clone(), "path".into())))
                .and_then(|v| match v {
                    Value::Str(s) => Some(s.clone()),
                    _ => None,
                })
                .unwrap_or_default()
        };
        match (name, proto) {
            ("<init>", "(Ljava/lang/String;)V") => {
                let path = match args.get(1) {
                    Some(Value::Str(s)) => s.clone(),
                    _ => {
                        let exc =
                            self.alloc_exception("Ljava/lang/NullPointerException;", "File(null)")?;
                        return Ok(CallOutcome::Thrown(exc));
                    }
                };
                if let Some(obj) = self.heap.get_mut(*id) {
                    obj.fields
                        .insert((cls, "path".into()), Value::Str(path.clone()));
                }
                self.record_call(format!("hook File.<init>({path:?}) [sandboxed]"));
                Ok(CallOutcome::Returned(None))
            }
            ("<init>", "(Ljava/lang/String;Ljava/lang/String;)V") => {
                let parent = match args.get(1) {
                    Some(Value::Str(s)) => s.as_str(),
                    _ => "",
                };
                let child = match args.get(2) {
                    Some(Value::Str(s)) => s.as_str(),
                    _ => {
                        let exc = self.alloc_exception(
                            "Ljava/lang/NullPointerException;",
                            "File(parent, null)",
                        )?;
                        return Ok(CallOutcome::Thrown(exc));
                    }
                };
                let joined = join_posix_path(parent, child);
                if let Some(obj) = self.heap.get_mut(*id) {
                    obj.fields
                        .insert((cls, "path".into()), Value::Str(joined.clone()));
                }
                self.record_call(format!("hook File.<init>({joined:?}) [sandboxed]"));
                Ok(CallOutcome::Returned(None))
            }
            ("<init>", "(Ljava/io/File;Ljava/lang/String;)V") => {
                let parent = match args.get(1) {
                    Some(Value::Obj(pid)) => get_path(&self.heap, *pid),
                    _ => String::new(),
                };
                let child = match args.get(2) {
                    Some(Value::Str(s)) => s.as_str(),
                    _ => {
                        let exc = self.alloc_exception(
                            "Ljava/lang/NullPointerException;",
                            "File(File, null)",
                        )?;
                        return Ok(CallOutcome::Thrown(exc));
                    }
                };
                let joined = join_posix_path(&parent, child);
                if let Some(obj) = self.heap.get_mut(*id) {
                    obj.fields
                        .insert((cls, "path".into()), Value::Str(joined.clone()));
                }
                self.record_call(format!("hook File.<init>({joined:?}) [sandboxed]"));
                Ok(CallOutcome::Returned(None))
            }
            ("getPath" | "getAbsolutePath" | "toString", "()Ljava/lang/String;") => {
                let p = get_path(&self.heap, *id);
                Ok(CallOutcome::Returned(Some(Value::Str(p))))
            }
            ("getName", "()Ljava/lang/String;") => {
                let p = get_path(&self.heap, *id);
                let trimmed = p.trim_end_matches('/');
                let name = trimmed.rsplit('/').next().unwrap_or(trimmed).to_owned();
                Ok(CallOutcome::Returned(Some(Value::Str(name))))
            }
            ("getParent", "()Ljava/lang/String;") => {
                let p = get_path(&self.heap, *id);
                let parent = posix_parent(&p);
                Ok(CallOutcome::Returned(Some(
                    parent.map_or(Value::Null, |s| Value::Str(s.to_owned())),
                )))
            }
            ("getParentFile", "()Ljava/io/File;") => {
                let p = get_path(&self.heap, *id);
                if let Some(parent) = posix_parent(&p) {
                    let parent_owned = parent.to_owned();
                    let fid = self.alloc_sandboxed_file(&parent_owned)?;
                    Ok(CallOutcome::Returned(Some(Value::Obj(fid))))
                } else {
                    Ok(CallOutcome::Returned(Some(Value::Null)))
                }
            }
            // Sandboxed: never query or mutate the host filesystem.
            (
                "exists" | "isDirectory" | "isFile" | "canRead" | "canWrite" | "canExecute"
                | "mkdir" | "mkdirs" | "createNewFile" | "delete",
                "()Z",
            ) => Ok(CallOutcome::Returned(Some(Value::Int(0)))),
            ("length", "()J") => Ok(CallOutcome::Returned(Some(Value::Wide(0)))),
            ("listFiles", "()[Ljava/io/File;") => {
                let aid = self.alloc_array("[Ljava/io/File;", 0)?;
                Ok(CallOutcome::Returned(Some(Value::Arr(aid))))
            }
            ("list", "()[Ljava/lang/String;") => {
                let aid = self.alloc_array("[Ljava/lang/String;", 0)?;
                Ok(CallOutcome::Returned(Some(Value::Arr(aid))))
            }
            ("equals", "(Ljava/lang/Object;)Z") => {
                let eq = match args.get(1) {
                    Some(Value::Obj(oid))
                        if self
                            .heap
                            .get(*oid)
                            .is_some_and(|o| o.class == "Ljava/io/File;") =>
                    {
                        get_path(&self.heap, *id) == get_path(&self.heap, *oid)
                    }
                    _ => false,
                };
                Ok(CallOutcome::Returned(Some(Value::Int(i32::from(eq)))))
            }
            ("hashCode", "()I") => {
                let p = get_path(&self.heap, *id);
                Ok(CallOutcome::Returned(Some(Value::Int(java_string_hash(
                    &p,
                )))))
            }
            _ => {
                self.stop_at(
                    caller_class,
                    caller_method,
                    caller_pc,
                    format!("unsupported API Ljava/io/File;->{name}{proto}"),
                );
                Ok(CallOutcome::Stopped)
            }
        }
    }

    fn handle_atomic_scalar(
        &mut self,
        class: &str,
        name: &str,
        proto: &str,
        args: &[Value],
    ) -> Result<Option<CallOutcome>, ProbeError> {
        let Some(Value::Obj(id)) = args.first() else {
            let exc = self.alloc_exception("Ljava/lang/NullPointerException;", "atomic null")?;
            return Ok(Some(CallOutcome::Thrown(exc)));
        };
        let id = *id;
        let cls = class.to_owned();
        let key = (cls.clone(), "value".to_owned());
        match class {
            "Ljava/util/concurrent/atomic/AtomicInteger;" => {
                let cur = self
                    .heap
                    .get(id)
                    .and_then(|o| o.fields.get(&key))
                    .map_or(0, Value::as_i32);
                match (name, proto) {
                    ("<init>", "()V") => {
                        if let Some(o) = self.heap.get_mut(id) {
                            o.fields.insert(key, Value::Int(0));
                        }
                        Ok(Some(CallOutcome::Returned(None)))
                    }
                    ("<init>", "(I)V") => {
                        let v = args.get(1).map_or(0, Value::as_i32);
                        if let Some(o) = self.heap.get_mut(id) {
                            o.fields.insert(key, Value::Int(v));
                        }
                        Ok(Some(CallOutcome::Returned(None)))
                    }
                    ("get", "()I") => Ok(Some(CallOutcome::Returned(Some(Value::Int(cur))))),
                    ("set" | "lazySet", "(I)V") => {
                        let v = args.get(1).map_or(0, Value::as_i32);
                        if let Some(o) = self.heap.get_mut(id) {
                            o.fields.insert(key, Value::Int(v));
                        }
                        Ok(Some(CallOutcome::Returned(None)))
                    }
                    ("getAndSet", "(I)I") => {
                        let v = args.get(1).map_or(0, Value::as_i32);
                        if let Some(o) = self.heap.get_mut(id) {
                            o.fields.insert(key, Value::Int(v));
                        }
                        Ok(Some(CallOutcome::Returned(Some(Value::Int(cur)))))
                    }
                    ("getAndIncrement", "()I") => {
                        if let Some(o) = self.heap.get_mut(id) {
                            o.fields.insert(key, Value::Int(cur.wrapping_add(1)));
                        }
                        Ok(Some(CallOutcome::Returned(Some(Value::Int(cur)))))
                    }
                    ("incrementAndGet", "()I") => {
                        let n = cur.wrapping_add(1);
                        if let Some(o) = self.heap.get_mut(id) {
                            o.fields.insert(key, Value::Int(n));
                        }
                        Ok(Some(CallOutcome::Returned(Some(Value::Int(n)))))
                    }
                    ("getAndDecrement", "()I") => {
                        if let Some(o) = self.heap.get_mut(id) {
                            o.fields.insert(key, Value::Int(cur.wrapping_sub(1)));
                        }
                        Ok(Some(CallOutcome::Returned(Some(Value::Int(cur)))))
                    }
                    ("decrementAndGet", "()I") => {
                        let n = cur.wrapping_sub(1);
                        if let Some(o) = self.heap.get_mut(id) {
                            o.fields.insert(key, Value::Int(n));
                        }
                        Ok(Some(CallOutcome::Returned(Some(Value::Int(n)))))
                    }
                    ("getAndAdd", "(I)I") => {
                        let d = args.get(1).map_or(0, Value::as_i32);
                        if let Some(o) = self.heap.get_mut(id) {
                            o.fields.insert(key, Value::Int(cur.wrapping_add(d)));
                        }
                        Ok(Some(CallOutcome::Returned(Some(Value::Int(cur)))))
                    }
                    ("addAndGet", "(I)I") => {
                        let d = args.get(1).map_or(0, Value::as_i32);
                        let n = cur.wrapping_add(d);
                        if let Some(o) = self.heap.get_mut(id) {
                            o.fields.insert(key, Value::Int(n));
                        }
                        Ok(Some(CallOutcome::Returned(Some(Value::Int(n)))))
                    }
                    ("compareAndSet", "(II)Z") => {
                        let exp = args.get(1).map_or(0, Value::as_i32);
                        let upd = args.get(2).map_or(0, Value::as_i32);
                        let ok = cur == exp;
                        if ok && let Some(o) = self.heap.get_mut(id) {
                            o.fields.insert(key, Value::Int(upd));
                        }
                        Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(ok))))))
                    }
                    _ => Ok(None),
                }
            }
            "Ljava/util/concurrent/atomic/AtomicBoolean;" => {
                let cur = self
                    .heap
                    .get(id)
                    .and_then(|o| o.fields.get(&key))
                    .is_some_and(|v| v.as_i32() != 0);
                match (name, proto) {
                    ("<init>", "()V") => {
                        if let Some(o) = self.heap.get_mut(id) {
                            o.fields.insert(key, Value::Int(0));
                        }
                        Ok(Some(CallOutcome::Returned(None)))
                    }
                    ("<init>", "(Z)V") => {
                        let v = i32::from(args.get(1).map_or(0, Value::as_i32) != 0);
                        if let Some(o) = self.heap.get_mut(id) {
                            o.fields.insert(key, Value::Int(v));
                        }
                        Ok(Some(CallOutcome::Returned(None)))
                    }
                    ("get", "()Z") => Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(
                        cur,
                    )))))),
                    ("set" | "lazySet", "(Z)V") => {
                        let v = i32::from(args.get(1).map_or(0, Value::as_i32) != 0);
                        if let Some(o) = self.heap.get_mut(id) {
                            o.fields.insert(key, Value::Int(v));
                        }
                        Ok(Some(CallOutcome::Returned(None)))
                    }
                    ("getAndSet", "(Z)Z") => {
                        let v = i32::from(args.get(1).map_or(0, Value::as_i32) != 0);
                        if let Some(o) = self.heap.get_mut(id) {
                            o.fields.insert(key, Value::Int(v));
                        }
                        Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(
                            cur,
                        ))))))
                    }
                    ("compareAndSet", "(ZZ)Z") => {
                        let exp = args.get(1).map_or(0, Value::as_i32) != 0;
                        let upd = i32::from(args.get(2).map_or(0, Value::as_i32) != 0);
                        let ok = cur == exp;
                        if ok && let Some(o) = self.heap.get_mut(id) {
                            o.fields.insert(key, Value::Int(upd));
                        }
                        Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(ok))))))
                    }
                    _ => Ok(None),
                }
            }
            "Ljava/util/concurrent/atomic/AtomicLong;" => {
                let cur = self
                    .heap
                    .get(id)
                    .and_then(|o| o.fields.get(&key))
                    .map_or(0u64, |v| match v {
                        Value::Wide(w) => *w,
                        _ => v.as_i32() as u32 as u64,
                    });
                match (name, proto) {
                    ("<init>", "()V") => {
                        if let Some(o) = self.heap.get_mut(id) {
                            o.fields.insert(key, Value::Wide(0));
                        }
                        Ok(Some(CallOutcome::Returned(None)))
                    }
                    ("<init>", "(J)V") => {
                        let v = arg_wide(args, 1);
                        if let Some(o) = self.heap.get_mut(id) {
                            o.fields.insert(key, Value::Wide(v));
                        }
                        Ok(Some(CallOutcome::Returned(None)))
                    }
                    ("get", "()J") => Ok(Some(CallOutcome::Returned(Some(Value::Wide(cur))))),
                    ("set" | "lazySet", "(J)V") => {
                        let v = arg_wide(args, 1);
                        if let Some(o) = self.heap.get_mut(id) {
                            o.fields.insert(key, Value::Wide(v));
                        }
                        Ok(Some(CallOutcome::Returned(None)))
                    }
                    ("getAndSet", "(J)J") => {
                        let v = arg_wide(args, 1);
                        if let Some(o) = self.heap.get_mut(id) {
                            o.fields.insert(key, Value::Wide(v));
                        }
                        Ok(Some(CallOutcome::Returned(Some(Value::Wide(cur)))))
                    }
                    ("getAndIncrement", "()J") => {
                        if let Some(o) = self.heap.get_mut(id) {
                            o.fields.insert(key, Value::Wide(cur.wrapping_add(1)));
                        }
                        Ok(Some(CallOutcome::Returned(Some(Value::Wide(cur)))))
                    }
                    ("incrementAndGet", "()J") => {
                        let n = cur.wrapping_add(1);
                        if let Some(o) = self.heap.get_mut(id) {
                            o.fields.insert(key, Value::Wide(n));
                        }
                        Ok(Some(CallOutcome::Returned(Some(Value::Wide(n)))))
                    }
                    ("getAndAdd", "(J)J") => {
                        let d = arg_wide(args, 1);
                        if let Some(o) = self.heap.get_mut(id) {
                            o.fields.insert(key, Value::Wide(cur.wrapping_add(d)));
                        }
                        Ok(Some(CallOutcome::Returned(Some(Value::Wide(cur)))))
                    }
                    ("addAndGet", "(J)J") => {
                        let d = arg_wide(args, 1);
                        let n = cur.wrapping_add(d);
                        if let Some(o) = self.heap.get_mut(id) {
                            o.fields.insert(key, Value::Wide(n));
                        }
                        Ok(Some(CallOutcome::Returned(Some(Value::Wide(n)))))
                    }
                    ("compareAndSet", "(JJ)Z") => {
                        let exp = arg_wide(args, 1);
                        let upd = arg_wide(args, 3);
                        let ok = cur == exp;
                        if ok && let Some(o) = self.heap.get_mut(id) {
                            o.fields.insert(key, Value::Wide(upd));
                        }
                        Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(ok))))))
                    }
                    _ => Ok(None),
                }
            }
            _ => Ok(None),
        }
    }

    fn handle_collection_op(
        &mut self,
        caller_class: &str,
        caller_method: &str,
        caller_pc: usize,
        class: &str,
        name: &str,
        proto: &str,
        args: &[Value],
    ) -> Result<Option<CallOutcome>, ProbeError> {
        let Some(Value::Obj(id)) = args.first() else {
            return Ok(None);
        };
        let id = *id;
        // Constructors for ArrayList / CopyOnWriteArrayList / HashMap / LinkedHashMap / ConcurrentHashMap / HashSet / LinkedHashSet / CopyOnWriteArraySet
        if name == "<init>" {
            match class {
                "Ljava/util/ArrayList;" | "Ljava/util/concurrent/CopyOnWriteArrayList;" => {
                    let mut items = Vec::new();
                    if proto == "(Ljava/util/Collection;)V"
                        && let Some(Value::Obj(src)) = args.get(1)
                    {
                        if let Some(l) = self.lists.get(src) {
                            items = l.clone();
                        } else if let Some(s) = self.sets.get(src) {
                            items = s.clone();
                        } else if let Some(d) = self.deques.get(src) {
                            items = d.iter().cloned().collect();
                        }
                    }
                    self.lists.insert(id, items);
                    self.record_call(format!("hook ArrayList.<init>() -> obj#{id}"));
                    return Ok(Some(CallOutcome::Returned(None)));
                }
                "Ljava/util/HashMap;"
                | "Ljava/util/LinkedHashMap;"
                | "Ljava/util/WeakHashMap;"
                | "Ljava/util/EnumMap;"
                | "Ljava/util/concurrent/ConcurrentHashMap;"
                | "Landroid/util/ArrayMap;" => {
                    let mut entries = Vec::new();
                    if proto == "(Ljava/util/Map;)V"
                        && let Some(Value::Obj(src)) = args.get(1)
                        && let Some(m) = self.maps.get(src)
                    {
                        entries = m.clone();
                    }
                    self.maps.insert(id, entries);
                    self.record_call(format!("hook HashMap.<init>() -> obj#{id}"));
                    return Ok(Some(CallOutcome::Returned(None)));
                }
                "Ljava/util/HashSet;"
                | "Ljava/util/LinkedHashSet;"
                | "Ljava/util/concurrent/CopyOnWriteArraySet;"
                | "Landroid/util/ArraySet;" => {
                    let mut items = Vec::new();
                    if proto == "(Ljava/util/Collection;)V"
                        && let Some(Value::Obj(src)) = args.get(1)
                    {
                        if let Some(l) = self.lists.get(src) {
                            for v in l {
                                if !items.iter().any(|x: &Value| x.same_ref(v)) {
                                    items.push(v.clone());
                                }
                            }
                        } else if let Some(s) = self.sets.get(src) {
                            items = s.clone();
                        } else if let Some(d) = self.deques.get(src) {
                            for v in d {
                                if !items.iter().any(|x: &Value| x.same_ref(v)) {
                                    items.push(v.clone());
                                }
                            }
                        }
                    }
                    self.sets.insert(id, items);
                    self.record_call(format!("hook HashSet.<init>() -> obj#{id}"));
                    return Ok(Some(CallOutcome::Returned(None)));
                }
                "Ljava/util/concurrent/LinkedBlockingQueue;"
                | "Ljava/util/concurrent/LinkedBlockingDeque;"
                | "Ljava/util/concurrent/ArrayBlockingQueue;" => {
                    let kind = if class == "Ljava/util/concurrent/LinkedBlockingDeque;" {
                        "LinkedBlockingDeque"
                    } else if class == "Ljava/util/concurrent/ArrayBlockingQueue;" {
                        "ArrayBlockingQueue"
                    } else {
                        "LinkedBlockingQueue"
                    };
                    let mut cap = MAX_COLLECTION_ITEMS;
                    let mut items = VecDeque::new();
                    if proto == "(I)V" || proto == "(IZ)V" || proto == "(IZLjava/util/Collection;)V" {
                        let req = args.get(1).map_or(0, Value::as_i32);
                        if req <= 0 {
                            let exc = self.alloc_exception(
                                "Ljava/lang/IllegalArgumentException;",
                                &format!("{kind} capacity must be > 0"),
                            )?;
                            return Ok(Some(CallOutcome::Thrown(exc)));
                        }
                        cap = (req as usize).min(MAX_COLLECTION_ITEMS);
                    } else if proto == "(Ljava/util/Collection;)V" {
                        match args.get(1) {
                            Some(Value::Obj(src)) => {
                                if let Some(l) = self.lists.get(src) {
                                    items = l.iter().cloned().collect();
                                } else if let Some(s) = self.sets.get(src) {
                                    items = s.iter().cloned().collect();
                                } else if let Some(d) = self.deques.get(src) {
                                    items = d.clone();
                                }
                                if items.iter().any(Value::is_null_ref) {
                                    let exc = self.alloc_exception(
                                        "Ljava/lang/NullPointerException;",
                                        &format!("{kind} does not allow null elements"),
                                    )?;
                                    return Ok(Some(CallOutcome::Thrown(exc)));
                                }
                                if items.len() > MAX_COLLECTION_ITEMS {
                                    return err(&format!("{kind} exceeds item limit"));
                                }
                            }
                            _ => {
                                let exc = self.alloc_exception(
                                    "Ljava/lang/NullPointerException;",
                                    &format!("{kind}(Collection) null argument"),
                                )?;
                                return Ok(Some(CallOutcome::Thrown(exc)));
                            }
                        }
                    }
                    self.deques.insert(id, items);
                    self.blocking_queue_caps.insert(id, cap);
                    self.record_call(format!("hook {kind}.<init>() -> obj#{id}"));
                    return Ok(Some(CallOutcome::Returned(None)));
                }
                "Ljava/util/ArrayDeque;" | "Ljava/util/concurrent/ConcurrentLinkedQueue;" => {
                    let mut items = VecDeque::new();
                    if proto == "(Ljava/util/Collection;)V" {
                        match args.get(1) {
                            Some(Value::Obj(src)) => {
                                if let Some(l) = self.lists.get(src) {
                                    items = l.iter().cloned().collect();
                                } else if let Some(s) = self.sets.get(src) {
                                    items = s.iter().cloned().collect();
                                } else if let Some(d) = self.deques.get(src) {
                                    items = d.clone();
                                }
                                if items.iter().any(Value::is_null_ref) {
                                    let exc = self.alloc_exception(
                                        "Ljava/lang/NullPointerException;",
                                        "ArrayDeque does not allow null elements",
                                    )?;
                                    return Ok(Some(CallOutcome::Thrown(exc)));
                                }
                                if items.len() > MAX_COLLECTION_ITEMS {
                                    return err("ArrayDeque exceeds item limit");
                                }
                            }
                            _ => {
                                let exc = self.alloc_exception(
                                    "Ljava/lang/NullPointerException;",
                                    "ArrayDeque(Collection) null argument",
                                )?;
                                return Ok(Some(CallOutcome::Thrown(exc)));
                            }
                        }
                    }
                    self.deques.insert(id, items);
                    self.record_call(format!("hook ArrayDeque.<init>() -> obj#{id}"));
                    return Ok(Some(CallOutcome::Returned(None)));
                }
                "Ljava/util/concurrent/ThreadPoolExecutor;" => {
                    let core = args.get(1).map_or(0, Value::as_i32);
                    let max = args.get(2).map_or(0, Value::as_i32);
                    let keep_alive = match args.get(3) {
                        Some(Value::Wide(w)) => *w as i64,
                        Some(v) => i64::from(v.as_i32()),
                        None => 0,
                    };
                    if core < 0 || max <= 0 || max < core || keep_alive < 0 {
                        let exc = self.alloc_exception(
                            "Ljava/lang/IllegalArgumentException;",
                            "ThreadPoolExecutor invalid pool arguments",
                        )?;
                        return Ok(Some(CallOutcome::Thrown(exc)));
                    }
                    self.executors.insert(id, false);
                    self.record_call(format!(
                        "hook ThreadPoolExecutor.<init>(core={core}, max={max}) -> obj#{id} [queued mode]"
                    ));
                    return Ok(Some(CallOutcome::Returned(None)));
                }
                _ => {}
            }
        }
        // Iterator methods
        if self.iterators.contains_key(&id) {
            match (name, proto) {
                ("hasNext", "()Z") => {
                    let st = &self.iterators[&id];
                    let len = match st.kind {
                        IterKind::List(c) => self.lists.get(&c).map_or(0, Vec::len),
                        IterKind::Set(c) => self.sets.get(&c).map_or(0, Vec::len),
                        IterKind::Deque(c) => self.deques.get(&c).map_or(0, VecDeque::len),
                    };
                    return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(
                        st.next_idx < len,
                    ))))));
                }
                ("next", "()Ljava/lang/Object;") => {
                    let (kind, idx) = {
                        let st = &self.iterators[&id];
                        (st.kind, st.next_idx)
                    };
                    let val_opt = match kind {
                        IterKind::List(c) => self.lists.get(&c).and_then(|v| v.get(idx)).cloned(),
                        IterKind::Set(c) => self.sets.get(&c).and_then(|v| v.get(idx)).cloned(),
                        IterKind::Deque(c) => self.deques.get(&c).and_then(|v| v.get(idx)).cloned(),
                    };
                    let Some(val) = val_opt else {
                        let exc = self.alloc_exception(
                            "Ljava/util/NoSuchElementException;",
                            "iterator exhausted",
                        )?;
                        return Ok(Some(CallOutcome::Thrown(exc)));
                    };
                    if let Some(st) = self.iterators.get_mut(&id) {
                        st.last_returned = Some(idx);
                        st.next_idx = idx + 1;
                    }
                    return Ok(Some(CallOutcome::Returned(Some(val))));
                }
                ("remove", "()V") => {
                    let (kind, last) = {
                        let st = &self.iterators[&id];
                        (st.kind, st.last_returned)
                    };
                    let Some(ridx) = last else {
                        let exc = self.alloc_exception(
                            "Ljava/lang/IllegalStateException;",
                            "Iterator.remove before next",
                        )?;
                        return Ok(Some(CallOutcome::Thrown(exc)));
                    };
                    match kind {
                        IterKind::List(c) => {
                            if let Some(v) = self.lists.get_mut(&c)
                                && ridx < v.len()
                            {
                                v.remove(ridx);
                            }
                        }
                        IterKind::Set(c) => {
                            if let Some(v) = self.sets.get_mut(&c)
                                && ridx < v.len()
                            {
                                v.remove(ridx);
                            }
                        }
                        IterKind::Deque(c) => {
                            if let Some(v) = self.deques.get_mut(&c)
                                && ridx < v.len()
                            {
                                v.remove(ridx);
                            }
                        }
                    }
                    if let Some(st) = self.iterators.get_mut(&id) {
                        st.last_returned = None;
                        st.next_idx = st.next_idx.saturating_sub(1);
                    }
                    return Ok(Some(CallOutcome::Returned(None)));
                }
                _ => {}
            }
        }
        // Map.Entry methods
        if self.heap.get(id).is_some_and(|o| {
            matches!(
                o.class.as_str(),
                "Ljava/util/Map$Entry;"
                    | "Ljava/util/AbstractMap$SimpleImmutableEntry;"
                    | "Ljava/util/AbstractMap$SimpleEntry;"
            )
        }) {
            match (name, proto) {
                ("getKey", "()Ljava/lang/Object;") => {
                    let v = self
                        .heap
                        .get(id)
                        .and_then(|o| {
                            o.fields
                                .get(&("Ljava/util/Map$Entry;".into(), "key".into()))
                        })
                        .cloned()
                        .unwrap_or(Value::Null);
                    return Ok(Some(CallOutcome::Returned(Some(v))));
                }
                ("getValue", "()Ljava/lang/Object;") => {
                    let v = self
                        .heap
                        .get(id)
                        .and_then(|o| {
                            o.fields
                                .get(&("Ljava/util/Map$Entry;".into(), "value".into()))
                        })
                        .cloned()
                        .unwrap_or(Value::Null);
                    return Ok(Some(CallOutcome::Returned(Some(v))));
                }
                _ => {}
            }
        }
        // List methods
        if self.lists.contains_key(&id) {
            match (name, proto) {
                ("add", "(Ljava/lang/Object;)Z") => {
                    let v = args.get(1).cloned().unwrap_or(Value::Null);
                    let list = self.lists.get_mut(&id).unwrap();
                    if list.len() >= MAX_COLLECTION_ITEMS {
                        return err("ArrayList exceeds item limit");
                    }
                    list.push(v);
                    return Ok(Some(CallOutcome::Returned(Some(Value::Int(1)))));
                }
                ("add", "(ILjava/lang/Object;)V") => {
                    let idx = args.get(1).map_or(0, Value::as_i32);
                    let v = args.get(2).cloned().unwrap_or(Value::Null);
                    let len = self.lists[&id].len();
                    if idx < 0 || (idx as usize) > len {
                        let exc = self.alloc_exception(
                            "Ljava/lang/IndexOutOfBoundsException;",
                            &format!("index={idx} size={len}"),
                        )?;
                        return Ok(Some(CallOutcome::Thrown(exc)));
                    }
                    if len >= MAX_COLLECTION_ITEMS {
                        return err("ArrayList exceeds item limit");
                    }
                    self.lists.get_mut(&id).unwrap().insert(idx as usize, v);
                    return Ok(Some(CallOutcome::Returned(None)));
                }
                ("get", "(I)Ljava/lang/Object;") => {
                    let idx = args.get(1).map_or(0, Value::as_i32);
                    let list = &self.lists[&id];
                    if idx < 0 || (idx as usize) >= list.len() {
                        let exc = self.alloc_exception(
                            "Ljava/lang/IndexOutOfBoundsException;",
                            &format!("index={idx} size={}", list.len()),
                        )?;
                        return Ok(Some(CallOutcome::Thrown(exc)));
                    }
                    return Ok(Some(CallOutcome::Returned(Some(
                        list[idx as usize].clone(),
                    ))));
                }
                ("set", "(ILjava/lang/Object;)Ljava/lang/Object;") => {
                    let idx = args.get(1).map_or(0, Value::as_i32);
                    let v = args.get(2).cloned().unwrap_or(Value::Null);
                    let len = self.lists[&id].len();
                    if idx < 0 || (idx as usize) >= len {
                        let exc = self.alloc_exception(
                            "Ljava/lang/IndexOutOfBoundsException;",
                            &format!("index={idx} size={len}"),
                        )?;
                        return Ok(Some(CallOutcome::Thrown(exc)));
                    }
                    let prev =
                        std::mem::replace(&mut self.lists.get_mut(&id).unwrap()[idx as usize], v);
                    return Ok(Some(CallOutcome::Returned(Some(prev))));
                }
                ("remove", "(I)Ljava/lang/Object;") => {
                    let idx = args.get(1).map_or(0, Value::as_i32);
                    let len = self.lists[&id].len();
                    if idx < 0 || (idx as usize) >= len {
                        let exc = self.alloc_exception(
                            "Ljava/lang/IndexOutOfBoundsException;",
                            &format!("index={idx} size={len}"),
                        )?;
                        return Ok(Some(CallOutcome::Thrown(exc)));
                    }
                    let prev = self.lists.get_mut(&id).unwrap().remove(idx as usize);
                    return Ok(Some(CallOutcome::Returned(Some(prev))));
                }
                ("remove", "(Ljava/lang/Object;)Z") => {
                    let target = args.get(1).cloned().unwrap_or(Value::Null);
                    let list = self.lists.get_mut(&id).unwrap();
                    let removed = if let Some(pos) = list.iter().position(|x| x.same_ref(&target)) {
                        list.remove(pos);
                        1
                    } else {
                        0
                    };
                    return Ok(Some(CallOutcome::Returned(Some(Value::Int(removed)))));
                }
                ("size", "()I") => {
                    return Ok(Some(CallOutcome::Returned(Some(Value::Int(
                        self.lists[&id].len() as i32,
                    )))));
                }
                ("isEmpty", "()Z") => {
                    return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(
                        self.lists[&id].is_empty(),
                    ))))));
                }
                ("contains", "(Ljava/lang/Object;)Z") => {
                    let target = args.get(1).cloned().unwrap_or(Value::Null);
                    let found = self.lists[&id].iter().any(|x| x.same_ref(&target));
                    return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(
                        found,
                    ))))));
                }
                ("indexOf", "(Ljava/lang/Object;)I") => {
                    let target = args.get(1).cloned().unwrap_or(Value::Null);
                    let pos = self.lists[&id]
                        .iter()
                        .position(|x| x.same_ref(&target))
                        .map_or(-1, |i| i as i32);
                    return Ok(Some(CallOutcome::Returned(Some(Value::Int(pos)))));
                }
                ("clear", "()V") => {
                    self.lists.get_mut(&id).unwrap().clear();
                    return Ok(Some(CallOutcome::Returned(None)));
                }
                ("toArray", "()[Ljava/lang/Object;") => {
                    let snap = self.lists[&id].clone();
                    let aid = self.alloc_array("[Ljava/lang/Object;", snap.len())?;
                    self.arrays[aid].items = snap;
                    return Ok(Some(CallOutcome::Returned(Some(Value::Arr(aid)))));
                }
                ("iterator", "()Ljava/util/Iterator;") => {
                    let iid = self.alloc("Ljava/util/Iterator;")?;
                    self.iterators.insert(
                        iid,
                        IterState {
                            kind: IterKind::List(id),
                            next_idx: 0,
                            last_returned: None,
                        },
                    );
                    return Ok(Some(CallOutcome::Returned(Some(Value::Obj(iid)))));
                }
                ("equals", "(Ljava/lang/Object;)Z") => {
                    let other = args.get(1).unwrap_or(&Value::Null);
                    let eq = self.values_equal(&Value::Obj(id), other, 0);
                    return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(eq))))));
                }
                ("hashCode", "()I") => {
                    let h = self.value_hash(&Value::Obj(id), 0);
                    return Ok(Some(CallOutcome::Returned(Some(Value::Int(h)))));
                }
                ("toString", "()Ljava/lang/String;") => {
                    let s = self.format_collection_value(&Value::Obj(id), 0);
                    return Ok(Some(CallOutcome::Returned(Some(Value::Str(s)))));
                }
                _ => {}
            }
        }
        // Set methods
        if self.sets.contains_key(&id) {
            match (name, proto) {
                ("add", "(Ljava/lang/Object;)Z") => {
                    let v = args.get(1).cloned().unwrap_or(Value::Null);
                    let set = self.sets.get_mut(&id).unwrap();
                    if set.iter().any(|x| x.same_ref(&v)) {
                        return Ok(Some(CallOutcome::Returned(Some(Value::Int(0)))));
                    }
                    if set.len() >= MAX_COLLECTION_ITEMS {
                        return err("HashSet exceeds item limit");
                    }
                    set.push(v);
                    return Ok(Some(CallOutcome::Returned(Some(Value::Int(1)))));
                }
                ("remove", "(Ljava/lang/Object;)Z") => {
                    let target = args.get(1).cloned().unwrap_or(Value::Null);
                    let set = self.sets.get_mut(&id).unwrap();
                    let removed = if let Some(pos) = set.iter().position(|x| x.same_ref(&target)) {
                        set.remove(pos);
                        1
                    } else {
                        0
                    };
                    return Ok(Some(CallOutcome::Returned(Some(Value::Int(removed)))));
                }
                ("contains", "(Ljava/lang/Object;)Z") => {
                    let target = args.get(1).cloned().unwrap_or(Value::Null);
                    let found = self.sets[&id].iter().any(|x| x.same_ref(&target));
                    return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(
                        found,
                    ))))));
                }
                ("size", "()I") => {
                    return Ok(Some(CallOutcome::Returned(Some(Value::Int(
                        self.sets[&id].len() as i32,
                    )))));
                }
                ("isEmpty", "()Z") => {
                    return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(
                        self.sets[&id].is_empty(),
                    ))))));
                }
                ("clear", "()V") => {
                    self.sets.get_mut(&id).unwrap().clear();
                    return Ok(Some(CallOutcome::Returned(None)));
                }
                ("toArray", "()[Ljava/lang/Object;") => {
                    let snap = self.sets[&id].clone();
                    let aid = self.alloc_array("[Ljava/lang/Object;", snap.len())?;
                    self.arrays[aid].items = snap;
                    return Ok(Some(CallOutcome::Returned(Some(Value::Arr(aid)))));
                }
                ("iterator", "()Ljava/util/Iterator;") => {
                    let iid = self.alloc("Ljava/util/Iterator;")?;
                    self.iterators.insert(
                        iid,
                        IterState {
                            kind: IterKind::Set(id),
                            next_idx: 0,
                            last_returned: None,
                        },
                    );
                    return Ok(Some(CallOutcome::Returned(Some(Value::Obj(iid)))));
                }
                ("equals", "(Ljava/lang/Object;)Z") => {
                    let other = args.get(1).unwrap_or(&Value::Null);
                    let eq = self.values_equal(&Value::Obj(id), other, 0);
                    return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(eq))))));
                }
                ("hashCode", "()I") => {
                    let h = self.value_hash(&Value::Obj(id), 0);
                    return Ok(Some(CallOutcome::Returned(Some(Value::Int(h)))));
                }
                ("toString", "()Ljava/lang/String;") => {
                    let s = self.format_collection_value(&Value::Obj(id), 0);
                    return Ok(Some(CallOutcome::Returned(Some(Value::Str(s)))));
                }
                _ => {}
            }
        }
        // Deque methods (ArrayDeque / Deque / Queue / Collection)
        if self.deques.contains_key(&id) {
            return self.handle_deque_op(id, name, proto, args);
        }
        // Map methods
        if self.maps.contains_key(&id) {
            match (name, proto) {
                (
                    "put",
                    "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;"
                    | "(Ljava/lang/Enum;Ljava/lang/Object;)Ljava/lang/Object;",
                ) => {
                    let k = args.get(1).cloned().unwrap_or(Value::Null);
                    let v = args.get(2).cloned().unwrap_or(Value::Null);
                    let map = self.maps.get_mut(&id).unwrap();
                    if let Some((_, existing)) = map.iter_mut().find(|(ek, _)| ek.same_ref(&k)) {
                        let prev = std::mem::replace(existing, v);
                        return Ok(Some(CallOutcome::Returned(Some(prev))));
                    }
                    if map.len() >= MAX_COLLECTION_ITEMS {
                        return err("HashMap exceeds item limit");
                    }
                    map.push((k, v));
                    return Ok(Some(CallOutcome::Returned(Some(Value::Null))));
                }
                ("putIfAbsent", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;") => {
                    let k = args.get(1).cloned().unwrap_or(Value::Null);
                    let v = args.get(2).cloned().unwrap_or(Value::Null);
                    let map = self.maps.get_mut(&id).unwrap();
                    if let Some((_, existing)) = map.iter().find(|(ek, _)| ek.same_ref(&k)) {
                        return Ok(Some(CallOutcome::Returned(Some(existing.clone()))));
                    }
                    if map.len() >= MAX_COLLECTION_ITEMS {
                        return err("HashMap exceeds item limit");
                    }
                    map.push((k, v));
                    return Ok(Some(CallOutcome::Returned(Some(Value::Null))));
                }
                ("get", "(Ljava/lang/Object;)Ljava/lang/Object;") => {
                    let k = args.get(1).cloned().unwrap_or(Value::Null);
                    let val = self.maps[&id]
                        .iter()
                        .find(|(ek, _)| ek.same_ref(&k))
                        .map_or(Value::Null, |(_, v)| v.clone());
                    return Ok(Some(CallOutcome::Returned(Some(val))));
                }
                ("getOrDefault", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;") => {
                    let k = args.get(1).cloned().unwrap_or(Value::Null);
                    let def = args.get(2).cloned().unwrap_or(Value::Null);
                    let val = self.maps[&id]
                        .iter()
                        .find(|(ek, _)| ek.same_ref(&k))
                        .map_or(def, |(_, v)| v.clone());
                    return Ok(Some(CallOutcome::Returned(Some(val))));
                }
                ("containsKey", "(Ljava/lang/Object;)Z") => {
                    let k = args.get(1).cloned().unwrap_or(Value::Null);
                    let found = self.maps[&id].iter().any(|(ek, _)| ek.same_ref(&k));
                    return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(
                        found,
                    ))))));
                }
                ("containsValue", "(Ljava/lang/Object;)Z") => {
                    let v = args.get(1).cloned().unwrap_or(Value::Null);
                    let found = self.maps[&id].iter().any(|(_, ev)| ev.same_ref(&v));
                    return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(
                        found,
                    ))))));
                }
                ("remove", "(Ljava/lang/Object;)Ljava/lang/Object;") => {
                    let k = args.get(1).cloned().unwrap_or(Value::Null);
                    let map = self.maps.get_mut(&id).unwrap();
                    let prev = if let Some(pos) = map.iter().position(|(ek, _)| ek.same_ref(&k)) {
                        map.remove(pos).1
                    } else {
                        Value::Null
                    };
                    return Ok(Some(CallOutcome::Returned(Some(prev))));
                }
                ("size", "()I") => {
                    return Ok(Some(CallOutcome::Returned(Some(Value::Int(
                        self.maps[&id].len() as i32,
                    )))));
                }
                ("isEmpty", "()Z") => {
                    return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(
                        self.maps[&id].is_empty(),
                    ))))));
                }
                ("clear", "()V") => {
                    self.maps.get_mut(&id).unwrap().clear();
                    return Ok(Some(CallOutcome::Returned(None)));
                }
                ("putAll", "(Ljava/util/Map;)V") => {
                    if let Some(Value::Obj(src)) = args.get(1)
                        && let Some(src_entries) = self.maps.get(src).cloned()
                    {
                        let map = self.maps.get_mut(&id).unwrap();
                        for (k, v) in src_entries {
                            if let Some((_, existing)) =
                                map.iter_mut().find(|(ek, _)| ek.same_ref(&k))
                            {
                                *existing = v;
                            } else if map.len() < MAX_COLLECTION_ITEMS {
                                map.push((k, v));
                            } else {
                                return err("HashMap exceeds item limit");
                            }
                        }
                    }
                    return Ok(Some(CallOutcome::Returned(None)));
                }
                ("keySet", "()Ljava/util/Set;") => {
                    let keys: Vec<Value> = self.maps[&id].iter().map(|(k, _)| k.clone()).collect();
                    let sid = self.alloc("Ljava/util/HashSet;")?;
                    self.sets.insert(sid, keys);
                    return Ok(Some(CallOutcome::Returned(Some(Value::Obj(sid)))));
                }
                ("values", "()Ljava/util/Collection;") => {
                    let vals: Vec<Value> = self.maps[&id].iter().map(|(_, v)| v.clone()).collect();
                    let lid = self.alloc("Ljava/util/ArrayList;")?;
                    self.lists.insert(lid, vals);
                    return Ok(Some(CallOutcome::Returned(Some(Value::Obj(lid)))));
                }
                ("entrySet", "()Ljava/util/Set;") => {
                    let entries = self.maps[&id].clone();
                    let mut entry_objs = Vec::with_capacity(entries.len());
                    for (k, v) in entries {
                        let eid = self.alloc("Ljava/util/Map$Entry;")?;
                        if let Some(obj) = self.heap.get_mut(eid) {
                            let cls = "Ljava/util/Map$Entry;".to_owned();
                            obj.fields.insert((cls.clone(), "key".into()), k);
                            obj.fields.insert((cls, "value".into()), v);
                        }
                        entry_objs.push(Value::Obj(eid));
                    }
                    let sid = self.alloc("Ljava/util/HashSet;")?;
                    self.sets.insert(sid, entry_objs);
                    return Ok(Some(CallOutcome::Returned(Some(Value::Obj(sid)))));
                }
                ("equals", "(Ljava/lang/Object;)Z") => {
                    let other = args.get(1).unwrap_or(&Value::Null);
                    let eq = self.values_equal(&Value::Obj(id), other, 0);
                    return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(eq))))));
                }
                ("hashCode", "()I") => {
                    let h = self.value_hash(&Value::Obj(id), 0);
                    return Ok(Some(CallOutcome::Returned(Some(Value::Int(h)))));
                }
                ("toString", "()Ljava/lang/String;") => {
                    let s = self.format_collection_value(&Value::Obj(id), 0);
                    return Ok(Some(CallOutcome::Returned(Some(Value::Str(s)))));
                }
                _ => {}
            }
        }
        let _ = (caller_class, caller_method, caller_pc);
        Ok(None)
    }

    #[inline(never)]
    fn handle_deque_op(
        &mut self,
        id: usize,
        name: &str,
        proto: &str,
        args: &[Value],
    ) -> Result<Option<CallOutcome>, ProbeError> {
        let reject_null = |vm: &mut Self, msg: &str| -> Result<Option<CallOutcome>, ProbeError> {
            let exc = vm.alloc_exception("Ljava/lang/NullPointerException;", msg)?;
            Ok(Some(CallOutcome::Thrown(exc)))
        };
        let empty_exc = |vm: &mut Self, msg: &str| -> Result<Option<CallOutcome>, ProbeError> {
            let exc = vm.alloc_exception("Ljava/util/NoSuchElementException;", msg)?;
            Ok(Some(CallOutcome::Thrown(exc)))
        };
        match (name, proto) {
            ("add" | "offer" | "offerLast", "(Ljava/lang/Object;)Z") => {
                let v = args.get(1).cloned().unwrap_or(Value::Null);
                if v.is_null_ref() {
                    return reject_null(self, "ArrayDeque/Queue does not allow null elements");
                }
                let cap = self
                    .blocking_queue_caps
                    .get(&id)
                    .copied()
                    .unwrap_or(MAX_COLLECTION_ITEMS);
                let is_bq = self.blocking_queue_caps.contains_key(&id);
                let cur_len = self.deques[&id].len();
                if cur_len >= cap {
                    if is_bq && name == "offer" {
                        return Ok(Some(CallOutcome::Returned(Some(Value::Int(0)))));
                    }
                    if is_bq {
                        let exc = self
                            .alloc_exception("Ljava/lang/IllegalStateException;", "Queue full")?;
                        return Ok(Some(CallOutcome::Thrown(exc)));
                    }
                    return err("ArrayDeque exceeds item limit");
                }
                self.deques.get_mut(&id).unwrap().push_back(v);
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(1)))));
            }
            ("put", "(Ljava/lang/Object;)V") if self.blocking_queue_caps.contains_key(&id) => {
                let v = args.get(1).cloned().unwrap_or(Value::Null);
                if v.is_null_ref() {
                    return reject_null(self, "LinkedBlockingQueue.put null");
                }
                let cap = self.blocking_queue_caps[&id];
                if self.deques[&id].len() >= cap {
                    let exc = self.alloc_exception(
                        "Ljava/lang/IllegalStateException;",
                        "LinkedBlockingQueue full in single-threaded probe",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                }
                self.deques.get_mut(&id).unwrap().push_back(v);
                return Ok(Some(CallOutcome::Returned(None)));
            }
            ("offer", "(Ljava/lang/Object;JLjava/util/concurrent/TimeUnit;)Z")
                if self.blocking_queue_caps.contains_key(&id) =>
            {
                let v = args.get(1).cloned().unwrap_or(Value::Null);
                if v.is_null_ref() {
                    return reject_null(self, "LinkedBlockingQueue.offer null");
                }
                let cap = self.blocking_queue_caps[&id];
                if self.deques[&id].len() >= cap {
                    return Ok(Some(CallOutcome::Returned(Some(Value::Int(0)))));
                }
                self.deques.get_mut(&id).unwrap().push_back(v);
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(1)))));
            }
            ("poll", "(JLjava/util/concurrent/TimeUnit;)Ljava/lang/Object;")
                if self.blocking_queue_caps.contains_key(&id) =>
            {
                let v = self
                    .deques
                    .get_mut(&id)
                    .unwrap()
                    .pop_front()
                    .unwrap_or(Value::Null);
                return Ok(Some(CallOutcome::Returned(Some(v))));
            }
            ("remainingCapacity", "()I") if self.blocking_queue_caps.contains_key(&id) => {
                let cap = self.blocking_queue_caps[&id];
                let rem = cap.saturating_sub(self.deques[&id].len()) as i32;
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(rem)))));
            }
            ("drainTo", "(Ljava/util/Collection;)I" | "(Ljava/util/Collection;I)I")
                if self.blocking_queue_caps.contains_key(&id) =>
            {
                let Some(Value::Obj(dst)) = args.get(1) else {
                    return reject_null(self, "LinkedBlockingQueue.drainTo null");
                };
                let dst = *dst;
                let max_n = if proto == "(Ljava/util/Collection;I)I" {
                    args.get(2).map_or(0, Value::as_i32).max(0) as usize
                } else {
                    usize::MAX
                };
                let mut drained = Vec::new();
                if let Some(q) = self.deques.get_mut(&id) {
                    while drained.len() < max_n
                        && let Some(item) = q.pop_front()
                    {
                        drained.push(item);
                    }
                }
                let n = drained.len() as i32;
                if let Some(list) = self.lists.get_mut(&dst) {
                    if list.len().saturating_add(drained.len()) > MAX_COLLECTION_ITEMS {
                        return err("drainTo target list exceeds item limit");
                    }
                    list.extend(drained);
                } else if let Some(set) = self.sets.get_mut(&dst) {
                    for item in drained {
                        if !set.iter().any(|x| x.same_ref(&item)) {
                            if set.len() >= MAX_COLLECTION_ITEMS {
                                return err("drainTo target set exceeds item limit");
                            }
                            set.push(item);
                        }
                    }
                } else if let Some(dq) = self.deques.get_mut(&dst) {
                    if dq.len().saturating_add(drained.len()) > MAX_COLLECTION_ITEMS {
                        return err("drainTo target queue exceeds item limit");
                    }
                    dq.extend(drained);
                }
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(n)))));
            }
            ("addLast", "(Ljava/lang/Object;)V") => {
                let v = args.get(1).cloned().unwrap_or(Value::Null);
                if v.is_null_ref() {
                    return reject_null(self, "ArrayDeque does not allow null elements");
                }
                let deque = self.deques.get_mut(&id).unwrap();
                if deque.len() >= MAX_COLLECTION_ITEMS {
                    return err("ArrayDeque exceeds item limit");
                }
                deque.push_back(v);
                return Ok(Some(CallOutcome::Returned(None)));
            }
            ("addFirst" | "push", "(Ljava/lang/Object;)V") => {
                let v = args.get(1).cloned().unwrap_or(Value::Null);
                if v.is_null_ref() {
                    return reject_null(self, "ArrayDeque does not allow null elements");
                }
                let deque = self.deques.get_mut(&id).unwrap();
                if deque.len() >= MAX_COLLECTION_ITEMS {
                    return err("ArrayDeque exceeds item limit");
                }
                deque.push_front(v);
                return Ok(Some(CallOutcome::Returned(None)));
            }
            ("offerFirst", "(Ljava/lang/Object;)Z") => {
                let v = args.get(1).cloned().unwrap_or(Value::Null);
                if v.is_null_ref() {
                    return reject_null(self, "ArrayDeque does not allow null elements");
                }
                let deque = self.deques.get_mut(&id).unwrap();
                if deque.len() >= MAX_COLLECTION_ITEMS {
                    return err("ArrayDeque exceeds item limit");
                }
                deque.push_front(v);
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(1)))));
            }
            ("remove" | "removeFirst" | "pop", "()Ljava/lang/Object;") => {
                return match self.deques.get_mut(&id).unwrap().pop_front() {
                    Some(v) => Ok(Some(CallOutcome::Returned(Some(v)))),
                    None => empty_exc(self, "ArrayDeque is empty"),
                };
            }
            ("removeLast", "()Ljava/lang/Object;") => {
                return match self.deques.get_mut(&id).unwrap().pop_back() {
                    Some(v) => Ok(Some(CallOutcome::Returned(Some(v)))),
                    None => empty_exc(self, "ArrayDeque is empty"),
                };
            }
            ("poll" | "pollFirst", "()Ljava/lang/Object;") => {
                let v = self
                    .deques
                    .get_mut(&id)
                    .unwrap()
                    .pop_front()
                    .unwrap_or(Value::Null);
                return Ok(Some(CallOutcome::Returned(Some(v))));
            }
            ("take", "()Ljava/lang/Object;") if self.blocking_queue_caps.contains_key(&id) => {
                if let Some(v) = self.deques.get_mut(&id).unwrap().pop_front() {
                    return Ok(Some(CallOutcome::Returned(Some(v))));
                }
                return Ok(None);
            }
            ("pollLast", "()Ljava/lang/Object;") => {
                let v = self
                    .deques
                    .get_mut(&id)
                    .unwrap()
                    .pop_back()
                    .unwrap_or(Value::Null);
                return Ok(Some(CallOutcome::Returned(Some(v))));
            }
            ("element" | "getFirst", "()Ljava/lang/Object;") => {
                return match self.deques[&id].front().cloned() {
                    Some(v) => Ok(Some(CallOutcome::Returned(Some(v)))),
                    None => empty_exc(self, "ArrayDeque is empty"),
                };
            }
            ("getLast", "()Ljava/lang/Object;") => {
                return match self.deques[&id].back().cloned() {
                    Some(v) => Ok(Some(CallOutcome::Returned(Some(v)))),
                    None => empty_exc(self, "ArrayDeque is empty"),
                };
            }
            ("peek" | "peekFirst", "()Ljava/lang/Object;") => {
                let v = self.deques[&id].front().cloned().unwrap_or(Value::Null);
                return Ok(Some(CallOutcome::Returned(Some(v))));
            }
            ("peekLast", "()Ljava/lang/Object;") => {
                let v = self.deques[&id].back().cloned().unwrap_or(Value::Null);
                return Ok(Some(CallOutcome::Returned(Some(v))));
            }
            ("remove" | "removeFirstOccurrence", "(Ljava/lang/Object;)Z") => {
                let target = args.get(1).cloned().unwrap_or(Value::Null);
                let removed = if target.is_null_ref() {
                    0
                } else {
                    let deque = self.deques.get_mut(&id).unwrap();
                    if let Some(pos) = deque.iter().position(|x| x.same_ref(&target)) {
                        deque.remove(pos);
                        1
                    } else {
                        0
                    }
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(removed)))));
            }
            ("removeLastOccurrence", "(Ljava/lang/Object;)Z") => {
                let target = args.get(1).cloned().unwrap_or(Value::Null);
                let removed = if target.is_null_ref() {
                    0
                } else {
                    let deque = self.deques.get_mut(&id).unwrap();
                    if let Some(pos) = deque.iter().rposition(|x| x.same_ref(&target)) {
                        deque.remove(pos);
                        1
                    } else {
                        0
                    }
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(removed)))));
            }
            ("contains", "(Ljava/lang/Object;)Z") => {
                let target = args.get(1).cloned().unwrap_or(Value::Null);
                let found =
                    !target.is_null_ref() && self.deques[&id].iter().any(|x| x.same_ref(&target));
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(
                    found,
                ))))));
            }
            ("size", "()I") => {
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(
                    self.deques[&id].len() as i32,
                )))));
            }
            ("isEmpty", "()Z") => {
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(
                    self.deques[&id].is_empty(),
                ))))));
            }
            ("clear", "()V") => {
                self.deques.get_mut(&id).unwrap().clear();
                return Ok(Some(CallOutcome::Returned(None)));
            }
            ("toArray", "()[Ljava/lang/Object;") => {
                let snap: Vec<Value> = self.deques[&id].iter().cloned().collect();
                let aid = self.alloc_array("[Ljava/lang/Object;", snap.len())?;
                self.arrays[aid].items = snap;
                return Ok(Some(CallOutcome::Returned(Some(Value::Arr(aid)))));
            }
            ("iterator", "()Ljava/util/Iterator;") => {
                let iid = self.alloc("Ljava/util/Iterator;")?;
                self.iterators.insert(
                    iid,
                    IterState {
                        kind: IterKind::Deque(id),
                        next_idx: 0,
                        last_returned: None,
                    },
                );
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(iid)))));
            }
            ("toString", "()Ljava/lang/String;") => {
                let s = self.format_collection_value(&Value::Obj(id), 0);
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(s)))));
            }
            _ => {}
        }
        Ok(None)
    }

    fn ensure_content_resolver(&mut self) -> Result<usize, ProbeError> {
        if let Some(existing) = self.content_resolver_obj {
            return Ok(existing);
        }
        let id = self.alloc("Landroid/content/ContentResolver;")?;
        self.content_resolver_obj = Some(id);
        self.record_call(format!("hook Context.getContentResolver() -> obj#{id}"));
        Ok(id)
    }

    fn ensure_launcher_intent(&mut self) -> Result<usize, ProbeError> {
        if let Some(existing) = self.launcher_intent_obj {
            return Ok(existing);
        }
        let iid = self.alloc("Landroid/content/Intent;")?;
        let bid = self.alloc("Landroid/os/Bundle;")?;
        self.maps.insert(bid, Vec::new());
        if let Some(obj) = self.heap.get_mut(iid) {
            let cls = "Landroid/content/Intent;".to_owned();
            obj.fields.insert(
                (cls.clone(), "action".into()),
                Value::Str("android.intent.action.MAIN".into()),
            );
            obj.fields
                .insert((cls.clone(), "flags".into()), Value::Int(0));
            obj.fields.insert((cls, "extras".into()), Value::Obj(bid));
        }
        self.launcher_intent_obj = Some(iid);
        self.record_call(format!("hook Activity.getIntent() -> obj#{iid}"));
        Ok(iid)
    }

    #[inline(never)]
    fn handle_intent_op(
        &mut self,
        name: &str,
        proto: &str,
        args: &[Value],
    ) -> Result<Option<CallOutcome>, ProbeError> {
        let cls = "Landroid/content/Intent;".to_owned();
        let Some(Value::Obj(id)) = args.first() else {
            let exc = self.alloc_exception("Ljava/lang/NullPointerException;", "Intent on null")?;
            return Ok(Some(CallOutcome::Thrown(exc)));
        };
        let id = *id;
        match (name, proto) {
            ("<init>", "()V") | ("<init>", "(Ljava/lang/String;)V") => {
                let bid = self.alloc("Landroid/os/Bundle;")?;
                self.maps.insert(bid, Vec::new());
                if let Some(obj) = self.heap.get_mut(id) {
                    if proto == "(Ljava/lang/String;)V" {
                        let act = args.get(1).cloned().unwrap_or(Value::Null);
                        obj.fields.insert((cls.clone(), "action".into()), act);
                    }
                    obj.fields
                        .insert((cls.clone(), "flags".into()), Value::Int(0));
                    obj.fields.insert((cls, "extras".into()), Value::Obj(bid));
                }
                return Ok(Some(CallOutcome::Returned(None)));
            }
            ("getAction", "()Ljava/lang/String;") => {
                let v = self
                    .heap
                    .get(id)
                    .and_then(|o| o.fields.get(&(cls, "action".into())))
                    .cloned()
                    .unwrap_or(Value::Null);
                return Ok(Some(CallOutcome::Returned(Some(v))));
            }
            ("getData", "()Landroid/net/Uri;") | ("getCategories", "()Ljava/util/Set;") => {
                return Ok(Some(CallOutcome::Returned(Some(Value::Null))));
            }
            ("setPackage", "(Ljava/lang/String;)Landroid/content/Intent;") => {
                let p = args.get(1).cloned().unwrap_or(Value::Null);
                if let Some(obj) = self.heap.get_mut(id) {
                    obj.fields.insert((cls, "package".into()), p);
                }
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            ("getPackage", "()Ljava/lang/String;") => {
                let p = self
                    .heap
                    .get(id)
                    .and_then(|o| o.fields.get(&(cls, "package".into())))
                    .cloned()
                    .unwrap_or(Value::Null);
                return Ok(Some(CallOutcome::Returned(Some(p))));
            }
            ("getFlags", "()I") => {
                let f = self
                    .heap
                    .get(id)
                    .and_then(|o| o.fields.get(&(cls, "flags".into())))
                    .map_or(0, Value::as_i32);
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(f)))));
            }
            ("setFlags", "(I)Landroid/content/Intent;") => {
                let f = args.get(1).map_or(0, Value::as_i32);
                if let Some(obj) = self.heap.get_mut(id) {
                    obj.fields.insert((cls, "flags".into()), Value::Int(f));
                }
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            ("addFlags", "(I)Landroid/content/Intent;") => {
                let f = args.get(1).map_or(0, Value::as_i32);
                if let Some(obj) = self.heap.get_mut(id) {
                    let cur = obj
                        .fields
                        .get(&(cls.clone(), "flags".into()))
                        .map_or(0, Value::as_i32);
                    obj.fields
                        .insert((cls, "flags".into()), Value::Int(cur | f));
                }
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            ("getExtras", "()Landroid/os/Bundle;") => {
                let v = self
                    .heap
                    .get(id)
                    .and_then(|o| o.fields.get(&(cls, "extras".into())))
                    .cloned()
                    .unwrap_or(Value::Null);
                return Ok(Some(CallOutcome::Returned(Some(v))));
            }
            ("hasExtra", "(Ljava/lang/String;)Z") => {
                let key = args.get(1).cloned().unwrap_or(Value::Null);
                let found = self
                    .heap
                    .get(id)
                    .and_then(|o| o.fields.get(&(cls, "extras".into())))
                    .and_then(|v| match v {
                        Value::Obj(bid) => self.maps.get(bid),
                        _ => None,
                    })
                    .is_some_and(|m| m.iter().any(|(k, _)| k.same_ref(&key)));
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(
                    found,
                ))))));
            }
            ("getStringExtra", "(Ljava/lang/String;)Ljava/lang/String;") => {
                let key = args.get(1).cloned().unwrap_or(Value::Null);
                let v = self
                    .heap
                    .get(id)
                    .and_then(|o| o.fields.get(&(cls, "extras".into())))
                    .and_then(|v| match v {
                        Value::Obj(bid) => self.maps.get(bid),
                        _ => None,
                    })
                    .and_then(|m| m.iter().find(|(k, _)| k.same_ref(&key)))
                    .map(|(_, val)| val.clone())
                    .unwrap_or(Value::Null);
                return Ok(Some(CallOutcome::Returned(Some(v))));
            }
            ("getIntExtra", "(Ljava/lang/String;I)I") => {
                let key = args.get(1).cloned().unwrap_or(Value::Null);
                let def = args.get(2).map_or(0, Value::as_i32);
                let v = self
                    .heap
                    .get(id)
                    .and_then(|o| o.fields.get(&(cls, "extras".into())))
                    .and_then(|v| match v {
                        Value::Obj(bid) => self.maps.get(bid),
                        _ => None,
                    })
                    .and_then(|m| m.iter().find(|(k, _)| k.same_ref(&key)))
                    .map_or(def, |(_, val)| val.as_i32());
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(v)))));
            }
            ("getBooleanExtra", "(Ljava/lang/String;Z)Z") => {
                let key = args.get(1).cloned().unwrap_or(Value::Null);
                let def = args.get(2).is_some_and(|v| v.as_i32() != 0);
                let v = self
                    .heap
                    .get(id)
                    .and_then(|o| o.fields.get(&(cls, "extras".into())))
                    .and_then(|v| match v {
                        Value::Obj(bid) => self.maps.get(bid),
                        _ => None,
                    })
                    .and_then(|m| m.iter().find(|(k, _)| k.same_ref(&key)))
                    .map_or(def, |(_, val)| val.as_i32() != 0);
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(v))))));
            }
            ("getSerializableExtra", "(Ljava/lang/String;)Ljava/io/Serializable;") => {
                let key = args.get(1).cloned().unwrap_or(Value::Null);
                let v = self
                    .heap
                    .get(id)
                    .and_then(|o| o.fields.get(&(cls, "extras".into())))
                    .and_then(|v| match v {
                        Value::Obj(bid) => self.maps.get(bid),
                        _ => None,
                    })
                    .and_then(|m| m.iter().find(|(k, _)| k.same_ref(&key)))
                    .map(|(_, val)| val.clone())
                    .unwrap_or(Value::Null);
                return Ok(Some(CallOutcome::Returned(Some(v))));
            }
            (
                "getSerializableExtra",
                "(Ljava/lang/String;Ljava/lang/Class;)Ljava/io/Serializable;",
            ) => {
                let key = args.get(1).cloned().unwrap_or(Value::Null);
                let target_cls = match args.get(2) {
                    Some(Value::Class(desc)) => Some(desc.as_str()),
                    _ => None,
                };
                let found = self
                    .heap
                    .get(id)
                    .and_then(|o| o.fields.get(&(cls, "extras".into())))
                    .and_then(|v| match v {
                        Value::Obj(bid) => self.maps.get(bid),
                        _ => None,
                    })
                    .and_then(|m| m.iter().find(|(k, _)| k.same_ref(&key)))
                    .map(|(_, val)| val.clone());
                let out = match (found, target_cls) {
                    (Some(val), Some(target))
                        if self
                            .value_class_desc(&val)
                            .is_some_and(|sub| self.is_assignable_to(&sub, target)) =>
                    {
                        val
                    }
                    _ => Value::Null,
                };
                return Ok(Some(CallOutcome::Returned(Some(out))));
            }
            ("putExtra", _) if proto.ends_with(")Landroid/content/Intent;") && args.len() >= 3 => {
                let key = args[1].clone();
                let val = args[2].clone();
                let bid = self
                    .heap
                    .get(id)
                    .and_then(|o| o.fields.get(&(cls.clone(), "extras".into())))
                    .and_then(|v| match v {
                        Value::Obj(b) => Some(*b),
                        _ => None,
                    });
                let bid = if let Some(b) = bid {
                    b
                } else {
                    let b = self.alloc("Landroid/os/Bundle;")?;
                    self.maps.insert(b, Vec::new());
                    if let Some(obj) = self.heap.get_mut(id) {
                        obj.fields.insert((cls, "extras".into()), Value::Obj(b));
                    }
                    b
                };
                if let Some(m) = self.maps.get_mut(&bid) {
                    if let Some((_, existing)) = m.iter_mut().find(|(k, _)| k.same_ref(&key)) {
                        *existing = val;
                    } else if m.len() < MAX_COLLECTION_ITEMS {
                        m.push((key, val));
                    }
                }
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            _ => {}
        }
        Ok(None)
    }

    #[inline(never)]
    fn handle_regex_op(
        &mut self,
        class: &str,
        name: &str,
        proto: &str,
        args: &[Value],
    ) -> Result<Option<CallOutcome>, ProbeError> {
        if class == "Ljava/util/regex/Pattern;" {
            match (name, proto) {
                (
                    "compile",
                    "(Ljava/lang/String;)Ljava/util/regex/Pattern;"
                    | "(Ljava/lang/String;I)Ljava/util/regex/Pattern;",
                ) => {
                    let Some(Value::Str(pat)) = args.first() else {
                        let exc = self.alloc_exception(
                            "Ljava/lang/NullPointerException;",
                            "Pattern.compile(null)",
                        )?;
                        return Ok(Some(CallOutcome::Thrown(exc)));
                    };
                    let flags = if proto == "(Ljava/lang/String;I)Ljava/util/regex/Pattern;" {
                        args.get(1).map_or(0, Value::as_i32)
                    } else {
                        0
                    };
                    let compiled = match CompiledRegex::compile(pat, flags) {
                        Ok(c) => c,
                        Err(msg) => {
                            let exc = self.alloc_exception(
                                "Ljava/util/regex/PatternSyntaxException;",
                                &msg,
                            )?;
                            return Ok(Some(CallOutcome::Thrown(exc)));
                        }
                    };
                    let pid = self.alloc("Ljava/util/regex/Pattern;")?;
                    self.regex_patterns.insert(pid, compiled);
                    self.record_call(format!(
                        "hook Pattern.compile({pat:?}, {flags}) -> obj#{pid}"
                    ));
                    return Ok(Some(CallOutcome::Returned(Some(Value::Obj(pid)))));
                }
                ("matches", "(Ljava/lang/String;Ljava/lang/CharSequence;)Z") => {
                    let (Some(Value::Str(pat)), Some(Value::Str(input))) =
                        (args.first(), args.get(1))
                    else {
                        let exc = self.alloc_exception(
                            "Ljava/lang/NullPointerException;",
                            "Pattern.matches null",
                        )?;
                        return Ok(Some(CallOutcome::Thrown(exc)));
                    };
                    let compiled = match CompiledRegex::compile(pat, 0) {
                        Ok(c) => c,
                        Err(msg) => {
                            let exc = self.alloc_exception(
                                "Ljava/util/regex/PatternSyntaxException;",
                                &msg,
                            )?;
                            return Ok(Some(CallOutcome::Thrown(exc)));
                        }
                    };
                    let matched = compiled.full_match(input).is_some();
                    return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(
                        matched,
                    ))))));
                }
                ("quote", "(Ljava/lang/String;)Ljava/lang/String;") => {
                    let Some(Value::Str(s)) = args.first() else {
                        let exc = self.alloc_exception(
                            "Ljava/lang/NullPointerException;",
                            "Pattern.quote(null)",
                        )?;
                        return Ok(Some(CallOutcome::Thrown(exc)));
                    };
                    let mut out = String::from("\\Q");
                    out.push_str(&s.replace("\\E", "\\E\\\\E\\Q"));
                    out.push_str("\\E");
                    return Ok(Some(CallOutcome::Returned(Some(Value::Str(out)))));
                }
                ("pattern" | "toString", "()Ljava/lang/String;") => {
                    let Some(Value::Obj(pid)) = args.first() else {
                        return Ok(None);
                    };
                    let Some(re) = self.regex_patterns.get(pid) else {
                        return Ok(None);
                    };
                    return Ok(Some(CallOutcome::Returned(Some(Value::Str(
                        re.pattern.clone(),
                    )))));
                }
                ("flags", "()I") => {
                    let Some(Value::Obj(pid)) = args.first() else {
                        return Ok(None);
                    };
                    let Some(re) = self.regex_patterns.get(pid) else {
                        return Ok(None);
                    };
                    return Ok(Some(CallOutcome::Returned(Some(Value::Int(re.flags)))));
                }
                ("matcher", "(Ljava/lang/CharSequence;)Ljava/util/regex/Matcher;") => {
                    let Some(Value::Obj(pid)) = args.first() else {
                        return Ok(None);
                    };
                    let Some(Value::Str(input)) = args.get(1) else {
                        let exc = self.alloc_exception(
                            "Ljava/lang/NullPointerException;",
                            "Pattern.matcher(null)",
                        )?;
                        return Ok(Some(CallOutcome::Thrown(exc)));
                    };
                    if !self.regex_patterns.contains_key(pid) {
                        return Ok(None);
                    }
                    let mid = self.alloc("Ljava/util/regex/Matcher;")?;
                    self.regex_matchers.insert(
                        mid,
                        MatcherState {
                            pattern_id: *pid,
                            input: input.clone(),
                            search_pos: 0,
                            last_groups: None,
                        },
                    );
                    return Ok(Some(CallOutcome::Returned(Some(Value::Obj(mid)))));
                }
                (
                    "split",
                    "(Ljava/lang/CharSequence;)[Ljava/lang/String;"
                    | "(Ljava/lang/CharSequence;I)[Ljava/lang/String;",
                ) => {
                    let Some(Value::Obj(pid)) = args.first() else {
                        return Ok(None);
                    };
                    let Some(Value::Str(input)) = args.get(1) else {
                        let exc = self.alloc_exception(
                            "Ljava/lang/NullPointerException;",
                            "Pattern.split(null)",
                        )?;
                        return Ok(Some(CallOutcome::Thrown(exc)));
                    };
                    let limit = if proto == "(Ljava/lang/CharSequence;I)[Ljava/lang/String;" {
                        args.get(2).map_or(0, Value::as_i32)
                    } else {
                        0
                    };
                    let Some(re) = self.regex_patterns.get(pid) else {
                        return Ok(None);
                    };
                    let parts = re.split(input, limit);
                    let aid = self.alloc_array("[Ljava/lang/String;", parts.len())?;
                    self.arrays[aid].items = parts.into_iter().map(Value::Str).collect();
                    return Ok(Some(CallOutcome::Returned(Some(Value::Arr(aid)))));
                }
                _ => {}
            }
            return Ok(None);
        }
        // java.util.regex.Matcher
        let Some(Value::Obj(mid)) = args.first() else {
            let exc = self.alloc_exception("Ljava/lang/NullPointerException;", "Matcher null")?;
            return Ok(Some(CallOutcome::Thrown(exc)));
        };
        let mid = *mid;
        let Some(st_pid) = self.regex_matchers.get(&mid).map(|m| m.pattern_id) else {
            return Ok(None);
        };
        let Some(re) = self.regex_patterns.get(&st_pid).cloned() else {
            return Ok(None);
        };
        match (name, proto) {
            ("matches", "()Z") => {
                let input = self.regex_matchers[&mid].input.clone();
                let res = re.full_match(&input);
                let ok = res.is_some();
                if let Some(m) = self.regex_matchers.get_mut(&mid) {
                    m.last_groups = res;
                    m.search_pos = 0;
                }
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(ok))))));
            }
            ("lookingAt", "()Z") => {
                let input = self.regex_matchers[&mid].input.clone();
                let res = re.match_at(&input, 0);
                let ok = res.is_some();
                if let Some(m) = self.regex_matchers.get_mut(&mid) {
                    m.last_groups = res;
                    m.search_pos = 0;
                }
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(ok))))));
            }
            ("find", "()Z" | "(I)Z") => {
                let (input, start_char) = {
                    let m = &self.regex_matchers[&mid];
                    if proto == "(I)Z" {
                        let u16_idx = args.get(1).map_or(0, Value::as_i32);
                        let u16_len = m.input.encode_utf16().count();
                        if u16_idx < 0 || u16_idx as usize > u16_len {
                            let exc = self.alloc_exception(
                                "Ljava/lang/IndexOutOfBoundsException;",
                                "Illegal start index",
                            )?;
                            return Ok(Some(CallOutcome::Thrown(exc)));
                        }
                        (
                            m.input.clone(),
                            utf16_to_char_idx(&m.input, u16_idx as usize),
                        )
                    } else {
                        (m.input.clone(), m.search_pos)
                    }
                };
                let res = re.find_from(&input, start_char);
                let ok = res.is_some();
                if let Some(m) = self.regex_matchers.get_mut(&mid) {
                    if let Some(ref gs) = res
                        && let Some((_, end_c)) = gs[0]
                    {
                        m.search_pos = if end_c == start_char {
                            end_c + 1
                        } else {
                            end_c
                        };
                    }
                    m.last_groups = res;
                }
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(ok))))));
            }
            ("group", "()Ljava/lang/String;" | "(I)Ljava/lang/String;") => {
                let gi = if proto == "(I)Ljava/lang/String;" {
                    args.get(1).map_or(0, Value::as_i32)
                } else {
                    0
                };
                let (input, groups) = {
                    let m = &self.regex_matchers[&mid];
                    (m.input.clone(), m.last_groups.clone())
                };
                let Some(gs) = groups else {
                    let exc = self
                        .alloc_exception("Ljava/lang/IllegalStateException;", "No match found")?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                if gi < 0 || gi as usize >= gs.len() {
                    let exc = self.alloc_exception(
                        "Ljava/lang/IndexOutOfBoundsException;",
                        &format!("No group {gi}"),
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                }
                let out = gs[gi as usize].map_or(Value::Null, |(s, e)| {
                    let chars: Vec<char> = input.chars().collect();
                    let sliced: String = chars[s..e].iter().collect();
                    Value::Str(sliced)
                });
                return Ok(Some(CallOutcome::Returned(Some(out))));
            }
            ("groupCount", "()I") => {
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(
                    re.group_count as i32,
                )))));
            }
            ("start" | "end", "()I" | "(I)I") => {
                let gi = if proto == "(I)I" {
                    args.get(1).map_or(0, Value::as_i32)
                } else {
                    0
                };
                let (input, groups) = {
                    let m = &self.regex_matchers[&mid];
                    (m.input.clone(), m.last_groups.clone())
                };
                let Some(gs) = groups else {
                    let exc = self
                        .alloc_exception("Ljava/lang/IllegalStateException;", "No match found")?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                if gi < 0 || gi as usize >= gs.len() {
                    let exc = self.alloc_exception(
                        "Ljava/lang/IndexOutOfBoundsException;",
                        &format!("No group {gi}"),
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                }
                let idx = match gs[gi as usize] {
                    Some((s, e)) => {
                        let c = if name == "start" { s } else { e };
                        char_to_utf16_idx(&input, c) as i32
                    }
                    None => -1,
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(idx)))));
            }
            ("replaceAll" | "replaceFirst", "(Ljava/lang/String;)Ljava/lang/String;") => {
                let Some(Value::Str(rep)) = args.get(1) else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "Matcher.replace(null)",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let input = self.regex_matchers[&mid].input.clone();
                let out = re.replace(&input, rep, name == "replaceAll");
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(out)))));
            }
            ("reset", "()Ljava/util/regex/Matcher;") => {
                if let Some(m) = self.regex_matchers.get_mut(&mid) {
                    m.search_pos = 0;
                    m.last_groups = None;
                }
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(mid)))));
            }
            ("reset", "(Ljava/lang/CharSequence;)Ljava/util/regex/Matcher;") => {
                let Some(Value::Str(input)) = args.get(1) else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "Matcher.reset(null)",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                if let Some(m) = self.regex_matchers.get_mut(&mid) {
                    m.input = input.clone();
                    m.search_pos = 0;
                    m.last_groups = None;
                }
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(mid)))));
            }
            _ => {}
        }
        Ok(None)
    }

    #[inline(never)]
    fn handle_atomic_ref_array(
        &mut self,
        name: &str,
        proto: &str,
        args: &[Value],
    ) -> Result<Option<CallOutcome>, ProbeError> {
        let cls = "Ljava/util/concurrent/atomic/AtomicReferenceArray;".to_owned();
        let Some(Value::Obj(id)) = args.first() else {
            let exc = self.alloc_exception(
                "Ljava/lang/NullPointerException;",
                "AtomicReferenceArray null",
            )?;
            return Ok(Some(CallOutcome::Thrown(exc)));
        };
        let id = *id;
        if name == "<init>" {
            let aid = match proto {
                "(I)V" => {
                    let n = args.get(1).map_or(0, Value::as_i32);
                    if n < 0 {
                        let exc = self.alloc_exception(
                            "Ljava/lang/NegativeArraySizeException;",
                            &n.to_string(),
                        )?;
                        return Ok(Some(CallOutcome::Thrown(exc)));
                    }
                    self.alloc_array("[Ljava/lang/Object;", n as usize)?
                }
                "([Ljava/lang/Object;)V" => match args.get(1) {
                    Some(Value::Arr(src)) => {
                        let items = self.arrays[*src].items.clone();
                        let a = self.alloc_array("[Ljava/lang/Object;", items.len())?;
                        self.arrays[a].items = items;
                        a
                    }
                    _ => {
                        let exc = self.alloc_exception(
                            "Ljava/lang/NullPointerException;",
                            "AtomicReferenceArray(null)",
                        )?;
                        return Ok(Some(CallOutcome::Thrown(exc)));
                    }
                },
                _ => return Ok(None),
            };
            if let Some(obj) = self.heap.get_mut(id) {
                obj.fields.insert((cls, "arr".into()), Value::Arr(aid));
            }
            return Ok(Some(CallOutcome::Returned(None)));
        }
        let Some(Value::Arr(aid)) = self
            .heap
            .get(id)
            .and_then(|o| o.fields.get(&(cls, "arr".into())))
            .cloned()
        else {
            return Ok(None);
        };
        let check_idx = |vm: &mut Self, idx: i32| -> Result<Option<usize>, CallOutcome> {
            let len = vm.arrays[aid].items.len();
            if idx < 0 || idx as usize >= len {
                match vm.alloc_exception(
                    "Ljava/lang/IndexOutOfBoundsException;",
                    &format!("index {idx} len {len}"),
                ) {
                    Ok(exc) => return Err(CallOutcome::Thrown(exc)),
                    Err(_) => return Ok(None),
                }
            }
            Ok(Some(idx as usize))
        };
        match (name, proto) {
            ("length", "()I") => {
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(
                    self.arrays[aid].items.len() as i32,
                )))));
            }
            ("get", "(I)Ljava/lang/Object;") => {
                let idx = args.get(1).map_or(0, Value::as_i32);
                match check_idx(self, idx) {
                    Ok(Some(i)) => {
                        let v = self.arrays[aid].items[i].clone();
                        return Ok(Some(CallOutcome::Returned(Some(v))));
                    }
                    Err(out) => return Ok(Some(out)),
                    Ok(None) => return Ok(None),
                }
            }
            ("set" | "lazySet", "(ILjava/lang/Object;)V") => {
                let idx = args.get(1).map_or(0, Value::as_i32);
                let val = args.get(2).cloned().unwrap_or(Value::Null);
                match check_idx(self, idx) {
                    Ok(Some(i)) => {
                        self.arrays[aid].items[i] = val;
                        return Ok(Some(CallOutcome::Returned(None)));
                    }
                    Err(out) => return Ok(Some(out)),
                    Ok(None) => return Ok(None),
                }
            }
            ("getAndSet", "(ILjava/lang/Object;)Ljava/lang/Object;") => {
                let idx = args.get(1).map_or(0, Value::as_i32);
                let val = args.get(2).cloned().unwrap_or(Value::Null);
                match check_idx(self, idx) {
                    Ok(Some(i)) => {
                        let prev = std::mem::replace(&mut self.arrays[aid].items[i], val);
                        return Ok(Some(CallOutcome::Returned(Some(prev))));
                    }
                    Err(out) => return Ok(Some(out)),
                    Ok(None) => return Ok(None),
                }
            }
            ("compareAndSet", "(ILjava/lang/Object;Ljava/lang/Object;)Z") => {
                let idx = args.get(1).map_or(0, Value::as_i32);
                let expect = args.get(2).cloned().unwrap_or(Value::Null);
                let update = args.get(3).cloned().unwrap_or(Value::Null);
                match check_idx(self, idx) {
                    Ok(Some(i)) => {
                        let ok = self.arrays[aid].items[i].same_ref(&expect);
                        if ok {
                            self.arrays[aid].items[i] = update;
                        }
                        return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(ok))))));
                    }
                    Err(out) => return Ok(Some(out)),
                    Ok(None) => return Ok(None),
                }
            }
            _ => {}
        }
        Ok(None)
    }

    #[inline(never)]
    fn handle_atomic_scalar_field_updater(
        &mut self,
        class: &str,
        name: &str,
        proto: &str,
        args: &[Value],
    ) -> Result<Option<CallOutcome>, ProbeError> {
        let is_long = class == "Ljava/util/concurrent/atomic/AtomicLongFieldUpdater;";
        if name == "newUpdater" {
            let (Some(Value::Class(tcls)), Some(Value::Str(fname))) = (args.first(), args.get(1))
            else {
                let exc = self.alloc_exception(
                    "Ljava/lang/NullPointerException;",
                    "AtomicFieldUpdater.newUpdater null arg",
                )?;
                return Ok(Some(CallOutcome::Thrown(exc)));
            };
            let id = self.alloc(class)?;
            if let Some(obj) = self.heap.get_mut(id) {
                obj.fields.insert(
                    (class.to_owned(), "tclass".into()),
                    Value::Str(tcls.clone()),
                );
                obj.fields.insert(
                    (class.to_owned(), "fname".into()),
                    Value::Str(fname.clone()),
                );
            }
            self.record_call(format!("hook {}.newUpdater", class_name_dotted(class)));
            return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
        }
        let Some(Value::Obj(uid)) = args.first() else {
            let exc = self.alloc_exception(
                "Ljava/lang/NullPointerException;",
                "AtomicFieldUpdater null",
            )?;
            return Ok(Some(CallOutcome::Thrown(exc)));
        };
        let (Some(Value::Str(tcls)), Some(Value::Str(fname))) = (
            self.heap
                .get(*uid)
                .and_then(|o| o.fields.get(&(class.to_owned(), "tclass".into())))
                .cloned(),
            self.heap
                .get(*uid)
                .and_then(|o| o.fields.get(&(class.to_owned(), "fname".into())))
                .cloned(),
        ) else {
            return Ok(None);
        };
        let Some(Value::Obj(tid)) = args.get(1) else {
            let exc = self.alloc_exception(
                "Ljava/lang/NullPointerException;",
                "AtomicFieldUpdater target null",
            )?;
            return Ok(Some(CallOutcome::Thrown(exc)));
        };
        let key = (tcls, fname);
        let read_cur = |vm: &Self| -> u64 {
            match vm.heap.get(*tid).and_then(|o| o.fields.get(&key)) {
                Some(Value::Wide(w)) => *w,
                Some(Value::Int(i)) => *i as u64,
                _ => 0,
            }
        };
        let write_val = |vm: &mut Self, v: u64| {
            if let Some(obj) = vm.heap.get_mut(*tid) {
                obj.fields.insert(
                    key.clone(),
                    if is_long {
                        Value::Wide(v)
                    } else {
                        Value::Int(v as i32)
                    },
                );
            }
        };
        let ret_val = |v: u64| -> Value {
            if is_long {
                Value::Wide(v)
            } else {
                Value::Int(v as i32)
            }
        };
        match (name, proto) {
            ("get", _) => {
                return Ok(Some(CallOutcome::Returned(Some(ret_val(read_cur(self))))));
            }
            ("set" | "lazySet", _) => {
                let v = if is_long {
                    arg_wide(args, 2)
                } else {
                    args.get(2).map_or(0, Value::as_i32) as u64
                };
                write_val(self, v);
                return Ok(Some(CallOutcome::Returned(None)));
            }
            ("getAndSet", _) => {
                let prev = read_cur(self);
                let v = if is_long {
                    arg_wide(args, 2)
                } else {
                    args.get(2).map_or(0, Value::as_i32) as u64
                };
                write_val(self, v);
                return Ok(Some(CallOutcome::Returned(Some(ret_val(prev)))));
            }
            ("compareAndSet", _) => {
                let cur = read_cur(self);
                let (expect, update) = if is_long {
                    (arg_wide(args, 2), arg_wide(args, 4))
                } else {
                    (
                        args.get(2).map_or(0, Value::as_i32) as u64,
                        args.get(3).map_or(0, Value::as_i32) as u64,
                    )
                };
                let ok = if is_long {
                    cur == expect
                } else {
                    cur as i32 == expect as i32
                };
                if ok {
                    write_val(self, update);
                }
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(ok))))));
            }
            ("getAndIncrement" | "incrementAndGet", _) => {
                let prev = read_cur(self);
                let next = if is_long {
                    (prev as i64).wrapping_add(1) as u64
                } else {
                    (prev as i32).wrapping_add(1) as u64
                };
                write_val(self, next);
                let out = if name == "getAndIncrement" {
                    prev
                } else {
                    next
                };
                return Ok(Some(CallOutcome::Returned(Some(ret_val(out)))));
            }
            ("getAndDecrement" | "decrementAndGet", _) => {
                let prev = read_cur(self);
                let next = if is_long {
                    (prev as i64).wrapping_sub(1) as u64
                } else {
                    (prev as i32).wrapping_sub(1) as u64
                };
                write_val(self, next);
                let out = if name == "getAndDecrement" {
                    prev
                } else {
                    next
                };
                return Ok(Some(CallOutcome::Returned(Some(ret_val(out)))));
            }
            ("getAndAdd" | "addAndGet", _) => {
                let prev = read_cur(self);
                let delta = if is_long {
                    arg_wide(args, 2) as i64
                } else {
                    args.get(2).map_or(0, Value::as_i32) as i64
                };
                let next = if is_long {
                    (prev as i64).wrapping_add(delta) as u64
                } else {
                    (prev as i32).wrapping_add(delta as i32) as u64
                };
                write_val(self, next);
                let out = if name == "getAndAdd" { prev } else { next };
                return Ok(Some(CallOutcome::Returned(Some(ret_val(out)))));
            }
            _ => {}
        }
        Ok(None)
    }

    #[inline(never)]
    fn handle_optional_op(
        &mut self,
        name: &str,
        proto: &str,
        args: &[Value],
    ) -> Result<Option<CallOutcome>, ProbeError> {
        let cls = "Ljava/util/Optional;".to_owned();
        let alloc_opt = |vm: &mut Self, val: Option<Value>| -> Result<usize, ProbeError> {
            match val {
                None => {
                    if let Some(existing) = vm.optional_empty_obj {
                        return Ok(existing);
                    }
                    let id = vm.alloc(&cls)?;
                    vm.optional_empty_obj = Some(id);
                    Ok(id)
                }
                Some(v) => {
                    let id = vm.alloc(&cls)?;
                    if let Some(obj) = vm.heap.get_mut(id) {
                        obj.fields.insert((cls.clone(), "value".into()), v);
                    }
                    Ok(id)
                }
            }
        };
        let get_val = |vm: &Self, v: Option<&Value>| -> Option<Option<Value>> {
            let Some(Value::Obj(id)) = v else {
                return None;
            };
            let obj = vm.heap.get(*id)?;
            Some(obj.fields.get(&(cls.clone(), "value".into())).cloned())
        };
        match (name, proto) {
            ("empty", "()Ljava/util/Optional;") => {
                let id = alloc_opt(self, None)?;
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            ("of", "(Ljava/lang/Object;)Ljava/util/Optional;") => {
                let v = args.first().cloned().unwrap_or(Value::Null);
                if v.is_null_ref() {
                    let exc = self
                        .alloc_exception("Ljava/lang/NullPointerException;", "Optional.of(null)")?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                }
                let id = alloc_opt(self, Some(v))?;
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            ("ofNullable", "(Ljava/lang/Object;)Ljava/util/Optional;") => {
                let v = args.first().cloned().unwrap_or(Value::Null);
                let id = if v.is_null_ref() {
                    alloc_opt(self, None)?
                } else {
                    alloc_opt(self, Some(v))?
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            ("isPresent", "()Z") => {
                let Some(inner) = get_val(self, args.first()) else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "Optional.isPresent on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(
                    inner.is_some(),
                ))))));
            }
            ("isEmpty", "()Z") => {
                let Some(inner) = get_val(self, args.first()) else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "Optional.isEmpty on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(
                    inner.is_none(),
                ))))));
            }
            ("get", "()Ljava/lang/Object;") => {
                let Some(inner) = get_val(self, args.first()) else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "Optional.get on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                return match inner {
                    Some(v) => Ok(Some(CallOutcome::Returned(Some(v)))),
                    None => {
                        let exc = self.alloc_exception(
                            "Ljava/util/NoSuchElementException;",
                            "No value present",
                        )?;
                        Ok(Some(CallOutcome::Thrown(exc)))
                    }
                };
            }
            ("orElse", "(Ljava/lang/Object;)Ljava/lang/Object;") => {
                let Some(inner) = get_val(self, args.first()) else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "Optional.orElse on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let out = inner.unwrap_or_else(|| args.get(1).cloned().unwrap_or(Value::Null));
                return Ok(Some(CallOutcome::Returned(Some(out))));
            }
            ("equals", "(Ljava/lang/Object;)Z") => {
                let Some(a) = get_val(self, args.first()) else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "Optional.equals on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let eq = match get_val(self, args.get(1)) {
                    Some(b) => match (a, b) {
                        (None, None) => true,
                        (Some(x), Some(y)) => self.values_equal(&x, &y, 0),
                        _ => false,
                    },
                    None => false,
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(eq))))));
            }
            ("hashCode", "()I") => {
                let Some(inner) = get_val(self, args.first()) else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "Optional.hashCode on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let h = inner.map_or(0, |v| self.value_hash(&v, 0));
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(h)))));
            }
            ("toString", "()Ljava/lang/String;") => {
                let Some(inner) = get_val(self, args.first()) else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "Optional.toString on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let s = match inner {
                    None => "Optional.empty".to_owned(),
                    Some(v) => format!("Optional[{}]", self.format_collection_value(&v, 0)),
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(s)))));
            }
            _ => {}
        }
        Ok(None)
    }

    #[inline(never)]
    fn handle_boolean_op(
        &mut self,
        name: &str,
        proto: &str,
        args: &[Value],
    ) -> Result<Option<CallOutcome>, ProbeError> {
        let bool_of = |vm: &Self, v: Option<&Value>| -> Option<bool> {
            let Some(Value::Obj(id)) = v else {
                return None;
            };
            let obj = vm.heap.get(*id)?;
            match obj
                .fields
                .get(&("Ljava/lang/Boolean;".to_owned(), "value".to_owned()))
            {
                Some(Value::Int(i)) => Some(*i != 0),
                _ => None,
            }
        };
        match (name, proto) {
            ("<init>", "(Z)V") => {
                if let Some(Value::Obj(id)) = args.first()
                    && let Some(obj) = self.heap.get_mut(*id)
                {
                    let b = args.get(1).map_or(0, |v| i32::from(v.as_i32() != 0));
                    obj.fields.insert(
                        ("Ljava/lang/Boolean;".to_owned(), "value".to_owned()),
                        Value::Int(b),
                    );
                }
                return Ok(Some(CallOutcome::Returned(None)));
            }
            ("valueOf", "(Z)Ljava/lang/Boolean;") => {
                let b = args.first().is_some_and(|v| v.as_i32() != 0);
                let id = if b {
                    self.boolean_true_obj
                } else {
                    self.boolean_false_obj
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            ("valueOf", "(Ljava/lang/String;)Ljava/lang/Boolean;") => {
                let b =
                    matches!(args.first(), Some(Value::Str(s)) if s.eq_ignore_ascii_case("true"));
                let id = if b {
                    self.boolean_true_obj
                } else {
                    self.boolean_false_obj
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            ("parseBoolean", "(Ljava/lang/String;)Z") => {
                let b =
                    matches!(args.first(), Some(Value::Str(s)) if s.eq_ignore_ascii_case("true"));
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(b))))));
            }
            ("booleanValue", "()Z") => {
                let Some(b) = bool_of(self, args.first()) else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "Boolean.booleanValue on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(b))))));
            }
            ("toString", "(Z)Ljava/lang/String;") => {
                let b = args.first().is_some_and(|v| v.as_i32() != 0);
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(
                    if b { "true" } else { "false" }.to_owned(),
                )))));
            }
            ("toString", "()Ljava/lang/String;") => {
                let Some(b) = bool_of(self, args.first()) else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "Boolean.toString on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(
                    if b { "true" } else { "false" }.to_owned(),
                )))));
            }
            ("equals", "(Ljava/lang/Object;)Z") => {
                let Some(a) = bool_of(self, args.first()) else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "Boolean.equals on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let eq = matches!(bool_of(self, args.get(1)), Some(b) if b == a);
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(eq))))));
            }
            ("hashCode", "()I") => {
                let Some(b) = bool_of(self, args.first()) else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "Boolean.hashCode on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(if b {
                    1231
                } else {
                    1237
                })))));
            }
            ("hashCode", "(Z)I") => {
                let b = args.first().is_some_and(|v| v.as_i32() != 0);
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(if b {
                    1231
                } else {
                    1237
                })))));
            }
            ("compare", "(ZZ)I") => {
                let a = args.first().is_some_and(|v| v.as_i32() != 0);
                let b = args.get(1).is_some_and(|v| v.as_i32() != 0);
                let r = if a == b {
                    0
                } else if a {
                    1
                } else {
                    -1
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(r)))));
            }
            _ => {}
        }
        Ok(None)
    }

    fn handle_get_shared_preferences(
        &mut self,
        caller_class: &str,
        caller_method: &str,
        caller_pc: usize,
        args: &[Value],
    ) -> Result<CallOutcome, ProbeError> {
        let Some(Value::Obj(_)) = args.first() else {
            let exc = self.alloc_exception(
                "Ljava/lang/NullPointerException;",
                "getSharedPreferences on null Context",
            )?;
            return Ok(CallOutcome::Thrown(exc));
        };
        let name = match args.get(1) {
            Some(Value::Str(s)) => s.clone(),
            Some(Value::Null) => "null".to_owned(),
            _ => {
                self.stop_at(
                    caller_class,
                    caller_method,
                    caller_pc,
                    "getSharedPreferences expects (String, int)",
                );
                return Ok(CallOutcome::Stopped);
            }
        };
        let obj_id = if let Some(&existing) = self.prefs_obj_by_name.get(&name) {
            existing
        } else {
            let id = self.alloc("Landroid/content/SharedPreferences;")?;
            self.prefs_obj_by_name.insert(name.clone(), id);
            self.prefs_name_by_obj.insert(id, name.clone());
            self.shared_prefs.entry(name.clone()).or_default();
            id
        };
        self.record_call(format!(
            "hook Context.getSharedPreferences({name:?}) -> obj#{obj_id}"
        ));
        Ok(CallOutcome::Returned(Some(Value::Obj(obj_id))))
    }

    fn resolve_virtual(
        &self,
        start_class: &str,
        name: &str,
        proto: &str,
    ) -> Result<Option<(usize, String, u32, Option<CodeItem>)>, ProbeError> {
        let mut cur = Some(start_class);
        for _ in 0..32 {
            let Some(cls) = cur else { break };
            if let Some(&owner) = self.class_owner.get(cls)
                && let Some((access, code)) = self.images[owner].find_method(cls, name, proto)?
            {
                return Ok(Some((owner, cls.to_owned(), access, code)));
            }
            cur = self.superclass_of(cls);
        }
        Ok(None)
    }

    fn handle_set_text(
        &mut self,
        caller_class: &str,
        caller_method: &str,
        caller_pc: usize,
        args: &[Value],
    ) -> CallOutcome {
        let (Some(Value::Obj(id)), Some(Value::Str(text))) = (args.first(), args.get(1)) else {
            self.stop_at(
                caller_class,
                caller_method,
                caller_pc,
                "setText expects (View, String)",
            );
            return CallOutcome::Stopped;
        };
        let mut attached = false;
        let mut tree_path = None;
        if let Some(obj) = self.heap.get_mut(*id) {
            obj.text = Some(text.clone());
            attached = obj.attached;
            tree_path = obj.tree_path.clone();
        }
        if attached {
            if let Some(path) = tree_path
                && let Some(tree) = self.ui_tree.as_mut()
                && let Some(node) = node_at_path_mut(tree, &path)
            {
                node.text = Some(text.clone());
            }
            if let Some(tree) = self.ui_tree.as_ref() {
                let joined = tree.collect_texts().join("\n");
                self.ui_text = (!joined.is_empty()).then_some(joined);
            } else {
                self.ui_text = Some(text.clone());
            }
        }
        self.record_call(format!("ui setText({text:?})"));
        CallOutcome::Returned(None)
    }

    fn handle_set_content_view_view(
        &mut self,
        caller_class: &str,
        caller_method: &str,
        caller_pc: usize,
        args: &[Value],
    ) -> CallOutcome {
        let Some(Value::Obj(id)) = args.get(1) else {
            self.stop_at(caller_class, caller_method, caller_pc, "null content View");
            return CallOutcome::Stopped;
        };
        if let Some(obj) = self.heap.get_mut(*id) {
            obj.attached = true;
        }
        let text = self
            .heap
            .get(*id)
            .and_then(|o| (o.view != ViewKind::None).then(|| o.text.clone()).flatten());
        if let Some(t) = text {
            self.ui_text = Some(t.clone());
            self.record_call(format!("ui setContentView(View text={t:?})"));
        } else {
            self.record_call("ui setContentView(View)".into());
        }
        CallOutcome::Returned(None)
    }

    fn handle_set_content_view_layout(
        &mut self,
        caller_class: &str,
        caller_method: &str,
        caller_pc: usize,
        args: &[Value],
    ) -> Result<CallOutcome, ProbeError> {
        let id = args.get(1).map_or(0, Value::as_i32) as u32;
        self.layout_id = Some(id);
        let Some(table) = self.resources else {
            self.record_call(format!("ui setContentView(layout={id:#010x})"));
            return Ok(CallOutcome::Returned(None));
        };
        match arsc_label::resolve_layout_path(table, id) {
            Ok(path) => {
                let xml = match apk::read_res_xml(self.archive, &path) {
                    Ok(xml) => xml,
                    Err(e) => {
                        self.stop_at(
                            caller_class,
                            caller_method,
                            caller_pc,
                            format!("layout inflation failed: {e}"),
                        );
                        return Ok(CallOutcome::Stopped);
                    }
                };
                let tree = match axml_layout::inflate_layout(&xml, Some(table)) {
                    Ok(tree) => tree,
                    Err(e) => {
                        self.stop_at(
                            caller_class,
                            caller_method,
                            caller_pc,
                            format!("layout inflation failed: {e}"),
                        );
                        return Ok(CallOutcome::Stopped);
                    }
                };
                self.id_map.clear();
                let mut tree_path = Vec::new();
                self.alloc_inflated_tree(&tree, &mut tree_path)?;
                if self.ui_text.is_none() {
                    let joined = tree.collect_texts().join("\n");
                    if !joined.is_empty() {
                        self.ui_text = Some(joined);
                    }
                }
                self.ui_tree = Some(tree);
                self.record_call(format!(
                    "ui setContentView(layout={id:#010x} path={path:?})"
                ));
                Ok(CallOutcome::Returned(None))
            }
            Err(arsc_label::ArscLabelError::NotFound) => {
                self.record_call(format!("ui setContentView(layout={id:#010x})"));
                Ok(CallOutcome::Returned(None))
            }
            Err(e) => {
                self.stop_at(
                    caller_class,
                    caller_method,
                    caller_pc,
                    format!("layout inflation failed: {e}"),
                );
                Ok(CallOutcome::Stopped)
            }
        }
    }

    fn handle_find_view_by_id(&mut self, args: &[Value]) -> CallOutcome {
        let id = args.get(1).map_or(0, Value::as_i32) as u32;
        if let Some(&obj_id) = self.id_map.get(&id) {
            self.record_call(format!("ui findViewById({id:#010x}) -> obj#{obj_id}"));
            CallOutcome::Returned(Some(Value::Obj(obj_id)))
        } else {
            self.record_call(format!("ui findViewById({id:#010x}) -> null"));
            CallOutcome::Returned(Some(Value::Null))
        }
    }

    #[inline(never)]
    fn try_framework_hook(
        &mut self,
        caller_class: &str,
        caller_method: &str,
        caller_pc: usize,
        sig: &MethodSig,
        args: &[Value],
        depth: usize,
    ) -> Result<Option<CallOutcome>, ProbeError> {
        // Check explicit framework hooks first.
        let key = (sig.class.as_str(), sig.name.as_str(), sig.proto.as_str());
        match key {
            ("Ljava/lang/Object;", "<init>", "()V")
            | ("Landroid/app/Activity;", "<init>", "()V")
            | ("Landroid/content/BroadcastReceiver;", "<init>", "()V")
            | ("Landroid/content/ContextWrapper;", "<init>", "(Landroid/content/Context;)V")
            | ("Landroid/app/Activity;", "onCreate", "(Landroid/os/Bundle;)V") => {
                self.record_call(format!("hook {}->{}{}", sig.class, sig.name, sig.proto));
                return Ok(Some(CallOutcome::Returned(None)));
            }
            ("Landroid/widget/TextView;", "<init>", "(Landroid/content/Context;)V")
            | ("Landroid/widget/Button;", "<init>", "(Landroid/content/Context;)V") => {
                let Some(Value::Obj(id)) = args.first() else {
                    self.stop_at(caller_class, caller_method, caller_pc, "null View receiver");
                    return Ok(Some(CallOutcome::Stopped));
                };
                if let Some(obj) = self.heap.get_mut(*id) {
                    obj.view = if sig.class == "Landroid/widget/Button;" {
                        ViewKind::Button
                    } else {
                        ViewKind::TextView
                    };
                }
                self.record_call(format!("hook {}->{}{}", sig.class, sig.name, sig.proto));
                return Ok(Some(CallOutcome::Returned(None)));
            }
            ("Landroid/widget/TextView;", "setText", "(Ljava/lang/CharSequence;)V")
            | ("Landroid/widget/Button;", "setText", "(Ljava/lang/CharSequence;)V") => {
                return Ok(Some(self.handle_set_text(
                    caller_class,
                    caller_method,
                    caller_pc,
                    args,
                )));
            }
            (
                "Landroid/view/View;" | "Landroid/widget/TextView;" | "Landroid/widget/Button;",
                "setOnClickListener",
                "(Landroid/view/View$OnClickListener;)V",
            ) => {
                let Some(Value::Obj(id)) = args.first() else {
                    self.stop_at(caller_class, caller_method, caller_pc, "null View receiver");
                    return Ok(Some(CallOutcome::Stopped));
                };
                let listener = match args.get(1) {
                    Some(Value::Obj(lid)) => Some(*lid),
                    Some(Value::Null) => None,
                    _ => {
                        self.stop_at(
                            caller_class,
                            caller_method,
                            caller_pc,
                            "invalid OnClickListener",
                        );
                        return Ok(Some(CallOutcome::Stopped));
                    }
                };
                if let Some(obj) = self.heap.get_mut(*id) {
                    obj.listener = listener;
                }
                self.record_call("ui setOnClickListener".into());
                return Ok(Some(CallOutcome::Returned(None)));
            }
            ("Landroid/app/Activity;", "setContentView", "(Landroid/view/View;)V") => {
                return Ok(Some(self.handle_set_content_view_view(
                    caller_class,
                    caller_method,
                    caller_pc,
                    args,
                )));
            }
            ("Landroid/app/Activity;", "setContentView", "(I)V") => {
                return self
                    .handle_set_content_view_layout(caller_class, caller_method, caller_pc, args)
                    .map(Some);
            }
            ("Landroid/app/Activity;", "findViewById", "(I)Landroid/view/View;")
            | ("Landroid/view/View;", "findViewById", "(I)Landroid/view/View;") => {
                return Ok(Some(self.handle_find_view_by_id(args)));
            }
            ("Landroid/content/Context;", "getString", "(I)Ljava/lang/String;")
            | ("Landroid/app/Activity;", "getString", "(I)Ljava/lang/String;") => {
                let id = args.get(1).map_or(0, Value::as_i32) as u32;
                let Some(table) = self.resources else {
                    self.stop_at(
                        caller_class,
                        caller_method,
                        caller_pc,
                        "missing resources.arsc for getString",
                    );
                    return Ok(Some(CallOutcome::Stopped));
                };
                match arsc_label::resolve_string(table, id) {
                    Ok(text) => {
                        self.record_call(format!("hook getString({id:#010x}) -> {text:?}"));
                        return Ok(Some(CallOutcome::Returned(Some(Value::Str(text)))));
                    }
                    Err(e) => {
                        self.stop_at(
                            caller_class,
                            caller_method,
                            caller_pc,
                            format!("getString({id:#010x}) failed: {e}"),
                        );
                        return Ok(Some(CallOutcome::Stopped));
                    }
                }
            }
            ("Landroid/os/SystemClock;", "uptimeMillis", "()J")
            | ("Landroid/os/SystemClock;", "elapsedRealtime", "()J") => {
                // Deterministic monotonic guest clock driven by executed Dalvik steps.
                let ms = 1_000u64.saturating_add(self.steps);
                return Ok(Some(CallOutcome::Returned(Some(Value::Wide(ms)))));
            }
            ("Landroid/os/SystemClock;", "elapsedRealtimeNanos", "()J") => {
                let ns = 1_000_000_000u64.saturating_add(self.steps.saturating_mul(1_000_000));
                return Ok(Some(CallOutcome::Returned(Some(Value::Wide(ns)))));
            }
            ("Landroid/os/Looper;", "getThread", "()Ljava/lang/Thread;") => {
                let tid = self.ensure_main_thread()?;
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(tid)))));
            }
            ("Landroid/os/Looper;", "getMainLooper" | "myLooper", "()Landroid/os/Looper;") => {
                let id = if let Some(existing) = self.main_looper_obj {
                    existing
                } else {
                    let lid = self.alloc("Landroid/os/Looper;")?;
                    self.main_looper_obj = Some(lid);
                    lid
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            ("Landroid/os/Handler;", "<init>", "()V")
            | ("Landroid/os/Handler;", "<init>", "(Landroid/os/Looper;)V") => {
                return Ok(Some(CallOutcome::Returned(None)));
            }
            ("Landroid/os/Handler;", "post", "(Ljava/lang/Runnable;)Z")
            | ("Landroid/os/Handler;", "postDelayed", "(Ljava/lang/Runnable;J)Z") => {
                if let Some(r) = args.get(1).cloned()
                    && !r.is_null_ref()
                {
                    if self.pending_runnables.len() < MAX_COLLECTION_ITEMS {
                        self.pending_runnables.push(r);
                    }
                    self.record_call(format!(
                        "hook Handler.{} queued (pending={})",
                        sig.name,
                        self.pending_runnables.len()
                    ));
                    return Ok(Some(CallOutcome::Returned(Some(Value::Int(1)))));
                }
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(0)))));
            }
            ("Landroid/os/Handler;", "removeCallbacks", "(Ljava/lang/Runnable;)V") => {
                if let Some(r) = args.get(1) {
                    self.pending_runnables.retain(|item| !item.same_ref(r));
                }
                return Ok(Some(CallOutcome::Returned(None)));
            }
            ("Landroid/os/Handler;", "hasMessages", "(I)Z") => {
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(0)))));
            }
            ("Ljava/util/Arrays;", "toString", _) => {
                let text = match args.first() {
                    Some(Value::Arr(id)) => self.format_array(*id, false, 0),
                    _ => "null".into(),
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(text)))));
            }
            ("Ljava/util/Arrays;", "deepToString", "([Ljava/lang/Object;)Ljava/lang/String;") => {
                let text = match args.first() {
                    Some(Value::Arr(id)) => self.format_array(*id, true, 0),
                    _ => "null".into(),
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(text)))));
            }
            ("Ljava/util/Arrays;", "equals", _) => {
                return Ok(Some(self.handle_arrays_equals(args)));
            }
            ("Ljava/util/Arrays;", "hashCode", _) => {
                return Ok(Some(self.handle_arrays_hash(args)));
            }
            ("Ljava/util/Arrays;", "asList", "([Ljava/lang/Object;)Ljava/util/List;") => {
                let items = match args.first() {
                    Some(Value::Arr(id)) => self
                        .arrays
                        .get(*id)
                        .map_or_else(Vec::new, |a| a.items.clone()),
                    _ => Vec::new(),
                };
                let lid = self.alloc("Ljava/util/ArrayList;")?;
                self.lists.insert(lid, items);
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(lid)))));
            }
            ("Ljava/lang/Integer;", "toHexString", "(I)Ljava/lang/String;") => {
                let v = args.first().map_or(0, Value::as_i32) as u32;
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(format!(
                    "{v:x}"
                ))))));
            }
            ("Ljava/lang/Integer;", "toBinaryString", "(I)Ljava/lang/String;") => {
                let v = args.first().map_or(0, Value::as_i32) as u32;
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(format!(
                    "{v:b}"
                ))))));
            }
            ("Ljava/lang/Integer;", "toOctalString", "(I)Ljava/lang/String;") => {
                let v = args.first().map_or(0, Value::as_i32) as u32;
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(format!(
                    "{v:o}"
                ))))));
            }
            ("Ljava/lang/Long;", "toString", "(J)Ljava/lang/String;") => {
                let v = arg_wide(args, 0) as i64;
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(v.to_string())))));
            }
            ("Ljava/lang/Long;", "toHexString", "(J)Ljava/lang/String;") => {
                let v = arg_wide(args, 0);
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(format!(
                    "{v:x}"
                ))))));
            }
            ("Ljava/lang/Long;", "valueOf", "(J)Ljava/lang/Long;") => {
                let v = arg_wide(args, 0);
                let id = self.alloc("Ljava/lang/Long;")?;
                if let Some(obj) = self.heap.get_mut(id) {
                    obj.fields.insert(
                        ("Ljava/lang/Long;".to_owned(), "value".to_owned()),
                        Value::Wide(v),
                    );
                }
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            ("Ljava/lang/Long;", "longValue", "()J") => {
                let Some(Value::Obj(id)) = args.first() else {
                    let exc =
                        self.alloc_exception("Ljava/lang/NullPointerException;", "longValue")?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let w = self
                    .heap
                    .get(*id)
                    .and_then(|o| {
                        o.fields
                            .get(&("Ljava/lang/Long;".to_owned(), "value".to_owned()))
                    })
                    .map_or(0u64, |v| match v {
                        Value::Wide(w) => *w,
                        _ => v.as_i32() as u32 as u64,
                    });
                return Ok(Some(CallOutcome::Returned(Some(Value::Wide(w)))));
            }
            ("Ljava/lang/Long;", "compare", "(JJ)I") => {
                let a = arg_wide(args, 0) as i64;
                let b = arg_wide(args, 2) as i64;
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(
                    a.cmp(&b) as i32
                )))));
            }
            ("Ljava/lang/Long;", "numberOfTrailingZeros", "(J)I") => {
                let v = arg_wide(args, 0);
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(
                    v.trailing_zeros() as i32,
                )))));
            }
            ("Ljava/lang/Long;", "numberOfLeadingZeros", "(J)I") => {
                let v = arg_wide(args, 0);
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(
                    v.leading_zeros() as i32,
                )))));
            }
            ("Ljava/lang/Long;", "bitCount", "(J)I") => {
                let v = arg_wide(args, 0);
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(
                    v.count_ones() as i32,
                )))));
            }
            ("Ljava/lang/Long;", "highestOneBit", "(J)J") => {
                let v = arg_wide(args, 0);
                let r = if v == 0 {
                    0
                } else {
                    1u64 << (63 - v.leading_zeros())
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Wide(r)))));
            }
            ("Ljava/lang/Long;", "lowestOneBit", "(J)J") => {
                let v = arg_wide(args, 0);
                return Ok(Some(CallOutcome::Returned(Some(Value::Wide(
                    v & v.wrapping_neg(),
                )))));
            }
            ("Ljava/lang/Long;", "rotateLeft", "(JI)J") => {
                let v = arg_wide(args, 0);
                let dist = args.get(2).map_or(0, Value::as_i32) as u32;
                return Ok(Some(CallOutcome::Returned(Some(Value::Wide(
                    v.rotate_left(dist),
                )))));
            }
            ("Ljava/lang/Long;", "rotateRight", "(JI)J") => {
                let v = arg_wide(args, 0);
                let dist = args.get(2).map_or(0, Value::as_i32) as u32;
                return Ok(Some(CallOutcome::Returned(Some(Value::Wide(
                    v.rotate_right(dist),
                )))));
            }
            ("Ljava/lang/Long;", "reverse", "(J)J") => {
                let v = arg_wide(args, 0);
                return Ok(Some(CallOutcome::Returned(Some(Value::Wide(
                    v.reverse_bits(),
                )))));
            }
            ("Ljava/lang/Long;", "reverseBytes", "(J)J") => {
                let v = arg_wide(args, 0);
                return Ok(Some(CallOutcome::Returned(Some(Value::Wide(
                    v.swap_bytes(),
                )))));
            }
            ("Ljava/util/Arrays;", "fill", _) => {
                return self
                    .handle_arrays_fill(caller_class, caller_method, caller_pc, &sig.proto, args)
                    .map(Some);
            }
            ("Ljava/util/Arrays;", "copyOf", _) => {
                return self
                    .handle_arrays_copy_of(caller_class, caller_method, caller_pc, args, false)
                    .map(Some);
            }
            ("Ljava/util/Arrays;", "copyOfRange", _) => {
                return self
                    .handle_arrays_copy_of(caller_class, caller_method, caller_pc, args, true)
                    .map(Some);
            }
            ("Ljava/lang/System;", "arraycopy", "(Ljava/lang/Object;ILjava/lang/Object;II)V") => {
                return self
                    .handle_system_arraycopy(caller_class, caller_method, caller_pc, args)
                    .map(Some);
            }
            (
                "Landroid/content/res/Resources;",
                "getDisplayMetrics",
                "()Landroid/util/DisplayMetrics;",
            ) => {
                return self.handle_get_display_metrics().map(Some);
            }
            (
                "Landroid/content/res/Resources;",
                "getConfiguration",
                "()Landroid/content/res/Configuration;",
            ) => {
                let cid = self.alloc("Landroid/content/res/Configuration;")?;
                if let Some(obj) = self.heap.get_mut(cid) {
                    let cls = "Landroid/content/res/Configuration;".to_owned();
                    // Baseline portrait 360x640 mdpi light-mode config matching DisplayMetrics.
                    obj.fields
                        .insert((cls.clone(), "orientation".into()), Value::Int(1));
                    obj.fields
                        .insert((cls.clone(), "uiMode".into()), Value::Int(0x11));
                    obj.fields
                        .insert((cls.clone(), "densityDpi".into()), Value::Int(160));
                    obj.fields
                        .insert((cls.clone(), "screenWidthDp".into()), Value::Int(360));
                    obj.fields
                        .insert((cls.clone(), "screenHeightDp".into()), Value::Int(640));
                    obj.fields.insert(
                        (cls, "fontScale".into()),
                        Value::Int(1.0f32.to_bits() as i32),
                    );
                }
                self.record_call(format!(
                    "hook Resources.getConfiguration() -> obj#{cid} (portrait, uiMode=0x11, 160dpi)"
                ));
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(cid)))));
            }
            ("Ljava/lang/ThreadLocal;" | "Ljava/lang/InheritableThreadLocal;", "<init>", "()V") => {
                self.record_call(format!("hook {}.<init>()", class_name_dotted(&sig.class)));
                return Ok(Some(CallOutcome::Returned(None)));
            }
            (
                "Ljava/lang/ThreadLocal;" | "Ljava/lang/InheritableThreadLocal;",
                "get",
                "()Ljava/lang/Object;",
            ) => {
                let Some(Value::Obj(id)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "ThreadLocal.get on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let val = self
                    .heap
                    .get(*id)
                    .and_then(|o| {
                        o.fields
                            .get(&("Ljava/lang/ThreadLocal;".to_owned(), "value".into()))
                    })
                    .cloned()
                    .unwrap_or(Value::Null);
                return Ok(Some(CallOutcome::Returned(Some(val))));
            }
            (
                "Ljava/lang/ThreadLocal;" | "Ljava/lang/InheritableThreadLocal;",
                "set",
                "(Ljava/lang/Object;)V",
            ) => {
                let Some(Value::Obj(id)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "ThreadLocal.set on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let val = args.get(1).cloned().unwrap_or(Value::Null);
                if let Some(obj) = self.heap.get_mut(*id) {
                    obj.fields
                        .insert(("Ljava/lang/ThreadLocal;".to_owned(), "value".into()), val);
                }
                return Ok(Some(CallOutcome::Returned(None)));
            }
            ("Ljava/lang/ThreadLocal;" | "Ljava/lang/InheritableThreadLocal;", "remove", "()V") => {
                let Some(Value::Obj(id)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "ThreadLocal.remove on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                if let Some(obj) = self.heap.get_mut(*id) {
                    obj.fields
                        .remove(&("Ljava/lang/ThreadLocal;".to_owned(), "value".into()));
                }
                return Ok(Some(CallOutcome::Returned(None)));
            }
            ("Ljava/util/AbstractCollection;", "<init>", "()V") => {
                self.record_call("hook AbstractCollection.<init>()".into());
                return Ok(Some(CallOutcome::Returned(None)));
            }
            (
                "Landroid/util/TypedValue;",
                "applyDimension",
                "(IFLandroid/util/DisplayMetrics;)F",
            ) => {
                let unit = args.first().map_or(0, Value::as_i32);
                let val = f32::from_bits(args.get(1).map_or(0, Value::as_i32) as u32);
                let (density, scaled_density, xdpi) = match args.get(2) {
                    Some(Value::Obj(id)) => {
                        let cls = "Landroid/util/DisplayMetrics;".to_owned();
                        let get_f = |name: &str, def: f32| {
                            self.heap
                                .get(*id)
                                .and_then(|o| o.fields.get(&(cls.clone(), name.into())))
                                .map_or(def, |v| f32::from_bits(v.as_i32() as u32))
                        };
                        (
                            get_f("density", 1.0),
                            get_f("scaledDensity", 1.0),
                            get_f("xdpi", 160.0),
                        )
                    }
                    _ => (1.0, 1.0, 160.0),
                };
                let px = match unit {
                    0 => val,
                    1 => val * density,
                    2 => val * scaled_density,
                    3 => val * xdpi * (1.0 / 72.0),
                    4 => val * xdpi,
                    5 => val * xdpi * (1.0 / 25.4),
                    _ => 0.0,
                };
                self.record_call(format!(
                    "hook TypedValue.applyDimension({unit}, {val}) -> {px}"
                ));
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(
                    px.to_bits() as i32
                )))));
            }
            ("Ljava/lang/StringBuilder;", "<init>", "()V")
            | ("Ljava/lang/StringBuilder;", "<init>", "(I)V") => {
                if let Some(Value::Obj(id)) = args.first()
                    && let Some(obj) = self.heap.get_mut(*id)
                {
                    obj.fields.insert(
                        ("Ljava/lang/StringBuilder;".into(), "buf".into()),
                        Value::Str(String::new()),
                    );
                }
                return Ok(Some(CallOutcome::Returned(None)));
            }
            (
                "Ljava/lang/StringBuilder;",
                "<init>",
                "(Ljava/lang/String;)V" | "(Ljava/lang/CharSequence;)V",
            ) => {
                let init = args
                    .get(1)
                    .map_or_else(String::new, |v| self.value_to_java_string(v));
                if let Some(Value::Obj(id)) = args.first()
                    && let Some(obj) = self.heap.get_mut(*id)
                {
                    obj.fields.insert(
                        ("Ljava/lang/StringBuilder;".into(), "buf".into()),
                        Value::Str(init),
                    );
                }
                return Ok(Some(CallOutcome::Returned(None)));
            }
            ("Ljava/lang/StringBuilder;", "append", proto) => {
                let Some(Value::Obj(id)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "StringBuilder.append null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let piece = if proto.starts_with("(I)") {
                    args.get(1).map_or(0, Value::as_i32).to_string()
                } else if proto.starts_with("(Z)") {
                    if args.get(1).map_or(0, Value::as_i32) != 0 {
                        "true".into()
                    } else {
                        "false".into()
                    }
                } else if proto.starts_with("(C)") {
                    let ch = args.get(1).map_or(0, Value::as_i32) as u16;
                    char::from_u32(u32::from(ch))
                        .unwrap_or('\u{fffd}')
                        .to_string()
                } else if proto.starts_with("(J)") {
                    (arg_wide(args, 1) as i64).to_string()
                } else if proto.starts_with("(F)") {
                    f32::from_bits(args.get(1).map_or(0, Value::as_i32) as u32).to_string()
                } else if proto.starts_with("(D)") {
                    f64::from_bits(arg_wide(args, 1)).to_string()
                } else {
                    args.get(1)
                        .map_or_else(|| "null".into(), |v| self.value_to_java_string(v))
                };
                if let Some(obj) = self.heap.get_mut(*id) {
                    let key = ("Ljava/lang/StringBuilder;".into(), "buf".into());
                    let mut buf = match obj.fields.get(&key) {
                        Some(Value::Str(s)) => s.clone(),
                        _ => String::new(),
                    };
                    if buf
                        .len()
                        .checked_add(piece.len())
                        .is_none_or(|n| n > MAX_STRING_BYTES)
                    {
                        return err("StringBuilder buffer exceeds limit");
                    }
                    buf.push_str(&piece);
                    obj.fields.insert(key, Value::Str(buf));
                }
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(*id)))));
            }
            ("Ljava/lang/StringBuilder;", "length", "()I") => {
                let len = match args.first() {
                    Some(Value::Obj(id)) => self
                        .heap
                        .get(*id)
                        .and_then(|o| {
                            o.fields
                                .get(&("Ljava/lang/StringBuilder;".into(), "buf".into()))
                        })
                        .map_or(0, |v| match v {
                            Value::Str(s) => s.encode_utf16().count() as i32,
                            _ => 0,
                        }),
                    _ => 0,
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(len)))));
            }
            ("Ljava/lang/StringBuilder;", "toString", "()Ljava/lang/String;") => {
                let text = match args.first() {
                    Some(Value::Obj(id)) => self
                        .heap
                        .get(*id)
                        .and_then(|o| {
                            o.fields
                                .get(&("Ljava/lang/StringBuilder;".into(), "buf".into()))
                        })
                        .cloned()
                        .unwrap_or_else(|| Value::Str(String::new())),
                    _ => Value::Str(String::new()),
                };
                return Ok(Some(CallOutcome::Returned(Some(text))));
            }
            ("Ljava/lang/String;", "equals", "(Ljava/lang/Object;)Z") => {
                let eq = matches!(
                    (args.first(), args.get(1)),
                    (Some(Value::Str(a)), Some(Value::Str(b))) if a == b
                );
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(eq))))));
            }
            ("Ljava/lang/String;", "hashCode", "()I") => {
                let Some(Value::Str(s)) = args.first() else {
                    let exc = self
                        .alloc_exception("Ljava/lang/NullPointerException;", "String.hashCode")?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(
                    java_string_hash(s),
                )))));
            }
            ("Ljava/lang/String;", "length", "()I") => {
                let Some(Value::Str(s)) = args.first() else {
                    let exc =
                        self.alloc_exception("Ljava/lang/NullPointerException;", "String.length")?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(
                    s.encode_utf16().count() as i32,
                )))));
            }
            ("Ljava/lang/String;", "isEmpty", "()Z") => {
                let Some(Value::Str(s)) = args.first() else {
                    let exc =
                        self.alloc_exception("Ljava/lang/NullPointerException;", "String.isEmpty")?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(
                    s.is_empty(),
                ))))));
            }
            ("Ljava/lang/String;", "charAt", "(I)C") => {
                let Some(Value::Str(s)) = args.first() else {
                    let exc =
                        self.alloc_exception("Ljava/lang/NullPointerException;", "String.charAt")?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let idx = args.get(1).map_or(0, Value::as_i32);
                let units: Vec<u16> = s.encode_utf16().collect();
                if idx < 0 || (idx as usize) >= units.len() {
                    let exc = self.alloc_exception(
                        "Ljava/lang/StringIndexOutOfBoundsException;",
                        &format!("{idx}"),
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                }
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(
                    units[idx as usize],
                ))))));
            }
            ("Ljava/lang/String;", "substring", "(I)Ljava/lang/String;")
            | ("Ljava/lang/String;", "substring", "(II)Ljava/lang/String;") => {
                let Some(Value::Str(s)) = args.first() else {
                    let exc = self
                        .alloc_exception("Ljava/lang/NullPointerException;", "String.substring")?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let units: Vec<u16> = s.encode_utf16().collect();
                let start = args.get(1).map_or(0, Value::as_i32);
                let end = if sig.proto == "(I)Ljava/lang/String;" {
                    units.len() as i32
                } else {
                    args.get(2).map_or(0, Value::as_i32)
                };
                if start < 0 || end < start || (end as usize) > units.len() {
                    let exc = self.alloc_exception(
                        "Ljava/lang/StringIndexOutOfBoundsException;",
                        &format!("substring({start}, {end})"),
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                }
                let out = String::from_utf16_lossy(&units[start as usize..end as usize]);
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(out)))));
            }
            ("Ljava/lang/String;", "startsWith", "(Ljava/lang/String;)Z") => {
                let (Some(Value::Str(s)), Some(Value::Str(p))) = (args.first(), args.get(1)) else {
                    let exc =
                        self.alloc_exception("Ljava/lang/NullPointerException;", "startsWith")?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(
                    s.starts_with(p.as_str()),
                ))))));
            }
            ("Ljava/lang/String;", "endsWith", "(Ljava/lang/String;)Z") => {
                let (Some(Value::Str(s)), Some(Value::Str(p))) = (args.first(), args.get(1)) else {
                    let exc =
                        self.alloc_exception("Ljava/lang/NullPointerException;", "endsWith")?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(
                    s.ends_with(p.as_str()),
                ))))));
            }
            ("Ljava/lang/String;", "contains", "(Ljava/lang/CharSequence;)Z") => {
                let (Some(Value::Str(s)), Some(Value::Str(p))) = (args.first(), args.get(1)) else {
                    let exc =
                        self.alloc_exception("Ljava/lang/NullPointerException;", "contains")?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(
                    s.contains(p.as_str()),
                ))))));
            }
            (
                "Ljava/lang/String;",
                "indexOf",
                "(Ljava/lang/String;)I" | "(Ljava/lang/String;I)I" | "(I)I" | "(II)I",
            ) => {
                let Some(Value::Str(s)) = args.first() else {
                    let exc =
                        self.alloc_exception("Ljava/lang/NullPointerException;", "indexOf")?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let hay: Vec<u16> = s.encode_utf16().collect();
                let from_idx = match sig.proto.as_str() {
                    "(Ljava/lang/String;I)I" | "(II)I" => {
                        args.get(2).map_or(0, Value::as_i32).max(0) as usize
                    }
                    _ => 0,
                };
                let found = if sig.proto.starts_with("(Ljava/lang/String;") {
                    let Some(Value::Str(p)) = args.get(1) else {
                        let exc =
                            self.alloc_exception("Ljava/lang/NullPointerException;", "indexOf")?;
                        return Ok(Some(CallOutcome::Thrown(exc)));
                    };
                    let needle: Vec<u16> = p.encode_utf16().collect();
                    if needle.is_empty() {
                        Some(from_idx.min(hay.len()) as i32)
                    } else if from_idx > hay.len() || needle.len() > hay.len() - from_idx {
                        None
                    } else {
                        (from_idx..=hay.len() - needle.len())
                            .find(|&i| hay[i..i + needle.len()] == needle[..])
                            .map(|i| i as i32)
                    }
                } else {
                    let ch = args.get(1).map_or(0, Value::as_i32);
                    if (0..=0x10_FFFF).contains(&ch)
                        && let Some(c) = char::from_u32(ch as u32)
                    {
                        let mut buf = [0u16; 2];
                        let needle = c.encode_utf16(&mut buf);
                        if from_idx > hay.len() || needle.len() > hay.len() - from_idx {
                            None
                        } else {
                            (from_idx..=hay.len() - needle.len())
                                .find(|&i| hay[i..i + needle.len()] == *needle)
                                .map(|i| i as i32)
                        }
                    } else {
                        None
                    }
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(
                    found.unwrap_or(-1),
                )))));
            }
            (
                "Ljava/lang/String;",
                "lastIndexOf",
                "(Ljava/lang/String;)I" | "(Ljava/lang/String;I)I" | "(I)I" | "(II)I",
            ) => {
                let Some(Value::Str(s)) = args.first() else {
                    let exc =
                        self.alloc_exception("Ljava/lang/NullPointerException;", "lastIndexOf")?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let hay: Vec<u16> = s.encode_utf16().collect();
                let from_arg = match sig.proto.as_str() {
                    "(Ljava/lang/String;I)I" | "(II)I" => args.get(2).map(Value::as_i32),
                    _ => None,
                };
                let found = if from_arg.is_some_and(|v| v < 0) {
                    None
                } else if sig.proto.starts_with("(Ljava/lang/String;") {
                    let Some(Value::Str(p)) = args.get(1) else {
                        let exc = self
                            .alloc_exception("Ljava/lang/NullPointerException;", "lastIndexOf")?;
                        return Ok(Some(CallOutcome::Thrown(exc)));
                    };
                    let needle: Vec<u16> = p.encode_utf16().collect();
                    if needle.is_empty() {
                        Some(from_arg.map_or(hay.len(), |v| (v as usize).min(hay.len())) as i32)
                    } else if needle.len() > hay.len() {
                        None
                    } else {
                        let max_start = from_arg.map_or(hay.len() - needle.len(), |v| {
                            (v as usize).min(hay.len() - needle.len())
                        });
                        (0..=max_start)
                            .rev()
                            .find(|&i| hay[i..i + needle.len()] == needle[..])
                            .map(|i| i as i32)
                    }
                } else {
                    let ch = args.get(1).map_or(0, Value::as_i32);
                    if (0..=0x10_FFFF).contains(&ch)
                        && let Some(c) = char::from_u32(ch as u32)
                    {
                        let mut buf = [0u16; 2];
                        let needle = c.encode_utf16(&mut buf);
                        if needle.len() > hay.len() {
                            None
                        } else {
                            let max_start = from_arg.map_or(hay.len() - needle.len(), |v| {
                                (v as usize).min(hay.len() - needle.len())
                            });
                            (0..=max_start)
                                .rev()
                                .find(|&i| hay[i..i + needle.len()] == *needle)
                                .map(|i| i as i32)
                        }
                    } else {
                        None
                    }
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(
                    found.unwrap_or(-1),
                )))));
            }
            (
                "Ljava/lang/String;",
                "replaceAll" | "replaceFirst",
                "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
            ) => {
                let (Some(Value::Str(s)), Some(Value::Str(pat)), Some(Value::Str(rep))) =
                    (args.first(), args.get(1), args.get(2))
                else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "String.replaceAll/First null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let re = match CompiledRegex::compile(pat, 0) {
                    Ok(c) => c,
                    Err(msg) => {
                        let exc =
                            self.alloc_exception("Ljava/util/regex/PatternSyntaxException;", &msg)?;
                        return Ok(Some(CallOutcome::Thrown(exc)));
                    }
                };
                let out = re.replace(s, rep, sig.name == "replaceAll");
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(out)))));
            }
            ("Ljava/lang/String;", "matches", "(Ljava/lang/String;)Z") => {
                let (Some(Value::Str(s)), Some(Value::Str(pat))) = (args.first(), args.get(1))
                else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "String.matches null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let re = match CompiledRegex::compile(pat, 0) {
                    Ok(c) => c,
                    Err(msg) => {
                        let exc =
                            self.alloc_exception("Ljava/util/regex/PatternSyntaxException;", &msg)?;
                        return Ok(Some(CallOutcome::Thrown(exc)));
                    }
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(
                    re.full_match(s).is_some(),
                ))))));
            }
            (
                "Ljava/lang/String;",
                "split",
                "(Ljava/lang/String;)[Ljava/lang/String;"
                | "(Ljava/lang/String;I)[Ljava/lang/String;",
            ) => {
                let (Some(Value::Str(s)), Some(Value::Str(pat))) = (args.first(), args.get(1))
                else {
                    let exc = self
                        .alloc_exception("Ljava/lang/NullPointerException;", "String.split null")?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let limit = if sig.proto == "(Ljava/lang/String;I)[Ljava/lang/String;" {
                    args.get(2).map_or(0, Value::as_i32)
                } else {
                    0
                };
                let re = match CompiledRegex::compile(pat, 0) {
                    Ok(c) => c,
                    Err(msg) => {
                        let exc =
                            self.alloc_exception("Ljava/util/regex/PatternSyntaxException;", &msg)?;
                        return Ok(Some(CallOutcome::Thrown(exc)));
                    }
                };
                let parts = re.split(s, limit);
                let aid = self.alloc_array("[Ljava/lang/String;", parts.len())?;
                self.arrays[aid].items = parts.into_iter().map(Value::Str).collect();
                return Ok(Some(CallOutcome::Returned(Some(Value::Arr(aid)))));
            }
            ("Ljava/lang/String;", "trim", "()Ljava/lang/String;") => {
                let Some(Value::Str(s)) = args.first() else {
                    let exc =
                        self.alloc_exception("Ljava/lang/NullPointerException;", "String.trim")?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                // Java String.trim() strips leading/trailing code units <= U+0020.
                let trimmed = s.trim_matches(|c: char| c <= '\u{0020}').to_owned();
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(trimmed)))));
            }
            ("Ljava/lang/String;", "toLowerCase", "()Ljava/lang/String;") => {
                let Some(Value::Str(s)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "String.toLowerCase",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(
                    s.to_lowercase(),
                )))));
            }
            ("Ljava/lang/String;", "toUpperCase", "()Ljava/lang/String;") => {
                let Some(Value::Str(s)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "String.toUpperCase",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(
                    s.to_uppercase(),
                )))));
            }
            ("Ljava/lang/String;", "getBytes", "()[B")
            | ("Ljava/lang/String;", "getBytes", "(Ljava/nio/charset/Charset;)[B") => {
                let Some(Value::Str(s)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "String.getBytes null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let bytes = s.as_bytes();
                let aid = self.alloc_array("[B", bytes.len())?;
                self.arrays[aid].items = bytes
                    .iter()
                    .map(|&b| Value::Int(i32::from(b as i8)))
                    .collect();
                return Ok(Some(CallOutcome::Returned(Some(Value::Arr(aid)))));
            }
            ("Ljava/lang/String;", "toCharArray", "()[C") => {
                let Some(Value::Str(s)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "String.toCharArray null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let units: Vec<u16> = s.encode_utf16().collect();
                let aid = self.alloc_array("[C", units.len())?;
                self.arrays[aid].items = units.into_iter().map(|u| Value::Int(u as i32)).collect();
                return Ok(Some(CallOutcome::Returned(Some(Value::Arr(aid)))));
            }
            ("Ljava/lang/String;", "concat", "(Ljava/lang/String;)Ljava/lang/String;") => {
                let (Some(Value::Str(a)), Some(Value::Str(b))) = (args.first(), args.get(1)) else {
                    let exc = self.alloc_exception("Ljava/lang/NullPointerException;", "concat")?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                if a.len() + b.len() > MAX_STRING_BYTES {
                    return err("String.concat exceeds limit");
                }
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(format!(
                    "{a}{b}"
                ))))));
            }
            ("Ljava/lang/String;", "valueOf", "(Ljava/lang/Object;)Ljava/lang/String;") => {
                let s = args
                    .first()
                    .map_or_else(|| "null".into(), |v| self.value_to_java_string(v));
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(s)))));
            }
            ("Ljava/lang/String;", "valueOf", "(I)Ljava/lang/String;") => {
                let s = args.first().map_or(0, Value::as_i32).to_string();
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(s)))));
            }
            ("Ljava/lang/String;", "valueOf", "(Z)Ljava/lang/String;") => {
                let s = if args.first().map_or(0, Value::as_i32) != 0 {
                    "true"
                } else {
                    "false"
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(s.into())))));
            }
            ("Ljava/lang/String;", "valueOf", "(J)Ljava/lang/String;") => {
                let s = (arg_wide(args, 0) as i64).to_string();
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(s)))));
            }
            ("Ljava/lang/String;", "valueOf", "(F)Ljava/lang/String;") => {
                let s = f32::from_bits(args.first().map_or(0, Value::as_i32) as u32).to_string();
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(s)))));
            }
            ("Ljava/lang/String;", "valueOf", "(D)Ljava/lang/String;") => {
                let s = f64::from_bits(arg_wide(args, 0)).to_string();
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(s)))));
            }
            ("Ljava/lang/Integer;", "toString", "(I)Ljava/lang/String;") => {
                let v = args.first().map_or(0, Value::as_i32).to_string();
                self.record_call(format!("hook Integer.toString -> {v:?}"));
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(v)))));
            }
            ("Ljava/lang/Math;", "max", "(II)I") => {
                let a = args.first().map_or(0, Value::as_i32);
                let b = args.get(1).map_or(0, Value::as_i32);
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(a.max(b))))));
            }
            ("Ljava/lang/Math;", "min", "(II)I") => {
                let a = args.first().map_or(0, Value::as_i32);
                let b = args.get(1).map_or(0, Value::as_i32);
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(a.min(b))))));
            }
            ("Ljava/lang/Math;", "abs", "(I)I") => {
                let a = args.first().map_or(0, Value::as_i32);
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(
                    a.wrapping_abs(),
                )))));
            }
            ("Ljava/lang/Math;", "max", "(FF)F") => {
                let a = f32::from_bits(args.first().map_or(0, Value::as_i32) as u32);
                let b = f32::from_bits(args.get(1).map_or(0, Value::as_i32) as u32);
                let r = if a.is_nan() || b.is_nan() {
                    f32::NAN
                } else {
                    a.max(b)
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(
                    r.to_bits() as i32
                )))));
            }
            ("Ljava/lang/Math;", "min", "(FF)F") => {
                let a = f32::from_bits(args.first().map_or(0, Value::as_i32) as u32);
                let b = f32::from_bits(args.get(1).map_or(0, Value::as_i32) as u32);
                let r = if a.is_nan() || b.is_nan() {
                    f32::NAN
                } else {
                    a.min(b)
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(
                    r.to_bits() as i32
                )))));
            }
            ("Ljava/lang/Math;", "abs", "(F)F") => {
                let a = f32::from_bits(args.first().map_or(0, Value::as_i32) as u32);
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(
                    a.abs().to_bits() as i32,
                )))));
            }
            ("Ljava/lang/Math;", "round", "(F)I") => {
                let a = f32::from_bits(args.first().map_or(0, Value::as_i32) as u32);
                let r = if a.is_nan() {
                    0
                } else {
                    (f64::from(a) + 0.5).floor() as i32
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(r)))));
            }
            ("Ljava/lang/Integer;", "numberOfLeadingZeros", "(I)I") => {
                let v = args.first().map_or(0, Value::as_i32);
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(
                    v.leading_zeros() as i32,
                )))));
            }
            ("Ljava/lang/Integer;", "numberOfTrailingZeros", "(I)I") => {
                let v = args.first().map_or(0, Value::as_i32);
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(
                    v.trailing_zeros() as i32,
                )))));
            }
            ("Ljava/lang/Integer;", "bitCount", "(I)I") => {
                let v = args.first().map_or(0, Value::as_i32);
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(
                    v.count_ones() as i32,
                )))));
            }
            ("Ljava/lang/Integer;", "highestOneBit", "(I)I") => {
                let v = args.first().map_or(0, Value::as_i32) as u32;
                let r = if v == 0 {
                    0
                } else {
                    1u32 << (31 - v.leading_zeros())
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(r as i32)))));
            }
            ("Ljava/lang/Integer;", "lowestOneBit", "(I)I") => {
                let v = args.first().map_or(0, Value::as_i32);
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(
                    v & v.wrapping_neg(),
                )))));
            }
            ("Ljava/lang/Integer;", "reverse", "(I)I") => {
                let v = args.first().map_or(0, Value::as_i32);
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(
                    v.reverse_bits(),
                )))));
            }
            ("Ljava/lang/Integer;", "reverseBytes", "(I)I") => {
                let v = args.first().map_or(0, Value::as_i32);
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(
                    v.swap_bytes(),
                )))));
            }
            ("Ljava/lang/Integer;", "rotateLeft", "(II)I") => {
                let v = args.first().map_or(0, Value::as_i32);
                let dist = args.get(1).map_or(0, Value::as_i32) as u32;
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(
                    v.rotate_left(dist),
                )))));
            }
            ("Ljava/lang/Integer;", "rotateRight", "(II)I") => {
                let v = args.first().map_or(0, Value::as_i32);
                let dist = args.get(1).map_or(0, Value::as_i32) as u32;
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(
                    v.rotate_right(dist),
                )))));
            }
            ("Ljava/lang/Integer;", "compare", "(II)I") => {
                let a = args.first().map_or(0, Value::as_i32);
                let b = args.get(1).map_or(0, Value::as_i32);
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(
                    a.cmp(&b) as i32
                )))));
            }
            ("Ljava/lang/Integer;", "valueOf", "(I)Ljava/lang/Integer;") => {
                let v = args.first().map_or(0, Value::as_i32);
                let id = self.alloc("Ljava/lang/Integer;")?;
                if let Some(obj) = self.heap.get_mut(id) {
                    obj.fields.insert(
                        ("Ljava/lang/Integer;".to_owned(), "value".to_owned()),
                        Value::Int(v),
                    );
                }
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            ("Ljava/lang/Integer;", "intValue", "()I") => {
                let Some(Value::Obj(id)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "Integer.intValue on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let v = self
                    .heap
                    .get(*id)
                    .and_then(|o| {
                        o.fields
                            .get(&("Ljava/lang/Integer;".to_owned(), "value".to_owned()))
                    })
                    .map_or(0, Value::as_i32);
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(v)))));
            }
            ("Ljava/lang/Integer;", "parseInt", "(Ljava/lang/String;)I") => {
                let Some(Value::Str(s)) = args.first() else {
                    let exc = self.alloc_exception("Ljava/lang/NumberFormatException;", "null")?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                match s.parse::<i32>() {
                    Ok(v) => return Ok(Some(CallOutcome::Returned(Some(Value::Int(v))))),
                    Err(_) => {
                        let exc = self.alloc_exception("Ljava/lang/NumberFormatException;", s)?;
                        return Ok(Some(CallOutcome::Thrown(exc)));
                    }
                }
            }
            (
                "Landroid/content/Context;"
                | "Landroid/content/ContextWrapper;"
                | "Landroid/app/Activity;",
                "getResources",
                "()Landroid/content/res/Resources;",
            ) => {
                return self.handle_get_resources().map(Some);
            }
            ("Landroid/content/res/Resources;", "getBoolean", "(I)Z") => {
                let id = args.get(1).map_or(0, Value::as_i32) as u32;
                let Some(table) = self.resources else {
                    self.stop_at(
                        caller_class,
                        caller_method,
                        caller_pc,
                        "missing resources.arsc for Resources.getBoolean",
                    );
                    return Ok(Some(CallOutcome::Stopped));
                };
                match arsc_label::read_bool_resource(table, id) {
                    Ok(val) => {
                        self.record_call(format!("hook Resources.getBoolean({id:#010x}) -> {val}"));
                        return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(val))))));
                    }
                    Err(e) => {
                        self.stop_at(
                            caller_class,
                            caller_method,
                            caller_pc,
                            format!("Resources.getBoolean({id:#010x}) failed: {e}"),
                        );
                        return Ok(Some(CallOutcome::Stopped));
                    }
                }
            }
            ("Landroid/content/res/Resources;", "getString", "(I)Ljava/lang/String;") => {
                let id = args.get(1).map_or(0, Value::as_i32) as u32;
                let Some(table) = self.resources else {
                    self.stop_at(
                        caller_class,
                        caller_method,
                        caller_pc,
                        "missing resources.arsc for Resources.getString",
                    );
                    return Ok(Some(CallOutcome::Stopped));
                };
                match arsc_label::resolve_string(table, id) {
                    Ok(text) => {
                        self.record_call(format!(
                            "hook Resources.getString({id:#010x}) -> {text:?}"
                        ));
                        return Ok(Some(CallOutcome::Returned(Some(Value::Str(text)))));
                    }
                    Err(e) => {
                        self.stop_at(
                            caller_class,
                            caller_method,
                            caller_pc,
                            format!("Resources.getString({id:#010x}) failed: {e}"),
                        );
                        return Ok(Some(CallOutcome::Stopped));
                    }
                }
            }
            ("Ljava/lang/Object;", "getClass", "()Ljava/lang/Class;") => {
                return self
                    .handle_get_class(caller_class, caller_method, caller_pc, args)
                    .map(Some);
            }
            ("Ljava/util/concurrent/atomic/AtomicReferenceArray;", _, _) => {
                if let Some(outcome) = self.handle_atomic_ref_array(&sig.name, &sig.proto, args)? {
                    return Ok(Some(outcome));
                }
            }
            (
                "Ljava/util/concurrent/atomic/AtomicLongFieldUpdater;"
                | "Ljava/util/concurrent/atomic/AtomicIntegerFieldUpdater;",
                _,
                _,
            ) => {
                if let Some(outcome) = self
                    .handle_atomic_scalar_field_updater(&sig.class, &sig.name, &sig.proto, args)?
                {
                    return Ok(Some(outcome));
                }
            }
            (
                "Ljava/util/concurrent/atomic/AtomicReferenceFieldUpdater;",
                "newUpdater",
                "(Ljava/lang/Class;Ljava/lang/Class;Ljava/lang/String;)Ljava/util/concurrent/atomic/AtomicReferenceFieldUpdater;",
            ) => {
                let target_cls = match args.first() {
                    Some(Value::Class(c)) => c.clone(),
                    _ => {
                        let exc = self.alloc_exception(
                            "Ljava/lang/NullPointerException;",
                            "newUpdater target class null",
                        )?;
                        return Ok(Some(CallOutcome::Thrown(exc)));
                    }
                };
                let field_name = match args.get(2) {
                    Some(Value::Str(s)) => s.clone(),
                    _ => {
                        let exc = self.alloc_exception(
                            "Ljava/lang/NullPointerException;",
                            "newUpdater field name null",
                        )?;
                        return Ok(Some(CallOutcome::Thrown(exc)));
                    }
                };
                let id = self.alloc("Ljava/util/concurrent/atomic/AtomicReferenceFieldUpdater;")?;
                if let Some(obj) = self.heap.get_mut(id) {
                    let cls =
                        "Ljava/util/concurrent/atomic/AtomicReferenceFieldUpdater;".to_owned();
                    obj.fields
                        .insert((cls.clone(), "tclass".into()), Value::Str(target_cls));
                    obj.fields
                        .insert((cls, "fname".into()), Value::Str(field_name));
                }
                self.record_call("hook AtomicReferenceFieldUpdater.newUpdater".into());
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            ("Ljava/util/concurrent/atomic/AtomicReferenceFieldUpdater;", _, _) => {
                let Some(Value::Obj(uid)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "AtomicReferenceFieldUpdater null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let ucls = "Ljava/util/concurrent/atomic/AtomicReferenceFieldUpdater;".to_owned();
                let (Some(Value::Str(tcls)), Some(Value::Str(fname))) = (
                    self.heap
                        .get(*uid)
                        .and_then(|o| o.fields.get(&(ucls.clone(), "tclass".into())))
                        .cloned(),
                    self.heap
                        .get(*uid)
                        .and_then(|o| o.fields.get(&(ucls, "fname".into())))
                        .cloned(),
                ) else {
                    self.stop_at(
                        caller_class,
                        caller_method,
                        caller_pc,
                        "invalid AtomicReferenceFieldUpdater state",
                    );
                    return Ok(Some(CallOutcome::Stopped));
                };
                let Some(Value::Obj(tid)) = args.get(1) else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "AtomicReferenceFieldUpdater target null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let fkey = (tcls, fname);
                match (sig.name.as_str(), sig.proto.as_str()) {
                    ("get", "(Ljava/lang/Object;)Ljava/lang/Object;") => {
                        let v = self
                            .heap
                            .get(*tid)
                            .and_then(|o| o.fields.get(&fkey))
                            .cloned()
                            .unwrap_or(Value::Null);
                        return Ok(Some(CallOutcome::Returned(Some(v))));
                    }
                    ("set" | "lazySet", "(Ljava/lang/Object;Ljava/lang/Object;)V") => {
                        let next = args.get(2).cloned().unwrap_or(Value::Null);
                        if let Some(o) = self.heap.get_mut(*tid) {
                            o.fields.insert(fkey, next);
                        }
                        return Ok(Some(CallOutcome::Returned(None)));
                    }
                    ("getAndSet", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;") => {
                        let next = args.get(2).cloned().unwrap_or(Value::Null);
                        let prev = self
                            .heap
                            .get_mut(*tid)
                            .and_then(|o| o.fields.insert(fkey, next))
                            .unwrap_or(Value::Null);
                        return Ok(Some(CallOutcome::Returned(Some(prev))));
                    }
                    (
                        "compareAndSet",
                        "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)Z",
                    ) => {
                        let exp = args.get(2).unwrap_or(&Value::Null);
                        let upd = args.get(3).cloned().unwrap_or(Value::Null);
                        let cur = self
                            .heap
                            .get(*tid)
                            .and_then(|o| o.fields.get(&fkey))
                            .cloned()
                            .unwrap_or(Value::Null);
                        let matched = cur.same_ref(exp);
                        if matched && let Some(o) = self.heap.get_mut(*tid) {
                            o.fields.insert(fkey, upd);
                        }
                        return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(
                            matched,
                        ))))));
                    }
                    _ => {}
                }
            }
            ("Ljava/lang/Class;", "getName", "()Ljava/lang/String;") => {
                let Some(Value::Class(desc)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "Class.getName on non-Class",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let name = class_name_dotted(desc);
                self.record_call(format!("hook Class.getName -> {name:?}"));
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(name)))));
            }
            ("Ljava/lang/Class;", "getSimpleName", "()Ljava/lang/String;") => {
                let Some(Value::Class(desc)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "Class.getSimpleName on non-Class",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let name = class_simple_name(desc);
                self.record_call(format!("hook Class.getSimpleName -> {name:?}"));
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(name)))));
            }
            ("Ljava/lang/Class;", "isPrimitive", "()Z") => {
                let Some(Value::Class(desc)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "Class.isPrimitive on non-Class",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let is_prim = matches!(
                    desc.as_str(),
                    "Z" | "B" | "C" | "S" | "I" | "J" | "F" | "D" | "V"
                );
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(
                    is_prim,
                ))))));
            }
            ("Ljava/lang/Class;", "getDeclaredFields", "()[Ljava/lang/reflect/Field;") => {
                let Some(Value::Class(_)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "Class.getDeclaredFields on non-Class",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                // Honest reflection sandbox: never expose internal Unsafe or host fields.
                let aid = self.alloc_array("[Ljava/lang/reflect/Field;", 0)?;
                return Ok(Some(CallOutcome::Returned(Some(Value::Arr(aid)))));
            }
            ("Ljava/lang/Class;", "newInstance", "()Ljava/lang/Object;") => {
                let Some(Value::Class(desc)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "Class.newInstance on non-Class",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let desc = desc.clone();
                if let Some(&owner) = self.class_owner.get(&desc)
                    && let Some((_, Some(code))) =
                        self.images[owner].find_method(&desc, "<init>", "()V")?
                {
                    match self.ensure_clinit(
                        &desc,
                        caller_class,
                        caller_method,
                        caller_pc,
                        depth,
                    )? {
                        CallOutcome::Returned(_) => {}
                        other => return Ok(Some(other)),
                    }
                    let id = self.alloc(&desc)?;
                    self.record_call(format!(
                        "hook Class.newInstance({}) -> obj#{id}",
                        class_name_dotted(&desc)
                    ));
                    let init_outcome = self.exec_code(
                        owner,
                        &desc,
                        "<init>",
                        "()V",
                        code,
                        &[Value::Obj(id)],
                        depth + 1,
                    )?;
                    return Ok(Some(match init_outcome {
                        CallOutcome::Returned(_) => CallOutcome::Returned(Some(Value::Obj(id))),
                        CallOutcome::Thrown(exc) => CallOutcome::Thrown(exc),
                        CallOutcome::Stopped => CallOutcome::Stopped,
                    }));
                }
                let exc = self.alloc_exception(
                    "Ljava/lang/InstantiationException;",
                    &class_name_dotted(&desc),
                )?;
                return Ok(Some(CallOutcome::Thrown(exc)));
            }
            ("Ljava/lang/Class;", "getClassLoader", "()Ljava/lang/ClassLoader;") => {
                let Some(Value::Class(desc)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "Class.getClassLoader on non-Class",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                if matches!(
                    desc.as_str(),
                    "Z" | "B" | "C" | "S" | "I" | "J" | "F" | "D" | "V"
                ) {
                    return Ok(Some(CallOutcome::Returned(Some(Value::Null))));
                }
                let cl_id = if let Some(existing) = self.class_loader_obj {
                    existing
                } else {
                    let id = self.alloc("Ljava/lang/ClassLoader;")?;
                    self.class_loader_obj = Some(id);
                    id
                };
                self.record_call(format!("hook Class.getClassLoader -> obj#{cl_id}"));
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(cl_id)))));
            }
            ("Ljava/lang/ClassLoader;", "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;") => {
                let Some(Value::Str(dotted)) = args.get(1) else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "ClassLoader.loadClass(null)",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let desc = format!("L{};", dotted.replace('.', "/"));
                if self.class_owner.contains_key(&desc)
                    || matches!(
                        desc.as_str(),
                        "Ljava/lang/Object;"
                            | "Ljava/lang/String;"
                            | "Ljava/lang/Class;"
                            | "Ljava/lang/Boolean;"
                            | "Ljava/lang/Integer;"
                            | "Ljava/lang/Long;"
                            | "Ljava/lang/Throwable;"
                    )
                {
                    return Ok(Some(CallOutcome::Returned(Some(Value::Class(desc)))));
                }
                let exc = self.alloc_exception("Ljava/lang/ClassNotFoundException;", dotted)?;
                return Ok(Some(CallOutcome::Thrown(exc)));
            }
            ("Ljava/lang/ClassLoader;", "getResource", "(Ljava/lang/String;)Ljava/net/URL;")
            | (
                "Ljava/lang/ClassLoader;",
                "getResourceAsStream",
                "(Ljava/lang/String;)Ljava/io/InputStream;",
            ) => {
                return Ok(Some(CallOutcome::Returned(Some(Value::Null))));
            }
            ("Ljava/lang/Class;", "isArray", "()Z") => {
                let Some(Value::Class(desc)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "Class.isArray on non-Class",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(
                    desc.starts_with('['),
                ))))));
            }
            ("Ljava/lang/Class;", "getCanonicalName", "()Ljava/lang/String;") => {
                let Some(Value::Class(desc)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "Class.getCanonicalName on non-Class",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let name = class_canonical_name(desc);
                self.record_call(format!("hook Class.getCanonicalName -> {name:?}"));
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(name)))));
            }
            ("Ljava/lang/Class;", "toString", "()Ljava/lang/String;") => {
                let Some(Value::Class(desc)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "Class.toString on non-Class",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let text = format!("class {}", class_name_dotted(desc));
                self.record_call(format!("hook Class.toString -> {text:?}"));
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(text)))));
            }
            ("Ljava/lang/Class;", "equals", "(Ljava/lang/Object;)Z") => {
                let eq = matches!(
                    (args.first(), args.get(1)),
                    (Some(Value::Class(a)), Some(Value::Class(b))) if a == b
                );
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(eq))))));
            }
            ("Ljava/lang/Class;", "hashCode", "()I") => {
                let Some(Value::Class(desc)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "Class.hashCode on non-Class",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(
                    java_string_hash(desc),
                )))));
            }
            ("Ljava/lang/Class;", "isInstance", "(Ljava/lang/Object;)Z") => {
                let Some(Value::Class(target)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "Class.isInstance on non-Class",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let matched = args
                    .get(1)
                    .and_then(|v| self.value_class_desc(v))
                    .is_some_and(|sub| self.is_assignable_to(&sub, target));
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(
                    matched,
                ))))));
            }
            ("Ljava/lang/Class;", "isAssignableFrom", "(Ljava/lang/Class;)Z") => {
                let Some(Value::Class(target)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "Class.isAssignableFrom on non-Class",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let Some(Value::Class(sub)) = args.get(1) else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "Class.isAssignableFrom(null)",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let matched = self.is_assignable_to(sub, target);
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(
                    matched,
                ))))));
            }
            (
                "Landroid/content/Context;"
                | "Landroid/content/ContextWrapper;"
                | "Landroid/app/Activity;",
                "createPackageContext",
                "(Ljava/lang/String;I)Landroid/content/Context;",
            ) => {
                return self
                    .handle_create_package_context(caller_class, caller_method, caller_pc, args)
                    .map(Some);
            }
            (
                "Landroid/content/Context;"
                | "Landroid/content/ContextWrapper;"
                | "Landroid/app/Activity;",
                "getSharedPreferences",
                "(Ljava/lang/String;I)Landroid/content/SharedPreferences;",
            ) => {
                return self
                    .handle_get_shared_preferences(caller_class, caller_method, caller_pc, args)
                    .map(Some);
            }
            (
                "Landroid/content/SharedPreferences;",
                "edit",
                "()Landroid/content/SharedPreferences$Editor;",
            ) => {
                let Some(Value::Obj(pid)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "SharedPreferences.edit on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let Some(name) = self.prefs_name_by_obj.get(pid).cloned() else {
                    self.stop_at(
                        caller_class,
                        caller_method,
                        caller_pc,
                        "SharedPreferences.edit on unknown object",
                    );
                    return Ok(Some(CallOutcome::Stopped));
                };
                let ed = self.alloc("Landroid/content/SharedPreferences$Editor;")?;
                self.editor_state.insert(ed, (name, false, Vec::new()));
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(ed)))));
            }
            ("Landroid/content/SharedPreferences;", "contains", "(Ljava/lang/String;)Z") => {
                let Some(Value::Obj(pid)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "SharedPreferences.contains on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let Some(name) = self.prefs_name_by_obj.get(pid) else {
                    self.stop_at(
                        caller_class,
                        caller_method,
                        caller_pc,
                        "SharedPreferences.contains on unknown object",
                    );
                    return Ok(Some(CallOutcome::Stopped));
                };
                let key = match args.get(1) {
                    Some(Value::Str(s)) => s.as_str(),
                    _ => return Ok(Some(CallOutcome::Returned(Some(Value::Int(0))))),
                };
                let has = self
                    .shared_prefs
                    .get(name)
                    .is_some_and(|m| m.contains_key(key));
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(
                    has,
                ))))));
            }
            (
                "Landroid/content/SharedPreferences;",
                "getString",
                "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
            ) => {
                let Some(Value::Obj(pid)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "SharedPreferences.getString on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let Some(name) = self.prefs_name_by_obj.get(pid) else {
                    self.stop_at(
                        caller_class,
                        caller_method,
                        caller_pc,
                        "SharedPreferences.getString on unknown object",
                    );
                    return Ok(Some(CallOutcome::Stopped));
                };
                let def = args.get(2).cloned().unwrap_or(Value::Null);
                let val = match args.get(1) {
                    Some(Value::Str(k)) => self
                        .shared_prefs
                        .get(name)
                        .and_then(|m| m.get(k))
                        .cloned()
                        .unwrap_or(def),
                    _ => def,
                };
                return Ok(Some(CallOutcome::Returned(Some(val))));
            }
            ("Landroid/content/SharedPreferences;", "getLong", "(Ljava/lang/String;J)J") => {
                let Some(Value::Obj(pid)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "SharedPreferences.getLong on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let Some(name) = self.prefs_name_by_obj.get(pid) else {
                    self.stop_at(
                        caller_class,
                        caller_method,
                        caller_pc,
                        "SharedPreferences.getLong on unknown object",
                    );
                    return Ok(Some(CallOutcome::Stopped));
                };
                let def = arg_wide(args, 2);
                let val = match args.get(1) {
                    Some(Value::Str(k)) => self
                        .shared_prefs
                        .get(name)
                        .and_then(|m| m.get(k))
                        .map_or(def, |v| match v {
                            Value::Wide(w) => *w,
                            Value::Int(i) => *i as u64,
                            _ => def,
                        }),
                    _ => def,
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Wide(val)))));
            }
            (
                "Landroid/content/SharedPreferences;",
                "registerOnSharedPreferenceChangeListener"
                | "unregisterOnSharedPreferenceChangeListener",
                "(Landroid/content/SharedPreferences$OnSharedPreferenceChangeListener;)V",
            ) => {
                self.record_call(format!(
                    "hook SharedPreferences.{}() [sandboxed]",
                    sig.name
                ));
                return Ok(Some(CallOutcome::Returned(None)));
            }
            ("Landroid/content/SharedPreferences;", "getAll", "()Ljava/util/Map;") => {
                let Some(Value::Obj(pid)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "SharedPreferences.getAll on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let Some(name) = self.prefs_name_by_obj.get(pid).cloned() else {
                    self.stop_at(
                        caller_class,
                        caller_method,
                        caller_pc,
                        "SharedPreferences.getAll on unknown object",
                    );
                    return Ok(Some(CallOutcome::Stopped));
                };
                let entries: Vec<(Value, Value)> =
                    self.shared_prefs.get(&name).map_or_else(Vec::new, |m| {
                        m.iter()
                            .map(|(k, v)| (Value::Str(k.clone()), v.clone()))
                            .collect()
                    });
                let mid = self.alloc("Ljava/util/HashMap;")?;
                self.maps.insert(mid, entries);
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(mid)))));
            }
            (
                "Landroid/content/SharedPreferences$Editor;",
                "putLong",
                "(Ljava/lang/String;J)Landroid/content/SharedPreferences$Editor;",
            ) => {
                let Some(Value::Obj(ed)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "SharedPreferences.Editor.putLong on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                if let Some(Value::Str(k)) = args.get(1)
                    && let Some((_, _, ops)) = self.editor_state.get_mut(ed)
                {
                    ops.push((k.clone(), Some(Value::Wide(arg_wide(args, 2)))));
                }
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(*ed)))));
            }
            ("Landroid/content/SharedPreferences;", "getInt", "(Ljava/lang/String;I)I")
            | ("Landroid/content/SharedPreferences;", "getBoolean", "(Ljava/lang/String;Z)Z")
            | ("Landroid/content/SharedPreferences;", "getFloat", "(Ljava/lang/String;F)F") => {
                let Some(Value::Obj(pid)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "SharedPreferences getter on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let Some(name) = self.prefs_name_by_obj.get(pid) else {
                    self.stop_at(
                        caller_class,
                        caller_method,
                        caller_pc,
                        "SharedPreferences getter on unknown object",
                    );
                    return Ok(Some(CallOutcome::Stopped));
                };
                let def = args.get(2).cloned().unwrap_or(Value::Int(0));
                let val = match args.get(1) {
                    Some(Value::Str(k)) => self
                        .shared_prefs
                        .get(name)
                        .and_then(|m| m.get(k))
                        .cloned()
                        .unwrap_or(def),
                    _ => def,
                };
                return Ok(Some(CallOutcome::Returned(Some(val))));
            }
            (
                "Landroid/content/SharedPreferences$Editor;",
                "putString",
                "(Ljava/lang/String;Ljava/lang/String;)Landroid/content/SharedPreferences$Editor;",
            )
            | (
                "Landroid/content/SharedPreferences$Editor;",
                "putInt",
                "(Ljava/lang/String;I)Landroid/content/SharedPreferences$Editor;",
            )
            | (
                "Landroid/content/SharedPreferences$Editor;",
                "putBoolean",
                "(Ljava/lang/String;Z)Landroid/content/SharedPreferences$Editor;",
            )
            | (
                "Landroid/content/SharedPreferences$Editor;",
                "putFloat",
                "(Ljava/lang/String;F)Landroid/content/SharedPreferences$Editor;",
            ) => {
                let Some(Value::Obj(ed)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "SharedPreferences.Editor.put on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let Some(state) = self.editor_state.get_mut(ed) else {
                    self.stop_at(
                        caller_class,
                        caller_method,
                        caller_pc,
                        "SharedPreferences.Editor.put on unknown object",
                    );
                    return Ok(Some(CallOutcome::Stopped));
                };
                if let Some(Value::Str(k)) = args.get(1) {
                    let v = args.get(2).cloned().unwrap_or(Value::Null);
                    state.2.push((k.clone(), Some(v)));
                }
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(*ed)))));
            }
            (
                "Landroid/content/SharedPreferences$Editor;",
                "remove",
                "(Ljava/lang/String;)Landroid/content/SharedPreferences$Editor;",
            ) => {
                let Some(Value::Obj(ed)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "SharedPreferences.Editor.remove on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let Some(state) = self.editor_state.get_mut(ed) else {
                    self.stop_at(
                        caller_class,
                        caller_method,
                        caller_pc,
                        "SharedPreferences.Editor.remove on unknown object",
                    );
                    return Ok(Some(CallOutcome::Stopped));
                };
                if let Some(Value::Str(k)) = args.get(1) {
                    state.2.push((k.clone(), None));
                }
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(*ed)))));
            }
            (
                "Landroid/content/SharedPreferences$Editor;",
                "clear",
                "()Landroid/content/SharedPreferences$Editor;",
            ) => {
                let Some(Value::Obj(ed)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "SharedPreferences.Editor.clear on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let Some(state) = self.editor_state.get_mut(ed) else {
                    self.stop_at(
                        caller_class,
                        caller_method,
                        caller_pc,
                        "SharedPreferences.Editor.clear on unknown object",
                    );
                    return Ok(Some(CallOutcome::Stopped));
                };
                state.1 = true;
                state.2.clear();
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(*ed)))));
            }
            ("Landroid/content/SharedPreferences$Editor;", "apply", "()V")
            | ("Landroid/content/SharedPreferences$Editor;", "commit", "()Z") => {
                let Some(Value::Obj(ed)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "SharedPreferences.Editor.commit on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let Some((name, clear, ops)) = self.editor_state.get(ed).cloned() else {
                    self.stop_at(
                        caller_class,
                        caller_method,
                        caller_pc,
                        "SharedPreferences.Editor.commit on unknown object",
                    );
                    return Ok(Some(CallOutcome::Stopped));
                };
                let map = self.shared_prefs.entry(name).or_default();
                if clear {
                    map.clear();
                }
                for (k, v) in ops {
                    match v {
                        Some(val) => {
                            map.insert(k, val);
                        }
                        None => {
                            map.remove(&k);
                        }
                    }
                }
                let ret = (sig.name == "commit").then_some(Value::Int(1));
                return Ok(Some(CallOutcome::Returned(ret)));
            }
            (
                "Ljava/io/FileInputStream;" | "Ljava/io/FileReader;",
                "<init>",
                "(Ljava/io/File;)V" | "(Ljava/lang/String;)V",
            ) => {
                // Sandboxed: never open host files; honestly throw FileNotFoundException.
                let target = args
                    .get(1)
                    .map_or_else(|| "<null>".into(), |v| self.value_to_java_string(v));
                self.record_call(format!(
                    "hook {}.<init>({target:?}) -> FileNotFoundException [sandboxed]",
                    sig.class
                ));
                let exc = self.alloc_exception("Ljava/io/FileNotFoundException;", &target)?;
                return Ok(Some(CallOutcome::Thrown(exc)));
            }
            (
                "Landroid/os/Bundle;"
                | "Landroid/os/PersistableBundle;"
                | "Landroid/os/BaseBundle;",
                _,
                _,
            ) => {
                return self
                    .handle_bundle_op(
                        caller_class,
                        caller_method,
                        caller_pc,
                        &sig.class,
                        &sig.name,
                        &sig.proto,
                        args,
                    )
                    .map(Some);
            }
            ("Ljava/lang/Long;", "getLong", "(Ljava/lang/String;J)Ljava/lang/Long;") => {
                let def = arg_wide(args, 1);
                let id = self.alloc("Ljava/lang/Long;")?;
                if let Some(obj) = self.heap.get_mut(id) {
                    obj.fields.insert(
                        ("Ljava/lang/Long;".to_owned(), "value".into()),
                        Value::Wide(def),
                    );
                }
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            ("Ljava/lang/Long;", "getLong", "(Ljava/lang/String;)Ljava/lang/Long;") => {
                return Ok(Some(CallOutcome::Returned(Some(Value::Null))));
            }
            ("Ljava/lang/Integer;", "getInteger", "(Ljava/lang/String;I)Ljava/lang/Integer;") => {
                let def = args.get(1).map_or(0, Value::as_i32);
                let id = self.alloc("Ljava/lang/Integer;")?;
                if let Some(obj) = self.heap.get_mut(id) {
                    obj.fields.insert(
                        ("Ljava/lang/Integer;".to_owned(), "value".into()),
                        Value::Int(def),
                    );
                }
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            ("Ljava/lang/Boolean;", "getBoolean", "(Ljava/lang/String;)Z") => {
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(0)))));
            }
            ("Ljava/lang/Runtime;", "getRuntime", "()Ljava/lang/Runtime;") => {
                let id = if let Some(existing) = self.runtime_obj {
                    existing
                } else {
                    let rid = self.alloc("Ljava/lang/Runtime;")?;
                    self.runtime_obj = Some(rid);
                    rid
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            ("Ljava/lang/Runtime;", "availableProcessors", "()I") => {
                // Honest single-threaded VM count (no host CPU probing).
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(1)))));
            }
            ("Ljava/lang/Runtime;", "maxMemory" | "totalMemory", "()J") => {
                return Ok(Some(CallOutcome::Returned(Some(Value::Wide(
                    16 * 1024 * 1024,
                )))));
            }
            ("Ljava/lang/Runtime;", "freeMemory", "()J") => {
                let used = (self.heap.len() as u64).saturating_mul(64);
                let free = (16u64 * 1024 * 1024).saturating_sub(used);
                return Ok(Some(CallOutcome::Returned(Some(Value::Wide(free)))));
            }
            (
                "Ljava/util/logging/Logger;",
                "getLogger",
                "(Ljava/lang/String;)Ljava/util/logging/Logger;",
            ) => {
                let name = args
                    .first()
                    .map_or_else(|| "null".into(), |v| self.value_to_java_string(v));
                let id = self.alloc("Ljava/util/logging/Logger;")?;
                if let Some(obj) = self.heap.get_mut(id) {
                    obj.fields.insert(
                        ("Ljava/util/logging/Logger;".to_owned(), "name".into()),
                        Value::Str(name.clone()),
                    );
                }
                self.record_call(format!("hook Logger.getLogger({name:?}) -> obj#{id}"));
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            (
                "Ljava/util/logging/Logger;",
                "info" | "warning" | "severe" | "fine" | "finer" | "finest" | "config",
                "(Ljava/lang/String;)V",
            ) => {
                let msg = args
                    .get(1)
                    .map_or_else(|| "null".into(), |v| self.value_to_java_string(v));
                self.record_call(format!("hook Logger.{}({msg:?})", sig.name));
                return Ok(Some(CallOutcome::Returned(None)));
            }
            ("Ljava/util/logging/Logger;", "log", _) => {
                return Ok(Some(CallOutcome::Returned(None)));
            }
            ("Ljava/util/logging/Logger;", "isLoggable", "(Ljava/util/logging/Level;)Z") => {
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(0)))));
            }
            (
                "Lcom/roblox/engine/jni/NativeSettingsInterface;",
                "nativeSetBaseUrl",
                "(Ljava/lang/String;Ljava/lang/String;)V",
            ) => {
                let base = args
                    .first()
                    .map_or_else(|| "null".into(), |v| self.value_to_java_string(v));
                let extra = args
                    .get(1)
                    .map_or_else(|| "null".into(), |v| self.value_to_java_string(v));
                self.record_call(format!(
                    "hook NativeSettingsInterface.nativeSetBaseUrl({base:?}, {extra:?}) [native-stub]"
                ));
                return Ok(Some(CallOutcome::Returned(None)));
            }
            ("Lsun/misc/Unsafe;", "getUnsafe", "()Lsun/misc/Unsafe;") => {
                // Standard JVM behavior: app code may not call Unsafe.getUnsafe().
                let exc = self.alloc_exception("Ljava/lang/SecurityException;", "Unsafe")?;
                return Ok(Some(CallOutcome::Thrown(exc)));
            }
            (
                "Ljava/security/AccessController;",
                "doPrivileged",
                "(Ljava/security/PrivilegedAction;)Ljava/lang/Object;"
                | "(Ljava/security/PrivilegedExceptionAction;)Ljava/lang/Object;",
            ) => {
                let Some(action) = args.first().cloned() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "AccessController.doPrivileged(null)",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                if action.is_null_ref() {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "AccessController.doPrivileged(null)",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                }
                let run_sig = MethodSig {
                    class: self
                        .value_class_desc(&action)
                        .unwrap_or_else(|| "Ljava/security/PrivilegedAction;".into()),
                    name: "run".into(),
                    proto: "()Ljava/lang/Object;".into(),
                };
                let res = self.invoke(
                    caller_class,
                    caller_method,
                    caller_pc,
                    0x6e,
                    &run_sig,
                    &[action],
                    depth + 1,
                )?;
                return Ok(Some(res));
            }
            (
                "Lcom/roblox/engine/jni/NativeSettingsInterface;",
                "nativeSetRobloxChannel",
                "(Ljava/lang/String;)V",
            ) => {
                let ch = args
                    .first()
                    .map_or_else(|| "null".into(), |v| self.value_to_java_string(v));
                self.record_call(format!(
                    "hook NativeSettingsInterface.nativeSetRobloxChannel({ch:?}) [native-stub]"
                ));
                return Ok(Some(CallOutcome::Returned(None)));
            }
            (
                "Landroid/util/Log;",
                "v" | "d" | "i" | "w" | "e" | "wtf",
                "(Ljava/lang/String;Ljava/lang/String;)I"
                | "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I",
            ) => {
                let tag = args
                    .first()
                    .map_or_else(|| "null".into(), |v| self.value_to_java_string(v));
                let msg = args
                    .get(1)
                    .map_or_else(|| "null".into(), |v| self.value_to_java_string(v));
                self.record_call(format!("hook Log.{}({tag:?}, {msg:?})", sig.name));
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(0)))));
            }
            ("Landroid/util/Log;", "isLoggable", "(Ljava/lang/String;I)Z") => {
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(0)))));
            }
            ("Landroid/util/Log;", "println", "(ILjava/lang/String;Ljava/lang/String;)I") => {
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(0)))));
            }
            ("Ljava/lang/System;", "mapLibraryName", "(Ljava/lang/String;)Ljava/lang/String;") => {
                let Some(val) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "System.mapLibraryName(null)",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                if val.is_null_ref() {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "System.mapLibraryName(null)",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                }
                let name = self.value_to_java_string(val);
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(format!(
                    "lib{name}.so"
                ))))));
            }
            ("Ljava/util/Locale;", "getDefault", "()Ljava/util/Locale;") => {
                // Fixed Locale.ROOT model (never reads host/user locale).
                let cls = "Ljava/util/Locale;".to_owned();
                let id = self.alloc(&cls)?;
                if let Some(obj) = self.heap.get_mut(id) {
                    obj.fields.insert((cls.clone(), "language".into()), Value::Str(String::new()));
                    obj.fields.insert((cls.clone(), "country".into()), Value::Str(String::new()));
                    obj.fields.insert((cls, "variant".into()), Value::Str(String::new()));
                }
                self.record_call(format!("hook Locale.getDefault() -> obj#{id} [Locale.ROOT]"));
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            ("Ljava/lang/System;", "nanoTime", "()J") => {
                let ns = 1_000_000_000u64.saturating_add(self.steps.saturating_mul(1_000_000));
                return Ok(Some(CallOutcome::Returned(Some(Value::Wide(ns)))));
            }
            ("Ljava/lang/System;", "currentTimeMillis", "()J") => {
                let ms = 1_000u64.saturating_add(self.steps);
                return Ok(Some(CallOutcome::Returned(Some(Value::Wide(ms)))));
            }
            ("Ljava/lang/System;", "getProperty", "(Ljava/lang/String;)Ljava/lang/String;") => {
                let Some(Value::Str(_)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "System.getProperty(null)",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                // Honest absence: never spoof host OS properties.
                return Ok(Some(CallOutcome::Returned(Some(Value::Null))));
            }
            (
                "Ljava/lang/System;",
                "getProperty",
                "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
            ) => {
                let Some(Value::Str(_)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "System.getProperty(null, def)",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let def = args.get(1).cloned().unwrap_or(Value::Null);
                return Ok(Some(CallOutcome::Returned(Some(def))));
            }
            (
                "Ljava/util/concurrent/TimeUnit;",
                "convert",
                "(JLjava/util/concurrent/TimeUnit;)J",
            ) => {
                let (Some(Value::Obj(dst_id)), Some(Value::Obj(src_id))) =
                    (args.first(), args.get(3))
                else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "TimeUnit.convert null unit",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let key = ("Ljava/util/concurrent/TimeUnit;".to_owned(), "nanos".into());
                let dst_mult = self
                    .heap
                    .get(*dst_id)
                    .and_then(|o| o.fields.get(&key))
                    .map_or(1, |v| match v {
                        Value::Wide(w) => *w as i128,
                        _ => 1,
                    });
                let src_mult = self
                    .heap
                    .get(*src_id)
                    .and_then(|o| o.fields.get(&key))
                    .map_or(1, |v| match v {
                        Value::Wide(w) => *w as i128,
                        _ => 1,
                    });
                let d = arg_wide(args, 1) as i64 as i128;
                let res = if src_mult >= dst_mult {
                    d.saturating_mul(src_mult / dst_mult)
                        .clamp(i64::MIN as i128, i64::MAX as i128) as i64
                } else {
                    (d / (dst_mult / src_mult)) as i64
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Wide(res as u64)))));
            }
            (
                "Ljava/util/concurrent/TimeUnit;",
                "toNanos" | "toMicros" | "toMillis" | "toSeconds" | "toMinutes" | "toHours"
                | "toDays",
                "(J)J",
            ) => {
                let Some(Value::Obj(id)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "TimeUnit conversion on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let src_mult = self
                    .heap
                    .get(*id)
                    .and_then(|o| {
                        o.fields
                            .get(&("Ljava/util/concurrent/TimeUnit;".to_owned(), "nanos".into()))
                    })
                    .map_or(1, |v| match v {
                        Value::Wide(w) => *w as i128,
                        _ => 1,
                    });
                let dst_mult: i128 = match sig.name.as_str() {
                    "toNanos" => 1,
                    "toMicros" => 1_000,
                    "toMillis" => 1_000_000,
                    "toSeconds" => 1_000_000_000,
                    "toMinutes" => 60_000_000_000,
                    "toHours" => 3_600_000_000_000,
                    "toDays" => 86_400_000_000_000,
                    _ => 1,
                };
                let d = arg_wide(args, 1) as i64 as i128;
                let res = if src_mult >= dst_mult {
                    d.saturating_mul(src_mult / dst_mult)
                        .clamp(i64::MIN as i128, i64::MAX as i128) as i64
                } else {
                    (d / (dst_mult / src_mult)) as i64
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Wide(res as u64)))));
            }
            ("Ljava/util/regex/Pattern;" | "Ljava/util/regex/Matcher;", _, _) => {
                if let Some(outcome) =
                    self.handle_regex_op(&sig.class, &sig.name, &sig.proto, args)?
                {
                    return Ok(Some(outcome));
                }
            }
            ("Ljava/util/Optional;", _, _) => {
                if let Some(outcome) = self.handle_optional_op(&sig.name, &sig.proto, args)? {
                    return Ok(Some(outcome));
                }
            }
            ("Ljava/util/Properties;", _, _) => {
                return self
                    .handle_properties_op(
                        caller_class,
                        caller_method,
                        caller_pc,
                        &sig.name,
                        &sig.proto,
                        args,
                    )
                    .map(Some);
            }
            (
                "Ljava/util/AbstractMap$SimpleImmutableEntry;"
                | "Ljava/util/AbstractMap$SimpleEntry;",
                _,
                _,
            ) => {
                let Some(Value::Obj(id)) = args.first() else {
                    let exc =
                        self.alloc_exception("Ljava/lang/NullPointerException;", "Entry null")?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let cls = "Ljava/util/Map$Entry;".to_owned();
                match (sig.name.as_str(), sig.proto.as_str()) {
                    ("<init>", "(Ljava/lang/Object;Ljava/lang/Object;)V") => {
                        let k = args.get(1).cloned().unwrap_or(Value::Null);
                        let v = args.get(2).cloned().unwrap_or(Value::Null);
                        if let Some(obj) = self.heap.get_mut(*id) {
                            obj.fields.insert((cls.clone(), "key".into()), k);
                            obj.fields.insert((cls, "value".into()), v);
                        }
                        return Ok(Some(CallOutcome::Returned(None)));
                    }
                    ("getKey", "()Ljava/lang/Object;") => {
                        let v = self
                            .heap
                            .get(*id)
                            .and_then(|o| o.fields.get(&(cls, "key".into())))
                            .cloned()
                            .unwrap_or(Value::Null);
                        return Ok(Some(CallOutcome::Returned(Some(v))));
                    }
                    ("getValue", "()Ljava/lang/Object;") => {
                        let v = self
                            .heap
                            .get(*id)
                            .and_then(|o| o.fields.get(&(cls, "value".into())))
                            .cloned()
                            .unwrap_or(Value::Null);
                        return Ok(Some(CallOutcome::Returned(Some(v))));
                    }
                    ("toString", "()Ljava/lang/String;") => {
                        let k = self
                            .heap
                            .get(*id)
                            .and_then(|o| o.fields.get(&(cls.clone(), "key".into())))
                            .cloned()
                            .unwrap_or(Value::Null);
                        let v = self
                            .heap
                            .get(*id)
                            .and_then(|o| o.fields.get(&(cls, "value".into())))
                            .cloned()
                            .unwrap_or(Value::Null);
                        let s = format!(
                            "{}={}",
                            self.format_collection_value(&k, 0),
                            self.format_collection_value(&v, 0)
                        );
                        return Ok(Some(CallOutcome::Returned(Some(Value::Str(s)))));
                    }
                    _ => {}
                }
            }
            ("Ljava/lang/Enum;", _, _) => {
                let Some(Value::Obj(id)) = args.first() else {
                    let exc =
                        self.alloc_exception("Ljava/lang/NullPointerException;", "Enum null")?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let cls = "Ljava/lang/Enum;".to_owned();
                match (sig.name.as_str(), sig.proto.as_str()) {
                    ("<init>", "(Ljava/lang/String;I)V") => {
                        let nm = args.get(1).cloned().unwrap_or(Value::Null);
                        let ord = Value::Int(args.get(2).map_or(0, Value::as_i32));
                        if let Some(obj) = self.heap.get_mut(*id) {
                            obj.fields.insert((cls.clone(), "name".into()), nm);
                            obj.fields.insert((cls, "ordinal".into()), ord);
                        }
                        return Ok(Some(CallOutcome::Returned(None)));
                    }
                    ("name" | "toString", "()Ljava/lang/String;") => {
                        let v = self
                            .heap
                            .get(*id)
                            .and_then(|o| o.fields.get(&(cls, "name".into())))
                            .cloned()
                            .unwrap_or(Value::Null);
                        return Ok(Some(CallOutcome::Returned(Some(v))));
                    }
                    ("ordinal", "()I") => {
                        let v = self
                            .heap
                            .get(*id)
                            .and_then(|o| o.fields.get(&(cls, "ordinal".into())))
                            .map_or(0, Value::as_i32);
                        return Ok(Some(CallOutcome::Returned(Some(Value::Int(v)))));
                    }
                    ("compareTo", "(Ljava/lang/Enum;)I" | "(Ljava/lang/Object;)I") => {
                        let a = self
                            .heap
                            .get(*id)
                            .and_then(|o| o.fields.get(&(cls.clone(), "ordinal".into())))
                            .map_or(0, Value::as_i32);
                        let b = match args.get(1) {
                            Some(Value::Obj(oid)) => self
                                .heap
                                .get(*oid)
                                .and_then(|o| o.fields.get(&(cls, "ordinal".into())))
                                .map_or(0, Value::as_i32),
                            _ => 0,
                        };
                        return Ok(Some(CallOutcome::Returned(Some(Value::Int(
                            a.wrapping_sub(b),
                        )))));
                    }
                    ("equals", "(Ljava/lang/Object;)Z") => {
                        let eq = matches!(args.get(1), Some(Value::Obj(oid)) if oid == id);
                        return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(eq))))));
                    }
                    ("hashCode", "()I") => {
                        return Ok(Some(CallOutcome::Returned(Some(Value::Int(*id as i32)))));
                    }
                    _ => {}
                }
            }
            ("Ljava/io/File;", _, _) => {
                return self
                    .handle_file_op(
                        caller_class,
                        caller_method,
                        caller_pc,
                        &sig.name,
                        &sig.proto,
                        args,
                    )
                    .map(Some);
            }
            ("Ljava/util/concurrent/FutureTask;", _, _) => {
                let cls = "Ljava/util/concurrent/FutureTask;";
                let Some(Value::Obj(id)) = args.first() else {
                    let exc = self.alloc_exception("Ljava/lang/NullPointerException;", "FutureTask null")?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let id = *id;
                match (sig.name.as_str(), sig.proto.as_str()) {
                    ("<init>", "(Ljava/util/concurrent/Callable;)V") => {
                        let cb = args.get(1).cloned().unwrap_or(Value::Null);
                        if cb.is_null_ref() {
                            let exc = self.alloc_exception("Ljava/lang/NullPointerException;", "FutureTask callable null")?;
                            return Ok(Some(CallOutcome::Thrown(exc)));
                        }
                        if let Some(obj) = self.heap.get_mut(id) {
                            obj.fields.insert((cls.to_owned(), "callable".into()), cb);
                            obj.fields.insert((cls.to_owned(), "done".into()), Value::Int(0));
                            obj.fields.insert((cls.to_owned(), "cancelled".into()), Value::Int(0));
                        }
                        self.record_call(format!("hook FutureTask.<init>(Callable) -> obj#{id}"));
                        return Ok(Some(CallOutcome::Returned(None)));
                    }
                    ("<init>", "(Ljava/lang/Runnable;Ljava/lang/Object;)V") => {
                        let rb = args.get(1).cloned().unwrap_or(Value::Null);
                        if rb.is_null_ref() {
                            let exc = self.alloc_exception("Ljava/lang/NullPointerException;", "FutureTask runnable null")?;
                            return Ok(Some(CallOutcome::Thrown(exc)));
                        }
                        let res = args.get(2).cloned().unwrap_or(Value::Null);
                        if let Some(obj) = self.heap.get_mut(id) {
                            obj.fields.insert((cls.to_owned(), "runnable".into()), rb);
                            obj.fields.insert((cls.to_owned(), "result".into()), res);
                            obj.fields.insert((cls.to_owned(), "done".into()), Value::Int(0));
                            obj.fields.insert((cls.to_owned(), "cancelled".into()), Value::Int(0));
                        }
                        self.record_call(format!("hook FutureTask.<init>(Runnable, Object) -> obj#{id}"));
                        return Ok(Some(CallOutcome::Returned(None)));
                    }
                    ("isDone", "()Z") => {
                        let d = self
                            .heap
                            .get(id)
                            .and_then(|o| o.fields.get(&(cls.to_owned(), "done".into())))
                            .map_or(0, Value::as_i32);
                        return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(d != 0))))));
                    }
                    ("isCancelled", "()Z") => {
                        let c = self
                            .heap
                            .get(id)
                            .and_then(|o| o.fields.get(&(cls.to_owned(), "cancelled".into())))
                            .map_or(0, Value::as_i32);
                        return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(c != 0))))));
                    }
                    ("cancel", "(Z)Z") => {
                        let done = self
                            .heap
                            .get(id)
                            .and_then(|o| o.fields.get(&(cls.to_owned(), "done".into())))
                            .map_or(0, Value::as_i32);
                        if done != 0 {
                            return Ok(Some(CallOutcome::Returned(Some(Value::Int(0)))));
                        }
                        if let Some(obj) = self.heap.get_mut(id) {
                            obj.fields.insert((cls.to_owned(), "done".into()), Value::Int(1));
                            obj.fields.insert((cls.to_owned(), "cancelled".into()), Value::Int(1));
                        }
                        return Ok(Some(CallOutcome::Returned(Some(Value::Int(1)))));
                    }
                    _ => {}
                }
            }
            ("Ljava/util/concurrent/CountDownLatch;", _, _) => {
                let cls = "Ljava/util/concurrent/CountDownLatch;";
                let Some(Value::Obj(id)) = args.first() else {
                    let exc = self.alloc_exception("Ljava/lang/NullPointerException;", "CountDownLatch null")?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let id = *id;
                match (sig.name.as_str(), sig.proto.as_str()) {
                    ("<init>", "(I)V") => {
                        let count = args.get(1).map_or(0, Value::as_i32);
                        if count < 0 {
                            let exc = self.alloc_exception(
                                "Ljava/lang/IllegalArgumentException;",
                                "CountDownLatch count < 0",
                            )?;
                            return Ok(Some(CallOutcome::Thrown(exc)));
                        }
                        if let Some(obj) = self.heap.get_mut(id) {
                            obj.fields.insert((cls.to_owned(), "count".into()), Value::Wide(count as u64));
                        }
                        self.record_call(format!("hook CountDownLatch.<init>({count}) -> obj#{id}"));
                        return Ok(Some(CallOutcome::Returned(None)));
                    }
                    ("countDown", "()V") => {
                        if let Some(obj) = self.heap.get_mut(id) {
                            let key = (cls.to_owned(), "count".into());
                            let cur = match obj.fields.get(&key) {
                                Some(Value::Wide(w)) => *w as i64,
                                Some(v) => i64::from(v.as_i32()),
                                None => 0,
                            };
                            if cur > 0 {
                                obj.fields.insert(key, Value::Wide((cur - 1) as u64));
                            }
                        }
                        return Ok(Some(CallOutcome::Returned(None)));
                    }
                    ("getCount", "()J") => {
                        let cur = self
                            .heap
                            .get(id)
                            .and_then(|o| o.fields.get(&(cls.to_owned(), "count".into())))
                            .map_or(0u64, |v| match v {
                                Value::Wide(w) => *w,
                                other => other.as_i32().max(0) as u64,
                            });
                        return Ok(Some(CallOutcome::Returned(Some(Value::Wide(cur)))));
                    }
                    ("await", "()V") | ("await", "(JLjava/util/concurrent/TimeUnit;)Z") => {
                        let cur = self
                            .heap
                            .get(id)
                            .and_then(|o| o.fields.get(&(cls.to_owned(), "count".into())))
                            .map_or(0u64, |v| match v {
                                Value::Wide(w) => *w,
                                other => other.as_i32().max(0) as u64,
                            });
                        if cur == 0 {
                            let ret = if sig.proto.ends_with('Z') {
                                Some(Value::Int(1))
                            } else {
                                None
                            };
                            return Ok(Some(CallOutcome::Returned(ret)));
                        }
                        self.stop_at(
                            caller_class,
                            caller_method,
                            caller_pc,
                            format!("CountDownLatch.await blocked with count={cur} in single-threaded probe"),
                        );
                        return Ok(Some(CallOutcome::Stopped));
                    }
                    _ => {}
                }
            }
            (
                "Ljava/util/concurrent/atomic/AtomicInteger;"
                | "Ljava/util/concurrent/atomic/AtomicBoolean;"
                | "Ljava/util/concurrent/atomic/AtomicLong;",
                _,
                _,
            ) => {
                if let Some(outcome) =
                    self.handle_atomic_scalar(&sig.class, &sig.name, &sig.proto, args)?
                {
                    return Ok(Some(outcome));
                }
            }
            ("Landroid/os/Process;", "isIsolated", "()Z") => {
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(0)))));
            }
            ("Landroid/os/Process;", "myUid", "()I") => {
                // Standard unprivileged sandboxed app UID.
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(10_000)))));
            }
            ("Landroid/os/Process;", "myPid" | "myTid", "()I") => {
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(1)))));
            }
            (
                "Landroid/preference/PreferenceManager;"
                | "Landroidx/preference/PreferenceManager;",
                "getDefaultSharedPreferences",
                "(Landroid/content/Context;)Landroid/content/SharedPreferences;",
            ) => {
                if !matches!(args.first(), Some(Value::Obj(_))) {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "PreferenceManager.getDefaultSharedPreferences(null)",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                }
                let name = format!("{}_preferences", self.package);
                let obj_id = if let Some(&existing) = self.prefs_obj_by_name.get(&name) {
                    existing
                } else {
                    let id = self.alloc("Landroid/content/SharedPreferences;")?;
                    self.prefs_obj_by_name.insert(name.clone(), id);
                    self.prefs_name_by_obj.insert(id, name.clone());
                    self.shared_prefs.entry(name.clone()).or_default();
                    id
                };
                self.record_call(format!(
                    "hook PreferenceManager.getDefaultSharedPreferences() -> {name:?} obj#{obj_id}"
                ));
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(obj_id)))));
            }
            (
                "Landroid/content/ContentResolver;",
                "query",
                "(Landroid/net/Uri;[Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;Ljava/lang/String;)Landroid/database/Cursor;"
                | "(Landroid/net/Uri;[Ljava/lang/String;Landroid/os/Bundle;Landroid/os/CancellationSignal;)Landroid/database/Cursor;",
            ) => {
                let uri = args
                    .get(1)
                    .map_or_else(|| "<null>".into(), |v| self.value_to_java_string(v));
                self.record_call(format!(
                    "hook ContentResolver.query({uri:?}) -> null [sandboxed]"
                ));
                return Ok(Some(CallOutcome::Returned(Some(Value::Null))));
            }
            ("Landroid/app/ActivityManager$MemoryInfo;", "<init>", "()V") => {
                return Ok(Some(CallOutcome::Returned(None)));
            }
            (
                "Landroid/app/ActivityManager;",
                "getMemoryInfo",
                "(Landroid/app/ActivityManager$MemoryInfo;)V",
            ) => {
                // Report the sandboxed GuestMemory budget honestly (not host physical RAM).
                if let Some(Value::Obj(mid)) = args.get(1)
                    && let Some(obj) = self.heap.get_mut(*mid)
                {
                    let cls = "Landroid/app/ActivityManager$MemoryInfo;".to_owned();
                    let total = crate::guest_mem::MAX_MAPPED_BYTES as u64;
                    obj.fields.insert((cls.clone(), "totalMem".into()), Value::Wide(total));
                    obj.fields.insert((cls.clone(), "availMem".into()), Value::Wide(total / 2));
                    obj.fields.insert((cls.clone(), "threshold".into()), Value::Wide(total / 16));
                    obj.fields.insert((cls, "lowMemory".into()), Value::Int(0));
                }
                self.record_call(
                    "hook ActivityManager.getMemoryInfo() -> 256 MiB [sandboxed]".into(),
                );
                return Ok(Some(CallOutcome::Returned(None)));
            }
            ("Landroid/app/ActivityManager;", "setProcessStateSummary", "([B)V") => {
                self.record_call("hook ActivityManager.setProcessStateSummary() [sandboxed]".into());
                return Ok(Some(CallOutcome::Returned(None)));
            }
            (
                "Landroid/content/Context;"
                | "Landroid/content/ContextWrapper;"
                | "Landroid/app/Activity;"
                | "Landroid/app/Application;",
                "getSystemService",
                "(Ljava/lang/Class;)Ljava/lang/Object;",
            ) => {
                let name = args
                    .get(1)
                    .map_or_else(|| "<null>".into(), |v| self.value_to_java_string(v));
                if matches!(args.get(1), Some(Value::Class(c)) if c == "Landroid/app/ActivityManager;") {
                    let id = self.alloc("Landroid/app/ActivityManager;")?;
                    self.record_call(format!(
                        "hook Context.getSystemService({name}) -> obj#{id} [sandboxed]"
                    ));
                    return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
                }
                self.record_call(format!(
                    "hook Context.getSystemService({name}) -> null [sandboxed]"
                ));
                return Ok(Some(CallOutcome::Returned(Some(Value::Null))));
            }
            (
                "Landroid/content/Context;"
                | "Landroid/content/ContextWrapper;"
                | "Landroid/app/Activity;"
                | "Landroid/app/Application;",
                "getPackageManager",
                "()Landroid/content/pm/PackageManager;",
            ) => {
                let id = self.alloc("Landroid/content/pm/PackageManager;")?;
                self.record_call(format!("hook Context.getPackageManager() -> obj#{id} [sandboxed]"));
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            (
                "Landroid/content/pm/PackageManager;",
                "hasSystemFeature",
                "(Ljava/lang/String;)Z" | "(Ljava/lang/String;I)Z",
            ) => {
                // Honest absence: never spoof unmodeled hardware/platform features.
                let feat = args
                    .get(1)
                    .map_or_else(|| "<null>".into(), |v| self.value_to_java_string(v));
                self.record_call(format!(
                    "hook PackageManager.hasSystemFeature({feat:?}) -> false [sandboxed]"
                ));
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(0)))));
            }
            ("Landroid/content/pm/PackageInfo;", "getLongVersionCode", "()J") => {
                let Some(Value::Obj(id)) = args.first() else {
                    let exc = self.alloc_exception("Ljava/lang/NullPointerException;", "PackageInfo null")?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let vc = self
                    .heap
                    .get(*id)
                    .and_then(|o| {
                        o.fields
                            .get(&("Landroid/content/pm/PackageInfo;".to_owned(), "versionCode".into()))
                    })
                    .map_or(0u64, |v| match v {
                        Value::Wide(w) => *w,
                        other => other.as_i32().max(0) as u64,
                    });
                return Ok(Some(CallOutcome::Returned(Some(Value::Wide(vc)))));
            }
            ("Landroid/content/pm/PackageManager;", "getApplicationInfo", "(Ljava/lang/String;I)Landroid/content/pm/ApplicationInfo;") => {
                let pkg = args.get(1).map_or_else(String::new, |v| self.value_to_java_string(v));
                if pkg != self.package {
                    let exc = self.alloc_exception(
                        "Landroid/content/pm/PackageManager$NameNotFoundException;",
                        &format!("package not installed: {pkg}"),
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                }
                let id = self.alloc_application_info()?;
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            ("Landroid/content/pm/PackageManager;", "getPackageInfo", "(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;") => {
                let pkg = args.get(1).map_or_else(String::new, |v| self.value_to_java_string(v));
                if pkg != self.package {
                    let exc = self.alloc_exception(
                        "Landroid/content/pm/PackageManager$NameNotFoundException;",
                        &format!("package not installed: {pkg}"),
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                }
                let app_info = self.alloc_application_info()?;
                let cls = "Landroid/content/pm/PackageInfo;".to_owned();
                let id = self.alloc(&cls)?;
                if let Some(obj) = self.heap.get_mut(id) {
                    obj.fields.insert((cls.clone(), "packageName".into()), Value::Str(pkg));
                    obj.fields.insert((cls.clone(), "applicationInfo".into()), Value::Obj(app_info));
                    obj.fields.insert((cls.clone(), "versionCode".into()), Value::Int(0));
                    obj.fields.insert((cls, "versionName".into()), Value::Null);
                }
                self.record_call(format!("hook PackageManager.getPackageInfo({:?}) -> obj#{id}", self.package));
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            (
                "Landroid/content/Context;"
                | "Landroid/content/ContextWrapper;"
                | "Landroid/app/Activity;"
                | "Landroid/app/Application;",
                "getApplicationInfo",
                "()Landroid/content/pm/ApplicationInfo;",
            ) => {
                let id = self.alloc_application_info()?;
                self.record_call(format!("hook Context.getApplicationInfo() -> obj#{id} [sandboxed]"));
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            (
                "Landroid/app/Application;",
                "registerActivityLifecycleCallbacks" | "unregisterActivityLifecycleCallbacks",
                "(Landroid/app/Application$ActivityLifecycleCallbacks;)V",
            ) => {
                if let Some(Value::Obj(app_id)) = args.first()
                    && let Some(cb) = args.get(1)
                    && !cb.is_null_ref()
                {
                    let cbs = self.lists.entry(*app_id).or_default();
                    if sig.name == "registerActivityLifecycleCallbacks" {
                        if cbs.len() < MAX_COLLECTION_ITEMS && !cbs.iter().any(|x| x.same_ref(cb)) {
                            cbs.push(cb.clone());
                        }
                    } else {
                        cbs.retain(|x| !x.same_ref(cb));
                    }
                }
                self.record_call(format!("hook Application.{}() [sandboxed]", sig.name));
                return Ok(Some(CallOutcome::Returned(None)));
            }
            (
                "Landroid/app/Application;",
                "getProcessName",
                "()Ljava/lang/String;",
            ) => {
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(
                    self.package.clone(),
                )))));
            }
            (
                "Landroid/content/Context;"
                | "Landroid/content/ContextWrapper;"
                | "Landroid/app/Activity;",
                "getPackageName",
                "()Ljava/lang/String;",
            ) => {
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(
                    self.package.clone(),
                )))));
            }
            ("Landroid/app/Application;", "<init>", "()V")
            | ("Landroid/app/Application;", "onCreate", "()V")
            | ("Landroid/content/ContextWrapper;", "<init>", "()V") => {
                self.record_call(format!(
                    "hook {}.{}()",
                    class_name_dotted(&sig.class),
                    sig.name
                ));
                return Ok(Some(CallOutcome::Returned(None)));
            }
            (
                "Landroid/app/Application;" | "Landroid/content/ContextWrapper;",
                "attachBaseContext",
                "(Landroid/content/Context;)V",
            ) => {
                if let Some(Value::Obj(id)) = args.first()
                    && let Some(base) = args.get(1).cloned()
                    && let Some(obj) = self.heap.get_mut(*id)
                {
                    obj.fields.insert(
                        (
                            "Landroid/content/ContextWrapper;".to_owned(),
                            "mBase".into(),
                        ),
                        base,
                    );
                }
                return Ok(Some(CallOutcome::Returned(None)));
            }
            ("Landroid/app/Activity;", "getApplication", "()Landroid/app/Application;") => {
                let out = self.application_obj.map_or(Value::Null, Value::Obj);
                return Ok(Some(CallOutcome::Returned(Some(out))));
            }
            (
                "Landroid/content/Context;"
                | "Landroid/content/ContextWrapper;"
                | "Landroid/app/Activity;",
                "getApplicationContext",
                "()Landroid/content/Context;",
            ) => {
                let ctx = self
                    .application_obj
                    .map(Value::Obj)
                    .or_else(|| args.first().cloned())
                    .unwrap_or(Value::Null);
                return Ok(Some(CallOutcome::Returned(Some(ctx))));
            }
            (
                "Landroid/content/Context;"
                | "Landroid/content/ContextWrapper;"
                | "Landroid/app/Activity;",
                "getFilesDir",
                "()Ljava/io/File;",
            ) => {
                let path = format!("/data/user/0/{}/files", self.package);
                let fid = self.alloc_sandboxed_file(&path)?;
                self.record_call(format!(
                    "hook Context.getFilesDir() -> {path:?} [sandboxed]"
                ));
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(fid)))));
            }
            (
                "Landroid/content/Context;"
                | "Landroid/content/ContextWrapper;"
                | "Landroid/app/Activity;",
                "getContentResolver",
                "()Landroid/content/ContentResolver;",
            ) => {
                let id = self.ensure_content_resolver()?;
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            (
                "Landroid/provider/Settings$Global;"
                | "Landroid/provider/Settings$Secure;"
                | "Landroid/provider/Settings$System;",
                "getString",
                "(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;",
            ) => {
                let key = args
                    .get(1)
                    .map_or_else(|| "null".into(), |v| self.value_to_java_string(v));
                self.record_call(format!(
                    "hook {}.getString({key:?}) -> null [no device spoofing]",
                    class_name_dotted(&sig.class)
                ));
                return Ok(Some(CallOutcome::Returned(Some(Value::Null))));
            }
            (
                "Landroid/provider/Settings$Global;"
                | "Landroid/provider/Settings$Secure;"
                | "Landroid/provider/Settings$System;",
                "getInt",
                "(Landroid/content/ContentResolver;Ljava/lang/String;I)I",
            ) => {
                let def = args.get(2).map_or(0, Value::as_i32);
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(def)))));
            }
            (
                "Landroid/provider/Settings$Global;"
                | "Landroid/provider/Settings$Secure;"
                | "Landroid/provider/Settings$System;",
                "getLong",
                "(Landroid/content/ContentResolver;Ljava/lang/String;J)J",
            ) => {
                let def = arg_wide(args, 2);
                return Ok(Some(CallOutcome::Returned(Some(Value::Wide(def)))));
            }
            (
                "Landroid/provider/Settings$Global;"
                | "Landroid/provider/Settings$Secure;"
                | "Landroid/provider/Settings$System;",
                "getFloat",
                "(Landroid/content/ContentResolver;Ljava/lang/String;F)F",
            ) => {
                let def = args.get(2).map_or(0, Value::as_i32);
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(def)))));
            }
            (
                "Landroid/provider/Settings$Global;"
                | "Landroid/provider/Settings$Secure;"
                | "Landroid/provider/Settings$System;",
                "getInt" | "getLong" | "getFloat",
                "(Landroid/content/ContentResolver;Ljava/lang/String;)I"
                | "(Landroid/content/ContentResolver;Ljava/lang/String;)J"
                | "(Landroid/content/ContentResolver;Ljava/lang/String;)F",
            ) => {
                let key = args
                    .get(1)
                    .map_or_else(|| "null".into(), |v| self.value_to_java_string(v));
                let exc = self.alloc_exception(
                    "Landroid/provider/Settings$SettingNotFoundException;",
                    &key,
                )?;
                return Ok(Some(CallOutcome::Thrown(exc)));
            }
            (
                "Landroid/content/Context;"
                | "Landroid/content/ContextWrapper;"
                | "Landroid/app/Activity;",
                "getCacheDir",
                "()Ljava/io/File;",
            ) => {
                let path = format!("/data/user/0/{}/cache", self.package);
                let fid = self.alloc_sandboxed_file(&path)?;
                self.record_call(format!(
                    "hook Context.getCacheDir() -> {path:?} [sandboxed]"
                ));
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(fid)))));
            }
            (
                "Ljava/util/concurrent/Executors;",
                "newFixedThreadPool" | "newSingleThreadExecutor" | "newCachedThreadPool",
                _,
            ) => {
                let id = self.alloc("Ljava/util/concurrent/ExecutorService;")?;
                self.executors.insert(id, false);
                self.record_call(format!(
                    "hook Executors.{}() -> obj#{id} [queued mode]",
                    sig.name
                ));
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            (
                "Ljava/util/concurrent/Executors;",
                "defaultThreadFactory",
                "()Ljava/util/concurrent/ThreadFactory;",
            ) => {
                let id = self.alloc("Ljava/util/concurrent/Executors$DefaultThreadFactory;")?;
                self.record_call(format!("hook Executors.defaultThreadFactory() -> obj#{id}"));
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            ("Landroid/app/Activity;", "getIntent", "()Landroid/content/Intent;") => {
                let id = self.ensure_launcher_intent()?;
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            (
                "Landroid/content/Context;"
                | "Landroid/content/ContextWrapper;"
                | "Landroid/app/Activity;"
                | "Landroid/app/Application;",
                "registerReceiver",
                _,
            ) => {
                self.record_call("hook Context.registerReceiver() -> null [sandboxed]".into());
                return Ok(Some(CallOutcome::Returned(Some(Value::Null))));
            }
            (
                "Landroid/content/Context;"
                | "Landroid/content/ContextWrapper;"
                | "Landroid/app/Activity;"
                | "Landroid/app/Application;",
                "unregisterReceiver",
                "(Landroid/content/BroadcastReceiver;)V",
            ) => {
                return Ok(Some(CallOutcome::Returned(None)));
            }
            (
                "Landroid/text/TextUtils;",
                "equals",
                "(Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Z",
            ) => {
                let eq = match (args.first(), args.get(1)) {
                    (Some(a), Some(b)) if a.is_null_ref() && b.is_null_ref() => true,
                    (Some(a), Some(b)) if a.is_null_ref() || b.is_null_ref() => false,
                    (Some(a), Some(b)) => {
                        self.value_to_java_string(a) == self.value_to_java_string(b)
                    }
                    _ => false,
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(eq))))));
            }
            ("Landroid/text/TextUtils;", "isEmpty", "(Ljava/lang/CharSequence;)Z") => {
                let empty = match args.first() {
                    Some(v) if !v.is_null_ref() => self.value_to_java_string(v).is_empty(),
                    _ => true,
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(
                    empty,
                ))))));
            }
            ("Landroid/net/Uri;", "parse", "(Ljava/lang/String;)Landroid/net/Uri;") => {
                let Some(val) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "Uri.parse(null)",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                if val.is_null_ref() {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "Uri.parse(null)",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                }
                let raw = self.value_to_java_string(val);
                let cls = "Landroid/net/Uri;".to_owned();
                let id = self.alloc(&cls)?;
                if let Some(obj) = self.heap.get_mut(id) {
                    obj.fields.insert((cls, "raw".into()), Value::Str(raw.clone()));
                }
                self.record_call(format!("hook Uri.parse({raw:?}) -> obj#{id}"));
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            ("Landroid/net/Uri;", "toString", "()Ljava/lang/String;") => {
                let raw = match args.first() {
                    Some(Value::Obj(id)) => self
                        .heap
                        .get(*id)
                        .and_then(|o| o.fields.get(&("Landroid/net/Uri;".to_owned(), "raw".into())))
                        .cloned()
                        .unwrap_or_else(|| Value::Str(String::new())),
                    _ => Value::Str(String::new()),
                };
                return Ok(Some(CallOutcome::Returned(Some(raw))));
            }
            ("Landroid/net/Uri;", "getScheme", "()Ljava/lang/String;") => {
                let scheme = match args.first() {
                    Some(Value::Obj(id)) => self
                        .heap
                        .get(*id)
                        .and_then(|o| o.fields.get(&("Landroid/net/Uri;".to_owned(), "raw".into())))
                        .map(|v| self.value_to_java_string(v))
                        .and_then(|r| r.split_once(':').map(|(s, _)| s.to_owned()))
                        .map_or(Value::Null, Value::Str),
                    _ => Value::Null,
                };
                return Ok(Some(CallOutcome::Returned(Some(scheme))));
            }
            ("Landroid/net/Uri;", "getAuthority", "()Ljava/lang/String;") => {
                let auth = match args.first() {
                    Some(Value::Obj(id)) => self
                        .heap
                        .get(*id)
                        .and_then(|o| o.fields.get(&("Landroid/net/Uri;".to_owned(), "raw".into())))
                        .map(|v| self.value_to_java_string(v))
                        .and_then(|r| r.split_once("://").map(|(_, rest)| rest.split('/').next().unwrap_or("").to_owned()))
                        .map_or(Value::Null, Value::Str),
                    _ => Value::Null,
                };
                return Ok(Some(CallOutcome::Returned(Some(auth))));
            }
            ("Landroid/net/Uri;", "getPath", "()Ljava/lang/String;") => {
                let path = match args.first() {
                    Some(Value::Obj(id)) => self
                        .heap
                        .get(*id)
                        .and_then(|o| o.fields.get(&("Landroid/net/Uri;".to_owned(), "raw".into())))
                        .map(|v| self.value_to_java_string(v))
                        .and_then(|r| {
                            r.split_once("://").map(|(_, rest)| {
                                rest.find('/').map_or(String::new(), |i| rest[i..].to_owned())
                            })
                        })
                        .map_or(Value::Null, Value::Str),
                    _ => Value::Null,
                };
                return Ok(Some(CallOutcome::Returned(Some(path))));
            }
            ("Ljava/lang/ref/ReferenceQueue;", "<init>", "()V") => {
                return Ok(Some(CallOutcome::Returned(None)));
            }
            ("Ljava/lang/ref/ReferenceQueue;", "poll", "()Ljava/lang/ref/Reference;") => {
                return Ok(Some(CallOutcome::Returned(Some(Value::Null))));
            }
            ("Landroid/content/IntentFilter;", _, _) => {
                let Some(Value::Obj(id)) = args.first() else {
                    let exc = self.alloc_exception("Ljava/lang/NullPointerException;", "IntentFilter null")?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let id = *id;
                match (sig.name.as_str(), sig.proto.as_str()) {
                    ("<init>", "()V") => {
                        self.lists.entry(id).or_default();
                        return Ok(Some(CallOutcome::Returned(None)));
                    }
                    ("<init>", "(Ljava/lang/String;)V") => {
                        let actions = self.lists.entry(id).or_default();
                        if let Some(a) = args.get(1)
                            && !a.is_null_ref()
                            && actions.len() < MAX_COLLECTION_ITEMS
                        {
                            actions.push(a.clone());
                        }
                        return Ok(Some(CallOutcome::Returned(None)));
                    }
                    ("addAction", "(Ljava/lang/String;)V") => {
                        let actions = self.lists.entry(id).or_default();
                        if let Some(a) = args.get(1)
                            && !a.is_null_ref()
                            && actions.len() < MAX_COLLECTION_ITEMS
                        {
                            actions.push(a.clone());
                        }
                        return Ok(Some(CallOutcome::Returned(None)));
                    }
                    ("addCategory" | "addDataScheme", "(Ljava/lang/String;)V") => {
                        return Ok(Some(CallOutcome::Returned(None)));
                    }
                    ("hasAction", "(Ljava/lang/String;)Z") => {
                        let target = args.get(1).cloned().unwrap_or(Value::Null);
                        let found = self
                            .lists
                            .get(&id)
                            .is_some_and(|v| v.iter().any(|x| x.same_ref(&target)));
                        return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(found))))));
                    }
                    ("countActions", "()I") => {
                        let n = self.lists.get(&id).map_or(0, Vec::len) as i32;
                        return Ok(Some(CallOutcome::Returned(Some(Value::Int(n)))));
                    }
                    _ => {}
                }
            }
            ("Landroid/content/Intent;", _, _) => {
                if let Some(outcome) = self.handle_intent_op(&sig.name, &sig.proto, args)? {
                    return Ok(Some(outcome));
                }
            }
            ("Ljava/lang/Boolean;", _, _) => {
                if let Some(outcome) = self.handle_boolean_op(&sig.name, &sig.proto, args)? {
                    return Ok(Some(outcome));
                }
            }
            ("Ljava/lang/Thread;", _, _) => {
                return self
                    .handle_thread_op(
                        caller_class,
                        caller_method,
                        caller_pc,
                        &sig.name,
                        &sig.proto,
                        args,
                    )
                    .map(Some);
            }
            ("Ljava/util/Objects;", "requireNonNull", _) => {
                let Some(val) = args.first() else {
                    let exc = self.alloc_exception("Ljava/lang/NullPointerException;", "null")?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                if val.is_null_ref() {
                    let msg = args
                        .get(1)
                        .map_or_else(|| "null".into(), |v| self.value_to_java_string(v));
                    let exc = self.alloc_exception("Ljava/lang/NullPointerException;", &msg)?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                }
                return Ok(Some(CallOutcome::Returned(Some(val.clone()))));
            }
            ("Ljava/util/Objects;", "equals", "(Ljava/lang/Object;Ljava/lang/Object;)Z") => {
                let eq = match (args.first(), args.get(1)) {
                    (Some(a), Some(b)) => a.same_ref(b),
                    _ => false,
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(eq))))));
            }
            ("Ljava/util/Objects;", "toString", "(Ljava/lang/Object;)Ljava/lang/String;") => {
                let s = match args.first() {
                    Some(v) if !v.is_null_ref() => self.value_to_java_string(v),
                    _ => "null".to_owned(),
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Str(s)))));
            }
            (
                "Ljava/util/Objects;",
                "toString",
                "(Ljava/lang/Object;Ljava/lang/String;)Ljava/lang/String;",
            ) => {
                let out = match args.first() {
                    Some(v) if !v.is_null_ref() => Value::Str(self.value_to_java_string(v)),
                    _ => args.get(1).cloned().unwrap_or(Value::Null),
                };
                return Ok(Some(CallOutcome::Returned(Some(out))));
            }
            ("Ljava/util/Objects;", "hashCode", "(Ljava/lang/Object;)I") => {
                let h = match args.first() {
                    Some(Value::Null) | None => 0,
                    Some(Value::Str(s)) => java_string_hash(s),
                    Some(Value::Class(c)) => java_string_hash(c),
                    Some(Value::Int(i)) => *i,
                    Some(Value::Wide(w)) => (*w ^ (*w >> 32)) as i32,
                    Some(Value::Obj(id)) | Some(Value::Arr(id)) => *id as i32,
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(h)))));
            }
            ("Lkotlin/jvm/internal/Intrinsics;", "checkNotNullParameter", _)
            | ("Lkotlin/jvm/internal/Intrinsics;", "checkParameterIsNotNull", _)
            | ("Lkotlin/jvm/internal/Intrinsics;", "checkNotNullExpressionValue", _)
            | ("Lkotlin/jvm/internal/Intrinsics;", "checkExpressionValueIsNotNull", _)
            | ("Lkotlin/jvm/internal/Intrinsics;", "checkNotNull", _) => {
                if args.first().is_none_or(Value::is_null_ref) {
                    let msg = args
                        .get(1)
                        .map_or_else(|| "null".into(), |v| self.value_to_java_string(v));
                    let exc = self.alloc_exception("Ljava/lang/NullPointerException;", &msg)?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                }
                return Ok(Some(CallOutcome::Returned(None)));
            }
            (
                "Lkotlin/jvm/internal/Intrinsics;",
                "areEqual",
                "(Ljava/lang/Object;Ljava/lang/Object;)Z",
            ) => {
                let eq = match (args.first(), args.get(1)) {
                    (Some(a), Some(b)) => a.same_ref(b),
                    _ => false,
                };
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(eq))))));
            }
            ("Ljava/util/Collections;", "emptyList", "()Ljava/util/List;") => {
                let id = self.alloc("Ljava/util/ArrayList;")?;
                self.lists.insert(id, Vec::new());
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            ("Ljava/util/Collections;", "emptyMap", "()Ljava/util/Map;") => {
                let id = self.alloc("Ljava/util/HashMap;")?;
                self.maps.insert(id, Vec::new());
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            ("Ljava/util/Collections;", "emptySet", "()Ljava/util/Set;") => {
                let id = self.alloc("Ljava/util/HashSet;")?;
                self.sets.insert(id, Vec::new());
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            (
                "Ljava/util/Collections;",
                "singletonList",
                "(Ljava/lang/Object;)Ljava/util/List;",
            ) => {
                let v = args.first().cloned().unwrap_or(Value::Null);
                let id = self.alloc("Ljava/util/ArrayList;")?;
                self.lists.insert(id, vec![v]);
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            ("Ljava/util/Collections;", "singleton", "(Ljava/lang/Object;)Ljava/util/Set;") => {
                let v = args.first().cloned().unwrap_or(Value::Null);
                let id = self.alloc("Ljava/util/HashSet;")?;
                self.sets.insert(id, vec![v]);
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            (
                "Ljava/util/Collections;",
                "singletonMap",
                "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/util/Map;",
            ) => {
                let k = args.first().cloned().unwrap_or(Value::Null);
                let v = args.get(1).cloned().unwrap_or(Value::Null);
                let id = self.alloc("Ljava/util/HashMap;")?;
                self.maps.insert(id, vec![(k, v)]);
                return Ok(Some(CallOutcome::Returned(Some(Value::Obj(id)))));
            }
            (
                "Ljava/util/Collections;",
                "unmodifiableList"
                | "unmodifiableMap"
                | "unmodifiableSet"
                | "synchronizedList"
                | "synchronizedMap"
                | "synchronizedSet"
                | "synchronizedCollection",
                _,
            ) => {
                let v = args.first().cloned().unwrap_or(Value::Null);
                return Ok(Some(CallOutcome::Returned(Some(v))));
            }
            ("Ljava/lang/ref/WeakReference;", "<init>", "(Ljava/lang/Object;)V")
            | (
                "Ljava/lang/ref/WeakReference;",
                "<init>",
                "(Ljava/lang/Object;Ljava/lang/ref/ReferenceQueue;)V",
            ) => {
                let Some(Value::Obj(id)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "WeakReference.<init> on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let referent = args.get(1).cloned().unwrap_or(Value::Null);
                if let Some(obj) = self.heap.get_mut(*id) {
                    obj.fields.insert(
                        (
                            "Ljava/lang/ref/Reference;".to_owned(),
                            "referent".to_owned(),
                        ),
                        referent,
                    );
                }
                self.record_call("hook WeakReference.<init>(Object)".into());
                return Ok(Some(CallOutcome::Returned(None)));
            }
            (
                "Ljava/lang/ref/WeakReference;" | "Ljava/lang/ref/Reference;",
                "get",
                "()Ljava/lang/Object;",
            ) => {
                let Some(Value::Obj(id)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "WeakReference.get on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let val = self
                    .heap
                    .get(*id)
                    .and_then(|o| {
                        o.fields.get(&(
                            "Ljava/lang/ref/Reference;".to_owned(),
                            "referent".to_owned(),
                        ))
                    })
                    .cloned()
                    .unwrap_or(Value::Null);
                return Ok(Some(CallOutcome::Returned(Some(val))));
            }
            ("Ljava/lang/ref/WeakReference;" | "Ljava/lang/ref/Reference;", "clear", "()V") => {
                let Some(Value::Obj(id)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "WeakReference.clear on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                if let Some(obj) = self.heap.get_mut(*id) {
                    obj.fields.insert(
                        (
                            "Ljava/lang/ref/Reference;".to_owned(),
                            "referent".to_owned(),
                        ),
                        Value::Null,
                    );
                }
                return Ok(Some(CallOutcome::Returned(None)));
            }
            ("Ljava/util/concurrent/atomic/AtomicReference;", "<init>", "()V") => {
                let Some(Value::Obj(id)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "AtomicReference.<init> on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                if let Some(obj) = self.heap.get_mut(*id) {
                    obj.fields.insert(
                        (
                            "Ljava/util/concurrent/atomic/AtomicReference;".to_owned(),
                            "value".to_owned(),
                        ),
                        Value::Null,
                    );
                }
                self.record_call("hook AtomicReference.<init>()".into());
                return Ok(Some(CallOutcome::Returned(None)));
            }
            (
                "Ljava/util/concurrent/atomic/AtomicReference;",
                "<init>",
                "(Ljava/lang/Object;)V",
            ) => {
                let Some(Value::Obj(id)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "AtomicReference.<init> on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let initial = args.get(1).cloned().unwrap_or(Value::Null);
                if let Some(obj) = self.heap.get_mut(*id) {
                    obj.fields.insert(
                        (
                            "Ljava/util/concurrent/atomic/AtomicReference;".to_owned(),
                            "value".to_owned(),
                        ),
                        initial,
                    );
                }
                self.record_call("hook AtomicReference.<init>(Object)".into());
                return Ok(Some(CallOutcome::Returned(None)));
            }
            ("Ljava/util/concurrent/atomic/AtomicReference;", "get", "()Ljava/lang/Object;") => {
                let Some(Value::Obj(id)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "AtomicReference.get on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let val = self
                    .heap
                    .get(*id)
                    .and_then(|o| {
                        o.fields.get(&(
                            "Ljava/util/concurrent/atomic/AtomicReference;".to_owned(),
                            "value".to_owned(),
                        ))
                    })
                    .cloned()
                    .unwrap_or(Value::Null);
                return Ok(Some(CallOutcome::Returned(Some(val))));
            }
            (
                "Ljava/util/concurrent/atomic/AtomicReference;",
                "set" | "lazySet",
                "(Ljava/lang/Object;)V",
            ) => {
                let Some(Value::Obj(id)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "AtomicReference.set on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let next = args.get(1).cloned().unwrap_or(Value::Null);
                if let Some(obj) = self.heap.get_mut(*id) {
                    obj.fields.insert(
                        (
                            "Ljava/util/concurrent/atomic/AtomicReference;".to_owned(),
                            "value".to_owned(),
                        ),
                        next,
                    );
                }
                return Ok(Some(CallOutcome::Returned(None)));
            }
            (
                "Ljava/util/concurrent/atomic/AtomicReference;",
                "getAndSet",
                "(Ljava/lang/Object;)Ljava/lang/Object;",
            ) => {
                let Some(Value::Obj(id)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "AtomicReference.getAndSet on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let next = args.get(1).cloned().unwrap_or(Value::Null);
                let prev = self
                    .heap
                    .get_mut(*id)
                    .and_then(|o| {
                        o.fields.insert(
                            (
                                "Ljava/util/concurrent/atomic/AtomicReference;".to_owned(),
                                "value".to_owned(),
                            ),
                            next,
                        )
                    })
                    .unwrap_or(Value::Null);
                return Ok(Some(CallOutcome::Returned(Some(prev))));
            }
            (
                "Ljava/util/concurrent/atomic/AtomicReference;",
                "compareAndSet",
                "(Ljava/lang/Object;Ljava/lang/Object;)Z",
            ) => {
                let Some(Value::Obj(id)) = args.first() else {
                    let exc = self.alloc_exception(
                        "Ljava/lang/NullPointerException;",
                        "AtomicReference.compareAndSet on null",
                    )?;
                    return Ok(Some(CallOutcome::Thrown(exc)));
                };
                let expect = args.get(1).cloned().unwrap_or(Value::Null);
                let update = args.get(2).cloned().unwrap_or(Value::Null);
                let key = (
                    "Ljava/util/concurrent/atomic/AtomicReference;".to_owned(),
                    "value".to_owned(),
                );
                let cur = self
                    .heap
                    .get(*id)
                    .and_then(|o| o.fields.get(&key))
                    .cloned()
                    .unwrap_or(Value::Null);
                let matched = cur.same_ref(&expect);
                if matched && let Some(obj) = self.heap.get_mut(*id) {
                    obj.fields.insert(key, update);
                }
                return Ok(Some(CallOutcome::Returned(Some(Value::Int(i32::from(
                    matched,
                ))))));
            }
            (
                "Ljava/lang/Throwable;"
                | "Ljava/lang/Exception;"
                | "Ljava/lang/RuntimeException;"
                | "Ljava/lang/NullPointerException;"
                | "Ljava/lang/IllegalStateException;"
                | "Ljava/lang/IllegalArgumentException;"
                | "Ljava/lang/IndexOutOfBoundsException;"
                | "Ljava/lang/ArrayIndexOutOfBoundsException;"
                | "Ljava/lang/StringIndexOutOfBoundsException;"
                | "Ljava/lang/NoSuchFieldError;"
                | "Ljava/lang/NoSuchMethodError;"
                | "Ljava/lang/LinkageError;"
                | "Ljava/lang/IncompatibleClassChangeError;"
                | "Ljava/lang/UnsupportedOperationException;"
                | "Ljava/lang/SecurityException;"
                | "Ljava/lang/ClassCastException;"
                | "Ljava/lang/ArithmeticException;"
                | "Ljava/lang/NumberFormatException;"
                | "Ljava/io/IOException;"
                | "Ljava/io/FileNotFoundException;"
                | "Ljava/util/NoSuchElementException;"
                | "Ljava/util/concurrent/RejectedExecutionException;",
                "<init>",
                "()V"
                | "(Ljava/lang/String;)V"
                | "(Ljava/lang/Throwable;)V"
                | "(Ljava/lang/String;Ljava/lang/Throwable;)V",
            ) => {
                if let Some(Value::Obj(id)) = args.first()
                    && let Some(obj) = self.heap.get_mut(*id)
                {
                    let tcls = "Ljava/lang/Throwable;".to_owned();
                    match sig.proto.as_str() {
                        "(Ljava/lang/String;)V" => {
                            if let Some(msg) = args.get(1).cloned() {
                                obj.fields.insert((tcls, "detailMessage".into()), msg);
                            }
                        }
                        "(Ljava/lang/Throwable;)V" => {
                            if let Some(cause) = args.get(1).cloned() {
                                obj.fields.insert((tcls, "cause".into()), cause);
                            }
                        }
                        "(Ljava/lang/String;Ljava/lang/Throwable;)V" => {
                            if let Some(msg) = args.get(1).cloned() {
                                obj.fields
                                    .insert((tcls.clone(), "detailMessage".into()), msg);
                            }
                            if let Some(cause) = args.get(2).cloned() {
                                obj.fields.insert((tcls, "cause".into()), cause);
                            }
                        }
                        _ => {}
                    }
                }
                return Ok(Some(CallOutcome::Returned(None)));
            }
            ("Ljava/lang/Throwable;", "getCause", "()Ljava/lang/Throwable;") => {
                let cause = match args.first() {
                    Some(Value::Obj(id)) => self
                        .heap
                        .get(*id)
                        .and_then(|o| {
                            o.fields
                                .get(&("Ljava/lang/Throwable;".to_owned(), "cause".to_owned()))
                        })
                        .cloned()
                        .unwrap_or(Value::Null),
                    _ => Value::Null,
                };
                return Ok(Some(CallOutcome::Returned(Some(cause))));
            }
            ("Ljava/lang/Throwable;", "getMessage", "()Ljava/lang/String;") => {
                let msg = match args.first() {
                    Some(Value::Obj(id)) => self
                        .heap
                        .get(*id)
                        .and_then(|o| {
                            o.fields.get(&(
                                "Ljava/lang/Throwable;".to_owned(),
                                "detailMessage".to_owned(),
                            ))
                        })
                        .cloned()
                        .unwrap_or(Value::Null),
                    _ => Value::Null,
                };
                return Ok(Some(CallOutcome::Returned(Some(msg))));
            }
            _ => {}
        }
        Ok(None)
    }

    fn call_decimal_format_symbols(
        &mut self,
        caller_class: &str,
        caller_method: &str,
        caller_pc: usize,
        op: u8,
        sig: &MethodSig,
        args: &[Value],
    ) -> Result<CallOutcome, ProbeError> {
        let reason = match (sig.name.as_str(), sig.proto.as_str()) {
            ("getInstance", "()Ljava/text/DecimalFormatSymbols;") => {
                if matches!(op, 0x71 | 0x77) && args.is_empty() {
                    let id = self.alloc(DECIMAL_SYMBOLS_CLASS)?;
                    self.decimal_symbols.insert(id, DecimalSymbols::ROOT);
                    self.record_call("hook DecimalFormatSymbols.getInstance() [modeled ROOT]".into());
                    return Ok(CallOutcome::Returned(Some(Value::Obj(id))));
                }
                "invalid DecimalFormatSymbols factory invocation".to_owned()
            }
            ("getDecimalSeparator" | "getGroupingSeparator", "()C") => {
                if !matches!(op, 0x6e | 0x74) || args.len() != 1 {
                    "invalid DecimalFormatSymbols getter invocation".to_owned()
                } else if args[0].is_null_ref() {
                    let exc = self.alloc_exception("Ljava/lang/NullPointerException;", &sig.name)?;
                    return Ok(CallOutcome::Thrown(exc));
                } else if let Value::Obj(id) = &args[0]
                    && let Some(symbols) = self.decimal_symbols.get(id).copied()
                    && self.heap.get(*id).is_some_and(|o| o.class == DECIMAL_SYMBOLS_CLASS)
                {
                    let symbol = if sig.name == "getDecimalSeparator" {
                        symbols.decimal
                    } else {
                        symbols.grouping
                    };
                    self.record_call(format!("hook DecimalFormatSymbols.{}() -> U+{symbol:04X}", sig.name));
                    return Ok(CallOutcome::Returned(Some(Value::Int(i32::from(symbol)))));
                } else {
                    "invalid DecimalFormatSymbols receiver".to_owned()
                }
            }
            _ => format!("unsupported API {}->{}{}", sig.class, sig.name, sig.proto),
        };
        self.stop_at(caller_class, caller_method, caller_pc, reason);
        Ok(CallOutcome::Stopped)
    }

    fn invoke(
        &mut self,
        caller_class: &str,
        caller_method: &str,
        caller_pc: usize,
        op: u8,
        sig: &MethodSig,
        args: &[Value],
        depth: usize,
    ) -> Result<CallOutcome, ProbeError> {
        if depth >= MAX_CALL_DEPTH {
            self.stop_at(caller_class, caller_method, caller_pc, "call depth limit");
            return Ok(CallOutcome::Stopped);
        }
        if sig.class == DECIMAL_SYMBOLS_CLASS {
            return self.call_decimal_format_symbols(caller_class, caller_method, caller_pc, op, sig, args);
        }
        if let Some(outcome) =
            self.try_framework_hook(caller_class, caller_method, caller_pc, sig, args, depth)?
        {
            return Ok(outcome);
        }
        // Check modeled Java array .clone() -> shallow copy of HeapArr.
        if let Some(Value::Arr(arr_id)) = args.first()
            && sig.name == "clone"
            && sig.proto == "()Ljava/lang/Object;"
            && sig.class.starts_with('[')
        {
            if self.arrays.len() >= MAX_ARRAYS {
                return err("probe array heap limit reached");
            }
            let Some(src) = self.arrays.get(*arr_id) else {
                let exc = self.alloc_exception("Ljava/lang/NullPointerException;", "array null")?;
                return Ok(CallOutcome::Thrown(exc));
            };
            let cloned = HeapArr {
                desc: src.desc.clone(),
                is_wide: src.is_wide,
                wide_items: src.wide_items.clone(),
                items: src.items.clone(),
            };
            let new_id = self.arrays.len();
            self.arrays.push(cloned);
            return Ok(CallOutcome::Returned(Some(Value::Arr(new_id))));
        }
        // Check modeled ExecutorService / Executor instances.
        if let Some(Value::Obj(id)) = args.first()
            && self.executors.contains_key(id)
        {
            let id = *id;
            match (sig.name.as_str(), sig.proto.as_str()) {
                ("execute", "(Ljava/lang/Runnable;)V") => {
                    if self.executors[&id] {
                        let exc = self.alloc_exception(
                            "Ljava/util/concurrent/RejectedExecutionException;",
                            "executor shut down",
                        )?;
                        return Ok(CallOutcome::Thrown(exc));
                    }
                    if let Some(r) = args.get(1).cloned()
                        && !r.is_null_ref()
                    {
                        if self.pending_runnables.len() < MAX_COLLECTION_ITEMS {
                            self.pending_runnables.push(r);
                        }
                        self.record_call(format!(
                            "hook ExecutorService.execute(obj#{id}) queued (pending={})",
                            self.pending_runnables.len()
                        ));
                    }
                    return Ok(CallOutcome::Returned(None));
                }
                (
                    "submit",
                    "(Ljava/lang/Runnable;)Ljava/util/concurrent/Future;"
                    | "(Ljava/lang/Runnable;Ljava/lang/Object;)Ljava/util/concurrent/Future;"
                    | "(Ljava/util/concurrent/Callable;)Ljava/util/concurrent/Future;",
                ) => {
                    if self.executors[&id] {
                        let exc = self.alloc_exception(
                            "Ljava/util/concurrent/RejectedExecutionException;",
                            "executor shut down",
                        )?;
                        return Ok(CallOutcome::Thrown(exc));
                    }
                    if let Some(r) = args.get(1).cloned()
                        && !r.is_null_ref()
                        && self.pending_runnables.len() < MAX_COLLECTION_ITEMS
                    {
                        self.pending_runnables.push(r);
                    }
                    let fid = self.alloc("Ljava/util/concurrent/Future;")?;
                    self.record_call(format!(
                        "hook ExecutorService.submit(obj#{id}) queued (pending={})",
                        self.pending_runnables.len()
                    ));
                    return Ok(CallOutcome::Returned(Some(Value::Obj(fid))));
                }
                ("shutdown", "()V") => {
                    self.executors.insert(id, true);
                    return Ok(CallOutcome::Returned(None));
                }
                ("shutdownNow", "()Ljava/util/List;") => {
                    self.executors.insert(id, true);
                    let lid = self.alloc("Ljava/util/ArrayList;")?;
                    self.lists.insert(lid, Vec::new());
                    return Ok(CallOutcome::Returned(Some(Value::Obj(lid))));
                }
                ("isShutdown" | "isTerminated", "()Z") => {
                    let s = i32::from(self.executors[&id]);
                    return Ok(CallOutcome::Returned(Some(Value::Int(s))));
                }
                ("awaitTermination", "(JLjava/util/concurrent/TimeUnit;)Z") => {
                    let s = i32::from(self.executors[&id]);
                    return Ok(CallOutcome::Returned(Some(Value::Int(s))));
                }
                ("allowCoreThreadTimeOut", "(Z)V") => {
                    return Ok(CallOutcome::Returned(None));
                }
                ("prestartAllCoreThreads", "()I") => {
                    return Ok(CallOutcome::Returned(Some(Value::Int(0))));
                }
                _ => {}
            }
        }
        // Check modeled Executors$DefaultThreadFactory instances.
        if let Some(Value::Obj(id)) = args.first()
            && self
                .heap
                .get(*id)
                .is_some_and(|o| o.class == "Ljava/util/concurrent/Executors$DefaultThreadFactory;")
            && sig.name == "newThread"
            && sig.proto == "(Ljava/lang/Runnable;)Ljava/lang/Thread;"
        {
            let target = args.get(1).cloned().unwrap_or(Value::Null);
            let cls = "Ljava/lang/Thread;".to_owned();
            let tid = self.alloc(&cls)?;
            let name = format!("pool-1-thread-{tid}");
            if let Some(obj) = self.heap.get_mut(tid) {
                obj.fields.insert((cls.clone(), "name".into()), Value::Str(name.clone()));
                obj.fields.insert((cls.clone(), "target".into()), target);
                obj.fields.insert((cls, "daemon".into()), Value::Int(0));
            }
            self.record_call(format!(
                "hook DefaultThreadFactory.newThread(obj#{id}) -> Thread#{tid} ({name:?})"
            ));
            return Ok(CallOutcome::Returned(Some(Value::Obj(tid))));
        }
        // Check modeled collection / iterator ops across concrete and interface descriptors.
        if let Some(outcome) = self.handle_collection_op(
            caller_class,
            caller_method,
            caller_pc,
            &sig.class,
            &sig.name,
            &sig.proto,
            args,
        )? {
            return Ok(outcome);
        }
        // Check guest bytecode across all DEX units.
        let is_static = matches!(op, 0x71 | 0x77);
        let is_super = matches!(op, 0x6f | 0x75);
        let is_direct = matches!(op, 0x70 | 0x76);
        let search_class = if is_super {
            match self.superclass_of(caller_class) {
                Some(sup) => sup.to_owned(),
                None => sig.class.clone(),
            }
        } else if !is_static && !is_direct {
            match args.first() {
                Some(Value::Obj(id)) => self
                    .heap
                    .get(*id)
                    .map_or_else(|| sig.class.clone(), |o| o.class.clone()),
                _ => sig.class.clone(),
            }
        } else {
            sig.class.clone()
        };
        let resolved = if is_static || is_direct {
            if let Some(&owner) = self.class_owner.get(&search_class) {
                self.images[owner]
                    .find_method(&search_class, &sig.name, &sig.proto)?
                    .map(|(acc, code)| (owner, search_class.clone(), acc, code))
            } else {
                None
            }
        } else {
            self.resolve_virtual(&search_class, &sig.name, &sig.proto)?
        };
        if is_static && sig.name != "<clinit>" && self.class_owner.contains_key(&sig.class) {
            match self.ensure_clinit(&sig.class, caller_class, caller_method, caller_pc, depth)? {
                CallOutcome::Returned(_) => {}
                other => return Ok(other),
            }
        }
        let Some((owner, target_class, access, code_opt)) = resolved else {
            // Inherited framework calls emitted against a guest subclass descriptor.
            match (sig.name.as_str(), sig.proto.as_str(), args.first()) {
                ("name" | "toString", "()Ljava/lang/String;", Some(Value::Obj(id)))
                    if self
                        .heap
                        .get(*id)
                        .is_some_and(|o| self.is_assignable_to(&o.class, "Ljava/lang/Enum;")) =>
                {
                    let v = self
                        .heap
                        .get(*id)
                        .and_then(|o| {
                            o.fields
                                .get(&("Ljava/lang/Enum;".to_owned(), "name".to_owned()))
                        })
                        .cloned()
                        .unwrap_or(Value::Null);
                    return Ok(CallOutcome::Returned(Some(v)));
                }
                ("ordinal", "()I", Some(Value::Obj(id)))
                    if self
                        .heap
                        .get(*id)
                        .is_some_and(|o| self.is_assignable_to(&o.class, "Ljava/lang/Enum;")) =>
                {
                    let v = self
                        .heap
                        .get(*id)
                        .and_then(|o| {
                            o.fields
                                .get(&("Ljava/lang/Enum;".to_owned(), "ordinal".to_owned()))
                        })
                        .map_or(0, Value::as_i32);
                    return Ok(CallOutcome::Returned(Some(Value::Int(v))));
                }
                ("hashCode", "()I", Some(v)) => {
                    let h = self.value_hash(v, 0);
                    return Ok(CallOutcome::Returned(Some(Value::Int(h))));
                }
                ("equals", "(Ljava/lang/Object;)Z", Some(a)) => {
                    let b = args.get(1).unwrap_or(&Value::Null);
                    let eq = self.values_equal(a, b, 0);
                    return Ok(CallOutcome::Returned(Some(Value::Int(i32::from(eq)))));
                }
                ("toString", "()Ljava/lang/String;", Some(v)) => {
                    let s = self.format_collection_value(v, 0);
                    return Ok(CallOutcome::Returned(Some(Value::Str(s))));
                }
                ("getClass", "()Ljava/lang/Class;", Some(_)) => {
                    return self.handle_get_class(caller_class, caller_method, caller_pc, args);
                }
                (
                    "start" | "setName" | "getName" | "setDaemon" | "isDaemon" | "isAlive",
                    _,
                    Some(Value::Obj(id)),
                ) if self
                    .heap
                    .get(*id)
                    .is_some_and(|o| self.is_assignable_to(&o.class, "Ljava/lang/Thread;")) =>
                {
                    return self.handle_thread_op(
                        caller_class,
                        caller_method,
                        caller_pc,
                        &sig.name,
                        &sig.proto,
                        args,
                    );
                }
                ("get", "()Ljava/lang/Object;", Some(Value::Obj(id)))
                    if self.heap.get(*id).is_some_and(|o| {
                        self.is_assignable_to(&o.class, "Ljava/lang/ThreadLocal;")
                    }) =>
                {
                    let val = self
                        .heap
                        .get(*id)
                        .and_then(|o| {
                            o.fields
                                .get(&("Ljava/lang/ThreadLocal;".to_owned(), "value".into()))
                        })
                        .cloned()
                        .unwrap_or(Value::Null);
                    return Ok(CallOutcome::Returned(Some(val)));
                }
                ("set", "(Ljava/lang/Object;)V", Some(Value::Obj(id)))
                    if self.heap.get(*id).is_some_and(|o| {
                        self.is_assignable_to(&o.class, "Ljava/lang/ThreadLocal;")
                    }) =>
                {
                    let val = args.get(1).cloned().unwrap_or(Value::Null);
                    if let Some(obj) = self.heap.get_mut(*id) {
                        obj.fields
                            .insert(("Ljava/lang/ThreadLocal;".to_owned(), "value".into()), val);
                    }
                    return Ok(CallOutcome::Returned(None));
                }
                ("remove", "()V", Some(Value::Obj(id)))
                    if self.heap.get(*id).is_some_and(|o| {
                        self.is_assignable_to(&o.class, "Ljava/lang/ThreadLocal;")
                    }) =>
                {
                    if let Some(obj) = self.heap.get_mut(*id) {
                        obj.fields
                            .remove(&("Ljava/lang/ThreadLocal;".to_owned(), "value".into()));
                    }
                    return Ok(CallOutcome::Returned(None));
                }
                (
                    "createPackageContext",
                    "(Ljava/lang/String;I)Landroid/content/Context;",
                    Some(Value::Obj(id)),
                ) if Some(*id) == self.activity_obj
                    || self.heap.get(*id).is_some_and(|o| {
                        self.is_assignable_to(&o.class, "Landroid/content/Context;")
                    }) =>
                {
                    return self.handle_create_package_context(
                        caller_class,
                        caller_method,
                        caller_pc,
                        args,
                    );
                }
                ("getPackageName", "()Ljava/lang/String;", Some(Value::Obj(id)))
                    if Some(*id) == self.activity_obj
                        || self.heap.get(*id).is_some_and(|o| {
                            self.is_assignable_to(&o.class, "Landroid/content/Context;")
                        }) =>
                {
                    return Ok(CallOutcome::Returned(Some(Value::Str(
                        self.package.clone(),
                    ))));
                }
                ("getApplication", "()Landroid/app/Application;", Some(Value::Obj(id)))
                    if Some(*id) == self.activity_obj
                        || self.heap.get(*id).is_some_and(|o| {
                            self.is_assignable_to(&o.class, "Landroid/app/Activity;")
                        }) =>
                {
                    let out = self.application_obj.map_or(Value::Null, Value::Obj);
                    return Ok(CallOutcome::Returned(Some(out)));
                }
                ("getApplicationContext", "()Landroid/content/Context;", Some(Value::Obj(id)))
                    if Some(*id) == self.activity_obj
                        || Some(*id) == self.application_obj
                        || self.heap.get(*id).is_some_and(|o| {
                            self.is_assignable_to(&o.class, "Landroid/content/Context;")
                        }) =>
                {
                    let out = self.application_obj.unwrap_or(*id);
                    return Ok(CallOutcome::Returned(Some(Value::Obj(out))));
                }
                ("getFilesDir", "()Ljava/io/File;", Some(Value::Obj(id)))
                    if Some(*id) == self.activity_obj
                        || self.heap.get(*id).is_some_and(|o| {
                            self.is_assignable_to(&o.class, "Landroid/content/Context;")
                        }) =>
                {
                    let path = format!("/data/user/0/{}/files", self.package);
                    let fid = self.alloc_sandboxed_file(&path)?;
                    self.record_call(format!(
                        "hook Context.getFilesDir() -> {path:?} [sandboxed]"
                    ));
                    return Ok(CallOutcome::Returned(Some(Value::Obj(fid))));
                }
                (
                    "getContentResolver",
                    "()Landroid/content/ContentResolver;",
                    Some(Value::Obj(id)),
                ) if Some(*id) == self.activity_obj
                    || self.heap.get(*id).is_some_and(|o| {
                        self.is_assignable_to(&o.class, "Landroid/content/Context;")
                    }) =>
                {
                    let crid = self.ensure_content_resolver()?;
                    return Ok(CallOutcome::Returned(Some(Value::Obj(crid))));
                }
                ("getCacheDir", "()Ljava/io/File;", Some(Value::Obj(id)))
                    if Some(*id) == self.activity_obj
                        || self.heap.get(*id).is_some_and(|o| {
                            self.is_assignable_to(&o.class, "Landroid/content/Context;")
                        }) =>
                {
                    let path = format!("/data/user/0/{}/cache", self.package);
                    let fid = self.alloc_sandboxed_file(&path)?;
                    self.record_call(format!(
                        "hook Context.getCacheDir() -> {path:?} [sandboxed]"
                    ));
                    return Ok(CallOutcome::Returned(Some(Value::Obj(fid))));
                }
                ("getIntent", "()Landroid/content/Intent;", Some(Value::Obj(id)))
                    if Some(*id) == self.activity_obj
                        || self.heap.get(*id).is_some_and(|o| {
                            self.is_assignable_to(&o.class, "Landroid/app/Activity;")
                        }) =>
                {
                    let iid = self.ensure_launcher_intent()?;
                    return Ok(CallOutcome::Returned(Some(Value::Obj(iid))));
                }
                ("getResources", "()Landroid/content/res/Resources;", Some(Value::Obj(id)))
                    if Some(*id) == self.activity_obj
                        || self.heap.get(*id).is_some_and(|o| {
                            self.is_assignable_to(&o.class, "Landroid/content/Context;")
                        }) =>
                {
                    return self.handle_get_resources();
                }
                (
                    "getSharedPreferences",
                    "(Ljava/lang/String;I)Landroid/content/SharedPreferences;",
                    Some(Value::Obj(id)),
                ) if Some(*id) == self.activity_obj
                    || self.heap.get(*id).is_some_and(|o| {
                        self.is_assignable_to(&o.class, "Landroid/content/Context;")
                    }) =>
                {
                    return self.handle_get_shared_preferences(
                        caller_class,
                        caller_method,
                        caller_pc,
                        args,
                    );
                }
                ("getString", "(I)Ljava/lang/String;", Some(Value::Obj(id)))
                    if Some(*id) == self.activity_obj =>
                {
                    let id = args.get(1).map_or(0, Value::as_i32) as u32;
                    let Some(table) = self.resources else {
                        self.stop_at(
                            caller_class,
                            caller_method,
                            caller_pc,
                            "missing resources.arsc for getString",
                        );
                        return Ok(CallOutcome::Stopped);
                    };
                    match arsc_label::resolve_string(table, id) {
                        Ok(text) => {
                            self.record_call(format!("hook getString({id:#010x}) -> {text:?}"));
                            return Ok(CallOutcome::Returned(Some(Value::Str(text))));
                        }
                        Err(e) => {
                            self.stop_at(
                                caller_class,
                                caller_method,
                                caller_pc,
                                format!("getString({id:#010x}) failed: {e}"),
                            );
                            return Ok(CallOutcome::Stopped);
                        }
                    }
                }
                ("setContentView", "(Landroid/view/View;)V", Some(Value::Obj(id)))
                    if Some(*id) == self.activity_obj =>
                {
                    return Ok(self.handle_set_content_view_view(
                        caller_class,
                        caller_method,
                        caller_pc,
                        args,
                    ));
                }
                ("setContentView", "(I)V", Some(Value::Obj(id)))
                    if Some(*id) == self.activity_obj =>
                {
                    return self.handle_set_content_view_layout(
                        caller_class,
                        caller_method,
                        caller_pc,
                        args,
                    );
                }
                ("findViewById", "(I)Landroid/view/View;", Some(Value::Obj(id)))
                    if Some(*id) == self.activity_obj
                        || self.heap.get(*id).is_some_and(|o| o.view != ViewKind::None) =>
                {
                    return Ok(self.handle_find_view_by_id(args));
                }
                ("setText", "(Ljava/lang/CharSequence;)V", Some(Value::Obj(id)))
                    if self.heap.get(*id).is_some_and(|o| o.view != ViewKind::None) =>
                {
                    return Ok(self.handle_set_text(caller_class, caller_method, caller_pc, args));
                }
                (
                    "setOnClickListener",
                    "(Landroid/view/View$OnClickListener;)V",
                    Some(Value::Obj(id)),
                ) if self.heap.get(*id).is_some_and(|o| o.view != ViewKind::None) => {
                    let listener = match args.get(1) {
                        Some(Value::Obj(lid)) => Some(*lid),
                        Some(Value::Null) => None,
                        _ => {
                            self.stop_at(
                                caller_class,
                                caller_method,
                                caller_pc,
                                "invalid OnClickListener",
                            );
                            return Ok(CallOutcome::Stopped);
                        }
                    };
                    if let Some(obj) = self.heap.get_mut(*id) {
                        obj.listener = listener;
                    }
                    self.record_call("ui setOnClickListener".into());
                    return Ok(CallOutcome::Returned(None));
                }
                _ => {}
            }
            self.stop_at(
                caller_class,
                caller_method,
                caller_pc,
                format!("unsupported API {}->{}{}", sig.class, sig.name, sig.proto),
            );
            return Ok(CallOutcome::Stopped);
        };
        if access & ACC_NATIVE != 0 {
            #[cfg(test)]
            if let Some(result) = owned_garden_jlong::try_call(
                self, caller_class, caller_method, caller_pc, op, &target_class,
                access, code_opt.is_none(), sig, args,
            )? {
                return Ok(result);
            }
            self.stop_at(
                caller_class,
                caller_method,
                caller_pc,
                format!("native method {target_class}->{}{}", sig.name, sig.proto),
            );
            return Ok(CallOutcome::Stopped);
        }
        if access & ACC_ABSTRACT != 0 {
            self.stop_at(
                caller_class,
                caller_method,
                caller_pc,
                format!("abstract method {target_class}->{}{}", sig.name, sig.proto),
            );
            return Ok(CallOutcome::Stopped);
        }
        let Some(code) = code_opt else {
            self.stop_at(
                caller_class,
                caller_method,
                caller_pc,
                format!("missing code for {target_class}->{}{}", sig.name, sig.proto),
            );
            return Ok(CallOutcome::Stopped);
        };
        // Check widget calls forwarded from a subclass of TextView/Button or Activity.
        let _ = self.activity_obj;
        self.exec_code(
            owner,
            &target_class,
            &sig.name,
            &sig.proto,
            code,
            args,
            depth + 1,
        )
    }

    fn read_reg(
        &mut self,
        regs: &[Value],
        r: usize,
        class: &str,
        method: &str,
        pc: usize,
    ) -> Option<Value> {
        if let Some(v) = regs.get(r) {
            Some(v.clone())
        } else {
            self.stop_at(class, method, pc, format!("register v{r} out of range"));
            None
        }
    }

    fn write_reg(
        &mut self,
        regs: &mut [Value],
        r: usize,
        val: Value,
        class: &str,
        method: &str,
        pc: usize,
    ) -> bool {
        if let Some(slot) = regs.get_mut(r) {
            *slot = val;
            true
        } else {
            self.stop_at(class, method, pc, format!("register v{r} out of range"));
            false
        }
    }

    fn read_wide(
        &mut self,
        regs: &[Value],
        r: usize,
        class: &str,
        method: &str,
        pc: usize,
    ) -> Option<u64> {
        if r.checked_add(1).is_some_and(|hi| hi < regs.len()) {
            let lo = u64::from(regs[r].as_i32() as u32);
            let hi = u64::from(regs[r + 1].as_i32() as u32);
            Some(lo | (hi << 32))
        } else {
            self.stop_at(
                class,
                method,
                pc,
                format!("wide register pair v{r} out of range"),
            );
            None
        }
    }

    fn write_wide(
        &mut self,
        regs: &mut [Value],
        r: usize,
        val: u64,
        class: &str,
        method: &str,
        pc: usize,
    ) -> bool {
        if r.checked_add(1).is_some_and(|hi| hi < regs.len()) {
            regs[r] = Value::Int(val as i32);
            regs[r + 1] = Value::Int((val >> 32) as i32);
            true
        } else {
            self.stop_at(
                class,
                method,
                pc,
                format!("wide register pair v{r} out of range"),
            );
            false
        }
    }

    fn exec_code(
        &mut self,
        owner: usize,
        class: &str,
        method: &str,
        proto: &str,
        code: CodeItem,
        args: &[Value],
        depth: usize,
    ) -> Result<CallOutcome, ProbeError> {
        let img = self.images[owner].b;
        let base = code.insns_off;
        let len = code.insns_len;
        if code.registers > 256 {
            self.stop_at(class, method, 0, "register count exceeds 256");
            return Ok(CallOutcome::Stopped);
        }
        let mut regs = vec![Value::Int(0); code.registers];
        let param_start = code.registers.saturating_sub(code.ins);
        for (i, arg) in args.iter().enumerate() {
            if let Some(slot) = regs.get_mut(param_start + i) {
                *slot = arg.clone();
            }
        }
        let label = format!("{method}{proto}");
        self.record_call(format!(
            "enter dex#{} {class}->{label} ({len}u, tries={})",
            self.images[owner].ordinal, code.has_tries
        ));
        let mut last_result: Option<Value> = None;
        let mut pc = 0usize;
        let read_u16 = |idx: usize| -> Result<u16, ProbeError> {
            if idx >= len {
                return err("branch/read past end of method");
            }
            u16_at(img, base + idx * 2)
        };
        while pc < len {
            if self.steps >= self.fuel {
                self.stop_at(class, &label, pc, "instruction budget exhausted");
                return Ok(CallOutcome::Stopped);
            }
            let w0 = read_u16(pc)?;
            let op = (w0 & 0xff) as u8;
            self.steps += 1;
            match op {
                0x00 => pc += 1, // nop
                0x01 | 0x07 => {
                    let dst = ((w0 >> 8) & 0xf) as usize;
                    let src = ((w0 >> 12) & 0xf) as usize;
                    let Some(val) = self.read_reg(&regs, src, class, &label, pc) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    if !self.write_reg(&mut regs, dst, val, class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 1;
                }
                0x02 | 0x08 => {
                    let dst = ((w0 >> 8) & 0xff) as usize;
                    let src = read_u16(pc + 1)? as usize;
                    let Some(val) = self.read_reg(&regs, src, class, &label, pc) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    if !self.write_reg(&mut regs, dst, val, class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 2;
                }
                0x04 => {
                    let dst = ((w0 >> 8) & 0xf) as usize;
                    let src = ((w0 >> 12) & 0xf) as usize;
                    let Some(val) = self.read_wide(&regs, src, class, &label, pc) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    if !self.write_wide(&mut regs, dst, val, class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 1;
                }
                0x05 => {
                    let dst = ((w0 >> 8) & 0xff) as usize;
                    let src = read_u16(pc + 1)? as usize;
                    let Some(val) = self.read_wide(&regs, src, class, &label, pc) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    if !self.write_wide(&mut regs, dst, val, class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 2;
                }
                0x06 => {
                    let dst = read_u16(pc + 1)? as usize;
                    let src = read_u16(pc + 2)? as usize;
                    let Some(val) = self.read_wide(&regs, src, class, &label, pc) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    if !self.write_wide(&mut regs, dst, val, class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 3;
                }
                0x0a | 0x0c => {
                    let dst = ((w0 >> 8) & 0xff) as usize;
                    let val = last_result.take().unwrap_or(Value::Null);
                    if !self.write_reg(&mut regs, dst, val, class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 1;
                }
                0x0b => {
                    // move-result-wide vAA
                    let dst = ((w0 >> 8) & 0xff) as usize;
                    let wide = match last_result.take() {
                        Some(Value::Wide(w)) => w,
                        Some(Value::Int(i)) => i as u32 as u64,
                        _ => 0,
                    };
                    if !self.write_wide(&mut regs, dst, wide, class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 1;
                }
                0x0d => {
                    // move-exception vAA
                    let dst = ((w0 >> 8) & 0xff) as usize;
                    let exc = self.pending_exception.take().unwrap_or(Value::Null);
                    if !self.write_reg(&mut regs, dst, exc, class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 1;
                }
                0x0e => return Ok(CallOutcome::Returned(None)),
                0x0f | 0x11 => {
                    let src = ((w0 >> 8) & 0xff) as usize;
                    let Some(val) = self.read_reg(&regs, src, class, &label, pc) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    return Ok(CallOutcome::Returned(Some(val)));
                }
                0x10 => {
                    // return-wide vAA
                    let src = ((w0 >> 8) & 0xff) as usize;
                    let Some(w) = self.read_wide(&regs, src, class, &label, pc) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    return Ok(CallOutcome::Returned(Some(Value::Wide(w))));
                }
                0x12 => {
                    let dst = ((w0 >> 8) & 0xf) as usize;
                    let imm = ((w0 >> 12) as i8) << 4 >> 4;
                    if !self.write_reg(
                        &mut regs,
                        dst,
                        Value::Int(i32::from(imm)),
                        class,
                        &label,
                        pc,
                    ) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 1;
                }
                0x13 => {
                    let dst = ((w0 >> 8) & 0xff) as usize;
                    let imm = read_u16(pc + 1)? as i16;
                    if !self.write_reg(
                        &mut regs,
                        dst,
                        Value::Int(i32::from(imm)),
                        class,
                        &label,
                        pc,
                    ) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 2;
                }
                0x14 => {
                    let dst = ((w0 >> 8) & 0xff) as usize;
                    let lo = u32::from(read_u16(pc + 1)?);
                    let hi = u32::from(read_u16(pc + 2)?);
                    if !self.write_reg(
                        &mut regs,
                        dst,
                        Value::Int((lo | (hi << 16)) as i32),
                        class,
                        &label,
                        pc,
                    ) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 3;
                }
                0x15 => {
                    let dst = ((w0 >> 8) & 0xff) as usize;
                    let hi = u32::from(read_u16(pc + 1)?);
                    if !self.write_reg(
                        &mut regs,
                        dst,
                        Value::Int((hi << 16) as i32),
                        class,
                        &label,
                        pc,
                    ) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 2;
                }
                0x16 => {
                    let dst = ((w0 >> 8) & 0xff) as usize;
                    let imm = (read_u16(pc + 1)? as i16 as i64) as u64;
                    if !self.write_wide(&mut regs, dst, imm, class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 2;
                }
                0x17 => {
                    let dst = ((w0 >> 8) & 0xff) as usize;
                    let lo = u32::from(read_u16(pc + 1)?);
                    let hi = u32::from(read_u16(pc + 2)?);
                    let imm = ((lo | (hi << 16)) as i32 as i64) as u64;
                    if !self.write_wide(&mut regs, dst, imm, class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 3;
                }
                0x18 => {
                    let dst = ((w0 >> 8) & 0xff) as usize;
                    let w1 = u64::from(read_u16(pc + 1)?);
                    let w2 = u64::from(read_u16(pc + 2)?);
                    let w3 = u64::from(read_u16(pc + 3)?);
                    let w4 = u64::from(read_u16(pc + 4)?);
                    let imm = w1 | (w2 << 16) | (w3 << 32) | (w4 << 48);
                    if !self.write_wide(&mut regs, dst, imm, class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 5;
                }
                0x19 => {
                    let dst = ((w0 >> 8) & 0xff) as usize;
                    let w1 = read_u16(pc + 1)?;
                    let imm = u64::from(w1) << 48;
                    if !self.write_wide(&mut regs, dst, imm, class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 2;
                }
                0x1a => {
                    let dst = ((w0 >> 8) & 0xff) as usize;
                    let sid = read_u16(pc + 1)? as usize;
                    let val = Value::Str(self.images[owner].string(sid)?);
                    if !self.write_reg(&mut regs, dst, val, class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 2;
                }
                0x1b => {
                    let dst = ((w0 >> 8) & 0xff) as usize;
                    let lo = u32::from(read_u16(pc + 1)?);
                    let hi = u32::from(read_u16(pc + 2)?);
                    let val = Value::Str(self.images[owner].string((lo | (hi << 16)) as usize)?);
                    if !self.write_reg(&mut regs, dst, val, class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 3;
                }
                0x1c => {
                    let dst = ((w0 >> 8) & 0xff) as usize;
                    let tid = read_u16(pc + 1)? as usize;
                    let val = Value::Class(self.images[owner].type_name(tid)?);
                    if !self.write_reg(&mut regs, dst, val, class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 2;
                }
                0x1d | 0x1e => {
                    // monitor-enter / monitor-exit vAA (single-threaded VM: validate non-null ref)
                    let reg = ((w0 >> 8) & 0xff) as usize;
                    let Some(val) = self.read_reg(&regs, reg, class, &label, pc) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    if val.is_null_ref() {
                        let exc = self.alloc_exception(
                            "Ljava/lang/NullPointerException;",
                            if op == 0x1d {
                                "monitor-enter on null"
                            } else {
                                "monitor-exit on null"
                            },
                        )?;
                        if let Some(hp) = self.find_catch_handler(&code.tries, pc, &exc) {
                            self.pending_exception = Some(exc);
                            pc = hp;
                            continue;
                        }
                        return Ok(CallOutcome::Thrown(exc));
                    }
                    pc += 1;
                }
                0x1f => pc += 2, // check-cast (best-effort probe; does not throw ClassCastException)
                0x20 => {
                    // instance-of vA, vB, type@CCCC
                    let dst = ((w0 >> 8) & 0xf) as usize;
                    let src = ((w0 >> 12) & 0xf) as usize;
                    let tid = read_u16(pc + 1)? as usize;
                    let target = self.images[owner].type_name(tid)?;
                    let Some(val) = self.read_reg(&regs, src, class, &label, pc) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    let matched = !val.is_null_ref()
                        && self
                            .value_class_desc(&val)
                            .is_some_and(|sub| self.is_assignable_to(&sub, &target));
                    if !self.write_reg(
                        &mut regs,
                        dst,
                        Value::Int(i32::from(matched)),
                        class,
                        &label,
                        pc,
                    ) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 2;
                }
                0x21 => {
                    // array-length vA, vB
                    let dst = ((w0 >> 8) & 0xf) as usize;
                    let arr_reg = ((w0 >> 12) & 0xf) as usize;
                    let Some(arr_val) = self.read_reg(&regs, arr_reg, class, &label, pc) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    let len = match arr_val {
                        Value::Arr(id) => match self.arrays.get(id) {
                            Some(a) if a.is_wide => a.wide_items.len() as i32,
                            Some(a) => a.items.len() as i32,
                            None => {
                                self.stop_at(class, &label, pc, "invalid array handle");
                                return Ok(CallOutcome::Stopped);
                            }
                        },
                        Value::Null => {
                            let exc = self.alloc_exception(
                                "Ljava/lang/NullPointerException;",
                                "array-length on null",
                            )?;
                            if let Some(hp) = self.find_catch_handler(&code.tries, pc, &exc) {
                                self.pending_exception = Some(exc);
                                pc = hp;
                                continue;
                            }
                            return Ok(CallOutcome::Thrown(exc));
                        }
                        _ => {
                            self.stop_at(class, &label, pc, "array-length on non-array");
                            return Ok(CallOutcome::Stopped);
                        }
                    };
                    if !self.write_reg(&mut regs, dst, Value::Int(len), class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 1;
                }
                0x22 => {
                    let dst = ((w0 >> 8) & 0xff) as usize;
                    let tid = read_u16(pc + 1)? as usize;
                    let cls = self.images[owner].type_name(tid)?;
                    match self.ensure_clinit(&cls, class, &label, pc, depth)? {
                        CallOutcome::Returned(_) => {}
                        CallOutcome::Thrown(exc) => {
                            if let Some(hp) = self.find_catch_handler(&code.tries, pc, &exc) {
                                self.pending_exception = Some(exc);
                                pc = hp;
                                continue;
                            }
                            return Ok(CallOutcome::Thrown(exc));
                        }
                        CallOutcome::Stopped => return Ok(CallOutcome::Stopped),
                    }
                    let obj = self.alloc(&cls)?;
                    if !self.write_reg(&mut regs, dst, Value::Obj(obj), class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 2;
                }
                0x23 => {
                    // new-array vA, vB, type@CCCC
                    let dst = ((w0 >> 8) & 0xf) as usize;
                    let len_reg = ((w0 >> 12) & 0xf) as usize;
                    let tid = read_u16(pc + 1)? as usize;
                    let desc = self.images[owner].type_name(tid)?;
                    let Some(len_val) = self.read_reg(&regs, len_reg, class, &label, pc) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    let n = len_val.as_i32();
                    if n < 0 {
                        let exc = self.alloc_exception(
                            "Ljava/lang/NegativeArraySizeException;",
                            &format!("{n}"),
                        )?;
                        if let Some(hp) = self.find_catch_handler(&code.tries, pc, &exc) {
                            self.pending_exception = Some(exc);
                            pc = hp;
                            continue;
                        }
                        return Ok(CallOutcome::Thrown(exc));
                    }
                    let id = self.alloc_array(&desc, n as usize)?;
                    if !self.write_reg(&mut regs, dst, Value::Arr(id), class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 2;
                }
                0x24 | 0x25 => {
                    // filled-new-array / filled-new-array/range
                    let tid = read_u16(pc + 1)? as usize;
                    let w2 = read_u16(pc + 2)?;
                    let desc = self.images[owner].type_name(tid)?;
                    let mut vals = Vec::new();
                    if op == 0x24 {
                        let argc = ((w0 >> 12) & 0xf) as usize;
                        if argc > 5 {
                            self.stop_at(class, &label, pc, "malformed filled-new-array argc");
                            return Ok(CallOutcome::Stopped);
                        }
                        let arg_regs = [
                            (w2 & 0xf) as usize,
                            ((w2 >> 4) & 0xf) as usize,
                            ((w2 >> 8) & 0xf) as usize,
                            ((w2 >> 12) & 0xf) as usize,
                            ((w0 >> 8) & 0xf) as usize,
                        ];
                        for &r in &arg_regs[..argc] {
                            let Some(v) = self.read_reg(&regs, r, class, &label, pc) else {
                                return Ok(CallOutcome::Stopped);
                            };
                            vals.push(v);
                        }
                    } else {
                        let argc = ((w0 >> 8) & 0xff) as usize;
                        let start = w2 as usize;
                        let Some(slice) =
                            start.checked_add(argc).and_then(|end| regs.get(start..end))
                        else {
                            self.stop_at(class, &label, pc, "filled-new-array/range out of range");
                            return Ok(CallOutcome::Stopped);
                        };
                        vals.extend_from_slice(slice);
                    }
                    let id = self.alloc_array(&desc, vals.len())?;
                    if let Some(arr) = self.arrays.get_mut(id) {
                        if arr.is_wide {
                            for (i, v) in vals.into_iter().enumerate() {
                                arr.wide_items[i] = v.as_i32() as u32 as u64;
                            }
                        } else {
                            arr.items = vals;
                        }
                    }
                    last_result = Some(Value::Arr(id));
                    pc += 3;
                }
                0x26 => {
                    // fill-array-data vAA, +BBBBBBBB
                    let arr_reg = ((w0 >> 8) & 0xff) as usize;
                    let lo = u32::from(read_u16(pc + 1)?);
                    let hi = u32::from(read_u16(pc + 2)?);
                    let rel = (lo | (hi << 16)) as i32 as isize;
                    let pay = pc
                        .checked_add_signed(rel)
                        .ok_or_else(|| ProbeError("fill-array-data offset overflow".into()))?;
                    let pay_end = pay
                        .checked_add(4)
                        .filter(|&e| e <= len)
                        .ok_or_else(|| ProbeError("fill-array-data payload out of range".into()))?;
                    let Some(arr_val) = self.read_reg(&regs, arr_reg, class, &label, pc) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    let Value::Arr(id) = arr_val else {
                        let exc = self.alloc_exception(
                            "Ljava/lang/NullPointerException;",
                            "fill-array-data on null",
                        )?;
                        if let Some(hp) = self.find_catch_handler(&code.tries, pc, &exc) {
                            self.pending_exception = Some(exc);
                            pc = hp;
                            continue;
                        }
                        return Ok(CallOutcome::Thrown(exc));
                    };
                    if read_u16(pay)? != 0x0300 {
                        self.stop_at(class, &label, pc, "invalid fill-array-data payload ident");
                        return Ok(CallOutcome::Stopped);
                    }
                    let elem_width = read_u16(pay + 1)? as usize;
                    let size_lo = u32::from(read_u16(pay + 2)?);
                    let size_hi = u32::from(read_u16(pay + 3)?);
                    let count = (size_lo | (size_hi << 16)) as usize;
                    let data_off = pay_end
                        .checked_mul(2)
                        .and_then(|off| base.checked_add(off))
                        .ok_or_else(|| ProbeError("array data offset overflow".into()))?;
                    let data_bytes = count
                        .checked_mul(elem_width)
                        .ok_or_else(|| ProbeError("array data size overflow".into()))?;
                    let data_end = data_off
                        .checked_add(data_bytes)
                        .ok_or_else(|| ProbeError("array data end overflow".into()))?;
                    let Some(raw) = img.get(data_off..data_end) else {
                        return err("fill-array-data payload truncated");
                    };
                    let Some(arr) = self.arrays.get_mut(id) else {
                        self.stop_at(class, &label, pc, "invalid array handle");
                        return Ok(CallOutcome::Stopped);
                    };
                    let target_len = if arr.is_wide {
                        arr.wide_items.len()
                    } else {
                        arr.items.len()
                    };
                    if count > target_len {
                        let exc = self.alloc_exception(
                            "Ljava/lang/ArrayIndexOutOfBoundsException;",
                            "fill-array-data overflow",
                        )?;
                        if let Some(hp) = self.find_catch_handler(&code.tries, pc, &exc) {
                            self.pending_exception = Some(exc);
                            pc = hp;
                            continue;
                        }
                        return Ok(CallOutcome::Thrown(exc));
                    }
                    if (elem_width == 8) != arr.is_wide {
                        self.stop_at(class, &label, pc, "fill-array-data element width mismatch");
                        return Ok(CallOutcome::Stopped);
                    }
                    match elem_width {
                        1 => {
                            let is_bool = arr.desc == "[Z";
                            for (i, &b) in raw.iter().enumerate() {
                                arr.items[i] = Value::Int(if is_bool {
                                    i32::from(b != 0)
                                } else {
                                    i32::from(b as i8)
                                });
                            }
                        }
                        2 => {
                            let is_char = arr.desc == "[C";
                            for i in 0..count {
                                let v = u16::from_le_bytes([raw[i * 2], raw[i * 2 + 1]]);
                                arr.items[i] = Value::Int(if is_char {
                                    i32::from(v)
                                } else {
                                    i32::from(v as i16)
                                });
                            }
                        }
                        4 => {
                            for i in 0..count {
                                let v = u32::from_le_bytes([
                                    raw[i * 4],
                                    raw[i * 4 + 1],
                                    raw[i * 4 + 2],
                                    raw[i * 4 + 3],
                                ]);
                                arr.items[i] = Value::Int(v as i32);
                            }
                        }
                        8 => {
                            for i in 0..count {
                                let mut b8 = [0u8; 8];
                                b8.copy_from_slice(&raw[i * 8..i * 8 + 8]);
                                arr.wide_items[i] = u64::from_le_bytes(b8);
                            }
                        }
                        _ => {
                            self.stop_at(class, &label, pc, "unsupported fill-array-data width");
                            return Ok(CallOutcome::Stopped);
                        }
                    }
                    pc += 3;
                }
                0x27 => {
                    let src = ((w0 >> 8) & 0xff) as usize;
                    let Some(val) = self.read_reg(&regs, src, class, &label, pc) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    if let Some(handler_pc) = self.find_catch_handler(&code.tries, pc, &val) {
                        self.pending_exception = Some(val);
                        pc = handler_pc;
                    } else {
                        let detail = match &val {
                            Value::Obj(id) => {
                                self.heap.get(*id).map_or("obj", |o| o.class.as_str())
                            }
                            _ => "exception",
                        };
                        self.record_call(format!(
                            "uncaught throw {detail} at {class}->{label}+{pc}"
                        ));
                        return Ok(CallOutcome::Thrown(val));
                    }
                }
                0x28 => {
                    let off = ((w0 >> 8) as i8) as isize;
                    pc = pc.wrapping_add_signed(off);
                }
                0x29 => {
                    let off = read_u16(pc + 1)? as i16 as isize;
                    pc = pc.wrapping_add_signed(off);
                }
                0x2a => {
                    // goto/32 +AAAAAAAA
                    let lo = u32::from(read_u16(pc + 1)?);
                    let hi = u32::from(read_u16(pc + 2)?);
                    let off = (lo | (hi << 16)) as i32 as isize;
                    pc = pc
                        .checked_add_signed(off)
                        .ok_or_else(|| ProbeError("goto/32 offset overflow".into()))?;
                }
                0x2b => {
                    // packed-switch vAA, +BBBBBBBB
                    let reg = ((w0 >> 8) & 0xff) as usize;
                    let lo = u32::from(read_u16(pc + 1)?);
                    let hi = u32::from(read_u16(pc + 2)?);
                    let rel = (lo | (hi << 16)) as i32 as isize;
                    let pay = pc
                        .checked_add_signed(rel)
                        .ok_or_else(|| ProbeError("packed-switch offset overflow".into()))?;
                    let _ = pay
                        .checked_add(4)
                        .filter(|&e| e <= len)
                        .ok_or_else(|| ProbeError("packed-switch payload out of range".into()))?;
                    if read_u16(pay)? != 0x0100 {
                        self.stop_at(class, &label, pc, "invalid packed-switch payload ident");
                        return Ok(CallOutcome::Stopped);
                    }
                    let size = read_u16(pay + 1)? as usize;
                    let fk_lo = u32::from(read_u16(pay + 2)?);
                    let fk_hi = u32::from(read_u16(pay + 3)?);
                    let first_key = i64::from((fk_lo | (fk_hi << 16)) as i32);
                    let targets_end = pay
                        .checked_add(4)
                        .and_then(|p| size.checked_mul(2).and_then(|n| p.checked_add(n)))
                        .filter(|&e| e <= len)
                        .ok_or_else(|| ProbeError("packed-switch table truncated".into()))?;
                    let _ = targets_end;
                    let Some(val) = self.read_reg(&regs, reg, class, &label, pc) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    let key = i64::from(val.as_i32());
                    let delta = key - first_key;
                    if delta >= 0 && (delta as u64) < (size as u64) {
                        let tpos = pay + 4 + (delta as usize) * 2;
                        let tlo = u32::from(read_u16(tpos)?);
                        let thi = u32::from(read_u16(tpos + 1)?);
                        let toff = (tlo | (thi << 16)) as i32 as isize;
                        pc = pc
                            .checked_add_signed(toff)
                            .ok_or_else(|| ProbeError("packed-switch target overflow".into()))?;
                    } else {
                        pc += 3;
                    }
                }
                0x2c => {
                    // sparse-switch vAA, +BBBBBBBB
                    let reg = ((w0 >> 8) & 0xff) as usize;
                    let lo = u32::from(read_u16(pc + 1)?);
                    let hi = u32::from(read_u16(pc + 2)?);
                    let rel = (lo | (hi << 16)) as i32 as isize;
                    let pay = pc
                        .checked_add_signed(rel)
                        .ok_or_else(|| ProbeError("sparse-switch offset overflow".into()))?;
                    let _ = pay
                        .checked_add(2)
                        .filter(|&e| e <= len)
                        .ok_or_else(|| ProbeError("sparse-switch payload out of range".into()))?;
                    if read_u16(pay)? != 0x0200 {
                        self.stop_at(class, &label, pc, "invalid sparse-switch payload ident");
                        return Ok(CallOutcome::Stopped);
                    }
                    let size = read_u16(pay + 1)? as usize;
                    let keys_base = pay + 2;
                    let targets_base =
                        size.checked_mul(2)
                            .and_then(|n| keys_base.checked_add(n))
                            .ok_or_else(|| ProbeError("sparse-switch keys overflow".into()))?;
                    let end = size
                        .checked_mul(2)
                        .and_then(|n| targets_base.checked_add(n))
                        .filter(|&e| e <= len)
                        .ok_or_else(|| ProbeError("sparse-switch table truncated".into()))?;
                    let _ = end;
                    let Some(val) = self.read_reg(&regs, reg, class, &label, pc) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    let key = val.as_i32();
                    let mut matched_off: Option<isize> = None;
                    for i in 0..size {
                        let kpos = keys_base + i * 2;
                        let klo = u32::from(read_u16(kpos)?);
                        let khi = u32::from(read_u16(kpos + 1)?);
                        if (klo | (khi << 16)) as i32 == key {
                            let tpos = targets_base + i * 2;
                            let tlo = u32::from(read_u16(tpos)?);
                            let thi = u32::from(read_u16(tpos + 1)?);
                            matched_off = Some((tlo | (thi << 16)) as i32 as isize);
                            break;
                        }
                    }
                    if let Some(toff) = matched_off {
                        pc = pc
                            .checked_add_signed(toff)
                            .ok_or_else(|| ProbeError("sparse-switch target overflow".into()))?;
                    } else {
                        pc += 3;
                    }
                }
                0x2d | 0x2e => {
                    // cmpl-float / cmpg-float vAA, vBB, vCC
                    let dst = ((w0 >> 8) & 0xff) as usize;
                    let w1 = read_u16(pc + 1)?;
                    let (Some(av), Some(bv)) = (
                        self.read_reg(&regs, (w1 & 0xff) as usize, class, &label, pc),
                        self.read_reg(&regs, (w1 >> 8) as usize, class, &label, pc),
                    ) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    let a = f32::from_bits(av.as_i32() as u32);
                    let b = f32::from_bits(bv.as_i32() as u32);
                    let res = if a.is_nan() || b.is_nan() {
                        if op == 0x2e { 1 } else { -1 }
                    } else if a > b {
                        1
                    } else if a < b {
                        -1
                    } else {
                        0
                    };
                    if !self.write_reg(&mut regs, dst, Value::Int(res), class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 2;
                }
                0x2f | 0x30 => {
                    // cmpl-double / cmpg-double vAA, vBB, vCC
                    let dst = ((w0 >> 8) & 0xff) as usize;
                    let w1 = read_u16(pc + 1)?;
                    let (Some(ab), Some(bb)) = (
                        self.read_wide(&regs, (w1 & 0xff) as usize, class, &label, pc),
                        self.read_wide(&regs, (w1 >> 8) as usize, class, &label, pc),
                    ) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    let a = f64::from_bits(ab);
                    let b = f64::from_bits(bb);
                    let res = if a.is_nan() || b.is_nan() {
                        if op == 0x30 { 1 } else { -1 }
                    } else if a > b {
                        1
                    } else if a < b {
                        -1
                    } else {
                        0
                    };
                    if !self.write_reg(&mut regs, dst, Value::Int(res), class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 2;
                }
                0x31 => {
                    // cmp-long vAA, vBB, vCC
                    let dst = ((w0 >> 8) & 0xff) as usize;
                    let w1 = read_u16(pc + 1)?;
                    let (Some(ab), Some(bb)) = (
                        self.read_wide(&regs, (w1 & 0xff) as usize, class, &label, pc),
                        self.read_wide(&regs, (w1 >> 8) as usize, class, &label, pc),
                    ) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    let res = (ab as i64).cmp(&(bb as i64)) as i32;
                    if !self.write_reg(&mut regs, dst, Value::Int(res), class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 2;
                }
                0x32..=0x37 => {
                    let (Some(a), Some(b)) = (
                        self.read_reg(&regs, ((w0 >> 8) & 0xf) as usize, class, &label, pc),
                        self.read_reg(&regs, ((w0 >> 12) & 0xf) as usize, class, &label, pc),
                    ) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    let off = read_u16(pc + 1)? as i16 as isize;
                    let taken = match op {
                        0x32 => a.same_ref(&b),
                        0x33 => !a.same_ref(&b),
                        0x34 => a.as_i32() < b.as_i32(),
                        0x35 => a.as_i32() >= b.as_i32(),
                        0x36 => a.as_i32() > b.as_i32(),
                        0x37 => a.as_i32() <= b.as_i32(),
                        _ => unreachable!(),
                    };
                    pc = if taken {
                        pc.wrapping_add_signed(off)
                    } else {
                        pc + 2
                    };
                }
                0x38..=0x3d => {
                    let Some(a) =
                        self.read_reg(&regs, ((w0 >> 8) & 0xff) as usize, class, &label, pc)
                    else {
                        return Ok(CallOutcome::Stopped);
                    };
                    let off = read_u16(pc + 1)? as i16 as isize;
                    let taken = match op {
                        0x38 => a.is_zero(),
                        0x39 => !a.is_zero(),
                        0x3a => a.as_i32() < 0,
                        0x3b => a.as_i32() >= 0,
                        0x3c => a.as_i32() > 0,
                        0x3d => a.as_i32() <= 0,
                        _ => unreachable!(),
                    };
                    pc = if taken {
                        pc.wrapping_add_signed(off)
                    } else {
                        pc + 2
                    };
                }
                0x44..=0x4a => {
                    // aget* vAA, vBB, vCC
                    let dst = ((w0 >> 8) & 0xff) as usize;
                    let w1 = read_u16(pc + 1)?;
                    let arr_reg = (w1 & 0xff) as usize;
                    let idx_reg = (w1 >> 8) as usize;
                    let (Some(arr_val), Some(idx_val)) = (
                        self.read_reg(&regs, arr_reg, class, &label, pc),
                        self.read_reg(&regs, idx_reg, class, &label, pc),
                    ) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    let Value::Arr(id) = arr_val else {
                        let exc = self
                            .alloc_exception("Ljava/lang/NullPointerException;", "aget on null")?;
                        if let Some(hp) = self.find_catch_handler(&code.tries, pc, &exc) {
                            self.pending_exception = Some(exc);
                            pc = hp;
                            continue;
                        }
                        return Ok(CallOutcome::Thrown(exc));
                    };
                    let idx = idx_val.as_i32();
                    let Some(arr) = self.arrays.get(id) else {
                        self.stop_at(class, &label, pc, "invalid array handle");
                        return Ok(CallOutcome::Stopped);
                    };
                    if op == 0x45 {
                        if idx < 0 || (idx as usize) >= arr.wide_items.len() {
                            let exc = self.alloc_exception(
                                "Ljava/lang/ArrayIndexOutOfBoundsException;",
                                &format!("{idx}"),
                            )?;
                            if let Some(hp) = self.find_catch_handler(&code.tries, pc, &exc) {
                                self.pending_exception = Some(exc);
                                pc = hp;
                                continue;
                            }
                            return Ok(CallOutcome::Thrown(exc));
                        }
                        let w = arr.wide_items[idx as usize];
                        if !self.write_wide(&mut regs, dst, w, class, &label, pc) {
                            return Ok(CallOutcome::Stopped);
                        }
                    } else {
                        if idx < 0 || (idx as usize) >= arr.items.len() {
                            let exc = self.alloc_exception(
                                "Ljava/lang/ArrayIndexOutOfBoundsException;",
                                &format!("{idx}"),
                            )?;
                            if let Some(hp) = self.find_catch_handler(&code.tries, pc, &exc) {
                                self.pending_exception = Some(exc);
                                pc = hp;
                                continue;
                            }
                            return Ok(CallOutcome::Thrown(exc));
                        }
                        let v = arr.items[idx as usize].clone();
                        if !self.write_reg(&mut regs, dst, v, class, &label, pc) {
                            return Ok(CallOutcome::Stopped);
                        }
                    }
                    pc += 2;
                }
                0x4b..=0x51 => {
                    // aput* vAA, vBB, vCC
                    let src = ((w0 >> 8) & 0xff) as usize;
                    let w1 = read_u16(pc + 1)?;
                    let arr_reg = (w1 & 0xff) as usize;
                    let idx_reg = (w1 >> 8) as usize;
                    let (Some(arr_val), Some(idx_val)) = (
                        self.read_reg(&regs, arr_reg, class, &label, pc),
                        self.read_reg(&regs, idx_reg, class, &label, pc),
                    ) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    let Value::Arr(id) = arr_val else {
                        let exc = self
                            .alloc_exception("Ljava/lang/NullPointerException;", "aput on null")?;
                        if let Some(hp) = self.find_catch_handler(&code.tries, pc, &exc) {
                            self.pending_exception = Some(exc);
                            pc = hp;
                            continue;
                        }
                        return Ok(CallOutcome::Thrown(exc));
                    };
                    let idx = idx_val.as_i32();
                    if op == 0x4c {
                        let Some(w) = self.read_wide(&regs, src, class, &label, pc) else {
                            return Ok(CallOutcome::Stopped);
                        };
                        let Some(arr) = self.arrays.get_mut(id) else {
                            self.stop_at(class, &label, pc, "invalid array handle");
                            return Ok(CallOutcome::Stopped);
                        };
                        if idx < 0 || (idx as usize) >= arr.wide_items.len() {
                            let exc = self.alloc_exception(
                                "Ljava/lang/ArrayIndexOutOfBoundsException;",
                                &format!("{idx}"),
                            )?;
                            if let Some(hp) = self.find_catch_handler(&code.tries, pc, &exc) {
                                self.pending_exception = Some(exc);
                                pc = hp;
                                continue;
                            }
                            return Ok(CallOutcome::Thrown(exc));
                        }
                        arr.wide_items[idx as usize] = w;
                    } else {
                        let Some(v) = self.read_reg(&regs, src, class, &label, pc) else {
                            return Ok(CallOutcome::Stopped);
                        };
                        let coerced = match op {
                            0x4e => Value::Int(i32::from(v.as_i32() != 0)),
                            0x4f => Value::Int(i32::from(v.as_i32() as i8)),
                            0x50 => Value::Int(i32::from(v.as_i32() as u16)),
                            0x51 => Value::Int(i32::from(v.as_i32() as i16)),
                            _ => v,
                        };
                        let Some(arr) = self.arrays.get_mut(id) else {
                            self.stop_at(class, &label, pc, "invalid array handle");
                            return Ok(CallOutcome::Stopped);
                        };
                        if idx < 0 || (idx as usize) >= arr.items.len() {
                            let exc = self.alloc_exception(
                                "Ljava/lang/ArrayIndexOutOfBoundsException;",
                                &format!("{idx}"),
                            )?;
                            if let Some(hp) = self.find_catch_handler(&code.tries, pc, &exc) {
                                self.pending_exception = Some(exc);
                                pc = hp;
                                continue;
                            }
                            return Ok(CallOutcome::Thrown(exc));
                        }
                        arr.items[idx as usize] = coerced;
                    }
                    pc += 2;
                }
                0x53 => {
                    // iget-wide vA, vB, field@CCCC
                    let dst = ((w0 >> 8) & 0xf) as usize;
                    let obj_reg = ((w0 >> 12) & 0xf) as usize;
                    let fid = read_u16(pc + 1)? as usize;
                    let sig = self.images[owner].field_sig(fid)?;
                    let Some(obj_val) = self.read_reg(&regs, obj_reg, class, &label, pc) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    let wide = match &obj_val {
                        Value::Obj(id) => self
                            .heap
                            .get(*id)
                            .and_then(|o| o.fields.get(&(sig.class, sig.name)))
                            .map_or(0u64, |v| match v {
                                Value::Wide(w) => *w,
                                _ => v.as_i32() as u32 as u64,
                            }),
                        _ => {
                            self.stop_at(class, &label, pc, "iget-wide on non-object");
                            return Ok(CallOutcome::Stopped);
                        }
                    };
                    if !self.write_wide(&mut regs, dst, wide, class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 2;
                }
                0x52 | 0x54..=0x58 => {
                    let dst = ((w0 >> 8) & 0xf) as usize;
                    let obj_reg = ((w0 >> 12) & 0xf) as usize;
                    let fid = read_u16(pc + 1)? as usize;
                    let sig = self.images[owner].field_sig(fid)?;
                    let Some(obj_val) = self.read_reg(&regs, obj_reg, class, &label, pc) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    let val = match &obj_val {
                        Value::Obj(id) => self
                            .heap
                            .get(*id)
                            .and_then(|o| o.fields.get(&(sig.class, sig.name)))
                            .cloned()
                            .unwrap_or(Value::Null),
                        _ => {
                            self.stop_at(class, &label, pc, "iget on non-object");
                            return Ok(CallOutcome::Stopped);
                        }
                    };
                    if !self.write_reg(&mut regs, dst, val, class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 2;
                }
                0x5a => {
                    // iput-wide vA, vB, field@CCCC
                    let src = ((w0 >> 8) & 0xf) as usize;
                    let obj_reg = ((w0 >> 12) & 0xf) as usize;
                    let fid = read_u16(pc + 1)? as usize;
                    let sig = self.images[owner].field_sig(fid)?;
                    let (Some(w), Some(obj_val)) = (
                        self.read_wide(&regs, src, class, &label, pc),
                        self.read_reg(&regs, obj_reg, class, &label, pc),
                    ) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    match &obj_val {
                        Value::Obj(id) => {
                            if let Some(obj) = self.heap.get_mut(*id) {
                                obj.fields.insert((sig.class, sig.name), Value::Wide(w));
                            }
                        }
                        _ => {
                            self.stop_at(class, &label, pc, "iput-wide on non-object");
                            return Ok(CallOutcome::Stopped);
                        }
                    }
                    pc += 2;
                }
                0x59 | 0x5b..=0x5f => {
                    let src = ((w0 >> 8) & 0xf) as usize;
                    let obj_reg = ((w0 >> 12) & 0xf) as usize;
                    let fid = read_u16(pc + 1)? as usize;
                    let sig = self.images[owner].field_sig(fid)?;
                    let (Some(val), Some(obj_val)) = (
                        self.read_reg(&regs, src, class, &label, pc),
                        self.read_reg(&regs, obj_reg, class, &label, pc),
                    ) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    match &obj_val {
                        Value::Obj(id) => {
                            if let Some(obj) = self.heap.get_mut(*id) {
                                obj.fields.insert((sig.class, sig.name), val);
                            }
                        }
                        _ => {
                            self.stop_at(class, &label, pc, "iput on non-object");
                            return Ok(CallOutcome::Stopped);
                        }
                    }
                    pc += 2;
                }
                0x61 => {
                    // sget-wide vAA, field@BBBB
                    let dst = ((w0 >> 8) & 0xff) as usize;
                    let fid = read_u16(pc + 1)? as usize;
                    let sig = self.images[owner].field_sig(fid)?;
                    match self.ensure_clinit(&sig.class, class, &label, pc, depth)? {
                        CallOutcome::Returned(_) => {}
                        CallOutcome::Thrown(exc) => {
                            if let Some(hp) = self.find_catch_handler(&code.tries, pc, &exc) {
                                self.pending_exception = Some(exc);
                                pc = hp;
                                continue;
                            }
                            return Ok(CallOutcome::Thrown(exc));
                        }
                        CallOutcome::Stopped => return Ok(CallOutcome::Stopped),
                    }
                    let wide = self
                        .statics
                        .get(&(sig.class, sig.name))
                        .map_or(0u64, |v| match v {
                            Value::Wide(w) => *w,
                            _ => v.as_i32() as u32 as u64,
                        });
                    if !self.write_wide(&mut regs, dst, wide, class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 2;
                }
                0x60 | 0x62..=0x66 => {
                    let dst = ((w0 >> 8) & 0xff) as usize;
                    let fid = read_u16(pc + 1)? as usize;
                    let sig = self.images[owner].field_sig(fid)?;
                    match self.ensure_clinit(&sig.class, class, &label, pc, depth)? {
                        CallOutcome::Returned(_) => {}
                        CallOutcome::Thrown(exc) => {
                            if let Some(hp) = self.find_catch_handler(&code.tries, pc, &exc) {
                                self.pending_exception = Some(exc);
                                pc = hp;
                                continue;
                            }
                            return Ok(CallOutcome::Thrown(exc));
                        }
                        CallOutcome::Stopped => return Ok(CallOutcome::Stopped),
                    }
                    let default = if sig.ty.starts_with('L') || sig.ty.starts_with('[') {
                        Value::Null
                    } else {
                        Value::Int(0)
                    };
                    let val = self
                        .statics
                        .get(&(sig.class, sig.name))
                        .cloned()
                        .unwrap_or(default);
                    if !self.write_reg(&mut regs, dst, val, class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 2;
                }
                0x68 => {
                    // sput-wide vAA, field@BBBB
                    let src = ((w0 >> 8) & 0xff) as usize;
                    let fid = read_u16(pc + 1)? as usize;
                    let sig = self.images[owner].field_sig(fid)?;
                    match self.ensure_clinit(&sig.class, class, &label, pc, depth)? {
                        CallOutcome::Returned(_) => {}
                        CallOutcome::Thrown(exc) => {
                            if let Some(hp) = self.find_catch_handler(&code.tries, pc, &exc) {
                                self.pending_exception = Some(exc);
                                pc = hp;
                                continue;
                            }
                            return Ok(CallOutcome::Thrown(exc));
                        }
                        CallOutcome::Stopped => return Ok(CallOutcome::Stopped),
                    }
                    let Some(w) = self.read_wide(&regs, src, class, &label, pc) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    self.statics.insert((sig.class, sig.name), Value::Wide(w));
                    pc += 2;
                }
                0x67 | 0x69..=0x6d => {
                    let src = ((w0 >> 8) & 0xff) as usize;
                    let fid = read_u16(pc + 1)? as usize;
                    let sig = self.images[owner].field_sig(fid)?;
                    match self.ensure_clinit(&sig.class, class, &label, pc, depth)? {
                        CallOutcome::Returned(_) => {}
                        CallOutcome::Thrown(exc) => {
                            if let Some(hp) = self.find_catch_handler(&code.tries, pc, &exc) {
                                self.pending_exception = Some(exc);
                                pc = hp;
                                continue;
                            }
                            return Ok(CallOutcome::Thrown(exc));
                        }
                        CallOutcome::Stopped => return Ok(CallOutcome::Stopped),
                    }
                    let Some(val) = self.read_reg(&regs, src, class, &label, pc) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    self.statics.insert((sig.class, sig.name), val);
                    pc += 2;
                }
                0x6e..=0x72 => {
                    let argc = ((w0 >> 12) & 0xf) as usize;
                    if argc > 5 {
                        self.stop_at(class, &label, pc, "malformed invoke arg count");
                        return Ok(CallOutcome::Stopped);
                    }
                    let mid = read_u16(pc + 1)? as usize;
                    let w2 = read_u16(pc + 2)?;
                    let arg_regs = [
                        (w2 & 0xf) as usize,
                        ((w2 >> 4) & 0xf) as usize,
                        ((w2 >> 8) & 0xf) as usize,
                        ((w2 >> 12) & 0xf) as usize,
                        ((w0 >> 8) & 0xf) as usize,
                    ];
                    let sig = self.images[owner].method_sig(mid)?;
                    let mut args = Vec::with_capacity(argc);
                    for &r in &arg_regs[..argc] {
                        let Some(val) = self.read_reg(&regs, r, class, &label, pc) else {
                            return Ok(CallOutcome::Stopped);
                        };
                        args.push(val);
                    }
                    match self.invoke(class, &label, pc, op, &sig, &args, depth)? {
                        CallOutcome::Returned(res) => {
                            last_result = res;
                            pc += 3;
                        }
                        CallOutcome::Thrown(exc) => {
                            if let Some(handler_pc) = self.find_catch_handler(&code.tries, pc, &exc)
                            {
                                self.pending_exception = Some(exc);
                                pc = handler_pc;
                            } else {
                                return Ok(CallOutcome::Thrown(exc));
                            }
                        }
                        CallOutcome::Stopped => return Ok(CallOutcome::Stopped),
                    }
                }
                0x74..=0x78 => {
                    let argc = ((w0 >> 8) & 0xff) as usize;
                    let mid = read_u16(pc + 1)? as usize;
                    let start = read_u16(pc + 2)? as usize;
                    let sig = self.images[owner].method_sig(mid)?;
                    let Some(slice) = start.checked_add(argc).and_then(|end| regs.get(start..end))
                    else {
                        self.stop_at(
                            class,
                            &label,
                            pc,
                            format!("invoke-range v{start}..+({argc}) out of range"),
                        );
                        return Ok(CallOutcome::Stopped);
                    };
                    let args = slice.to_vec();
                    match self.invoke(class, &label, pc, op, &sig, &args, depth)? {
                        CallOutcome::Returned(res) => {
                            last_result = res;
                            pc += 3;
                        }
                        CallOutcome::Thrown(exc) => {
                            if let Some(handler_pc) = self.find_catch_handler(&code.tries, pc, &exc)
                            {
                                self.pending_exception = Some(exc);
                                pc = handler_pc;
                            } else {
                                return Ok(CallOutcome::Thrown(exc));
                            }
                        }
                        CallOutcome::Stopped => return Ok(CallOutcome::Stopped),
                    }
                }
                0x7b..=0x8f => {
                    // Dalvik unary and primitive conversion ops (format 12x)
                    let dst = ((w0 >> 8) & 0xf) as usize;
                    let src = ((w0 >> 12) & 0xf) as usize;
                    match op {
                        0x7b | 0x7c | 0x7f | 0x82 | 0x87 | 0x8d | 0x8e | 0x8f => {
                            let Some(v) = self.read_reg(&regs, src, class, &label, pc) else {
                                return Ok(CallOutcome::Stopped);
                            };
                            let a = v.as_i32();
                            let r = match op {
                                0x7b => a.wrapping_neg(),
                                0x7c => !a,
                                0x7f => (-f32::from_bits(a as u32)).to_bits() as i32,
                                0x82 => (a as f32).to_bits() as i32,
                                0x87 => {
                                    let f = f32::from_bits(a as u32);
                                    if f.is_nan() { 0 } else { f as i32 }
                                }
                                0x8d => i32::from(a as i8),
                                0x8e => i32::from(a as u16),
                                0x8f => i32::from(a as i16),
                                _ => unreachable!(),
                            };
                            if !self.write_reg(&mut regs, dst, Value::Int(r), class, &label, pc) {
                                return Ok(CallOutcome::Stopped);
                            }
                        }
                        0x7d | 0x7e | 0x80 | 0x86 => {
                            let Some(a) = self.read_wide(&regs, src, class, &label, pc) else {
                                return Ok(CallOutcome::Stopped);
                            };
                            let r = match op {
                                0x7d => (a as i64).wrapping_neg() as u64,
                                0x7e => !a,
                                0x80 => (-f64::from_bits(a)).to_bits(),
                                0x86 => ((a as i64) as f64).to_bits(),
                                _ => unreachable!(),
                            };
                            if !self.write_wide(&mut regs, dst, r, class, &label, pc) {
                                return Ok(CallOutcome::Stopped);
                            }
                        }
                        0x81 | 0x83 | 0x88 | 0x89 => {
                            let Some(v) = self.read_reg(&regs, src, class, &label, pc) else {
                                return Ok(CallOutcome::Stopped);
                            };
                            let a = v.as_i32();
                            let r = match op {
                                0x81 => (a as i64) as u64,
                                0x83 => (a as f64).to_bits(),
                                0x88 => {
                                    let f = f32::from_bits(a as u32);
                                    if f.is_nan() { 0 } else { (f as i64) as u64 }
                                }
                                0x89 => f64::from(f32::from_bits(a as u32)).to_bits(),
                                _ => unreachable!(),
                            };
                            if !self.write_wide(&mut regs, dst, r, class, &label, pc) {
                                return Ok(CallOutcome::Stopped);
                            }
                        }
                        0x84 | 0x85 | 0x8a | 0x8c => {
                            let Some(a) = self.read_wide(&regs, src, class, &label, pc) else {
                                return Ok(CallOutcome::Stopped);
                            };
                            let r = match op {
                                0x84 => a as i32,
                                0x85 => ((a as i64) as f32).to_bits() as i32,
                                0x8a => {
                                    let d = f64::from_bits(a);
                                    if d.is_nan() { 0 } else { d as i32 }
                                }
                                0x8c => (f64::from_bits(a) as f32).to_bits() as i32,
                                _ => unreachable!(),
                            };
                            if !self.write_reg(&mut regs, dst, Value::Int(r), class, &label, pc) {
                                return Ok(CallOutcome::Stopped);
                            }
                        }
                        0x8b => {
                            let Some(a) = self.read_wide(&regs, src, class, &label, pc) else {
                                return Ok(CallOutcome::Stopped);
                            };
                            let d = f64::from_bits(a);
                            let r = if d.is_nan() { 0 } else { (d as i64) as u64 };
                            if !self.write_wide(&mut regs, dst, r, class, &label, pc) {
                                return Ok(CallOutcome::Stopped);
                            }
                        }
                        _ => unreachable!(),
                    }
                    pc += 1;
                }
                0x90..=0x9a => {
                    let dst = ((w0 >> 8) & 0xff) as usize;
                    let w1 = read_u16(pc + 1)?;
                    let left = (w1 & 0xff) as usize;
                    let right = (w1 >> 8) as usize;
                    let (Some(a), Some(b)) = (
                        self.read_reg(&regs, left, class, &label, pc),
                        self.read_reg(&regs, right, class, &label, pc),
                    ) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    let Ok(res) = alu_int(op - 0x90, a.as_i32(), b.as_i32()) else {
                        self.stop_at(class, &label, pc, "ArithmeticException: divide by zero");
                        return Ok(CallOutcome::Stopped);
                    };
                    if !self.write_reg(&mut regs, dst, Value::Int(res), class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 2;
                }
                0x9b..=0xa2 => {
                    let dst = ((w0 >> 8) & 0xff) as usize;
                    let w1 = read_u16(pc + 1)?;
                    let left = (w1 & 0xff) as usize;
                    let right = (w1 >> 8) as usize;
                    let (Some(a), Some(b)) = (
                        self.read_wide(&regs, left, class, &label, pc),
                        self.read_wide(&regs, right, class, &label, pc),
                    ) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    let Ok(res) = alu_long(op - 0x9b, a as i64, b as i64) else {
                        self.stop_at(class, &label, pc, "ArithmeticException: divide by zero");
                        return Ok(CallOutcome::Stopped);
                    };
                    if !self.write_wide(&mut regs, dst, res as u64, class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 2;
                }
                0xa3..=0xa5 => {
                    let dst = ((w0 >> 8) & 0xff) as usize;
                    let w1 = read_u16(pc + 1)?;
                    let left = (w1 & 0xff) as usize;
                    let right = (w1 >> 8) as usize;
                    let (Some(a), Some(b)) = (
                        self.read_wide(&regs, left, class, &label, pc),
                        self.read_reg(&regs, right, class, &label, pc),
                    ) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    let res = alu_long_shift(op - 0xa3, a as i64, b.as_i32() as u32);
                    if !self.write_wide(&mut regs, dst, res as u64, class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 2;
                }
                0xa6..=0xaa => {
                    let dst = ((w0 >> 8) & 0xff) as usize;
                    let w1 = read_u16(pc + 1)?;
                    let left = (w1 & 0xff) as usize;
                    let right = (w1 >> 8) as usize;
                    let (Some(a), Some(b)) = (
                        self.read_reg(&regs, left, class, &label, pc),
                        self.read_reg(&regs, right, class, &label, pc),
                    ) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    let res = alu_float(
                        op - 0xa6,
                        f32::from_bits(a.as_i32() as u32),
                        f32::from_bits(b.as_i32() as u32),
                    );
                    if !self.write_reg(
                        &mut regs,
                        dst,
                        Value::Int(res.to_bits() as i32),
                        class,
                        &label,
                        pc,
                    ) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 2;
                }
                0xab..=0xaf => {
                    let dst = ((w0 >> 8) & 0xff) as usize;
                    let w1 = read_u16(pc + 1)?;
                    let left = (w1 & 0xff) as usize;
                    let right = (w1 >> 8) as usize;
                    let (Some(a), Some(b)) = (
                        self.read_wide(&regs, left, class, &label, pc),
                        self.read_wide(&regs, right, class, &label, pc),
                    ) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    let res = alu_double(op - 0xab, f64::from_bits(a), f64::from_bits(b));
                    if !self.write_wide(&mut regs, dst, res.to_bits(), class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 2;
                }
                0xb0..=0xba => {
                    let dst = ((w0 >> 8) & 0xf) as usize;
                    let right = ((w0 >> 12) & 0xf) as usize;
                    let (Some(a), Some(b)) = (
                        self.read_reg(&regs, dst, class, &label, pc),
                        self.read_reg(&regs, right, class, &label, pc),
                    ) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    let Ok(res) = alu_int(op - 0xb0, a.as_i32(), b.as_i32()) else {
                        self.stop_at(class, &label, pc, "ArithmeticException: divide by zero");
                        return Ok(CallOutcome::Stopped);
                    };
                    if !self.write_reg(&mut regs, dst, Value::Int(res), class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 1;
                }
                0xbb..=0xc2 => {
                    let dst = ((w0 >> 8) & 0xf) as usize;
                    let right = ((w0 >> 12) & 0xf) as usize;
                    let (Some(a), Some(b)) = (
                        self.read_wide(&regs, dst, class, &label, pc),
                        self.read_wide(&regs, right, class, &label, pc),
                    ) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    let Ok(res) = alu_long(op - 0xbb, a as i64, b as i64) else {
                        self.stop_at(class, &label, pc, "ArithmeticException: divide by zero");
                        return Ok(CallOutcome::Stopped);
                    };
                    if !self.write_wide(&mut regs, dst, res as u64, class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 1;
                }
                0xc3..=0xc5 => {
                    let dst = ((w0 >> 8) & 0xf) as usize;
                    let right = ((w0 >> 12) & 0xf) as usize;
                    let (Some(a), Some(b)) = (
                        self.read_wide(&regs, dst, class, &label, pc),
                        self.read_reg(&regs, right, class, &label, pc),
                    ) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    let res = alu_long_shift(op - 0xc3, a as i64, b.as_i32() as u32);
                    if !self.write_wide(&mut regs, dst, res as u64, class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 1;
                }
                0xc6..=0xca => {
                    let dst = ((w0 >> 8) & 0xf) as usize;
                    let right = ((w0 >> 12) & 0xf) as usize;
                    let (Some(a), Some(b)) = (
                        self.read_reg(&regs, dst, class, &label, pc),
                        self.read_reg(&regs, right, class, &label, pc),
                    ) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    let res = alu_float(
                        op - 0xc6,
                        f32::from_bits(a.as_i32() as u32),
                        f32::from_bits(b.as_i32() as u32),
                    );
                    if !self.write_reg(
                        &mut regs,
                        dst,
                        Value::Int(res.to_bits() as i32),
                        class,
                        &label,
                        pc,
                    ) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 1;
                }
                0xcb..=0xcf => {
                    let dst = ((w0 >> 8) & 0xf) as usize;
                    let right = ((w0 >> 12) & 0xf) as usize;
                    let (Some(a), Some(b)) = (
                        self.read_wide(&regs, dst, class, &label, pc),
                        self.read_wide(&regs, right, class, &label, pc),
                    ) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    let res = alu_double(op - 0xcb, f64::from_bits(a), f64::from_bits(b));
                    if !self.write_wide(&mut regs, dst, res.to_bits(), class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 1;
                }
                0xd0..=0xd7 => {
                    let dst = ((w0 >> 8) & 0xf) as usize;
                    let src = ((w0 >> 12) & 0xf) as usize;
                    let lit = read_u16(pc + 1)? as i16 as i32;
                    let Some(a) = self.read_reg(&regs, src, class, &label, pc) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    let Ok(res) = alu_int_lit(op - 0xd0, a.as_i32(), lit) else {
                        self.stop_at(class, &label, pc, "ArithmeticException: divide by zero");
                        return Ok(CallOutcome::Stopped);
                    };
                    if !self.write_reg(&mut regs, dst, Value::Int(res), class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 2;
                }
                0xd8..=0xe2 => {
                    let dst = ((w0 >> 8) & 0xff) as usize;
                    let w1 = read_u16(pc + 1)?;
                    let src = (w1 & 0xff) as usize;
                    let lit = (w1 >> 8) as i8 as i32;
                    let Some(a) = self.read_reg(&regs, src, class, &label, pc) else {
                        return Ok(CallOutcome::Stopped);
                    };
                    let Ok(res) = alu_int_lit(op - 0xd8, a.as_i32(), lit) else {
                        self.stop_at(class, &label, pc, "ArithmeticException: divide by zero");
                        return Ok(CallOutcome::Stopped);
                    };
                    if !self.write_reg(&mut regs, dst, Value::Int(res), class, &label, pc) {
                        return Ok(CallOutcome::Stopped);
                    }
                    pc += 2;
                }
                other => {
                    self.stop_at(
                        class,
                        &label,
                        pc,
                        format!("unsupported Dalvik opcode 0x{other:02x}"),
                    );
                    return Ok(CallOutcome::Stopped);
                }
            }
        }
        self.stop_at(class, &label, pc, "fell off end of method bytecode");
        Ok(CallOutcome::Stopped)
    }
}

pub fn run_apk_probe(archive: &[u8], fuel: u64) -> Result<ProbeReport, ProbeError> {
    run_apk_probe_inner(archive, fuel, ProbeConfig::default())
}

fn run_apk_probe_inner(
    archive: &[u8],
    fuel: u64,
    config: ProbeConfig,
) -> Result<ProbeReport, ProbeError> {
    if fuel == 0 || fuel > MAX_FUEL {
        return err("fuel must be between 1 and 100000");
    }
    let xml = apk::read_manifest(archive).map_err(|e| ProbeError(format!("manifest ZIP: {e}")))?;
    let info =
        manifest::inspect_manifest(&xml).map_err(|e| ProbeError(format!("manifest parse: {e}")))?;
    let launcher = info
        .launcher
        .ok_or_else(|| ProbeError("no MAIN/LAUNCHER Activity in manifest".into()))?;
    let launcher_desc = format!("L{};", launcher.replace('.', "/"));
    let set = DexSet::load(archive).map_err(|e| ProbeError(format!("DexSet: {e:?}")))?;
    let mut images = Vec::with_capacity(set.units().len());
    for unit in set.units() {
        images.push(DexImage::parse(unit.ordinal, unit.bytes.as_ref())?);
    }
    let resources = apk::read_optional_resource_table(archive)
        .map_err(|e| ProbeError(format!("resources.arsc: {e}")))?;
    let mut vm = Vm::new(info.package.clone(), archive, &images, resources, fuel)?;
    #[cfg(test)]
    { vm.owned_garden_jlong = config; }
    #[cfg(not(test))]
    let _ = config;
    let Some(&owner) = vm.class_owner.get(&launcher_desc) else {
        return err(format!(
            "launcher class not defined in DEX: {launcher_desc}"
        ));
    };
    let launcher_unit = images[owner].ordinal;
    let mut super_chain = vec![launcher_desc.clone()];
    let mut cur = vm.superclass_of(&launcher_desc);
    for _ in 0..32 {
        let Some(sup) = cur else { break };
        super_chain.push(sup.to_owned());
        cur = vm.superclass_of(sup);
    }
    // Execute manifest <application android:name="..."> lifecycle before launcher Activity.
    let app_name = manifest::application_name(&xml)
        .map_err(|e| ProbeError(format!("manifest application parse: {e}")))?;
    let mut app_ok = true;
    if let Some(app_cls) = app_name {
        let app_desc = format!("L{};", app_cls.replace('.', "/"));
        if vm.class_owner.contains_key(&app_desc) {
            let app_obj = vm.alloc(&app_desc)?;
            vm.application_obj = Some(app_obj);
            let base_ctx = vm.alloc("Landroid/content/Context;")?;
            vm.record_call(format!("lifecycle Application {app_cls} -> obj#{app_obj}"));
            let app_clinit = vm.ensure_clinit(&app_desc, &app_desc, "<app-entry>", 0, 0)?;
            let app_init_sig = MethodSig {
                class: app_desc.clone(),
                name: "<init>".into(),
                proto: "()V".into(),
            };
            let app_init_out = match app_clinit {
                CallOutcome::Returned(_) => vm.invoke(
                    &app_desc,
                    "<app-entry>",
                    0,
                    0x70,
                    &app_init_sig,
                    &[Value::Obj(app_obj)],
                    0,
                )?,
                other => other,
            };
            let app_attach_out = match app_init_out {
                CallOutcome::Returned(_) => {
                    if vm
                        .resolve_virtual(
                            &app_desc,
                            "attachBaseContext",
                            "(Landroid/content/Context;)V",
                        )?
                        .is_some()
                    {
                        let sig = MethodSig {
                            class: app_desc.clone(),
                            name: "attachBaseContext".into(),
                            proto: "(Landroid/content/Context;)V".into(),
                        };
                        vm.invoke(
                            &app_desc,
                            "<app-entry>",
                            0,
                            0x6e,
                            &sig,
                            &[Value::Obj(app_obj), Value::Obj(base_ctx)],
                            0,
                        )?
                    } else {
                        CallOutcome::Returned(None)
                    }
                }
                other => other,
            };
            let app_on_create_out = match app_attach_out {
                CallOutcome::Returned(_) => {
                    // Resolve guest overrides first; a framework declaration reaches
                    // the modeled base implementation when the guest inherits it.
                    let sig = MethodSig {
                        class: if vm.is_assignable_to(&app_desc, "Landroid/app/Application;")
                            && vm.resolve_virtual(&app_desc, "onCreate", "()V")?.is_none()
                        {
                            "Landroid/app/Application;".into()
                        } else {
                            app_desc.clone()
                        },
                        name: "onCreate".into(),
                        proto: "()V".into(),
                    };
                    vm.invoke(
                        &app_desc,
                        "<app-entry>",
                        0,
                        0x6e,
                        &sig,
                        &[Value::Obj(app_obj)],
                        0,
                    )?
                }
                other => other,
            };
            match app_on_create_out {
                CallOutcome::Returned(_) => {}
                CallOutcome::Thrown(exc) => {
                    let desc = vm
                        .value_class_desc(&exc)
                        .unwrap_or_else(|| "exception".into());
                    vm.stop_at(
                        &app_desc,
                        "onCreate()V",
                        0,
                        format!("unhandled exception {desc}"),
                    );
                    app_ok = false;
                }
                CallOutcome::Stopped => {
                    app_ok = false;
                }
            }
        }
    }

    let act_obj = vm.alloc(&launcher_desc)?;
    vm.activity_obj = Some(act_obj);

    if app_ok {
        let clinit_outcome = vm.ensure_clinit(&launcher_desc, &launcher_desc, "<entry>", 0, 0)?;
        let init_sig = MethodSig {
            class: launcher_desc.clone(),
            name: "<init>".into(),
            proto: "()V".into(),
        };
        let start_outcome = match clinit_outcome {
            CallOutcome::Returned(_) => vm.invoke(
                &launcher_desc,
                "<entry>",
                0,
                0x70,
                &init_sig,
                &[Value::Obj(act_obj)],
                0,
            )?,
            other => other,
        };
        match start_outcome {
            CallOutcome::Returned(_) => {
                let on_create_sig = MethodSig {
                    class: launcher_desc.clone(),
                    name: "onCreate".into(),
                    proto: "(Landroid/os/Bundle;)V".into(),
                };
                if let CallOutcome::Thrown(exc) = vm.invoke(
                    &launcher_desc,
                    "<entry>",
                    0,
                    0x6e,
                    &on_create_sig,
                    &[Value::Obj(act_obj), Value::Null],
                    0,
                )? {
                    let desc = vm
                        .value_class_desc(&exc)
                        .unwrap_or_else(|| "exception".into());
                    vm.stop_at(
                        &launcher_desc,
                        "onCreate(Landroid/os/Bundle;)V",
                        0,
                        format!("unhandled exception {desc}"),
                    );
                }
            }
            CallOutcome::Thrown(exc) => {
                let desc = vm
                    .value_class_desc(&exc)
                    .unwrap_or_else(|| "exception".into());
                vm.stop_at(
                    &launcher_desc,
                    "<init>()V",
                    0,
                    format!("unhandled exception {desc}"),
                );
            }
            CallOutcome::Stopped => {}
        }
    }

    Ok(ProbeReport {
        package: info.package,
        launcher,
        dex_units: images.len(),
        launcher_unit,
        super_chain,
        executed_steps: vm.steps,
        calls: vm.take_calls(),
        ui_text: vm.ui_text,
        ui_tree: vm.ui_tree,
        layout_id: vm.layout_id,
        stop: vm.stop,
    })
}

fn class_name_dotted(desc: &str) -> String {
    if let Some(inner) = desc.strip_prefix('L').and_then(|s| s.strip_suffix(';')) {
        inner.replace('/', ".")
    } else if desc.starts_with('[') {
        desc.replace('/', ".")
    } else {
        match desc {
            "Z" => "boolean".into(),
            "B" => "byte".into(),
            "C" => "char".into(),
            "S" => "short".into(),
            "I" => "int".into(),
            "J" => "long".into(),
            "F" => "float".into(),
            "D" => "double".into(),
            "V" => "void".into(),
            _ => desc.to_owned(),
        }
    }
}

fn class_simple_name(desc: &str) -> String {
    if let Some(elem) = desc.strip_prefix('[') {
        return format!("{}[]", class_simple_name(elem));
    }
    if let Some(inner) = desc.strip_prefix('L').and_then(|s| s.strip_suffix(';')) {
        let after_pkg = inner.rsplit('/').next().unwrap_or(inner);
        let after_outer = after_pkg.rsplit('$').next().unwrap_or(after_pkg);
        // Local/anonymous classes may have leading digits after '$'.
        let trimmed = after_outer.trim_start_matches(|c: char| c.is_ascii_digit());
        trimmed.to_owned()
    } else {
        class_name_dotted(desc)
    }
}

fn class_canonical_name(desc: &str) -> String {
    if let Some(elem) = desc.strip_prefix('[') {
        return format!("{}[]", class_canonical_name(elem));
    }
    if let Some(inner) = desc.strip_prefix('L').and_then(|s| s.strip_suffix(';')) {
        inner.replace('/', ".").replace('$', ".")
    } else {
        class_name_dotted(desc)
    }
}

fn join_posix_path(parent: &str, child: &str) -> String {
    if parent.is_empty() {
        return child.to_owned();
    }
    if child.is_empty() {
        return parent.to_owned();
    }
    format!(
        "{}/{}",
        parent.trim_end_matches('/'),
        child.trim_start_matches('/')
    )
}

fn posix_parent(path: &str) -> Option<&str> {
    let trimmed = path.trim_end_matches('/');
    let idx = trimmed.rfind('/')?;
    if idx == 0 {
        (trimmed.len() > 1).then_some("/")
    } else {
        Some(&trimmed[..idx])
    }
}

fn arg_wide(args: &[Value], idx: usize) -> u64 {
    let lo = u64::from(args.get(idx).map_or(0, Value::as_i32) as u32);
    let hi = u64::from(args.get(idx + 1).map_or(0, Value::as_i32) as u32);
    lo | (hi << 32)
}

fn java_string_hash(s: &str) -> i32 {
    let mut h = 0i32;
    for unit in s.encode_utf16() {
        h = h.wrapping_mul(31).wrapping_add(i32::from(unit));
    }
    h
}

fn alu_int(kind: u8, a: i32, b: i32) -> Result<i32, ()> {
    match kind {
        0 => Ok(a.wrapping_add(b)),
        1 => Ok(a.wrapping_sub(b)),
        2 => Ok(a.wrapping_mul(b)),
        3 => (b != 0).then(|| a.wrapping_div(b)).ok_or(()),
        4 => (b != 0).then(|| a.wrapping_rem(b)).ok_or(()),
        5 => Ok(a & b),
        6 => Ok(a | b),
        7 => Ok(a ^ b),
        8 => Ok(a.wrapping_shl((b as u32) & 0x1f)),
        9 => Ok(a.wrapping_shr((b as u32) & 0x1f)),
        10 => Ok(((a as u32).wrapping_shr((b as u32) & 0x1f)) as i32),
        _ => unreachable!(),
    }
}

fn alu_int_lit(kind: u8, a: i32, lit: i32) -> Result<i32, ()> {
    match kind {
        0 => Ok(a.wrapping_add(lit)),
        1 => Ok(lit.wrapping_sub(a)),
        2 => Ok(a.wrapping_mul(lit)),
        3 => (lit != 0).then(|| a.wrapping_div(lit)).ok_or(()),
        4 => (lit != 0).then(|| a.wrapping_rem(lit)).ok_or(()),
        5 => Ok(a & lit),
        6 => Ok(a | lit),
        7 => Ok(a ^ lit),
        8 => Ok(a.wrapping_shl((lit as u32) & 0x1f)),
        9 => Ok(a.wrapping_shr((lit as u32) & 0x1f)),
        10 => Ok(((a as u32).wrapping_shr((lit as u32) & 0x1f)) as i32),
        _ => unreachable!(),
    }
}

fn alu_long(kind: u8, a: i64, b: i64) -> Result<i64, ()> {
    match kind {
        0 => Ok(a.wrapping_add(b)),
        1 => Ok(a.wrapping_sub(b)),
        2 => Ok(a.wrapping_mul(b)),
        3 => (b != 0).then(|| a.wrapping_div(b)).ok_or(()),
        4 => (b != 0).then(|| a.wrapping_rem(b)).ok_or(()),
        5 => Ok(a & b),
        6 => Ok(a | b),
        7 => Ok(a ^ b),
        _ => unreachable!(),
    }
}

fn alu_long_shift(kind: u8, a: i64, shift: u32) -> i64 {
    let s = shift & 0x3f;
    match kind {
        0 => a.wrapping_shl(s),
        1 => a.wrapping_shr(s),
        2 => ((a as u64).wrapping_shr(s)) as i64,
        _ => unreachable!(),
    }
}

fn alu_float(kind: u8, a: f32, b: f32) -> f32 {
    match kind {
        0 => a + b,
        1 => a - b,
        2 => a * b,
        3 => a / b,
        4 => a % b,
        _ => unreachable!(),
    }
}

fn alu_double(kind: u8, a: f64, b: f64) -> f64 {
    match kind {
        0 => a + b,
        1 => a - b,
        2 => a * b,
        3 => a / b,
        4 => a % b,
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
                let mut prev = 0u32;
                for (m, &code_off) in cls.direct_methods.iter().zip(&class_code_offs[i].0) {
                    let mid = u32::from(m.mid);
                    push_uleb(&mut out, mid - prev);
                    prev = mid;
                    push_uleb(&mut out, 1);
                    push_uleb(&mut out, code_off);
                }
                let mut prev = 0u32;
                for (m, &code_off) in cls.virtual_methods.iter().zip(&class_code_offs[i].1) {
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

    fn build_layout_xml(title_str_id: u32, tv_id: u32) -> Vec<u8> {
        let strings = [
            "id",
            "text",
            "android",
            "http://schemas.android.com/apk/res/android",
            "LinearLayout",
            "TextView",
            "Subtitle",
        ];
        let mut res_map = Vec::new();
        res_map.extend_from_slice(&0x0101_00d0u32.to_le_bytes());
        res_map.extend_from_slice(&0x0101_014fu32.to_le_bytes());
        let mut ns_b = Vec::new();
        ns_b.extend_from_slice(&2u32.to_le_bytes());
        ns_b.extend_from_slice(&3u32.to_le_bytes());
        let no = u32::MAX;
        let mut body = Vec::new();
        body.extend_from_slice(&axml_pool(&strings));
        body.extend_from_slice(&axml_chunk(0x0180, &[], &res_map));
        body.extend_from_slice(&axml_chunk(0x0100, &axml_node_hdr(), &ns_b));
        body.extend_from_slice(&axml_start_elem(no, 4, &[]));
        body.extend_from_slice(&axml_start_elem(
            no,
            5,
            &[(3, 0, no, 1, tv_id), (3, 1, no, 1, title_str_id)],
        ));
        body.extend_from_slice(&axml_end_elem(no, 5));
        body.extend_from_slice(&axml_start_elem(no, 5, &[(3, 1, 6, 3, 6)]));
        body.extend_from_slice(&axml_end_elem(no, 5));
        body.extend_from_slice(&axml_end_elem(no, 4));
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

    fn run_dex_method(registers: u16, insns: &[u16]) -> (CallOutcome, Option<ProbeStop>) {
        let mut b = DexBuilder::new();
        let mid = b.method_id("LTest;", "run", "I", &[]);
        let dex = b.build(&[DexClassSpec {
            desc: "LTest;",
            super_desc: "Ljava/lang/Object;",
            direct_methods: vec![DexMethodSpec {
                mid,
                registers,
                ins: 0,
                insns,
            }],
            virtual_methods: vec![],
        }]);
        let img = DexImage::parse(1, &dex).unwrap();
        let images = [img];
        let mut vm = Vm::new(String::new(), &[], &images, None, 4096).unwrap();
        let sig = MethodSig {
            class: "LTest;".into(),
            name: "run".into(),
            proto: "()I".into(),
        };
        let outcome = vm
            .invoke("LTest;", "<entry>", 0, 0x71, &sig, &[], 0)
            .unwrap();
        (outcome, vm.stop)
    }

    fn op23x(op: u8, dst: u8, left: u8, right: u8) -> [u16; 2] {
        [
            u16::from(op) | (u16::from(dst) << 8),
            u16::from(left) | (u16::from(right) << 8),
        ]
    }

    fn op12x(op: u8, dst: u8, src: u8) -> u16 {
        u16::from(op) | (u16::from(dst & 0xf) << 8) | (u16::from(src & 0xf) << 12)
    }

    fn assert_int_program(insns: &[u16], expected: i32) {
        let (outcome, stop) = run_dex_method(16, insns);
        assert!(stop.is_none(), "unexpected stop: {stop:?}");
        match outcome {
            CallOutcome::Returned(Some(Value::Int(v))) => assert_eq!(v, expected),
            CallOutcome::Returned(other) => panic!("expected Int({expected}), got {other:?}"),
            CallOutcome::Thrown(exc) => panic!("threw unexpectedly: {exc:?}"),
            CallOutcome::Stopped => panic!("stopped unexpectedly"),
        }
    }

    // Test the private probe's exact dispatch contract without relying on any app.
    fn invoke_decimal_symbols(
        vm: &mut Vm<'_>,
        op: u8,
        name: &str,
        proto: &str,
        args: &[Value],
    ) -> CallOutcome {
        let sig = MethodSig {
            class: "Ljava/text/DecimalFormatSymbols;".into(),
            name: name.into(),
            proto: proto.into(),
        };
        vm.invoke("LTest;", "run()I", 0, op, &sig, args, 0).unwrap()
    }

    fn decimal_symbols_factory(vm: &mut Vm<'_>, op: u8) -> Value {
        match invoke_decimal_symbols(
            vm, op, "getInstance", "()Ljava/text/DecimalFormatSymbols;", &[],
        ) {
            CallOutcome::Returned(Some(v @ Value::Obj(_))) => v,
            _ => panic!("factory did not return a new symbols object: {:?}", vm.stop),
        }
    }

    #[test]
    fn decimal_format_symbols_root_factory_and_getters_are_bounded() {
        let new_vm = || Vm::new(String::new(), &[], &[], None, 4096).unwrap();
        let mut vm = new_vm();
        let a = decimal_symbols_factory(&mut vm, 0x71);
        let b = decimal_symbols_factory(&mut vm, 0x77);
        assert!(!a.same_ref(&b), "each factory call returns a fresh instance");
        for value in [&a, &b] {
            assert_eq!(
                vm.value_class_desc(value).as_deref(), Some("Ljava/text/DecimalFormatSymbols;"),
            );
            for (name, op, expected) in [
                ("getDecimalSeparator", 0x6e, 46),
                ("getGroupingSeparator", 0x74, 44),
            ] {
                assert!(matches!(
                    invoke_decimal_symbols(&mut vm, op, name, "()C", std::slice::from_ref(value)),
                    CallOutcome::Returned(Some(Value::Int(n))) if n == expected
                ));
            }
        }
        assert!(vm.stop.is_none());

        for null in [Value::Null, Value::Int(0)] {
            let mut vm = new_vm();
            let outcome = invoke_decimal_symbols(&mut vm, 0x6e, "getDecimalSeparator", "()C", &[null]);
            let CallOutcome::Thrown(exc) = outcome else { panic!("expected null receiver NPE"); };
            assert_eq!(vm.value_class_desc(&exc).as_deref(), Some("Ljava/lang/NullPointerException;"));
            assert!(vm.stop.is_none());
        }

        for class in ["Ljava/lang/Object;", "Ljava/text/DecimalFormatSymbols;"] {
            let mut vm = new_vm();
            let receiver = Value::Obj(vm.alloc(class).unwrap());
            assert!(matches!(
                invoke_decimal_symbols(&mut vm, 0x6e, "getGroupingSeparator", "()C", &[receiver]),
                CallOutcome::Stopped
            ));
            assert!(vm.stop.is_some(), "uninitialized or wrong receiver must not supply symbols");
        }

        let mut vm = new_vm();
        assert!(matches!(
            invoke_decimal_symbols(&mut vm, 0x6e, "getInstance", "()Ljava/text/DecimalFormatSymbols;", &[]),
            CallOutcome::Stopped
        ));
        assert!(vm.stop.is_some(), "factory is static only");
        let mut vm = new_vm();
        let value = decimal_symbols_factory(&mut vm, 0x71);
        assert!(matches!(
            invoke_decimal_symbols(&mut vm, 0x71, "getDecimalSeparator", "()C", &[value]),
            CallOutcome::Stopped
        ));
        assert!(vm.stop.is_some(), "getters require a virtual invocation");

        let mut vm = new_vm();
        assert!(matches!(
            invoke_decimal_symbols(&mut vm, 0x71, "getInstance", "(Ljava/util/Locale;)Ljava/text/DecimalFormatSymbols;", &[Value::Null]),
            CallOutcome::Stopped
        ));
        assert!(vm.stop.is_some(), "locale overload is unsupported");
        let mut vm = new_vm();
        let value = decimal_symbols_factory(&mut vm, 0x71);
        assert!(matches!(
            invoke_decimal_symbols(&mut vm, 0x6e, "setDecimalSeparator", "(C)V", &[value, Value::Int(59)]),
            CallOutcome::Stopped
        ));
        assert!(vm.stop.is_some(), "mutations are unsupported");
        let mut vm = new_vm();
        let value = Value::Obj(vm.alloc("Ljava/text/DecimalFormatSymbols;").unwrap());
        assert!(matches!(
            invoke_decimal_symbols(&mut vm, 0x70, "<init>", "()V", &[value]),
            CallOutcome::Stopped
        ));
        assert!(vm.stop.is_some(), "constructor is unsupported");
    }

    #[test]
    fn decimal_format_symbols_root_chars_through_dalvik_insns() {
        let class = "Ljava/text/DecimalFormatSymbols;";
        let mut b = DexBuilder::new();
        let run = b.method_id("LTestSymbols;", "run", "I", &[]);
        let factory = b.method_id(class, "getInstance", class, &[]);
        let decimal = b.method_id(class, "getDecimalSeparator", "C", &[]);
        let grouping = b.method_id(class, "getGroupingSeparator", "C", &[]);
        // Use accurate DEX shorties for the new no-parameter method prototypes.
        for (mid, shorty) in [(run, "I"), (factory, "L"), (decimal, "C"), (grouping, "C")] {
            let pid = usize::from(b.methods[usize::from(mid)].1);
            let sid = b.str_id(shorty);
            b.protos[pid].0 = sid;
        }
        let mut code = vec![
            0x0071, factory, 0x0000, 0x000c, // invoke-static {}, move-result-object v0
            0x106e, decimal, 0x0000, 0x010a, // invoke-virtual {v0}, move-result v1
            0x106e, grouping, 0x0000, 0x020a, // invoke-virtual {v0}, move-result v2
            0x0313, 0x0100, // const/16 v3, 256
        ];
        code.extend_from_slice(&op23x(0x92, 1, 1, 3)); // multiply decimal by 256
        code.extend_from_slice(&op23x(0x90, 1, 1, 2)); // add grouping
        code.push(0x010f); // return v1
        let dex = b.build(&[DexClassSpec {
            desc: "LTestSymbols;",
            super_desc: "Ljava/lang/Object;",
            direct_methods: vec![DexMethodSpec { mid: run, registers: 4, ins: 0, insns: &code }],
            virtual_methods: vec![],
        }]);
        let images = [DexImage::parse(1, &dex).unwrap()];
        let mut vm = Vm::new(String::new(), &[], &images, None, 4096).unwrap();
        let sig = MethodSig { class: "LTestSymbols;".into(), name: "run".into(), proto: "()I".into() };
        let outcome = vm.invoke("LTestSymbols;", "<entry>", 0, 0x71, &sig, &[], 0).unwrap();
        assert!(vm.stop.is_none(), "unexpected DEX stop: {:?}", vm.stop);
        assert!(matches!(outcome, CallOutcome::Returned(Some(Value::Int(11_820)))));
        assert!(vm.steps > 0);
    }

    #[test]
    fn alu_23x_int_long_float_double_and_wide_ops() {
        // Test all 23x int ops (0x90..=0x9a), including i32::MIN / -1 and % -1.
        let mut code = Vec::new();
        // v0 = 20, v1 = 6
        code.extend_from_slice(&[0x0013, 20, 0x0113, 6]);
        // add(20,6)=26, sub=14, mul=120, div=3, rem=2, and=4, or=22, xor=18
        code.extend_from_slice(&op23x(0x90, 2, 0, 1));
        code.extend_from_slice(&op23x(0x91, 3, 0, 1));
        code.extend_from_slice(&op23x(0x92, 4, 0, 1));
        code.extend_from_slice(&op23x(0x93, 5, 0, 1));
        code.extend_from_slice(&op23x(0x94, 6, 0, 1));
        code.extend_from_slice(&op23x(0x95, 7, 0, 1));
        code.extend_from_slice(&op23x(0x96, 8, 0, 1));
        code.extend_from_slice(&op23x(0x97, 9, 0, 1));
        // v10 = -8, v11 = 1 -> shl=-16, shr=-4, ushr=0x7fff_fffc
        code.extend_from_slice(&[0x0a13, (-8i16) as u16, 0x0b12 | (1 << 12)]);
        code.extend_from_slice(&op23x(0x98, 12, 10, 11));
        code.extend_from_slice(&op23x(0x99, 13, 10, 11));
        code.extend_from_slice(&op23x(0x9a, 14, 10, 11));
        // Combine into v2 and verify exact result.
        code.extend_from_slice(&op23x(0x90, 2, 2, 3)); // 40
        code.extend_from_slice(&op23x(0x90, 2, 2, 4)); // 160
        code.extend_from_slice(&op23x(0x90, 2, 2, 5)); // 163
        code.extend_from_slice(&op23x(0x90, 2, 2, 6)); // 165
        code.extend_from_slice(&op23x(0x90, 2, 2, 7)); // 169
        code.extend_from_slice(&op23x(0x90, 2, 2, 8)); // 191
        code.extend_from_slice(&op23x(0x90, 2, 2, 9)); // 209
        code.extend_from_slice(&op23x(0x90, 2, 2, 12)); // 193
        code.extend_from_slice(&op23x(0x90, 2, 2, 13)); // 189
        code.extend_from_slice(&op23x(0x97, 2, 2, 14)); // 189 ^ 0x7fff_fffc
        code.push(0x020f); // return v2
        assert_int_program(&code, 189 ^ 0x7fff_fffc_u32 as i32);

        // i32::MIN / -1 == i32::MIN and i32::MIN % -1 == 0
        assert_int_program(
            &[
                0x0015, 0x8000, // const/high16 v0, 0x80000000
                0xf112, // const/4 v1, -1
                0x0293, 0x0100, // div-int v2, v0, v1
                0x0394, 0x0100, // rem-int v3, v0, v1
                0x0290, 0x0302, // add-int v2, v2, v3
                0x020f, // return v2
            ],
            i32::MIN,
        );

        // Long ops (0x9b..=0xa5) + const-wide (0x16..=0x19) + move-wide (0x04..=0x06)
        let mut lcode = Vec::new();
        lcode.extend_from_slice(&[0x0016, 100]); // const-wide/16 v0, 100
        lcode.extend_from_slice(&[0x0217, 0x0020, 0x0001]); // const-wide/32 v2, 0x00010020
        lcode.extend_from_slice(&[0x0418, 0x1111, 0x2222, 0x3333, 0x4444]); // const-wide v4
        lcode.extend_from_slice(&[0x0619, 0x8000]); // const-wide/high16 v6, i64::MIN
        lcode.push(op12x(0x04, 8, 4)); // move-wide v8, v4
        lcode.extend_from_slice(&[0x0a05, 8]); // move-wide/from16 v10, v8
        lcode.extend_from_slice(&[0x0006, 12, 10]); // move-wide/16 v12, v10
        // long div/rem edge: i64::MIN / -1 and i64::MIN % -1
        lcode.extend_from_slice(&[0x0816, (-1i16) as u16]); // v8 = -1
        lcode.extend_from_slice(&op23x(0x9e, 10, 6, 8)); // v10 = i64::MIN / -1 == i64::MIN
        lcode.extend_from_slice(&op23x(0x9f, 14, 6, 8)); // v14 = i64::MIN % -1 == 0
        // long arithmetic on v0=100, v2=65568
        lcode.extend_from_slice(&op23x(0x9b, 6, 0, 2)); // add -> 65668
        lcode.extend_from_slice(&op23x(0x9c, 6, 6, 0)); // sub -> 65568
        lcode.extend_from_slice(&op23x(0x9d, 6, 0, 0)); // mul -> 10000
        lcode.extend_from_slice(&op23x(0xa0, 6, 6, 2)); // and -> 10000 & 65568 = 16
        lcode.extend_from_slice(&op23x(0xa1, 6, 6, 0)); // or -> 16 | 100 = 116
        lcode.extend_from_slice(&op23x(0xa2, 6, 6, 0)); // xor -> 116 ^ 100 = 16
        // single-32-bit shift count in v8 (set v8 = 65 -> masked & 0x3f == 1)
        lcode.extend_from_slice(&[0x0813, 65]); // const/16 v8, 65
        lcode.extend_from_slice(&op23x(0xa3, 6, 6, 8)); // shl 16 << 1 = 32
        lcode.extend_from_slice(&op23x(0xa4, 6, 6, 8)); // shr 32 >> 1 = 16
        lcode.extend_from_slice(&op23x(0xa5, 6, 10, 8)); // ushr i64::MIN >>> 1 = 0x40000000_00000000
        // Check high word v7 (0x40000000) + low word v12 (0x22221111) + v14 (0)
        lcode.extend_from_slice(&op23x(0x90, 7, 7, 12)); // 0x62221111
        lcode.extend_from_slice(&op23x(0x90, 7, 7, 14));
        lcode.push(0x070f); // return v7
        assert_int_program(&lcode, 0x6222_1111);

        // Float (0xa6..=0xaa) and Double (0xab..=0xaf), including / 0.0 -> Inf (no trap)
        let f7_5 = 7.5_f32.to_bits();
        let f2_0 = 2.0_f32.to_bits();
        let mut fcode = Vec::new();
        fcode.extend_from_slice(&[0x0014, f7_5 as u16, (f7_5 >> 16) as u16]); // v0 = 7.5f
        fcode.extend_from_slice(&[0x0114, f2_0 as u16, (f2_0 >> 16) as u16]); // v1 = 2.0f
        fcode.extend_from_slice(&[0x0212]); // v2 = 0.0f
        fcode.extend_from_slice(&op23x(0xa6, 3, 0, 1)); // 9.5
        fcode.extend_from_slice(&op23x(0xa7, 3, 3, 1)); // 7.5
        fcode.extend_from_slice(&op23x(0xa8, 3, 3, 1)); // 15.0
        fcode.extend_from_slice(&op23x(0xa9, 3, 3, 1)); // 7.5
        fcode.extend_from_slice(&op23x(0xaa, 3, 3, 1)); // 1.5
        fcode.extend_from_slice(&op23x(0xa9, 4, 0, 2)); // 7.5 / 0.0 = +Inf (0x7f800000)
        fcode.extend_from_slice(&op23x(0x97, 3, 3, 4)); // combine bits
        fcode.push(0x030f);
        assert_int_program(&fcode, (1.5_f32.to_bits() ^ f32::INFINITY.to_bits()) as i32);

        let d9 = 9.0_f64.to_bits();
        let d4 = 4.0_f64.to_bits();
        let mut dcode = Vec::new();
        dcode.extend_from_slice(&[
            0x0018,
            d9 as u16,
            (d9 >> 16) as u16,
            (d9 >> 32) as u16,
            (d9 >> 48) as u16,
        ]);
        dcode.extend_from_slice(&[
            0x0218,
            d4 as u16,
            (d4 >> 16) as u16,
            (d4 >> 32) as u16,
            (d4 >> 48) as u16,
        ]);
        dcode.extend_from_slice(&[0x0416, 0]); // v4 = 0.0
        dcode.extend_from_slice(&op23x(0xab, 6, 0, 2)); // 13.0
        dcode.extend_from_slice(&op23x(0xac, 6, 6, 2)); // 9.0
        dcode.extend_from_slice(&op23x(0xad, 6, 6, 2)); // 36.0
        dcode.extend_from_slice(&op23x(0xae, 6, 6, 2)); // 9.0
        dcode.extend_from_slice(&op23x(0xaf, 6, 6, 2)); // 1.0
        dcode.extend_from_slice(&op23x(0xae, 8, 0, 4)); // +Inf
        dcode.extend_from_slice(&op23x(0x97, 7, 7, 9)); // high32(1.0) ^ high32(+Inf)
        dcode.push(0x070f);
        let expected =
            ((1.0_f64.to_bits() >> 32) as u32 ^ (f64::INFINITY.to_bits() >> 32) as u32) as i32;
        assert_int_program(&dcode, expected);
    }

    #[test]
    fn alu_2addr_lit16_lit8_rsub_div_zero_and_reg_bounds() {
        // 2addr (0xb0..=0xcf)
        let mut code = Vec::new();
        code.extend_from_slice(&[0x0013, 18, 0x0113, 5]); // v0 = 18, v1 = 5
        code.push(op12x(0xb0, 0, 1)); // 23
        code.push(op12x(0xb1, 0, 1)); // 18
        code.push(op12x(0xb2, 0, 1)); // 90
        code.push(op12x(0xb3, 0, 1)); // 18
        code.push(op12x(0xb4, 0, 1)); // 3
        code.push(op12x(0xb5, 0, 1)); // 1
        code.push(op12x(0xb6, 0, 1)); // 5
        code.push(op12x(0xb7, 0, 1)); // 0
        code.extend_from_slice(&[0x0013, 4, 0x0113, 2]); // v0 = 4, v1 = 2
        code.push(op12x(0xb8, 0, 1)); // 16
        code.push(op12x(0xb9, 0, 1)); // 4
        code.push(op12x(0xba, 0, 1)); // 1
        // long/2addr (0xbb..=0xc5)
        code.extend_from_slice(&[0x0216, 10, 0x0416, 3]); // v2 = 10L, v4 = 3L
        code.push(op12x(0xbb, 2, 4)); // 13
        code.push(op12x(0xbc, 2, 4)); // 10
        code.push(op12x(0xbd, 2, 4)); // 30
        code.push(op12x(0xbe, 2, 4)); // 10
        code.push(op12x(0xbf, 2, 4)); // 1
        code.push(op12x(0xc0, 2, 4)); // 1
        code.push(op12x(0xc1, 2, 4)); // 3
        code.push(op12x(0xc2, 2, 4)); // 0
        code.extend_from_slice(&[0x0216, 8]); // v2 = 8L
        code.push(op12x(0xc3, 2, 1)); // v2 <<= 2 => 32L
        code.push(op12x(0xc4, 2, 1)); // v2 >>= 2 => 8L
        code.push(op12x(0xc5, 2, 1)); // v2 >>>= 2 => 2L
        // float/2addr (0xc6..=0xca) & double/2addr (0xcb..=0xcf)
        let f6 = 6.0_f32.to_bits();
        let f4 = 4.0_f32.to_bits();
        code.extend_from_slice(&[0x0614, f6 as u16, (f6 >> 16) as u16]);
        code.extend_from_slice(&[0x0714, f4 as u16, (f4 >> 16) as u16]);
        code.push(op12x(0xc6, 6, 7)); // 10
        code.push(op12x(0xc7, 6, 7)); // 6
        code.push(op12x(0xc8, 6, 7)); // 24
        code.push(op12x(0xc9, 6, 7)); // 6
        code.push(op12x(0xca, 6, 7)); // 2.0
        let d5 = 5.0_f64.to_bits();
        let d2 = 2.0_f64.to_bits();
        code.extend_from_slice(&[
            0x0818,
            d5 as u16,
            (d5 >> 16) as u16,
            (d5 >> 32) as u16,
            (d5 >> 48) as u16,
        ]);
        code.extend_from_slice(&[
            0x0a18,
            d2 as u16,
            (d2 >> 16) as u16,
            (d2 >> 32) as u16,
            (d2 >> 48) as u16,
        ]);
        code.push(op12x(0xcb, 8, 10)); // 7
        code.push(op12x(0xcc, 8, 10)); // 5
        code.push(op12x(0xcd, 8, 10)); // 10
        code.push(op12x(0xce, 8, 10)); // 5
        code.push(op12x(0xcf, 8, 10)); // 1.0
        // lit16 (0xd0..=0xd7): rsub-int is lit - src!
        code.extend_from_slice(&[op12x(0xd0, 0, 0), 9]); // 1 + 9 = 10
        code.extend_from_slice(&[op12x(0xd1, 0, 0), 30]); // rsub: 30 - 10 = 20
        code.extend_from_slice(&[op12x(0xd2, 0, 0), 3]); // 60
        code.extend_from_slice(&[op12x(0xd3, 0, 0), 4]); // 15
        code.extend_from_slice(&[op12x(0xd4, 0, 0), 9]); // 6
        code.extend_from_slice(&[op12x(0xd5, 0, 0), 0x0e]); // 6
        code.extend_from_slice(&[op12x(0xd6, 0, 0), 1]); // 7
        code.extend_from_slice(&[op12x(0xd7, 0, 0), 3]); // 4
        // lit8 (0xd8..=0xe2): rsub-int/lit8 is lit - src!
        code.extend_from_slice(&[0x00d8, (10u16 << 8) | 0]); // 4 + 10 = 14
        code.extend_from_slice(&[0x00d9, (20u16 << 8) | 0]); // rsub: 20 - 14 = 6
        code.extend_from_slice(&[0x00da, (5u16 << 8) | 0]); // 30
        code.extend_from_slice(&[0x00db, (2u16 << 8) | 0]); // 15
        code.extend_from_slice(&[0x00dc, (4u16 << 8) | 0]); // 3
        code.extend_from_slice(&[0x00dd, (0xffu16 << 8) | 0]); // 3 (lit=-1)
        code.extend_from_slice(&[0x00de, (4u16 << 8) | 0]); // 7
        code.extend_from_slice(&[0x00df, (3u16 << 8) | 0]); // 4
        code.extend_from_slice(&[0x00e0, (2u16 << 8) | 0]); // 16
        code.extend_from_slice(&[0x00e1, (1u16 << 8) | 0]); // 8
        code.extend_from_slice(&[0x00e2, (1u16 << 8) | 0]); // 4
        // v0=4, v2=2, v6=2.0f(0x40000000), v9=hi(1.0)=0x3ff00000
        code.push(op12x(0xb0, 0, 2)); // 6
        code.push(0x000f); // return v0
        assert_int_program(&code, 6);

        // Divide by zero cases must all stop with ArithmeticException.
        for bad_insns in [
            vec![0x0012, 0x0112, 0x0093, 0x0100, 0x000f],
            vec![0x0016, 5, 0x0216, 0, 0x009f, 0x0200, 0x000f],
            vec![0x0012, 0x0112, op12x(0xb3, 0, 1), 0x000f],
            vec![0x0012, op12x(0xd4, 0, 0), 0, 0x000f],
            vec![0x0012, 0x00db, 0, 0x000f],
        ] {
            let (outcome, stop) = run_dex_method(4, &bad_insns);
            assert!(matches!(outcome, CallOutcome::Stopped));
            assert_eq!(stop.unwrap().reason, "ArithmeticException: divide by zero");
        }

        // Malformed out-of-range register indices (wide & non-ALU) must stop cleanly, never panic.
        for bad_regs in [
            vec![0x0116, 1, 0x000e],       // const-wide/16 v1 (pair v1..v2 on 2 regs)
            vec![0x0f12, 0x000e],          // const/4 v15, #0
            vec![0xff02, 0, 0x000e],       // move/from16 v255, v0
            vec![0xff0f],                  // return v255
            vec![0x106e, 0, 0x000f, 0x0e], // invoke-virtual {v15}, mid=0
            vec![0x0574, 0, 0, 0x0e],      // invoke-virtual/range {v0..v4}, mid=0
        ] {
            let (outcome, stop) = run_dex_method(2, &bad_regs);
            assert!(matches!(outcome, CallOutcome::Stopped));
            assert!(
                stop.as_ref()
                    .is_some_and(|s| s.reason.contains("out of range")),
                "expected out-of-range stop for {bad_regs:x?}, got {stop:?}"
            );
        }
    }

    #[test]
    fn broadcast_receiver_init_hook_completes_cleanly() {
        let mut b = DexBuilder::new();
        let recv_super_init =
            b.method_id("Landroid/content/BroadcastReceiver;", "<init>", "V", &[]);
        let recv_init = b.method_id("Lcom/example/MyReceiver;", "<init>", "V", &[]);
        let act_super_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
        let act_init = b.method_id("Lcom/example/Main;", "<init>", "V", &[]);
        let act_on_create = b.method_id(
            "Lcom/example/Main;",
            "onCreate",
            "V",
            &["Landroid/os/Bundle;"],
        );
        let recv_type = b.type_id("Lcom/example/MyReceiver;");

        let dex = b.build(&[
            DexClassSpec {
                desc: "Lcom/example/MyReceiver;",
                super_desc: "Landroid/content/BroadcastReceiver;",
                direct_methods: vec![DexMethodSpec {
                    mid: recv_init,
                    registers: 1,
                    ins: 1,
                    insns: &[
                        0x1070,
                        recv_super_init,
                        0x0000, // invoke-direct {v0}, BroadcastReceiver.<init>()V
                        0x000e, // return-void
                    ],
                }],
                virtual_methods: vec![],
            },
            DexClassSpec {
                desc: "Lcom/example/Main;",
                super_desc: "Landroid/app/Activity;",
                direct_methods: vec![DexMethodSpec {
                    mid: act_init,
                    registers: 1,
                    ins: 1,
                    insns: &[0x1070, act_super_init, 0x0000, 0x000e],
                }],
                virtual_methods: vec![DexMethodSpec {
                    mid: act_on_create,
                    registers: 3,
                    ins: 2,
                    insns: &[
                        0x0022, recv_type, // new-instance v0, MyReceiver
                        0x1070, recv_init, 0x0000, // invoke-direct {v0}, MyReceiver.<init>()V
                        0x000e, // return-void
                    ],
                }],
            },
        ]);
        let manifest_xml = build_manifest_xml("com.example", "com.example.Main");
        let apk_bytes = build_zip(&[
            ("AndroidManifest.xml", &manifest_xml),
            ("classes.dex", &dex),
        ]);
        let report = run_apk_probe(&apk_bytes, 4096).unwrap();
        assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
        assert!(
            report
                .calls
                .iter()
                .any(|c| c == "hook Landroid/content/BroadcastReceiver;-><init>()V")
        );
    }

    #[test]
    fn set_content_view_layout_inflates_find_view_by_id_and_attached_set_text() {
        let mut b = DexBuilder::new();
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
        let tv_type = b.type_id("Landroid/widget/TextView;");
        let updated_str = b.str_id("Updated Title") as u16;
        let ignored_str = b.str_id("Ignored") as u16;

        // Registers: v0=tmp, v1=tmp2, v2=tmp3, v3=this, v4=bundle
        let on_create_insns = [
            // const v0, 0x7f020000 (layout/main)
            0x0015,
            0x7f02,
            // invoke-virtual {v3, v0}, Main.setContentView(I)V (subclass-forwarded)
            0x206e,
            set_content_view,
            0x0003,
            // const v0, 0x7f080001 (id/title)
            0x0014,
            0x0001,
            0x7f08,
            // invoke-virtual {v3, v0}, Main.findViewById(I)View
            0x206e,
            find_view,
            0x0003,
            0x000c, // move-result-object v0
            // const-string v1, "Updated Title"
            0x011a,
            updated_str,
            // invoke-virtual {v0, v1}, TextView.setText(CharSequence)V
            0x206e,
            tv_set_text,
            0x0010,
            // const v0, 0x7f08dead (missing id)
            0x0014,
            0xdead,
            0x7f08,
            // invoke-virtual {v3, v0}, Main.findViewById(I)View -> null
            0x206e,
            find_view,
            0x0003,
            0x000c, // move-result-object v0
            // if-eqz v0, +3 (skip throw if null as expected)
            0x0038,
            3,
            0x0027, // throw v0 (would fail test if findViewById didn't return null)
            // Unattached TextView mutation must NOT overwrite ui_text:
            0x0022,
            tv_type,
            0x2070,
            tv_init,
            0x0030,
            0x011a,
            ignored_str,
            0x206e,
            tv_set_text,
            0x0010,
            0x000e, // return-void
        ];

        let dex = b.build(&[DexClassSpec {
            desc: "Lcom/example/Main;",
            super_desc: "Landroid/app/Activity;",
            direct_methods: vec![DexMethodSpec {
                mid: act_init,
                registers: 1,
                ins: 1,
                insns: &[0x1070, act_super_init, 0x0000, 0x000e],
            }],
            virtual_methods: vec![DexMethodSpec {
                mid: act_on_create,
                registers: 5,
                ins: 2,
                insns: &on_create_insns,
            }],
        }]);
        let manifest_xml = build_manifest_xml("com.example", "com.example.Main");
        let arsc = build_arsc_string_and_layout("Initial Title", "res/layout/main.xml");
        let layout_xml = build_layout_xml(0x7f01_0000, 0x7f08_0001);
        let apk_bytes = build_zip(&[
            ("AndroidManifest.xml", &manifest_xml),
            ("classes.dex", &dex),
            ("resources.arsc", &arsc),
            ("res/layout/main.xml", &layout_xml),
        ]);
        let report = run_apk_probe(&apk_bytes, 4096).unwrap();
        assert!(report.stop.is_none(), "unexpected stop: {:?}", report.stop);
        assert_eq!(report.layout_id, Some(0x7f02_0000));
        assert_eq!(report.ui_text.as_deref(), Some("Updated Title\nSubtitle"));
        let tree = report.ui_tree.as_ref().expect("inflated tree");
        assert_eq!(tree.tag, "LinearLayout");
        assert_eq!(tree.children[0].text.as_deref(), Some("Updated Title"));
        assert_eq!(tree.children[1].text.as_deref(), Some("Subtitle"));
        assert!(
            report
                .calls
                .iter()
                .any(|c| c == r#"ui setContentView(layout=0x7f020000 path="res/layout/main.xml")"#)
        );
        assert!(
            report
                .calls
                .iter()
                .any(|c| c == "ui findViewById(0x7f08dead) -> null")
        );
    }

    #[test]
    fn set_content_view_not_found_and_malformed_layout_behavior() {
        let mut b = DexBuilder::new();
        let act_super_init = b.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
        let act_init = b.method_id("Lcom/example/Main;", "<init>", "V", &[]);
        let act_on_create = b.method_id(
            "Lcom/example/Main;",
            "onCreate",
            "V",
            &["Landroid/os/Bundle;"],
        );
        let set_content_view = b.method_id("Landroid/app/Activity;", "setContentView", "V", &["I"]);
        let dex_missing_id = {
            let mut b2 = DexBuilder::new();
            let s = b2.method_id("Landroid/app/Activity;", "<init>", "V", &[]);
            let i = b2.method_id("Lcom/example/Main;", "<init>", "V", &[]);
            let oc = b2.method_id(
                "Lcom/example/Main;",
                "onCreate",
                "V",
                &["Landroid/os/Bundle;"],
            );
            let scv = b2.method_id("Landroid/app/Activity;", "setContentView", "V", &["I"]);
            b2.build(&[DexClassSpec {
                desc: "Lcom/example/Main;",
                super_desc: "Landroid/app/Activity;",
                direct_methods: vec![DexMethodSpec {
                    mid: i,
                    registers: 1,
                    ins: 1,
                    insns: &[0x1070, s, 0x0000, 0x000e],
                }],
                virtual_methods: vec![DexMethodSpec {
                    mid: oc,
                    registers: 3,
                    ins: 2,
                    insns: &[0x0015, 0x7f09, 0x206e, scv, 0x0001, 0x000e],
                }],
            }])
        };
        let manifest_xml = build_manifest_xml("com.example", "com.example.Main");
        let arsc = build_arsc_string_and_layout("Initial", "res/layout/main.xml");

        // Missing layout ID (NotFound) preserves layout_id without failing.
        let apk_not_found = build_zip(&[
            ("AndroidManifest.xml", &manifest_xml),
            ("classes.dex", &dex_missing_id),
            ("resources.arsc", &arsc),
        ]);
        let r1 = run_apk_probe(&apk_not_found, 4096).unwrap();
        assert!(r1.stop.is_none());
        assert_eq!(r1.layout_id, Some(0x7f09_0000));
        assert!(r1.ui_tree.is_none());
        assert!(
            r1.calls
                .iter()
                .any(|c| c == "ui setContentView(layout=0x7f090000)")
        );

        // Existing layout ID with malformed XML stops cleanly.
        let dex_valid_id = b.build(&[DexClassSpec {
            desc: "Lcom/example/Main;",
            super_desc: "Landroid/app/Activity;",
            direct_methods: vec![DexMethodSpec {
                mid: act_init,
                registers: 1,
                ins: 1,
                insns: &[0x1070, act_super_init, 0x0000, 0x000e],
            }],
            virtual_methods: vec![DexMethodSpec {
                mid: act_on_create,
                registers: 3,
                ins: 2,
                insns: &[0x0015, 0x7f02, 0x206e, set_content_view, 0x0001, 0x000e],
            }],
        }]);
        let apk_bad_xml = build_zip(&[
            ("AndroidManifest.xml", &manifest_xml),
            ("classes.dex", &dex_valid_id),
            ("resources.arsc", &arsc),
            ("res/layout/main.xml", b"badxml"),
        ]);
        let r2 = run_apk_probe(&apk_bad_xml, 4096).unwrap();
        let stop = r2.stop.expect("expected stop on malformed layout XML");
        assert!(stop.reason.starts_with("layout inflation failed:"));
    }
}
