//! Narrow, read-only DEX 035 method extractor. Offsets are file-relative as in
//! https://source.android.com/docs/core/runtime/dex-format . This is not ART's
//! verifier or class loader: it does not run initialization or verify signatures.
//! Supports a narrow static int smoke-method profile and a separately checked
//! two-method Activity lifecycle profile. Neither accepts exception handlers.
//! A separate owned Binder profile reads bounded callback handler tables.
use std::{collections::BTreeMap, fmt};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DexError(pub &'static str);
impl fmt::Display for DexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for DexError {}
type Result<T, E = DexError> = std::result::Result<T, E>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DexMethod {
    pub registers: u16,
    pub code: Vec<u16>,
}

const MAX_FILE: usize = 64 << 20;
const MAX_INSNS: usize = 1 << 20;
const HEADER: usize = 112;
fn check(v: bool, msg: &'static str) -> Result<()> {
    if v { Ok(()) } else { Err(DexError(msg)) }
}
fn span(b: &[u8], p: usize, n: usize) -> Result<&[u8]> {
    b.get(p..p.checked_add(n).ok_or(DexError("offset overflow"))?)
        .ok_or(DexError("data truncated"))
}
fn w16(b: &[u8], p: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(span(b, p, 2)?.try_into().unwrap()))
}
fn w32(b: &[u8], p: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(span(b, p, 4)?.try_into().unwrap()))
}
fn word(b: &[u8], p: usize) -> Result<usize> {
    Ok(w32(b, p)? as usize)
}
fn uleb(b: &[u8], p: &mut usize) -> Result<u32> {
    let mut val = 0;
    for i in 0..5 {
        let v = *b.get(*p).ok_or(DexError("truncated ULEB128"))?;
        *p += 1;
        check(i != 4 || v <= 15, "invalid ULEB128")?;
        val |= u32::from(v & 127) << (i * 7);
        if v < 128 {
            return Ok(val);
        }
    }
    Err(DexError("invalid ULEB128"))
}
#[derive(Clone, Copy)]
struct Section {
    count: usize,
    start: usize,
    end: usize,
}
#[derive(Clone, Copy)]
struct Table {
    n: usize,
    p: usize,
    width: usize,
}
impl Table {
    fn at(self, i: usize) -> Result<usize> {
        check(i < self.n, "index outside DEX table")?;
        // Entire table product and extent are checked by Reader::new.
        Ok(self.p + i * self.width)
    }
}
struct Reader<'a> {
    b: &'a [u8],
    sections: BTreeMap<u16, Section>,
    tables: [Table; 6],
}
impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Result<Self> {
        check(
            b.len() >= HEADER && b.len() <= MAX_FILE,
            "unsupported DEX size",
        )?;
        check(
            matches!(
                &b[..8],
                b"dex\n035\0" | b"dex\n037\0" | b"dex\n038\0" | b"dex\n039\0"
            ),
            "expected DEX 035-039",
        )?;
        check(
            word(b, 32)? == b.len() && word(b, 36)? == HEADER,
            "inconsistent DEX header/file size",
        )?;
        check(w32(b, 40)? == 0x12345678, "unsupported DEX endian tag")?;
        check(
            word(b, 44)? == 0 && word(b, 48)? == 0,
            "linked DEX unsupported",
        )?;
        let data = word(b, 108)?;
        check(
            data >= HEADER && data % 4 == 0 && data < b.len() && word(b, 104)? == b.len() - data,
            "invalid DEX data range",
        )?;
        let map = word(b, 52)?;
        check(map >= data && map % 4 == 0, "invalid DEX map offset")?;
        let count = word(b, map)?;
        check(count > 0 && count <= 256, "unsupported DEX map size")?;
        span(b, map, 4 + 12 * count)?;
        let mut sections = BTreeMap::new();
        let mut last: Option<(u16, usize)> = None;
        for i in 0..count {
            let p = map + 4 + i * 12;
            let kind = w16(b, p)?;
            let n = word(b, p + 4)?;
            let start = word(b, p + 8)?;
            check(
                w16(b, p + 2)? == 0 && n > 0 && start < b.len(),
                "invalid map item",
            )?;
            if let Some((k, s)) = last {
                check(s < start, "map entries not ordered")?;
                let prev: &mut Section = sections.get_mut(&k).unwrap();
                prev.end = start;
            }
            if kind >= 0x1000 {
                check(start >= data, "data section before data area")?;
            }
            check(
                sections
                    .insert(
                        kind,
                        Section {
                            count: n,
                            start,
                            end: b.len(),
                        },
                    )
                    .is_none(),
                "duplicate map type",
            )?;
            last = Some((kind, start));
        }
        let h = sections.get(&0).ok_or(DexError("missing mapped header"))?;
        check(
            h.count == 1 && h.start == 0 && h.end >= HEADER,
            "invalid mapped header",
        )?;
        let m = sections.get(&0x1000).ok_or(DexError("missing map_list"))?;
        check(
            m.count == 1 && m.start == map && (4 + 12 * count) <= m.end - map,
            "inconsistent map_list",
        )?;
        let mut tables = [Table {
            n: 0,
            p: 0,
            width: 0,
        }; 6];
        for (i, width) in [4, 4, 12, 8, 8, 32].into_iter().enumerate() {
            let n = word(b, 56 + 8 * i)?;
            let p = word(b, 60 + 8 * i)?;
            let section = sections.get(&(1 + i as u16));
            if n == 0 {
                check(p == 0 && section.is_none(), "empty table has a location")?;
            } else {
                let s = section.ok_or(DexError("table missing from map"))?;
                check(
                    s.start == p && s.count == n && p >= HEADER && p % 4 == 0 && p < data,
                    "inconsistent mapped table",
                )?;
                check(
                    n <= (s.end.min(data) - p) / width,
                    "table extends beyond section",
                )?;
            }
            tables[i] = Table { p, n, width };
        }
        Ok(Self {
            b,
            sections,
            tables,
        })
    }
    fn region(&self, k: u16, p: usize, align: usize) -> Result<&'a [u8]> {
        let s = self
            .sections
            .get(&k)
            .ok_or(DexError("missing data section"))?;
        check(
            p >= s.start && p < s.end && p.is_multiple_of(align),
            "item outside its mapped section",
        )?;
        Ok(&self.b[p..s.end])
    }
    // Compare directly against ASCII; unrelated modified-UTF8 identifiers are
    // skipped, not treated as malformed UTF-8. No C string unbounded scanning.
    fn same_string(&self, id: usize, want: &str) -> Result<bool> {
        let p = word(self.b, self.tables[0].at(id)?)?;
        let b = self.region(0x2002, p, 1)?;
        let mut q = 0;
        let len = uleb(b, &mut q)? as usize;
        if len != want.len() {
            return Ok(false);
        }
        let raw = span(b, q, len)?;
        Ok(raw == want.as_bytes() && b.get(q + len) == Some(&0))
    }
    fn same_type(&self, id: usize, want: &str) -> Result<bool> {
        self.same_string(word(self.b, self.tables[1].at(id)?)?, want)
    }
    fn matches_proto(&self, id: usize) -> Result<bool> {
        let p = self.tables[2].at(id)?;
        let params = word(self.b, p + 8)?;
        if params != 0 && word(self.region(0x1001, params, 4)?, 0)? != 0 {
            return Ok(false);
        }
        Ok(
            self.same_type(word(self.b, p + 4)?, "I")?
                && self.same_string(word(self.b, p)?, "I")?,
        )
    }
    fn matches_exact_proto(
        &self,
        id: usize,
        shorty: &str,
        return_type: &str,
        params: &[&str],
    ) -> Result<bool> {
        let p = self.tables[2].at(id)?;
        if !self.same_string(word(self.b, p)?, shorty)?
            || !self.same_type(word(self.b, p + 4)?, return_type)?
        {
            return Ok(false);
        }
        let params_off = word(self.b, p + 8)?;
        if params_off == 0 {
            return Ok(params.is_empty());
        }
        let list = self.region(0x1001, params_off, 4)?;
        if params.is_empty() || word(list, 0)? != params.len() {
            return Ok(false);
        }
        for (i, expected) in params.iter().enumerate() {
            if !self.same_type(usize::from(w16(list, 4 + i * 2)?), expected)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
    fn code(&self, offset: usize) -> Result<DexMethod> {
        self.static_code(offset, 0)
    }
    fn static_code(&self, offset: usize, incoming: u16) -> Result<DexMethod> {
        let b = self.region(0x2001, offset, 4)?;
        let registers = w16(b, 0)?;
        check(
            registers > 0 && registers >= incoming && w16(b, 2)? == incoming,
            "invalid static method register header",
        )?;
        check(w16(b, 6)? == 0, "exception handlers unsupported")?;
        let dbg = word(b, 8)?;
        if dbg != 0 {
            self.region(0x2003, dbg, 1)?;
        }
        let units = word(b, 12)?;
        check(
            (1..=MAX_INSNS).contains(&units),
            "invalid/unsupported instruction count",
        )?;
        let bytes = span(b, 16, 2 * units)?;
        Ok(DexMethod {
            registers,
            code: bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|s| u16::from_le_bytes([s[0], s[1]]))
                .collect(),
        })
    }
    fn visit_members(
        &self,
        offset: usize,
        owner: usize,
        mut visit: impl FnMut(bool, usize, u32, usize) -> Result<()>,
    ) -> Result<()> {
        let b = self.region(0x2000, offset, 1)?;
        let mut q = 0;
        let ns = uleb(b, &mut q)? as usize;
        let ni = uleb(b, &mut q)? as usize;
        let nd = uleb(b, &mut q)? as usize;
        let nv = uleb(b, &mut q)? as usize;
        check(
            ns <= self.tables[3].n
                && ni <= self.tables[3].n
                && nd <= self.tables[4].n
                && nv <= self.tables[4].n,
            "invalid class member count",
        )?;
        for n in [ns, ni] {
            let mut id = 0u32;
            for j in 0..n {
                let delta = uleb(b, &mut q)?;
                check(j == 0 || delta > 0, "duplicate field index")?;
                id = id
                    .checked_add(delta)
                    .ok_or(DexError("field index overflow"))?;
                let p = self.tables[3].at(id as usize)?;
                check(
                    w16(self.b, p)? as usize == owner,
                    "field belongs to different class",
                )?;
                uleb(b, &mut q)?;
            }
        }
        for (direct, n) in [(true, nd), (false, nv)] {
            let mut id = 0u32;
            for j in 0..n {
                let delta = uleb(b, &mut q)?;
                check(j == 0 || delta > 0, "duplicate method index")?;
                id = id
                    .checked_add(delta)
                    .ok_or(DexError("method index overflow"))?;
                let flags = uleb(b, &mut q)?;
                let code = uleb(b, &mut q)? as usize;
                let p = self.tables[4].at(id as usize)?;
                check(
                    w16(self.b, p)? as usize == owner,
                    "method belongs to different class",
                )?;
                visit(direct, p, flags, code)?;
            }
        }
        Ok(())
    }
    fn find_in_class(&self, offset: usize, owner: usize, name: &str) -> Result<DexMethod> {
        let mut found = None;
        self.visit_members(offset, owner, |direct, p, flags, code| {
            if direct
                && self.same_string(word(self.b, p + 4)?, name)?
                && self.matches_proto(w16(self.b, p + 2)? as usize)?
            {
                // Only static methods with ordinary visibility/final/synthetic/strict flags.
                // Native, abstract, synchronized and constructors are not implemented.
                check(
                    flags & 8 != 0
                        && flags & !(0x1f | 0x0800 | 0x1000) == 0
                        && (flags & 7).count_ones() <= 1,
                    "unsupported static method flags",
                )?;
                check(
                    code != 0 && found.is_none(),
                    "missing or duplicate static method body",
                )?;
                found = Some(code);
            }
            Ok(())
        })?;
        self.code(found.ok_or(DexError("static method ()I not found"))?)
    }
}
// DEX 035 ASCII SimpleName subset. Arrays, primitives, dotted binary names,
// empty path components and newer DEX whitespace rules are not class names.
fn ascii_class_descriptor(s: &[u8]) -> bool {
    let Some(body) = s.strip_prefix(b"L").and_then(|x| x.strip_suffix(b";")) else {
        return false;
    };
    body.split(|b| *b == b'/').all(|part| {
        !part.is_empty()
            && part
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'$' | b'-' | b'_'))
    })
}

/// Query actual class definitions, not references from type_ids or method_ids.
/// All defined names must be unique ASCII object descriptors of at most 4096
/// bytes (an explicit limit of this profile, not a DEX limit). This metadata
/// check does not verify class bodies, signatures, checksums or dependencies.
pub fn defines_class(dex: &[u8], descriptor: &str) -> Result<bool, DexError> {
    const MAX_NAME: usize = 4096;
    check(
        descriptor.len() <= MAX_NAME && ascii_class_descriptor(descriptor.as_bytes()),
        "expected supported ASCII class descriptor",
    )?;
    let r = Reader::new(dex)?;
    let types = r.tables[1];
    let defs = r.tables[5];
    check(
        types.n <= 0x1_0000 && defs.n <= types.n,
        "invalid class/type count",
    )?;
    let mut names = std::collections::BTreeSet::new();
    let mut bytes_left = dex.len();
    for i in 0..defs.n {
        let owner = word(dex, defs.at(i)?)?;
        let string_id = word(dex, types.at(owner)?)?;
        let off = word(dex, r.tables[0].at(string_id)?)?;
        let item = r.region(0x2002, off, 1)?;
        let mut start = 0;
        let len = uleb(item, &mut start)? as usize;
        check(
            len <= MAX_NAME && len <= bytes_left,
            "class descriptor budget exceeded",
        )?;
        bytes_left -= len;
        let name = span(item, start, len)?;
        check(
            item.get(start + len) == Some(&0) && ascii_class_descriptor(name),
            "invalid or unsupported class definition descriptor",
        )?;
        // Compare contents, not index or address: malformed tables can alias
        // one descriptor through different type IDs or string entries.
        check(names.insert(name), "duplicate class definition")?;
    }
    Ok(names.contains(descriptor.as_bytes()))
}

/// Resolve exactly descriptor form (e.g. "Ldemo/Smoke;"), name, and ()I.
pub fn find_static_i32_method(dex: &[u8], class: &str, name: &str) -> Result<DexMethod, DexError> {
    check(
        class.is_ascii()
            && class.starts_with('L')
            && class.ends_with(';')
            && class.len() > 2
            && !name.is_empty()
            && name.is_ascii()
            && !name.starts_with('<'),
        "expected ASCII class descriptor and ordinary method name",
    )?;
    let r = Reader::new(dex)?;
    for i in 0..r.tables[5].n {
        let p = r.tables[5].at(i)?;
        let owner = word(dex, p)?;
        if r.same_type(owner, class)? {
            let off = word(dex, p + 24)?;
            check(off != 0, "class has no code")?;
            return r.find_in_class(off, owner, name);
        }
    }
    Err(DexError("class not found"))
}

/// Extract the bounded code body of a concrete direct static (I)I method
/// declared by this class. Does not initialize the class or verify instructions.
pub fn find_static_unary_i32_method(
    dex: &[u8],
    class: &str,
    name: &str,
) -> Result<DexMethod, DexError> {
    check(
        class.len() <= LINKED_NAME_LIMIT
            && ascii_class_descriptor(class.as_bytes())
            && linked_method_name(name),
        "invalid unary static descriptor or name",
    )?;
    let r = Reader::new(dex)?;
    check(
        r.tables[1..].iter().all(|t| t.n <= ID_LIMIT),
        "oversized unary static DEX tables",
    )?;
    let mut selected = None;
    for i in 0..r.tables[5].n {
        let row = r.tables[5].at(i)?;
        let owner = word(dex, row)?;
        if r.same_type(owner, class)? {
            check(selected.is_none(), "duplicate unary declaring class")?;
            let offset = word(dex, row + 24)?;
            check(offset != 0, "unary declaring class has no members")?;
            selected = Some((owner, offset));
        }
    }
    let (owner, data) = selected.ok_or(DexError("unary declaring class not found"))?;
    let mut body = None;
    r.visit_members(data, owner, |direct, row, flags, code| {
        if r.same_string(word(dex, row + 4)?, name)?
            && r.matches_exact_proto(usize::from(w16(dex, row + 2)?), "II", "I", &["I"])?
        {
            check(
                direct
                    && flags & 8 != 0
                    && flags & !(0x1f | 0x0800 | 0x1000) == 0
                    && (flags & 7).count_ones() <= 1,
                "unsupported unary static method flags or dispatch kind",
            )?;
            check(
                code != 0 && body.is_none(),
                "missing or duplicate unary method body",
            )?;
            body = Some(code);
        }
        Ok(())
    })?;
    r.static_code(body.ok_or(DexError("static method (I)I not found"))?, 1)
}

/// Symbolic target of a zero-argument integer static call. All indices used
/// to read this reference belong to the DEX that contains the invoke.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticI32Reference {
    pub class: String,
    pub name: String,
}

const OBJECT: &str = "Ljava/lang/Object;";
const LINKED_NAME_LIMIT: usize = 4096;

fn linked_method_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= LINKED_NAME_LIMIT
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'$' | b'-' | b'_'))
}

impl<'a> Reader<'a> {
    fn linked_name(&self, string_id: usize) -> Result<&'a str> {
        let offset = word(self.b, self.tables[0].at(string_id)?)?;
        let item = self.region(0x2002, offset, 1)?;
        let mut pos = 0;
        let size = uleb(item, &mut pos)? as usize;
        check(size <= LINKED_NAME_LIMIT, "linked DEX name too long")?;
        let raw = span(item, pos, size)?;
        check(
            item.get(pos + size) == Some(&0) && raw.is_ascii() && !raw.contains(&0),
            "expected terminated ASCII linked DEX name",
        )?;
        std::str::from_utf8(raw).map_err(|_| DexError("invalid linked DEX name"))
    }
}

/// Decode one caller-local method_id as an exact class / name / ()I
/// signature, not as proof that the method exists or is static.
pub fn read_static_i32_reference(dex: &[u8], method_id: u16) -> Result<StaticI32Reference> {
    let r = Reader::new(dex)?;
    check(
        r.tables[1..].iter().all(|t| t.n <= ID_LIMIT),
        "oversized linked DEX tables",
    )?;
    let p = r.tables[4].at(usize::from(method_id))?;
    check(
        r.matches_proto(usize::from(w16(dex, p + 2)?))?,
        "expected linked method ()I prototype",
    )?;
    let owner_id = usize::from(w16(dex, p)?);
    let owner_string = word(dex, r.tables[1].at(owner_id)?)?;
    let class = r.linked_name(owner_string)?;
    let name = r.linked_name(word(dex, p + 4)?)?;
    check(
        ascii_class_descriptor(class.as_bytes()) && class != OBJECT && linked_method_name(name),
        "unsupported linked method owner or name",
    )?;
    Ok(StaticI32Reference {
        class: class.to_owned(),
        name: name.to_owned(),
    })
}

/// Resolve a public static ()I body declared by this exact class; never fall
/// back to another declaration or run class initialization. The linked
/// integer profile accepts only ordinary public classes directly extending
/// Object, without interfaces, encoded static initial values, or clinit.
pub fn find_linked_static_i32_method(dex: &[u8], class: &str, name: &str) -> Result<DexMethod> {
    check(
        class.len() <= LINKED_NAME_LIMIT
            && ascii_class_descriptor(class.as_bytes())
            && class != OBJECT
            && linked_method_name(name),
        "unsupported linked method owner or name",
    )?;
    let r = Reader::new(dex)?;
    check(
        r.tables[1..].iter().all(|t| t.n <= ID_LIMIT),
        "oversized linked DEX tables",
    )?;
    let mut found_class = None;
    for i in 0..r.tables[5].n {
        let p = r.tables[5].at(i)?;
        let owner = word(dex, p)?;
        check(
            !r.same_type(owner, OBJECT)?,
            "linked profile cannot redefine Object",
        )?;
        if !r.same_type(owner, class)? {
            continue;
        }
        check(found_class.is_none(), "duplicate linked declaring class")?;
        let flags = w32(dex, p + 4)?;
        check(
            flags & 1 != 0 && flags & !(0x1 | 0x10 | 0x1000) == 0,
            "unsupported linked declaring class flags",
        )?;
        let superclass = word(dex, p + 8)?;
        check(
            r.same_type(superclass, OBJECT)? && word(dex, p + 12)? == 0,
            "expected direct Object superclass and no interfaces",
        )?;
        check(
            word(dex, p + 28)? == 0,
            "encoded static values unsupported in linked profile",
        )?;
        let data = word(dex, p + 24)?;
        check(data != 0, "linked declaring class has no code")?;
        found_class = Some((owner, data));
    }
    let (owner, data) = found_class.ok_or(DexError("linked declaring class not found"))?;
    let mut found_code = None;
    r.visit_members(data, owner, |direct, p, flags, code| {
        let name_id = word(dex, p + 4)?;
        check(
            !r.same_string(name_id, "<clinit>")?,
            "class initializer unsupported in linked profile",
        )?;
        if !r.same_string(name_id, name)? || !r.matches_proto(usize::from(w16(dex, p + 2)?))? {
            return Ok(());
        }
        check(
            direct && flags & 0x9 == 0x9 && flags & !(0x9 | 0x10 | 0x0800 | 0x1000) == 0,
            "expected ordinary public static linked method",
        )?;
        check(
            code != 0 && found_code.is_none(),
            "missing or duplicate linked static method body",
        )?;
        found_code = Some(code);
        Ok(())
    })?;
    r.code(found_code.ok_or(DexError("linked static method ()I not found"))?)
}

#[cfg(test)]
mod linked_static_tests {
    use super::*;

    const ENTRY: &str = "Lcom/example/cross/Entry;";
    const HELPER: &str = "Lcom/example/cross/Helper;";

    fn dex_unit(ordinal: u32) -> Vec<u8> {
        crate::apk::read_dex_member(
            include_bytes!("../fixtures/cross-dex/cross-42.apk"),
            ordinal,
        )
        .unwrap()
        .into_owned()
    }

    fn call_id(primary: &[u8]) -> u16 {
        let entry = find_linked_static_i32_method(primary, ENTRY, "answer").unwrap();
        assert_eq!(entry.code[0], 0x0071);
        entry.code[1]
    }

    fn primary_member_row(primary: &[u8]) -> usize {
        let r = Reader::new(primary).unwrap();
        r.tables[4].at(usize::from(call_id(primary))).unwrap()
    }

    fn put_word(bytes: &mut [u8], offset: usize, value: usize) {
        bytes[offset..offset + 4].copy_from_slice(&u32::try_from(value).unwrap().to_le_bytes());
    }

    #[test]
    fn caller_reference_resolves_symbol_but_not_declaring_body() {
        let primary = dex_unit(1);
        let secondary = dex_unit(2);
        let id = call_id(&primary);
        let reference = read_static_i32_reference(&primary, id).unwrap();
        assert_eq!(reference.class, HELPER);
        assert_eq!(reference.name, "value");
        assert_eq!(
            find_linked_static_i32_method(&primary, &reference.class, &reference.name),
            Err(DexError("linked declaring class not found"))
        );
        let body =
            find_linked_static_i32_method(&secondary, &reference.class, &reference.name).unwrap();
        assert_eq!(body.code, [0x0013, 42, 0x000f]);
        // The caller's method ID names a different table slot than the callee's.
        assert!(read_static_i32_reference(&secondary, id).is_err());
        assert!(read_static_i32_reference(&primary, u16::MAX).is_err());
    }

    #[test]
    fn shorty_does_not_override_real_return_type() {
        let mut primary = dex_unit(1);
        let id = call_id(&primary);
        let row = primary_member_row(&primary);
        let r = Reader::new(&primary).unwrap();
        let proto = r.tables[2]
            .at(usize::from(w16(&primary, row + 2).unwrap()))
            .unwrap();
        let object_type = word(&primary, r.tables[5].at(0).unwrap() + 8).unwrap();
        put_word(&mut primary, proto + 4, object_type);
        assert_eq!(
            read_static_i32_reference(&primary, id),
            Err(DexError("expected linked method ()I prototype"))
        );
    }

    #[test]
    fn linked_profile_disallows_unmodeled_class_setup() {
        let mut secondary = dex_unit(2);
        let r = Reader::new(&secondary).unwrap();
        let row = r.tables[5].at(0).unwrap();
        let original = secondary.clone();
        put_word(&mut secondary, row + 8, word(&original, row).unwrap());
        assert_eq!(
            find_linked_static_i32_method(&secondary, HELPER, "value"),
            Err(DexError(
                "expected direct Object superclass and no interfaces"
            ))
        );
        secondary.clone_from(&original);
        put_word(&mut secondary, row + 28, 1);
        assert_eq!(
            find_linked_static_i32_method(&secondary, HELPER, "value"),
            Err(DexError(
                "encoded static values unsupported in linked profile"
            ))
        );
        secondary.clone_from(&original);
        let r = Reader::new(&secondary).unwrap();
        let class = word(&secondary, row).unwrap();
        let source_id = (0..r.tables[0].n)
            .find(|&id| {
                r.linked_name(id)
                    .is_ok_and(|name| name.starts_with("~~D8{"))
            })
            .expect("D8 fixture metadata string");
        let source_off = word(&secondary, r.tables[0].at(source_id).unwrap()).unwrap();
        let mut init_row = None;
        r.visit_members(word(&secondary, row + 24).unwrap(), class, |_, p, _, _| {
            if r.same_string(word(&secondary, p + 4)?, "<init>")? {
                init_row = Some(p);
            }
            Ok(())
        })
        .unwrap();
        assert!(r.linked_name(source_id).unwrap().len() >= 8);
        // Reuse the existing string-data slot for an in-bounds initializer name.
        secondary[source_off..source_off + 10].copy_from_slice(b"\x08<clinit>\0");
        put_word(&mut secondary, init_row.unwrap() + 4, source_id);
        assert_eq!(
            find_linked_static_i32_method(&secondary, HELPER, "value"),
            Err(DexError("class initializer unsupported in linked profile"))
        );
    }
}

/// Resolve a *declaration*, not merely a method-id reference, in the narrow
/// JNI smoke profile. The Java descriptor is supplied verbatim, for example
/// `Lcom/example/nativefixture/Smoke;`. This profile uses a short JNI symbol:
/// same-name overloads, class initialization and synchronized entry are not
/// implemented. No native code is loaded or executed by this function.
pub fn find_static_native_i32(dex: &[u8], class: &str, name: &str) -> Result<u16, DexError> {
    let ordinary_identifier = |s: &str| {
        let mut bytes = s.bytes();
        bytes
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || matches!(c, b'_' | b'$'))
            && bytes.all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$'))
    };
    check(
        (3..=1024).contains(&class.len())
            && class
                .strip_prefix('L')
                .and_then(|s| s.strip_suffix(';'))
                .is_some_and(|s| s.split('/').all(ordinary_identifier))
            && (1..=256).contains(&name.len())
            && ordinary_identifier(name),
        "invalid native class descriptor or method name",
    )?;
    let r = Reader::new(dex)?;
    check(
        r.tables[1..].iter().all(|t| t.n <= ID_LIMIT),
        "oversized native ID tables",
    )?;
    let mut class_data = None;
    for i in 0..r.tables[5].n {
        let p = r.tables[5].at(i)?;
        let owner = word(dex, p)?;
        if r.same_type(owner, class)? {
            check(class_data.is_none(), "duplicate native declaring class")?;
            // Package or public class; final/synthetic do not alter dispatch.
            check(
                w32(dex, p + 4)? & !(0x1 | 0x10 | 0x1000) == 0,
                "unsupported native declaring class flags",
            )?;
            let data = word(dex, p + 24)?;
            check(data != 0, "native class has no declarations")?;
            class_data = Some((owner, data));
        }
    }
    let (owner, data) = class_data.ok_or(DexError("native class not found"))?;
    let mut selected = None;
    r.visit_members(data, owner, |direct, p, flags, code| {
        let name_id = word(dex, p + 4)?;
        check(
            !r.same_string(name_id, "<clinit>")?,
            "class initializer unsupported",
        )?;
        if !r.same_string(name_id, name)? {
            return Ok(());
        }
        check(selected.is_none(), "ambiguous native method name")?;
        check(
            direct
                && flags & 0x108 == 0x108
                && flags & !(0x108 | 0x07 | 0x10 | 0x1000) == 0
                && (flags & 0x07).count_ones() <= 1
                && code == 0,
            "expected ordinary static native declaration with no code",
        )?;
        let proto = r.tables[2].at(usize::from(w16(dex, p + 2)?))?;
        let params = word(dex, proto + 8)?;
        check(
            r.same_string(word(dex, proto)?, "II")?
                && r.same_type(word(dex, proto + 4)?, "I")?
                && params != 0,
            "native declaration must have (I)I prototype",
        )?;
        let parameters = r.region(0x1001, params, 4)?;
        check(
            word(parameters, 0)? == 1 && r.same_type(usize::from(w16(parameters, 4)?), "I")?,
            "native declaration must have one int parameter",
        )?;
        let id = (p - r.tables[4].p) / r.tables[4].width;
        selected = Some(u16::try_from(id).map_err(|_| DexError("native method index too large"))?);
        Ok(())
    })?;
    selected.ok_or(DexError("static native (I)I declaration not found"))
}

#[cfg(test)]
mod native_metadata_tests {
    use super::*;

    const CLASS: &str = "Lcom/example/nativefixture/Smoke;";
    const NAME: &str = "nativeAnswer";
    const FIXTURE: &[u8] = include_bytes!("../fixtures/jni_apk/classes.dex");

    fn mutated(f: impl FnOnce(&Reader<'_>, &mut [u8])) -> Result<u16> {
        let r = Reader::new(FIXTURE).unwrap();
        let mut bytes = FIXTURE.to_vec();
        f(&r, &mut bytes);
        find_static_native_i32(&bytes, CLASS, NAME)
    }

    #[test]
    fn returns_the_native_declaration_id_not_the_bytecode_caller() {
        assert_eq!(find_static_native_i32(FIXTURE, CLASS, NAME), Ok(1));
        assert!(find_static_native_i32(FIXTURE, CLASS, "answer").is_err());
        assert!(find_static_native_i32(FIXTURE, "Ljava/lang/Object;", NAME).is_err());
        assert!(find_static_native_i32(FIXTURE, "com.example.nativefixture.Smoke", NAME).is_err());
        assert!(find_static_native_i32(FIXTURE, CLASS, "nativeanswer").is_err());
    }

    #[test]
    fn native_id_without_declaration_or_in_a_virtual_slot_is_rejected() {
        // class_data header: static fields, instance fields, direct methods, virtual methods.
        for (direct, virt) in [(1, 0), (1, 1)] {
            assert!(
                mutated(|r, b| {
                    let cd = r.sections[&0x2000].start;
                    b[cd + 2] = direct;
                    b[cd + 3] = virt;
                })
                .is_err()
            );
        }
    }

    #[test]
    fn flags_code_offset_and_class_kind_are_checked() {
        // Locate the native entry by decoding the first entry's variable-width fields.
        for (flags, code) in [
            (0x101u32, 0),
            (0x009, 0),
            (0x10b, 0),
            (0x129, 0),
            (0x509, 0),
            (0x109, 1),
        ] {
            assert!(
                mutated(|r, b| {
                    let mut q = r.sections[&0x2000].start + 4;
                    for _ in 0..4 {
                        uleb(b, &mut q).unwrap();
                    }
                    // Preserve the fixture's two-byte ULEB field, including for flags < 128.
                    b[q..q + 2].copy_from_slice(&[(flags as u8 & 127) | 128, (flags >> 7) as u8]);
                    b[q + 2] = code;
                })
                .is_err()
            );
        }
        for flags in [0x201u32, 0x401] {
            assert!(
                mutated(|r, b| {
                    let p = r.tables[5].at(0).unwrap() + 4;
                    b[p..p + 4].copy_from_slice(&flags.to_le_bytes());
                })
                .is_err()
            );
        }
    }

    #[test]
    fn native_prototype_checks_shorty_return_count_parameter_and_mapped_range() {
        // The native method is method_id 1 and uses proto_id 1. Mutate each part
        // independently, keeping every other part compatible.
        for field in 0..6 {
            assert!(
                mutated(|r, b| {
                    let p = r.tables[2].at(1).unwrap();
                    let list = word(b, p + 8).unwrap();
                    match field {
                        0 => b[p..p + 4].copy_from_slice(&0u32.to_le_bytes()), // shorty "I"
                        1 => b[p + 4..p + 8].copy_from_slice(&1u32.to_le_bytes()), // object return
                        2 => b[list..list + 4].copy_from_slice(&2u32.to_le_bytes()),
                        3 => b[list + 4..list + 6].copy_from_slice(&1u16.to_le_bytes()), // object argument
                        4 => b[p + 8..p + 12].copy_from_slice(&0u32.to_le_bytes()),
                        _ => b[p + 8..p + 12].copy_from_slice(&(list as u32 + 1).to_le_bytes()),
                    }
                })
                .is_err()
            );
        }
    }

    #[test]
    fn never_falls_back_to_another_declaration_named_native_answer() {
        assert!(
            mutated(|r, b| {
                let first = r.tables[4].at(0).unwrap();
                let target = r.tables[4].at(1).unwrap();
                b.copy_within(target + 4..target + 8, first + 4); // Add same name to caller ()I.
            })
            .is_err()
        );
    }
}

/// Narrow Activity entry points, with indices for the *framework* super calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppMethods {
    pub constructor: LifecycleMethod,
    pub on_create: LifecycleMethod,
    pub super_ctor: u16,
    pub super_on_create: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifecycleMethod {
    pub registers: u16,
    pub incoming: u16,
    pub code: Vec<u16>,
}

const ACTIVITY: &str = "Landroid/app/Activity;";
const BUNDLE: &str = "Landroid/os/Bundle;";
const ID_LIMIT: usize = 1 << 16;

#[derive(Clone, Copy)]
enum Entry {
    Constructor = 0,
    Create = 1,
}
impl Reader<'_> {
    fn lifecycle_entry(&self, p: usize) -> Result<Option<Entry>> {
        let name = word(self.b, p + 4)?;
        let (kind, has_param) = if self.same_string(name, "<init>")? {
            (Entry::Constructor, false)
        } else if self.same_string(name, "onCreate")? {
            (Entry::Create, true)
        } else {
            return Ok(None);
        };
        let proto = self.tables[2].at(w16(self.b, p + 2)? as usize)?;
        if !self.same_type(word(self.b, proto + 4)?, "V")?
            || !self.same_string(word(self.b, proto)?, if has_param { "VL" } else { "V" })?
        {
            return Ok(None);
        }
        let params = word(self.b, proto + 8)?;
        if params == 0 {
            return Ok((!has_param).then_some(kind));
        }
        let list = self.region(0x1001, params, 4)?;
        let n = word(list, 0)?;
        check(n <= u16::MAX as usize, "oversized prototype parameter list")?;
        span(list, 4, 2 * n)?;
        if (!has_param && n == 0)
            || (has_param && n == 1 && self.same_type(w16(list, 4)? as usize, BUNDLE)?)
        {
            Ok(Some(kind))
        } else {
            Ok(None)
        }
    }

    fn lifecycle_code(&self, pos: usize, incoming: u16) -> Result<LifecycleMethod> {
        self.concrete_code(pos, incoming, incoming)
    }

    fn concrete_code(&self, pos: usize, incoming: u16, min_out: u16) -> Result<LifecycleMethod> {
        let b = self.region(0x2001, pos, 4)?;
        let registers = w16(b, 0)?;
        check(
            w16(b, 2)? == incoming && registers >= incoming,
            "invalid lifecycle register header",
        )?;
        // Lifecycle callers require space for the super call; a leaf Runnable needs none.
        check(
            w16(b, 4)? >= min_out,
            "insufficient outgoing lifecycle arguments",
        )?;
        check(w16(b, 6)? == 0, "exception handlers unsupported")?;
        let debug = word(b, 8)?;
        if debug != 0 {
            self.region(0x2003, debug, 1)?;
        }
        let n = word(b, 12)?;
        check(
            (1..=MAX_INSNS).contains(&n),
            "invalid/unsupported instruction count",
        )?;
        let code = span(b, 16, 2 * n)?
            .as_chunks::<2>()
            .0
            .iter()
            .map(|s| u16::from_le_bytes(*s))
            .collect();
        Ok(LifecycleMethod {
            registers,
            incoming,
            code,
        })
    }
}

/// Extract concrete entry points of a public class directly extending the
/// framework Activity. Does not initialize classes, resolve arbitrary methods,
/// or verify the instruction stream (the separate runner validates that).
pub fn find_activity_lifecycle(dex: &[u8], class: &str) -> Result<AppMethods, DexError> {
    check(
        class.is_ascii()
            && (3..=1024).contains(&class.len())
            && class.starts_with('L')
            && class.ends_with(';')
            && class != ACTIVITY,
        "invalid Activity descriptor",
    )?;
    let r = Reader::new(dex)?;
    // All subsequent walks, including each class_data group, are bounded.
    check(
        r.tables[1..].iter().all(|t| t.n <= ID_LIMIT),
        "oversized lifecycle ID tables",
    )?;
    let mut selected = None;
    for i in 0..r.tables[5].n {
        let p = r.tables[5].at(i)?;
        let owner = word(dex, p)?;
        check(
            !r.same_type(owner, ACTIVITY)?,
            "framework Activity redefinition unsupported",
        )?;
        if !r.same_type(owner, class)? {
            continue;
        }
        check(selected.is_none(), "duplicate launcher class")?;
        let flags = w32(dex, p + 4)?;
        check(
            flags & 1 != 0 && flags & !(1 | 0x10 | 0x1000) == 0,
            "unsupported launcher class flags",
        )?;
        let parent = word(dex, p + 8)?;
        check(
            r.same_type(parent, ACTIVITY)?,
            "expected direct framework Activity superclass",
        )?;
        let data = word(dex, p + 24)?;
        check(data != 0, "class has no code")?;
        selected = Some((owner, parent, data));
    }
    let (owner, parent, data) = selected.ok_or(DexError("launcher class not found"))?;
    let mut super_ids = [None; 2];
    for i in 0..r.tables[4].n {
        let p = r.tables[4].at(i)?;
        if w16(dex, p)? as usize != parent {
            continue;
        }
        if let Some(kind) = r.lifecycle_entry(p)? {
            check(
                super_ids[kind as usize].replace(i as u16).is_none(),
                "duplicate framework method reference",
            )?;
        }
    }
    let mut bodies = [None; 2];
    r.visit_members(data, owner, |direct, p, flags, code| {
        check(
            !r.same_string(word(dex, p + 4)?, "<clinit>")?,
            "class initializer unsupported",
        )?;
        let Some(kind) = r.lifecycle_entry(p)? else {
            return Ok(());
        };
        let allowed = match kind {
            Entry::Constructor => {
                direct && flags & 0x10001 == 0x10001 && flags & !(0x10001 | 0x0800 | 0x1000) == 0
            }
            Entry::Create => {
                !direct
                    && matches!(flags & 7, 1 | 4)
                    && flags & !(1 | 4 | 0x10 | 0x800 | 0x1000) == 0
            }
        };
        check(
            allowed,
            "unsupported lifecycle method flags or dispatch kind",
        )?;
        check(
            code != 0 && bodies[kind as usize].replace(code).is_none(),
            "missing or duplicate lifecycle method body",
        )?;
        Ok(())
    })?;
    Ok(AppMethods {
        constructor: r.lifecycle_code(
            bodies[0].ok_or(DexError("launcher constructor ()V not found"))?,
            1,
        )?,
        on_create: r.lifecycle_code(
            bodies[1].ok_or(DexError("launcher onCreate(Bundle)V not found"))?,
            2,
        )?,
        super_ctor: super_ids[0].ok_or(DexError("framework constructor reference not found"))?,
        super_on_create: super_ids[1].ok_or(DexError("framework onCreate reference not found"))?,
    })
}

const SERVICE: &str = "Landroid/app/Service;";
const INTENT: &str = "Landroid/content/Intent;";
const IBINDER: &str = "Landroid/os/IBinder;";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceMethods {
    pub constructor: LifecycleMethod,
    pub super_ctor: u16,
    pub on_bind: LifecycleMethod,
}

/// Resolve the two concrete entry points of an owned Service profile. The
/// caller must verify their instruction semantics and the actual super invoke.
/// This is metadata extraction, not a framework service or Binder implementation.
pub fn find_service_methods(dex: &[u8], class: &str) -> Result<ServiceMethods, DexError> {
    check(
        class.len() <= LINKED_NAME_LIMIT
            && ascii_class_descriptor(class.as_bytes())
            && ![SERVICE, INTENT, IBINDER].contains(&class),
        "invalid Service descriptor",
    )?;
    let r = Reader::new(dex)?;
    check(
        r.tables[1..].iter().all(|t| t.n <= ID_LIMIT),
        "oversized Service DEX tables",
    )?;
    let mut selected = None;
    for i in 0..r.tables[5].n {
        let row = r.tables[5].at(i)?;
        let owner = word(dex, row)?;
        for framework in [SERVICE, INTENT, IBINDER] {
            check(
                !r.same_type(owner, framework)?,
                "framework Service type redefined",
            )?;
        }
        if !r.same_type(owner, class)? {
            continue;
        }
        check(selected.is_none(), "duplicate Service declaring class")?;
        let flags = w32(dex, row + 4)?;
        check(
            flags & 1 != 0 && flags & !(1 | 0x10 | 0x1000) == 0,
            "unsupported Service class flags",
        )?;
        let parent = word(dex, row + 8)?;
        check(
            r.same_type(parent, SERVICE)?,
            "expected direct framework Service superclass",
        )?;
        check(
            word(dex, row + 12)? == 0 && word(dex, row + 28)? == 0,
            "Service interfaces or encoded static values unsupported",
        )?;
        let data = word(dex, row + 24)?;
        check(data != 0, "Service declaring class has no members")?;
        selected = Some((owner, parent, data));
    }
    let (owner, parent, data) = selected.ok_or(DexError("Service declaring class not found"))?;

    let is_constructor = |row| -> Result<bool> {
        Ok(r.same_string(word(dex, row + 4)?, "<init>")?
            && r.matches_exact_proto(usize::from(w16(dex, row + 2)?), "V", "V", &[])?)
    };
    let mut super_ctor = None;
    for i in 0..r.tables[4].n {
        let row = r.tables[4].at(i)?;
        let ty = usize::from(w16(dex, row)?);
        if r.same_type(ty, SERVICE)? && is_constructor(row)? {
            check(
                ty == parent && super_ctor.replace(i as u16).is_none(),
                "ambiguous framework Service constructor reference",
            )?;
        }
    }

    let mut constructor = None;
    let mut on_bind = None;
    r.visit_members(data, owner, |direct, row, flags, code| {
        let name = word(dex, row + 4)?;
        check(
            !r.same_string(name, "<clinit>")?,
            "Service class initializer unsupported",
        )?;
        if is_constructor(row)? {
            check(
                direct && flags & 0x10001 == 0x10001 && flags & !(0x10001 | 0x0800 | 0x1000) == 0,
                "unsupported Service constructor flags or dispatch kind",
            )?;
            check(
                code != 0 && constructor.replace(code).is_none(),
                "missing or duplicate Service constructor body",
            )?;
        } else if r.same_string(name, "onBind")?
            && r.matches_exact_proto(usize::from(w16(dex, row + 2)?), "LL", IBINDER, &[INTENT])?
        {
            check(
                !direct && flags & 1 != 0 && flags & !(1 | 0x10 | 0x0800 | 0x1000) == 0,
                "unsupported Service onBind flags or dispatch kind",
            )?;
            check(
                code != 0 && on_bind.replace(code).is_none(),
                "missing or duplicate Service onBind body",
            )?;
        }
        Ok(())
    })?;
    Ok(ServiceMethods {
        constructor: r.concrete_code(
            constructor.ok_or(DexError("Service constructor ()V not found"))?,
            1,
            1,
        )?,
        super_ctor: super_ctor.ok_or(DexError(
            "framework Service constructor reference not found",
        ))?,
        on_bind: r.concrete_code(
            on_bind.ok_or(DexError("Service onBind(Intent)IBinder not found"))?,
            2,
            0,
        )?,
    })
}

#[cfg(test)]
mod private_service_dex_tests {
    use super::*;
    use crate::dex_scalar_cfg::{ScalarError, ScalarProgram, ScalarRun};

    const CLASS: &str = "Lcom/example/privateservice/EchoService;";

    fn fixture() -> Vec<u8> {
        crate::apk::read_classes_dex(include_bytes!(
            "../fixtures/private_service/private-service-v2.apk"
        ))
        .expect("bundled owned D8 fixture")
        .into_owned()
    }

    fn class_row(r: &Reader<'_>) -> usize {
        (0..r.tables[5].n)
            .map(|i| r.tables[5].at(i).unwrap())
            .find(|&p| r.same_type(word(r.b, p).unwrap(), CLASS).unwrap())
            .unwrap()
    }

    // Locate precise mutation sites in the original fixture. The assertions
    // below exercise the public readers after changing only copied DEX bytes.
    fn encoded_method(r: &Reader<'_>, name: &str) -> (usize, usize, usize) {
        let start = word(r.b, class_row(r) + 24).unwrap();
        let mut p = start;
        let counts: [u32; 4] = std::array::from_fn(|_| uleb(r.b, &mut p).unwrap());
        assert_eq!(counts[..2], [0, 0]);
        for count in &counts[2..] {
            let mut id = 0;
            for _ in 0..*count {
                id += uleb(r.b, &mut p).unwrap() as usize;
                let flags_pos = p;
                uleb(r.b, &mut p).unwrap();
                let code = uleb(r.b, &mut p).unwrap() as usize;
                let row = r.tables[4].at(id).unwrap();
                if r.same_string(word(r.b, row + 4).unwrap(), name).unwrap() {
                    return (row, flags_pos, code);
                }
            }
        }
        panic!("no fixture method {name}");
    }

    fn proto_row(r: &Reader<'_>, method: usize) -> usize {
        r.tables[2]
            .at(usize::from(w16(r.b, method + 2).unwrap()))
            .unwrap()
    }

    #[test]
    fn owned_static_mix_executes_argument_and_has_exact_fuel() {
        let dex = fixture();
        assert!(find_static_i32_method(&dex, CLASS, "mix").is_err());
        assert!(find_static_unary_i32_method(&dex, CLASS, "onBind").is_err());
        let method = find_static_unary_i32_method(&dex, CLASS, "mix").unwrap();
        assert_eq!(method.code, [0x00d8, 0x0700, 0x000f]);
        let vm = ScalarProgram::verify_unary(method.registers, &method.code).unwrap();
        for (input, value) in [(35, 42), (92, 99), (i32::MAX, i32::MIN + 6)] {
            assert_eq!(
                vm.run_unary(input, 2),
                Ok(ScalarRun {
                    value,
                    guest_steps: 2
                })
            );
        }
        assert_eq!(vm.run_unary(35, 1), Err(ScalarError::Fuel { pc: 2 }));
    }

    #[test]
    fn unary_lookup_requires_concrete_static_flags_signature_and_code_bounds() {
        let dex = fixture();
        let r = Reader::new(&dex).unwrap();
        let (method, flags, code) = encoded_method(&r, "mix");
        let proto = proto_row(&r, method);
        let shorty_off = word(&dex, r.tables[0].at(word(&dex, proto).unwrap()).unwrap()).unwrap();
        let params = word(&dex, proto + 8).unwrap();
        let owner = w16(&dex, method).unwrap();
        let reject = |p: usize, value: &[u8], expected| {
            let mut malformed = dex.clone();
            malformed[p..p + value.len()].copy_from_slice(value);
            assert_eq!(
                find_static_unary_i32_method(&malformed, CLASS, "mix"),
                Err(DexError(expected))
            );
        };
        reject(
            flags,
            &[1],
            "unsupported unary static method flags or dispatch kind",
        );
        reject(shorty_off + 2, b"L", "static method (I)I not found");
        reject(
            params + 4,
            &owner.to_le_bytes(),
            "static method (I)I not found",
        );
        reject(
            proto + 4,
            &u32::from(owner).to_le_bytes(),
            "static method (I)I not found",
        );
        reject(code + 2, &[0, 0], "invalid static method register header");
        reject(
            code + 12,
            &(MAX_INSNS as u32).to_le_bytes(),
            "data truncated",
        );
    }

    #[test]
    fn service_metadata_has_expected_instance_forms_not_just_names() {
        let dex = fixture();
        let service = find_service_methods(&dex, CLASS).unwrap();
        assert_eq!(service.constructor.incoming, 1);
        assert_eq!(
            service.constructor.code,
            [0x1070, service.super_ctor, 0, 0x000e]
        );
        assert_eq!(service.on_bind.incoming, 2);
        assert_eq!(service.on_bind.code, [0x0112, 0x0111]);

        let r = Reader::new(&dex).unwrap();
        let ctor_row = r.tables[4].at(usize::from(service.super_ctor)).unwrap();
        assert!(
            r.same_type(usize::from(w16(&dex, ctor_row).unwrap()), SERVICE)
                .unwrap()
        );

        let row = class_row(&r);
        let owner = word(&dex, row).unwrap() as u32;
        let (method, flags, _) = encoded_method(&r, "onBind");
        let proto = proto_row(&r, method);
        let params = word(&dex, proto + 8).unwrap();
        let reject = |p: usize, value: &[u8], expected| {
            let mut malformed = dex.clone();
            malformed[p..p + value.len()].copy_from_slice(value);
            assert_eq!(
                find_service_methods(&malformed, CLASS),
                Err(DexError(expected))
            );
        };
        reject(
            row + 8,
            &owner.to_le_bytes(),
            "expected direct framework Service superclass",
        );
        reject(
            flags,
            &[9],
            "unsupported Service onBind flags or dispatch kind",
        );
        reject(
            proto + 4,
            &owner.to_le_bytes(),
            "Service onBind(Intent)IBinder not found",
        );
        reject(
            params + 4,
            &(owner as u16).to_le_bytes(),
            "Service onBind(Intent)IBinder not found",
        );
        let name = word(&dex, method + 4).unwrap() as u32;
        reject(
            ctor_row + 4,
            &name.to_le_bytes(),
            "framework Service constructor reference not found",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wrong_format_and_truncated_input_are_rejected() {
        assert!(find_static_i32_method(b"dex\n035\0", "Ldemo/Main;", "result").is_err());
        assert!(find_static_i32_method(&[0u8; 112], "Ldemo/Main;", "result").is_err());
    }
    #[test]
    fn delta_index_and_multibyte_uleb() {
        let mut p = 0;
        assert_eq!(uleb(&[0x85, 0x02, 0x01], &mut p).unwrap(), 261);
        assert_eq!(uleb(&[0x85, 0x02, 0x01], &mut p).unwrap(), 1);
        assert!(uleb(&[0x80], &mut 0).is_err());
    }
}

#[cfg(test)]
mod real_fixture_tests {
    use super::*;
    const CLASS: &str = "Lcom/example/smoke/Smoke;";
    fn fixture() -> &'static [u8] {
        crate::apk::extract_classes_dex(include_bytes!("../fixtures/smoke/smoke.apk")).unwrap()
    }
    #[test]
    fn resolves_built_apk_body_by_signature() {
        let m = find_static_i32_method(fixture(), CLASS, "answer").unwrap();
        assert_eq!(m.registers, 2);
        assert_eq!(m.code, vec![0x0013, 6, 0x0113, 7, 0x0092, 0x0100, 0x000f]);
    }
    #[test]
    fn class_and_name_are_not_fallbacks() {
        assert!(find_static_i32_method(fixture(), "Lexample/Other;", "answer").is_err());
        assert!(find_static_i32_method(fixture(), CLASS, "different").is_err());
    }
    #[test]
    fn declared_return_type_must_be_int_not_just_shorty() {
        let mut b = fixture().to_vec();
        let proto = word(&b, 76).unwrap();
        b[proto + 4..proto + 8].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            find_static_i32_method(&b, CLASS, "answer"),
            Err(DexError("static method ()I not found"))
        );
    }
    #[test]
    fn method_must_be_static_and_require_no_handler() {
        let mut b = fixture().to_vec();
        let r = Reader::new(&b).unwrap();
        let c = r.sections[&0x2001].start;
        let cd = r.sections[&0x2000].start;
        b[cd + 5] = 1;
        assert_eq!(
            find_static_i32_method(&b, CLASS, "answer"),
            Err(DexError("unsupported static method flags"))
        );
        b[cd + 5] = 9;
        b[c + 6] = 1;
        assert_eq!(
            find_static_i32_method(&b, CLASS, "answer"),
            Err(DexError("exception handlers unsupported"))
        );
    }
}

#[cfg(test)]
mod class_definition_tests {
    use super::*;
    const MAIN: &str = "Lcom/example/heartbeat/MainActivity;";
    const TICK: &str = "Lcom/example/heartbeat/Tick;";
    fn fixture() -> &'static [u8] {
        crate::apk::extract_classes_dex(include_bytes!("../fixtures/heartbeat/heartbeat.apk"))
            .unwrap()
    }

    #[test]
    fn defined_classes_are_not_merely_framework_references() {
        let b = fixture();
        let r = Reader::new(b).unwrap();
        assert!((0..r.tables[4].n).any(|i| {
            let p = r.tables[4].at(i).unwrap();
            r.same_type(w16(b, p).unwrap() as usize, "Landroid/os/Handler;")
                .unwrap()
        }));
        assert_eq!(defines_class(b, MAIN), Ok(true));
        assert_eq!(defines_class(b, TICK), Ok(true));
        assert_eq!(defines_class(b, "Landroid/os/Handler;"), Ok(false));
        assert_eq!(defines_class(b, "Lmissing/Other;"), Ok(false));
    }

    #[test]
    fn duplicate_definitions_rejected_by_name_even_when_type_ids_differ() {
        let src = fixture();
        let r = Reader::new(src).unwrap();
        let first = r.tables[5].at(0).unwrap();
        let second = r.tables[5].at(1).unwrap();
        let mut b = src.to_vec();
        b[second..second + 4].copy_from_slice(&src[first..first + 4]);
        assert_eq!(
            defines_class(&b, "Lmissing/Other;"),
            Err(DexError("duplicate class definition"))
        );
        let mut b = src.to_vec();
        let t0 = r.tables[1].at(word(src, first).unwrap()).unwrap();
        let t1 = r.tables[1].at(word(src, second).unwrap()).unwrap();
        assert_ne!(t0, t1);
        b[t1..t1 + 4].copy_from_slice(&src[t0..t0 + 4]);
        assert_eq!(
            defines_class(&b, MAIN),
            Err(DexError("duplicate class definition"))
        );
    }

    #[test]
    fn rejects_malformed_query_declared_name_index_and_truncated_dex() {
        let b = fixture();
        for s in [
            "", "V", "[LFoo;", "L;", "L/foo;", "Lx//y;", "Lx.y;", "Lx y;", "Lx", "Lx/;", "L∅;",
        ] {
            assert!(defines_class(b, s).is_err(), "{s}");
        }
        assert_eq!(defines_class(b, "Lx/y_$-1;"), Ok(false));
        assert!(defines_class(&b[..111], MAIN).is_err());
        let r = Reader::new(b).unwrap();
        let def = r.tables[5].at(1).unwrap();
        let ty = r.tables[1].at(word(b, def).unwrap()).unwrap();
        let sid = r.tables[0].at(word(b, ty).unwrap()).unwrap();
        let mut pos = word(b, sid).unwrap();
        let len = uleb(b, &mut pos).unwrap() as usize;
        for offset in [pos, pos + len] {
            let mut damaged = b.to_vec();
            damaged[offset] = b'.';
            assert!(defines_class(&damaged, MAIN).is_err());
        }
        let mut damaged = b.to_vec();
        damaged[def..def + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(defines_class(&damaged, MAIN).is_err());
    }
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;
    const CLASS: &str = "Lcom/example/launch/MainActivity;";
    fn fixture() -> &'static [u8] {
        crate::apk::extract_classes_dex(include_bytes!("../fixtures/launcher/launcher.apk"))
            .unwrap()
    }
    fn changed(f: impl FnOnce(&Reader<'_>, &mut [u8])) -> Result<AppMethods> {
        let orig = fixture();
        let mut b = orig.to_vec();
        f(&Reader::new(orig).unwrap(), &mut b);
        find_activity_lifecycle(&b, CLASS)
    }
    #[test]
    fn launcher_and_framework_method_ids_match_fixture() {
        let m = find_activity_lifecycle(fixture(), CLASS).unwrap();
        assert_eq!(m.super_ctor, 0);
        assert_eq!(m.super_on_create, 1);
        assert_eq!((m.constructor.incoming, m.constructor.registers), (1, 1));
        assert_eq!((m.on_create.incoming, m.on_create.registers), (2, 2));
        assert_eq!(m.constructor.code, [0x1070, 0, 0, 0x000e]);
        assert_eq!(m.on_create.code, [0x206f, 1, 0x10, 0x000e]);
    }
    #[test]
    fn ordinary_static_class_is_not_a_launcher() {
        assert!(find_activity_lifecycle(fixture(), "Lfoo/Other;").is_err());
        assert!(find_activity_lifecycle(fixture(), ACTIVITY).is_err());
        assert!(find_static_i32_method(fixture(), CLASS, "onCreate").is_err());
        assert!(
            changed(|r, b| {
                let p = r.tables[5].at(0).unwrap();
                b[p + 8..p + 12].copy_from_slice(&1u32.to_le_bytes()); // Bundle superclass
            })
            .is_err()
        );
    }
    #[test]
    fn bundle_descriptor_and_actual_void_return_are_checked() {
        assert!(
            changed(|r, b| {
                let p = r.sections[&0x1001].start + 4;
                b[p..p + 2].copy_from_slice(&0u16.to_le_bytes()); // Activity instead of Bundle
            })
            .is_err()
        );
        assert!(
            changed(|r, b| {
                let p = r.tables[2].at(1).unwrap() + 4;
                b[p..p + 4].copy_from_slice(&1u32.to_le_bytes()); // preserve "VL" shorty
            })
            .is_err()
        );
    }
    #[test]
    fn framework_method_cannot_be_borrowed_from_other_owner() {
        assert!(
            changed(|r, b| {
                let p = r.tables[4].at(1).unwrap();
                b[p..p + 2].copy_from_slice(&1u16.to_le_bytes()); // reference now Bundle.onCreate
            })
            .is_err()
        );
    }
    #[test]
    fn reject_abstract_static_or_wrong_dispatch() {
        for replacement in [0x08u8, 0x02] {
            assert!(
                changed(|r, b| {
                    let off = r.sections[&0x2000].start;
                    let mut p = off + 4;
                    for _ in 0..4 {
                        uleb(r.b, &mut p).unwrap();
                    }
                    b[p] = replacement; // original protected onCreate
                })
                .is_err()
            );
        }
        assert!(
            changed(|r, b| {
                let p = r.tables[5].at(0).unwrap() + 4;
                b[p..p + 4].copy_from_slice(&0x401u32.to_le_bytes());
            })
            .is_err()
        );
        assert!(
            changed(|r, b| {
                let p = r.sections[&0x2000].start;
                b[p + 2] = 0;
                b[p + 3] = 2;
            })
            .is_err()
        );
    }
    #[test]
    fn malformed_lifecycle_code_headers_rejected() {
        for (at, v) in [(0, 0u16), (2, 2), (4, 0), (6, 1)] {
            assert!(
                changed(|r, b| {
                    let p = r.sections[&0x2001].start + at;
                    b[p..p + 2].copy_from_slice(&v.to_le_bytes());
                })
                .is_err()
            );
        }
        for at in [8, 12] {
            assert!(
                changed(|r, b| {
                    let p = r.sections[&0x2001].start + at;
                    b[p..p + 4].copy_from_slice(&u32::MAX.to_le_bytes());
                })
                .is_err()
            );
        }
    }
}

/// Indices in this exact DEX for the small framework surface of the UI runner.
/// The string pool is a bounded ASCII subset of DEX modified UTF-8. Indices
/// refer to string_ids (not byte offsets); resource IDs use a separate namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiReferences<S = u16> {
    pub textview_type: u16,
    pub textview_ctor: u16,
    pub set_text: S,
    pub set_content_view: u16,
    pub strings: Vec<(u32, String)>,
}

const TEXT_VIEW: &str = "Landroid/widget/TextView;";
/// The two overloads have distinct method IDs. Either may be absent from DEX.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UiSetters {
    pub chars: Option<u16>,
    pub resource: Option<u16>,
}
impl From<u16> for UiSetters {
    fn from(chars: u16) -> Self {
        Self {
            chars: Some(chars),
            resource: None,
        }
    }
}

const UI_TYPES: [&str; 7] = [
    TEXT_VIEW,
    ACTIVITY,
    "Landroid/content/Context;",
    "Ljava/lang/CharSequence;",
    "Landroid/view/View;",
    "V",
    "I",
];

/// Bind only the exact framework declarations, never user classes or an
/// overload sharing a method name. This first-party fixture profile rejects
/// ambiguous IDs, redefined framework classes and unsupported string pools.
pub fn find_textview_references(dex: &[u8]) -> Result<UiReferences, DexError> {
    read_textview_references(&Reader::new(dex)?, None)
}

/// Also admit an inherited setContentView(View)V reference whose symbolic
/// owner is the actual direct Activity subclass, as emitted by javac/D8.
/// An exact declaration in that class would shadow/override the framework
/// method and is rejected, even if the call site names Activity.
pub fn find_textview_references_for_activity(
    dex: &[u8],
    launcher: &str,
) -> Result<UiReferences, DexError> {
    validate_ui_launcher(launcher)?;
    read_textview_references(&Reader::new(dex)?, Some(launcher))
}

pub(crate) fn find_preview_references(
    dex: &[u8],
    launcher: &str,
) -> Result<UiReferences<UiSetters>> {
    validate_ui_launcher(launcher)?;
    read_preview_references(&Reader::new(dex)?, Some(launcher))
}

fn validate_ui_launcher(launcher: &str) -> Result<()> {
    check(
        launcher != ACTIVITY
            && launcher.len() <= 1024
            && ascii_class_descriptor(launcher.as_bytes()),
        "invalid UI launcher descriptor",
    )
}

fn read_textview_references(r: &Reader<'_>, launcher: Option<&str>) -> Result<UiReferences> {
    // Older profiles (preferences and JNI included) bind only setText(CharSequence).
    let refs = read_preview_references(r, launcher)?;
    Ok(UiReferences {
        set_text: refs
            .set_text
            .chars
            .ok_or(DexError("missing exact UI framework method"))?,
        textview_type: refs.textview_type,
        textview_ctor: refs.textview_ctor,
        set_content_view: refs.set_content_view,
        strings: refs.strings,
    })
}

fn read_preview_references(
    r: &Reader<'_>,
    launcher: Option<&str>,
) -> Result<UiReferences<UiSetters>> {
    let dex = r.b;
    check(
        r.tables.iter().all(|t| t.n <= 4096),
        "oversized UI ID tables",
    )?;

    let mut strings = Vec::with_capacity(r.tables[0].n);
    let mut budget = 256 * 1024usize;
    for i in 0..r.tables[0].n {
        let offset = word(dex, r.tables[0].at(i)?)?;
        let buf = r.region(0x2002, offset, 1)?;
        let mut at = 0;
        let units = uleb(buf, &mut at)? as usize;
        check(units <= 4096 && units <= budget, "oversized UI string pool")?;
        let bytes = span(buf, at, units)?;
        check(
            buf.get(at + units) == Some(&0) && bytes.is_ascii() && !bytes.contains(&0),
            "expected terminated ASCII UI string",
        )?;
        budget -= units;
        strings.push((i as u32, std::str::from_utf8(bytes).unwrap().to_owned()));
    }
    let string = |id: usize| -> Result<&str> {
        strings
            .get(id)
            .map(|s| s.1.as_str())
            .ok_or(DexError("UI string ID outside table"))
    };
    let mut types = [None; UI_TYPES.len()];
    let mut launcher_type = None;
    for i in 0..r.tables[1].n {
        let desc = string(word(dex, r.tables[1].at(i)?)?)?;
        if launcher == Some(desc) {
            check(
                launcher_type.replace(i as u16).is_none(),
                "duplicate UI launcher type ID",
            )?;
        }
        if let Some(k) = UI_TYPES.iter().position(|&v| v == desc) {
            check(types[k].replace(i as u16).is_none(), "duplicate UI type ID")?;
        }
    }
    let [
        Some(tv),
        Some(activity),
        Some(context),
        chars,
        Some(view),
        Some(void),
        integer,
    ] = types
    else {
        return Err(DexError("missing UI framework type"));
    };
    let matches_void_arg = |method: usize, arg: u16, shorty: Option<&str>| -> Result<bool> {
        let proto = r.tables[2].at(usize::from(w16(dex, method + 2)?))?;
        let params = word(dex, proto + 8)?;
        if word(dex, proto + 4)? != usize::from(void)
            || (shorty.is_some() && Some(string(word(dex, proto)?)?) != shorty)
            || params == 0
        {
            return Ok(false);
        }
        let list = r.region(0x1001, params, 4)?;
        Ok(word(list, 0)? == 1 && w16(list, 4)? == arg)
    };

    let mut launcher_data = None;
    for i in 0..r.tables[5].n {
        let row = r.tables[5].at(i)?;
        let owner = word(dex, row)?;
        r.tables[1].at(owner)?;
        check(
            !types.contains(&Some(owner as u16)),
            "UI framework type redefined",
        )?;
        if launcher_type == Some(owner as u16) {
            let flags = w32(dex, row + 4)?;
            let data = word(dex, row + 24)?;
            check(
                launcher_data.is_none()
                    && flags & 1 != 0
                    && flags & !(1 | 0x10 | 0x1000) == 0
                    && word(dex, row + 8)? == usize::from(activity)
                    && word(dex, row + 12)? == 0
                    && data != 0,
                "expected one concrete UI launcher directly extending Activity",
            )?;
            launcher_data = Some((owner, data));
        }
    }
    if launcher.is_some() {
        let (owner, data) = launcher_data.ok_or(DexError("UI launcher not defined"))?;
        r.visit_members(data, owner, |_, method, _, _| {
            check(
                string(word(dex, method + 4)?)? != "setContentView"
                    // Never let a malformed shorty hide a real override.
                    || !matches_void_arg(method, view, None)?,
                "launcher declares setContentView(View)V",
            )
        })?;
    }

    let mut methods = [None; 4];
    for i in 0..r.tables[4].n {
        let m = r.tables[4].at(i)?;
        let owner = w16(dex, m)?;
        let name = string(word(dex, m + 4)?)?;
        let k = match (owner, name) {
            (o, "<init>") if o == tv && matches_void_arg(m, context, Some("VL"))? => 0,
            (o, "setText") if o == tv => {
                if let Some(arg) = chars
                    && matches_void_arg(m, arg, Some("VL"))?
                {
                    1
                } else if let Some(arg) = integer
                    && matches_void_arg(m, arg, Some("VI"))?
                {
                    3
                } else {
                    continue;
                }
            }
            (o, "setContentView")
                if (o == activity || launcher_type == Some(o))
                    && matches_void_arg(m, view, Some("VL"))? =>
            {
                2
            }
            _ => continue,
        };
        check(
            methods[k].replace(i as u16).is_none(),
            "duplicate UI method reference",
        )?;
    }
    let [Some(textview_ctor), chars, Some(set_content_view), resource] = methods else {
        return Err(DexError("missing exact UI framework method"));
    };
    check(
        chars.is_some() || resource.is_some(),
        "missing exact UI framework method",
    )?;
    Ok(UiReferences {
        textview_type: tv,
        textview_ctor,
        set_text: UiSetters { chars, resource },
        set_content_view,
        strings,
    })
}

/// Exact external DEX method IDs used by the narrow preferences profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreferencesReferences {
    pub ui: UiReferences,
    pub get_shared_preferences: u16,
    pub get_int: u16,
    pub edit: u16,
    pub put_int: u16,
    pub commit: u16,
    pub int_to_string: u16,
}

const PREFS: &str = "Landroid/content/SharedPreferences;";
const EDITOR: &str = "Landroid/content/SharedPreferences$Editor;";
const INTEGER: &str = "Ljava/lang/Integer;";
const STRING: &str = "Ljava/lang/String;";

const LOOPBACK_CLASS: &str = "Lcom/example/netfixture/NetworkProbe;";
const LOOPBACK_SOCKET: &str = "Ljava/net/Socket;";
const LOOPBACK_OUTPUT: &str = "Ljava/io/OutputStream;";
const LOOPBACK_INPUT: &str = "Ljava/io/InputStream;";

/// Exact local DEX references of the sealed loopback fixture, not Java or OS
/// handles. The returned exchange body is for the separate typed VM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LoopbackReferences {
    pub(crate) exchange: DexMethod,
    pub(crate) exchange_id: u16,
    pub(crate) socket_type: u16,
    pub(crate) socket_ctor: u16,
    pub(crate) get_output_stream: u16,
    pub(crate) write: u16,
    pub(crate) get_input_stream: u16,
    pub(crate) read: u16,
    pub(crate) close: u16,
    pub(crate) loopback_string: u16,
}

fn loopback_proto(
    r: &Reader<'_>,
    method: usize,
    ret: u16,
    args: &[u16],
    shorty: &str,
) -> Result<bool> {
    let dex = r.b;
    let proto = r.tables[2].at(usize::from(w16(dex, method + 2)?))?;
    if word(dex, proto + 4)? != usize::from(ret) || !r.same_string(word(dex, proto)?, shorty)? {
        return Ok(false);
    }
    let params = word(dex, proto + 8)?;
    if params == 0 {
        return Ok(args.is_empty());
    }
    let list = r.region(0x1001, params, 4)?;
    if word(list, 0)? != args.len() {
        return Ok(false);
    }
    for (index, &arg) in args.iter().enumerate() {
        if w16(list, 4 + index * 2)? != arg {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Verify the closed NetworkProbe class, encoded exchange()I without
/// handlers, and complete local IDs for the modeled Socket/stream calls.
/// This inspects owned fixture bytecode only. It does not execute a socket,
/// infer manifest permission, or authenticate the DEX.
pub(crate) fn find_loopback_references(dex: &[u8]) -> Result<LoopbackReferences, DexError> {
    let r = Reader::new(dex)?;
    check(
        r.tables.iter().all(|t| t.n <= 4096)
            && r.tables[5].n == 1
            && r.tables[3].n == 0
            && r.tables[4].n == 9,
        "unexpected members for sealed loopback class",
    )?;
    let wanted = [
        LOOPBACK_CLASS,
        OBJECT,
        LOOPBACK_SOCKET,
        STRING,
        LOOPBACK_OUTPUT,
        LOOPBACK_INPUT,
        "I",
        "V",
    ];
    let mut types = [None; 8];
    for i in 0..r.tables[1].n {
        let name_id = word(dex, r.tables[1].at(i)?)?;
        let descriptor = r.linked_name(name_id)?;
        if let Some(k) = wanted.iter().position(|&ty| ty == descriptor) {
            check(
                types[k].replace(i as u16).is_none(),
                "duplicate loopback type ID",
            )?;
        }
    }
    let [
        Some(owner),
        Some(parent),
        Some(socket_type),
        Some(string),
        Some(output),
        Some(input),
        Some(int),
        Some(void),
    ] = types
    else {
        return Err(DexError("missing exact loopback type ID"));
    };

    let def = r.tables[5].at(0)?;
    let data_off = word(dex, def + 24)?;
    check(
        word(dex, def)? == usize::from(owner)
            && w32(dex, def + 4)? == 0x11
            && word(dex, def + 8)? == usize::from(parent)
            && word(dex, def + 12)? == 0
            && data_off != 0
            && word(dex, def + 28)? == 0,
        "expected sole final loopback probe class extending Object",
    )?;
    let class_data = r.region(0x2000, data_off, 1)?;
    let mut pos = 0;
    let counts = [
        uleb(class_data, &mut pos)?,
        uleb(class_data, &mut pos)?,
        uleb(class_data, &mut pos)?,
        uleb(class_data, &mut pos)?,
    ];
    check(counts == [0, 0, 2, 0], "unsupported loopback class members")?;

    let specs: [(u16, &str, u16, &[u16], &str); 9] = [
        (owner, "<init>", void, &[], "V"),
        (owner, "exchange", int, &[], "I"),
        (parent, "<init>", void, &[], "V"),
        (socket_type, "<init>", void, &[string, int], "VLI"),
        (socket_type, "getOutputStream", output, &[], "L"),
        (output, "write", void, &[int], "VI"),
        (socket_type, "getInputStream", input, &[], "L"),
        (input, "read", int, &[], "I"),
        (socket_type, "close", void, &[], "V"),
    ];
    let mut ids = [None; 9];
    for i in 0..r.tables[4].n {
        let row = r.tables[4].at(i)?;
        let class = w16(dex, row)?;
        let name = word(dex, row + 4)?;
        for (k, &(want_owner, want_name, ret, args, shorty)) in specs.iter().enumerate() {
            if class == want_owner
                && r.same_string(name, want_name)?
                && loopback_proto(&r, row, ret, args, shorty)?
            {
                check(
                    ids[k].replace(i as u16).is_none(),
                    "duplicate exact loopback method reference",
                )?;
            }
        }
    }
    let [
        Some(own_ctor),
        Some(exchange_id),
        Some(object_ctor),
        Some(socket_ctor),
        Some(get_output_stream),
        Some(write),
        Some(get_input_stream),
        Some(read),
        Some(close),
    ] = ids
    else {
        return Err(DexError("missing exact loopback method reference"));
    };

    let ctor_row = r.tables[4].at(usize::from(own_ctor))?;
    let exchange_row = r.tables[4].at(usize::from(exchange_id))?;
    let mut ctor_code = None;
    let mut exchange_code = None;
    r.visit_members(
        data_off,
        usize::from(owner),
        |direct, method, flags, code| {
            check(
                direct && code != 0,
                "loopback method must be direct and concrete",
            )?;
            if method == ctor_row {
                check(
                    flags == 0x10002 && ctor_code.replace(code).is_none(),
                    "expected one private probe constructor",
                )
            } else if method == exchange_row {
                check(
                    flags == 0x9 && exchange_code.replace(code).is_none(),
                    "expected one public static exchange()I declaration",
                )
            } else {
                Err(DexError("unexpected loopback method declaration"))
            }
        },
    )?;

    let ctor_pos = ctor_code.ok_or(DexError("missing loopback constructor declaration"))?;
    let ctor_header = r.region(0x2001, ctor_pos, 4)?;
    check(
        word(ctor_header, 12)? == 4,
        "unexpected loopback constructor code size",
    )?;
    let ctor = r.concrete_code(ctor_pos, 1, 1)?;
    check(
        ctor.registers == 1 && ctor.code == [0x1070, object_ctor, 0, 0x000e],
        "unsupported loopback constructor bytecode",
    )?;

    let exchange_pos = exchange_code.ok_or(DexError("missing loopback exchange declaration"))?;
    let exchange_header = r.region(0x2001, exchange_pos, 4)?;
    check(
        w16(exchange_header, 0)? == 3
            && w16(exchange_header, 4)? == 3
            && (1..=64).contains(&word(exchange_header, 12)?),
        "unsupported loopback exchange code frame",
    )?;
    let exchange = r.code(exchange_pos)?;

    let mut loopback_string = None;
    for i in 0..r.tables[0].n {
        if r.same_string(i, "127.0.0.1")? {
            check(
                loopback_string.replace(i as u16).is_none(),
                "duplicate exact loopback address string",
            )?;
        }
    }
    Ok(LoopbackReferences {
        exchange,
        exchange_id,
        socket_type,
        socket_ctor,
        get_output_stream,
        write,
        get_input_stream,
        read,
        close,
        loopback_string: loopback_string
            .ok_or(DexError("missing exact loopback address string"))?,
    })
}

/// Local identifiers for the authenticated, owned HTTP fixture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HttpGuestReferences {
    pub(crate) exchange: DexMethod,
    pub(crate) socket_type: u16,
    pub(crate) byte_array_type: u16,
    pub(crate) socket_ctor: u16,
    pub(crate) get_output_stream: u16,
    pub(crate) write: u16,
    pub(crate) shutdown_output: u16,
    pub(crate) get_input_stream: u16,
    pub(crate) read: u16,
    pub(crate) close: u16,
    pub(crate) loopback_string: u16,
}

pub(crate) fn find_http_guest_references(dex: &[u8]) -> Result<HttpGuestReferences, DexError> {
    let r = Reader::new(dex)?;
    check(
        r.tables.iter().all(|t| t.n <= 4096)
            && r.tables[5].n == 1
            && r.tables[3].n == 0
            && r.tables[4].n == 10,
        "unexpected members for sealed loopback class",
    )?;
    let wanted = [
        "Lcom/example/httpfixture/HttpProbe;",
        OBJECT,
        LOOPBACK_SOCKET,
        STRING,
        LOOPBACK_OUTPUT,
        LOOPBACK_INPUT,
        "I",
        "V",
        "[B",
    ];
    let mut types = [None; 9];
    for i in 0..r.tables[1].n {
        let name_id = word(dex, r.tables[1].at(i)?)?;
        let descriptor = r.linked_name(name_id)?;
        if let Some(k) = wanted.iter().position(|&ty| ty == descriptor) {
            check(
                types[k].replace(i as u16).is_none(),
                "duplicate HTTP fixture type ID",
            )?;
        }
    }
    let [
        Some(owner),
        Some(parent),
        Some(socket_type),
        Some(string),
        Some(output),
        Some(input),
        Some(int),
        Some(void),
        Some(byte_array_type),
    ] = types
    else {
        return Err(DexError("missing exact HTTP fixture type ID"));
    };

    let def = r.tables[5].at(0)?;
    let data_off = word(dex, def + 24)?;
    check(
        word(dex, def)? == usize::from(owner)
            && w32(dex, def + 4)? == 0x11
            && word(dex, def + 8)? == usize::from(parent)
            && word(dex, def + 12)? == 0
            && data_off != 0
            && word(dex, def + 28)? == 0,
        "expected sole final loopback probe class extending Object",
    )?;
    let class_data = r.region(0x2000, data_off, 1)?;
    let mut pos = 0;
    let counts = [
        uleb(class_data, &mut pos)?,
        uleb(class_data, &mut pos)?,
        uleb(class_data, &mut pos)?,
        uleb(class_data, &mut pos)?,
    ];
    check(counts == [0, 0, 2, 0], "unsupported loopback class members")?;

    let specs: [(u16, &str, u16, &[u16], &str); 10] = [
        (owner, "<init>", void, &[], "V"),
        (owner, "exchange", int, &[], "I"),
        (parent, "<init>", void, &[], "V"),
        (socket_type, "<init>", void, &[string, int], "VLI"),
        (socket_type, "getOutputStream", output, &[], "L"),
        (output, "write", void, &[byte_array_type], "VL"),
        (socket_type, "shutdownOutput", void, &[], "V"),
        (socket_type, "getInputStream", input, &[], "L"),
        (input, "read", int, &[], "I"),
        (socket_type, "close", void, &[], "V"),
    ];
    let mut ids = [None; 10];
    for i in 0..r.tables[4].n {
        let row = r.tables[4].at(i)?;
        let class = w16(dex, row)?;
        let name = word(dex, row + 4)?;
        for (k, &(want_owner, want_name, ret, args, shorty)) in specs.iter().enumerate() {
            if class == want_owner
                && r.same_string(name, want_name)?
                && loopback_proto(&r, row, ret, args, shorty)?
            {
                check(
                    ids[k].replace(i as u16).is_none(),
                    "duplicate exact loopback method reference",
                )?;
            }
        }
    }
    let [
        Some(own_ctor),
        Some(exchange_id),
        Some(object_ctor),
        Some(socket_ctor),
        Some(get_output_stream),
        Some(write),
        Some(shutdown_output),
        Some(get_input_stream),
        Some(read),
        Some(close),
    ] = ids
    else {
        return Err(DexError("missing exact loopback method reference"));
    };

    let ctor_row = r.tables[4].at(usize::from(own_ctor))?;
    let exchange_row = r.tables[4].at(usize::from(exchange_id))?;
    let mut ctor_code = None;
    let mut exchange_code = None;
    r.visit_members(
        data_off,
        usize::from(owner),
        |direct, method, flags, code| {
            check(
                direct && code != 0,
                "loopback method must be direct and concrete",
            )?;
            if method == ctor_row {
                check(
                    flags == 0x10002 && ctor_code.replace(code).is_none(),
                    "expected one private probe constructor",
                )
            } else if method == exchange_row {
                check(
                    flags == 0x9 && exchange_code.replace(code).is_none(),
                    "expected one public static exchange()I declaration",
                )
            } else {
                Err(DexError("unexpected loopback method declaration"))
            }
        },
    )?;

    let ctor_pos = ctor_code.ok_or(DexError("missing loopback constructor declaration"))?;
    let ctor_header = r.region(0x2001, ctor_pos, 4)?;
    check(
        word(ctor_header, 12)? == 4,
        "unexpected loopback constructor code size",
    )?;
    let ctor = r.concrete_code(ctor_pos, 1, 1)?;
    check(
        ctor.registers == 1 && ctor.code == [0x1070, object_ctor, 0, 0x000e],
        "unsupported loopback constructor bytecode",
    )?;

    let exchange_pos = exchange_code.ok_or(DexError("missing loopback exchange declaration"))?;
    let exchange_header = r.region(0x2001, exchange_pos, 4)?;
    check(
        (1..=16).contains(&w16(exchange_header, 0)?)
            && w16(exchange_header, 4)? == 3
            && (1..=256).contains(&word(exchange_header, 12)?),
        "unsupported loopback exchange code frame",
    )?;
    let exchange = r.code(exchange_pos)?;

    let mut loopback_string = None;
    for i in 0..r.tables[0].n {
        if r.same_string(i, "127.0.0.1")? {
            check(
                loopback_string.replace(i as u16).is_none(),
                "duplicate exact loopback address string",
            )?;
        }
    }
    Ok(HttpGuestReferences {
        exchange,
        byte_array_type,
        socket_type,
        socket_ctor,
        get_output_stream,
        write,
        shutdown_output,
        get_input_stream,
        read,
        close,
        loopback_string: loopback_string
            .ok_or(DexError("missing exact loopback address string"))?,
    })
}

#[cfg(test)]
mod loopback_reference_tests {
    use super::*;

    const FIXTURE: &[u8] = include_bytes!("../fixtures/signed_loopback/classes.dex");

    #[test]
    fn standard_d8_loopback_uses_exact_concrete_exchange_and_framework_ids() {
        let refs = find_loopback_references(FIXTURE).unwrap();
        assert_eq!(refs.exchange_id, 1);
        assert_eq!(refs.exchange.registers, 3);
        let code = refs.exchange.code;
        assert_eq!(code.len(), 30);
        assert_eq!(
            [
                code[1], code[3], code[7], code[10], code[16], code[19], code[23], code[27]
            ],
            [
                refs.socket_type,
                refs.loopback_string,
                refs.socket_ctor,
                refs.get_output_stream,
                refs.write,
                refs.get_input_stream,
                refs.read,
                refs.close,
            ],
        );
        assert_eq!(
            [
                refs.socket_type,
                refs.loopback_string,
                refs.socket_ctor,
                refs.get_output_stream,
                refs.write,
                refs.get_input_stream,
                refs.read,
                refs.close
            ],
            [8, 0, 5, 8, 3, 7, 2, 6],
        );
    }

    #[test]
    fn loopback_rejects_other_address_and_actual_constructor_parameter_mismatch() {
        let refs = find_loopback_references(FIXTURE).unwrap();
        let r = Reader::new(FIXTURE).unwrap();
        let mut edited = FIXTURE.to_vec();
        let item = word(
            FIXTURE,
            r.tables[0].at(usize::from(refs.loopback_string)).unwrap(),
        )
        .unwrap();
        let mut addr = item;
        let n = uleb(FIXTURE, &mut addr).unwrap() as usize;
        assert_eq!(&FIXTURE[addr..addr + n], b"127.0.0.1");
        edited[addr + n - 1] = b'2';
        assert_eq!(
            find_loopback_references(&edited),
            Err(DexError("missing exact loopback address string"))
        );

        edited.copy_from_slice(FIXTURE);
        let method = r.tables[4].at(usize::from(refs.socket_ctor)).unwrap();
        let proto = r.tables[2]
            .at(usize::from(w16(FIXTURE, method + 2).unwrap()))
            .unwrap();
        let params = word(FIXTURE, proto + 8).unwrap();
        edited.copy_within(params + 6..params + 8, params + 4);
        // Shorty and owner still match; actual first argument is no longer String.
        assert_eq!(
            find_loopback_references(&edited),
            Err(DexError("missing exact loopback method reference"))
        );
    }

    #[test]
    fn loopback_rejects_native_declaration_handlers_and_duplicate_refs() {
        let refs = find_loopback_references(FIXTURE).unwrap();
        let r = Reader::new(FIXTURE).unwrap();
        let def = r.tables[5].at(0).unwrap();
        let mut index = word(FIXTURE, def + 24).unwrap();
        for _ in 0..8 {
            uleb(FIXTURE, &mut index).unwrap();
        }
        let flags_at = index;
        assert_eq!(uleb(FIXTURE, &mut index).unwrap(), 0x9);
        let code = uleb(FIXTURE, &mut index).unwrap() as usize;
        let mut edited = FIXTURE.to_vec();
        edited[flags_at] = 0x1;
        assert_eq!(
            find_loopback_references(&edited),
            Err(DexError(
                "expected one public static exchange()I declaration"
            ))
        );
        edited.copy_from_slice(FIXTURE);
        edited[code + 6] = 1;
        assert_eq!(
            find_loopback_references(&edited),
            Err(DexError("exception handlers unsupported"))
        );
        edited.copy_from_slice(FIXTURE);
        let existing = r.tables[4].at(usize::from(refs.read)).unwrap();
        let other = r.tables[4].at(usize::from(refs.close)).unwrap();
        edited.copy_within(existing..existing + 8, other);
        assert_eq!(
            find_loopback_references(&edited),
            Err(DexError("duplicate exact loopback method reference"))
        );
    }
}

const CLICK_LAUNCHER: &str = "Lcom/example/clickfixture/MainActivity;";
const CLICK_BUTTON: &str = "Landroid/widget/Button;";
const CLICK_VIEW: &str = "Landroid/view/View;";
const CLICK_LISTENER: &str = "Landroid/view/View$OnClickListener;";

/// All field/reference indices are local to the one owned Click fixture DEX.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClickReferences {
    pub(crate) activity: AppMethods,
    pub(crate) on_click: LifecycleMethod,
    pub(crate) on_click_id: u16,
    pub(crate) button_type: u16,
    pub(crate) button_field: u16,
    pub(crate) count_field: u16,
    pub(crate) button_ctor: u16,
    pub(crate) set_text: u16,
    pub(crate) set_on_click_listener: u16,
    pub(crate) set_content_view: u16,
    pub(crate) integer_to_string: u16,
    pub(crate) zero_string: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClickJniReferences {
    pub(crate) click: ClickReferences,
    pub(crate) smoke_answer: u16,
    pub(crate) native_answer: u16,
}

#[derive(Clone, Copy)]
enum ClickMetadataProfile {
    Standalone,
    WithJni,
}

fn click_one_arg_proto(
    r: &Reader<'_>,
    method: usize,
    ret: u16,
    arg: u16,
    shorty: &str,
) -> Result<bool> {
    let dex = r.b;
    let proto = r.tables[2].at(usize::from(w16(dex, method + 2)?))?;
    let params = word(dex, proto + 8)?;
    if word(dex, proto + 4)? != usize::from(ret)
        || !r.same_string(word(dex, proto)?, shorty)?
        || params == 0
    {
        return Ok(false);
    }
    let list = r.region(0x1001, params, 4)?;
    Ok(word(list, 0)? == 1 && w16(list, 4)? == arg)
}

/// Resolve the sole final click fixture Activity, its exact listener interface
/// and encoded callback/fields, without changing the ordinary launcher
/// profile. The VM still independently validates bytecode and register use.
pub(crate) fn find_click_references(
    dex: &[u8],
    activity_class: &str,
) -> Result<ClickReferences, DexError> {
    check(
        activity_class == CLICK_LAUNCHER,
        "unsupported click launcher",
    )?;
    read_click_references(&Reader::new(dex)?, ClickMetadataProfile::Standalone)
}

fn read_click_references(r: &Reader<'_>, profile: ClickMetadataProfile) -> Result<ClickReferences> {
    let dex = r.b;
    let (class_count, layout_error) = match profile {
        ClickMetadataProfile::Standalone => {
            (1, "expected one click launcher class and two field IDs")
        }
        ClickMetadataProfile::WithJni => (2, "expected two click JNI classes and two field IDs"),
    };
    check(
        r.tables.iter().all(|t| t.n <= 4096) && r.tables[5].n == class_count && r.tables[3].n == 2,
        layout_error,
    )?;

    let wanted = [
        CLICK_LAUNCHER,
        ACTIVITY,
        CLICK_BUTTON,
        CLICK_VIEW,
        CLICK_LISTENER,
        INTEGER,
        STRING,
        "I",
        "V",
        "Landroid/content/Context;",
        "Ljava/lang/CharSequence;",
        BUNDLE,
    ];
    let mut types = [None; 12];
    for i in 0..r.tables[1].n {
        let name_id = word(dex, r.tables[1].at(i)?)?;
        let descriptor = r.linked_name(name_id)?;
        if let Some(k) = wanted.iter().position(|&v| v == descriptor) {
            check(
                types[k].replace(i as u16).is_none(),
                "duplicate click type ID",
            )?;
        }
    }
    let [
        Some(owner),
        Some(parent),
        Some(button_type),
        Some(view),
        Some(listener),
        Some(integer),
        Some(java_string),
        Some(int),
        Some(void),
        Some(context),
        Some(chars),
        Some(_bundle),
    ] = types
    else {
        return Err(DexError("missing exact click type ID"));
    };

    let def = match profile {
        ClickMetadataProfile::Standalone => r.tables[5].at(0)?,
        ClickMetadataProfile::WithJni => {
            let mut launcher = None;
            let mut smoke = None;
            for i in 0..r.tables[5].n {
                let row = r.tables[5].at(i)?;
                let class = word(dex, row)?;
                if class == usize::from(owner) {
                    check(
                        launcher.replace(row).is_none(),
                        "duplicate click JNI launcher",
                    )?;
                } else if r.same_type(class, NATIVE_UI_SMOKE)? {
                    check(smoke.replace(row).is_none(), "duplicate click JNI Smoke")?;
                } else {
                    return Err(DexError("unexpected class definition in click JNI DEX"));
                }
            }
            check(smoke.is_some(), "missing click JNI Smoke class")?;
            launcher.ok_or(DexError("missing click JNI launcher class"))?
        }
    };
    let data_off = word(dex, def + 24)?;
    let interfaces = word(dex, def + 12)?;
    check(
        word(dex, def)? == usize::from(owner)
            && w32(dex, def + 4)? == 0x11
            && word(dex, def + 8)? == usize::from(parent)
            && data_off != 0
            && interfaces != 0
            && word(dex, def + 28)? == 0,
        "expected exact final click Activity definition",
    )?;
    let interface_list = r.region(0x1001, interfaces, 4)?;
    check(
        word(interface_list, 0)? == 1 && w16(interface_list, 4)? == listener,
        "expected sole View.OnClickListener interface",
    )?;

    let declarations = r.region(0x2000, data_off, 1)?;
    let mut pos = 0;
    let counts = [
        uleb(declarations, &mut pos)?,
        uleb(declarations, &mut pos)?,
        uleb(declarations, &mut pos)?,
        uleb(declarations, &mut pos)?,
    ];
    check(
        counts == [0, 2, 1, 2],
        "expected two instance fields, one constructor and two virtual methods",
    )?;
    let mut field_id = 0u32;
    let mut button_field = None;
    let mut count_field = None;
    for i in 0..2 {
        let delta = uleb(declarations, &mut pos)?;
        check(i == 0 || delta != 0, "duplicate click field declaration")?;
        field_id = field_id
            .checked_add(delta)
            .ok_or(DexError("click field index overflow"))?;
        let row = r.tables[3].at(field_id as usize)?;
        let flags = uleb(declarations, &mut pos)?;
        check(
            w16(dex, row)? == owner && flags == 0x2,
            "expected a private click instance field",
        )?;
        let name = word(dex, row + 4)?;
        let ty = w16(dex, row + 2)?;
        let slot = if ty == button_type && r.same_string(name, "button")? {
            &mut button_field
        } else if ty == int && r.same_string(name, "count")? {
            &mut count_field
        } else {
            return Err(DexError("unexpected click field declaration"));
        };
        check(
            slot.replace(field_id as u16).is_none(),
            "duplicate click field signature",
        )?;
    }
    let (Some(button_field), Some(count_field)) = (button_field, count_field) else {
        return Err(DexError("missing exact click fields"));
    };

    // Button owns the symbolic references even for inherited View/TextView
    // methods. Neither closed class set can define Button or another framework
    // class; no setter override can fit the Activity's declaring slots.
    let specs = [
        (button_type, "<init>", void, context, "VL"),
        (button_type, "setText", void, chars, "VL"),
        (button_type, "setOnClickListener", void, listener, "VL"),
        (owner, "setContentView", void, view, "VL"),
        (integer, "toString", java_string, int, "LI"),
        (owner, "onClick", void, view, "VL"),
    ];
    let mut ids = [None; 6];
    for i in 0..r.tables[4].n {
        let row = r.tables[4].at(i)?;
        let class = w16(dex, row)?;
        let name = word(dex, row + 4)?;
        for (k, &(want_owner, want_name, ret, arg, shorty)) in specs.iter().enumerate() {
            if class == want_owner
                && r.same_string(name, want_name)?
                && click_one_arg_proto(r, row, ret, arg, shorty)?
            {
                check(
                    ids[k].replace(i as u16).is_none(),
                    "duplicate exact click method reference",
                )?;
            }
        }
    }
    let [
        Some(button_ctor),
        Some(set_text),
        Some(set_on_click_listener),
        Some(set_content_view),
        Some(integer_to_string),
        Some(on_click_id),
    ] = ids
    else {
        return Err(DexError("missing exact click method reference"));
    };

    // Prove the callback is encoded in this exact class, not merely a DEX
    // method reference. The other two declarations must be ctor/onCreate.
    let on_click_row = r.tables[4].at(usize::from(on_click_id))?;
    let mut actual_click = None;
    r.visit_members(
        data_off,
        usize::from(owner),
        |direct, method, flags, code| {
            if method == on_click_row {
                check(
                    !direct && flags == 0x1 && code != 0 && actual_click.replace(code).is_none(),
                    "expected concrete public virtual onClick(View)V",
                )?;
            } else {
                check(
                    r.lifecycle_entry(method)?.is_some(),
                    "unexpected click Activity method declaration",
                )?;
            }
            Ok(())
        },
    )?;
    let on_click = r.concrete_code(
        actual_click.ok_or(DexError("click callback is not declared"))?,
        2,
        2,
    )?;
    let activity = find_activity_lifecycle(dex, CLICK_LAUNCHER)?;

    let mut zero_string = None;
    for i in 0..r.tables[0].n {
        if r.same_string(i, "0")? {
            check(
                zero_string.replace(i as u16).is_none(),
                "duplicate exact click zero string",
            )?;
        }
    }
    Ok(ClickReferences {
        activity,
        on_click,
        on_click_id,
        button_type,
        button_field,
        count_field,
        button_ctor,
        set_text,
        set_on_click_listener,
        set_content_view,
        integer_to_string,
        zero_string: zero_string.ok_or(DexError("missing click zero string"))?,
    })
}

/// Admit only the separate Click+JNI DEX shape. This proof does not cross
/// DEX files, authenticate an APK, or execute a native binding.
pub(crate) fn find_click_jni_references(dex: &[u8]) -> Result<ClickJniReferences, DexError> {
    read_click_jni_references(dex, ClickJniAnswerProfile::ConstantArgument)
}

/// Exact count of ordinary DEX instructions in the proved forwarding body.
/// The native call's own retirement count must be charged separately.
pub(crate) const CLICK_ARG_JNI_DEX_STEPS: u64 = 3;

/// Admit the distinct argument fixture: a concrete static Smoke.answer(I)I
/// must forward its sole incoming register to its own private nativeAnswer,
/// collect the scalar result and return that same register. No other body
/// shape is eligible for this callback.
pub(crate) fn find_click_arg_jni_references(dex: &[u8]) -> Result<ClickJniReferences, DexError> {
    read_click_jni_references(dex, ClickJniAnswerProfile::ForwardArgument)
}

#[derive(Clone, Copy)]
enum ClickJniAnswerProfile {
    ConstantArgument,
    ForwardArgument,
}

fn read_click_jni_references(
    dex: &[u8],
    profile: ClickJniAnswerProfile,
) -> Result<ClickJniReferences> {
    let r = Reader::new(dex)?;
    let click = read_click_references(&r, ClickMetadataProfile::WithJni)?;
    let (smoke_answer, native_answer) = read_click_jni_smoke(&r, profile)?;
    Ok(ClickJniReferences {
        click,
        smoke_answer,
        native_answer,
    })
}

fn unique_click_jni_type(r: &Reader<'_>, name: &str) -> Result<u16> {
    let mut found = None;
    for i in 0..r.tables[1].n {
        if r.same_type(i, name)? {
            check(
                found.replace(i as u16).is_none(),
                "duplicate click JNI type ID",
            )?;
        }
    }
    found.ok_or(DexError("missing click JNI type ID"))
}

fn read_click_jni_smoke(r: &Reader<'_>, profile: ClickJniAnswerProfile) -> Result<(u16, u16)> {
    let dex = r.b;
    let smoke = unique_click_jni_type(r, NATIVE_UI_SMOKE)?;
    let object = unique_click_jni_type(r, OBJECT)?;
    let mut data = None;
    for i in 0..r.tables[5].n {
        let def = r.tables[5].at(i)?;
        if word(dex, def)? != usize::from(smoke) {
            continue;
        }
        let data_off = word(dex, def + 24)?;
        check(
            data.is_none()
                && w32(dex, def + 4)? == 0x11
                && word(dex, def + 8)? == usize::from(object)
                && word(dex, def + 12)? == 0
                && data_off != 0
                && word(dex, def + 28)? == 0,
            "expected exact final click JNI Smoke class extending Object",
        )?;
        data = Some(data_off);
    }
    let data = data.ok_or(DexError("missing click JNI Smoke declaration"))?;
    let declarations = r.region(0x2000, data, 1)?;
    let mut pos = 0;
    let counts = [
        uleb(declarations, &mut pos)?,
        uleb(declarations, &mut pos)?,
        uleb(declarations, &mut pos)?,
        uleb(declarations, &mut pos)?,
    ];
    check(
        counts == [0, 0, 3, 0],
        "expected only three direct click JNI Smoke methods and no fields",
    )?;

    // The two public entry prototypes are disjoint. Preserve the historical
    // constant-profile body verifier; the forwarding one checks its exact
    // encoded declaration and incoming frame separately below.
    let forwarding_int = match profile {
        ClickJniAnswerProfile::ConstantArgument => {
            find_linked_static_i32_method(dex, NATIVE_UI_SMOKE, "answer")?;
            None
        }
        ClickJniAnswerProfile::ForwardArgument => Some(unique_click_jni_type(r, "I")?),
    };
    // Reuse exact private native signature/overload checks in both profiles.
    let native = find_static_native_i32(dex, NATIVE_UI_SMOKE, "nativeAnswer")?;
    let native_row = r.tables[4].at(usize::from(native))?;
    let mut object_ctor = None;
    let mut smoke_ctor = None;
    let mut answer = None;
    for i in 0..r.tables[4].n {
        let row = r.tables[4].at(i)?;
        let owner = w16(dex, row)?;
        if owner == object && matches!(r.lifecycle_entry(row)?, Some(Entry::Constructor)) {
            check(
                object_ctor.replace(i as u16).is_none(),
                "duplicate click JNI Object constructor reference",
            )?;
        }
        if owner != smoke {
            continue;
        }
        let name = word(dex, row + 4)?;
        if matches!(r.lifecycle_entry(row)?, Some(Entry::Constructor)) {
            check(
                smoke_ctor.replace(row).is_none(),
                "duplicate click JNI Smoke constructor reference",
            )?;
        } else if r.same_string(name, "answer")? {
            let prototype = if let Some(int) = forwarding_int {
                loopback_proto(r, row, int, &[int], "II")?
            } else {
                r.matches_proto(usize::from(w16(dex, row + 2)?))?
            };
            check(
                prototype && answer.replace((i as u16, row)).is_none(),
                "ambiguous or unsupported click JNI Smoke.answer reference",
            )?;
        } else if r.same_string(name, "nativeAnswer")? {
            check(
                row == native_row,
                "ambiguous click JNI native method reference",
            )?;
        }
    }
    let object_ctor = object_ctor.ok_or(DexError("missing click JNI Object constructor"))?;
    let smoke_ctor = smoke_ctor.ok_or(DexError("missing click JNI Smoke constructor"))?;
    let (answer_id, answer_row) = answer.ok_or(DexError("missing click JNI Smoke.answer ID"))?;
    let mut constructor = None;
    let mut answer_code = None;
    let mut found_native = false;
    r.visit_members(data, usize::from(smoke), |direct, row, flags, code| {
        check(direct, "unexpected virtual click JNI Smoke method")?;
        if row == smoke_ctor {
            check(
                flags == 0x10002 && code != 0 && constructor.replace(code).is_none(),
                "expected one concrete private click JNI Smoke constructor",
            )
        } else if row == answer_row {
            let error = match profile {
                ClickJniAnswerProfile::ConstantArgument => {
                    "expected one concrete public static click JNI Smoke.answer()I declaration"
                }
                ClickJniAnswerProfile::ForwardArgument => {
                    "expected one concrete public static click JNI Smoke.answer(I)I declaration"
                }
            };
            check(
                flags == 0x9 && code != 0 && answer_code.replace(code).is_none(),
                error,
            )
        } else if row == native_row {
            check(
                flags == 0x10a && code == 0 && !found_native,
                "expected one private static native click JNI Smoke.nativeAnswer(I)I declaration",
            )?;
            found_native = true;
            Ok(())
        } else {
            Err(DexError("unexpected click JNI Smoke method declaration"))
        }
    })?;
    check(
        answer_code.is_some() && found_native,
        "missing encoded click JNI Smoke call targets",
    )?;
    let ctor = constructor.ok_or(DexError("missing encoded click JNI Smoke constructor"))?;
    let header = r.region(0x2001, ctor, 4)?;
    check(
        word(header, 12)? == 4,
        "unexpected click JNI Smoke constructor size",
    )?;
    let ctor = r.concrete_code(ctor, 1, 1)?;
    check(
        ctor.registers == 1 && ctor.code == [0x1070, object_ctor, 0, 0x000e],
        "unsupported click JNI Smoke constructor body",
    )?;
    if let ClickJniAnswerProfile::ForwardArgument = profile {
        verify_click_jni_forwarder(
            r,
            answer_code.ok_or(DexError("missing encoded click JNI Smoke.answer"))?,
            native,
        )?;
    }
    Ok((answer_id, native))
}

fn verify_click_jni_forwarder(r: &Reader<'_>, code: usize, native_id: u16) -> Result<()> {
    // A bounded 35c static int forwarding body occupies five code units.
    // Validate before extracting instructions and never infer a constant.
    let header = r.region(0x2001, code, 4)?;
    check(
        (1..=16).contains(&w16(header, 0)?) && w16(header, 4)? == 1 && word(header, 12)? == 5,
        "unsupported click JNI forwarding frame or code size",
    )?;
    let fwd = r.concrete_code(code, 1, 1)?;
    let &[invoke, target, packed, move_result, ret] = fwd.code.as_slice() else {
        return Err(DexError("unsupported click JNI forwarding code"));
    };
    let incoming = fwd.registers - 1;
    let result = move_result >> 8;
    check(
        invoke == 0x1071
            && target == native_id
            && packed == incoming
            && move_result & 0xff == 0x0a
            && result < fwd.registers
            && ret & 0xff == 0x0f
            && ret >> 8 == result,
        "click JNI Smoke must forward and return its exact native scalar result",
    )
}

#[cfg(test)]
mod click_arg_jni_reference_tests {
    use super::*;

    const ARGUMENT: &[u8] = include_bytes!("../fixtures/signed_click_arg_jni/classes.dex");
    const CONSTANT: &[u8] = include_bytes!("../fixtures/signed_click_jni/classes.dex");

    fn answer_code(refs: &ClickJniReferences) -> usize {
        let r = Reader::new(ARGUMENT).unwrap();
        let smoke = unique_click_jni_type(&r, NATIVE_UI_SMOKE).unwrap();
        let def = (0..r.tables[5].n)
            .map(|i| r.tables[5].at(i).unwrap())
            .find(|&p| word(ARGUMENT, p).unwrap() == usize::from(smoke))
            .unwrap();
        let answer = r.tables[4].at(usize::from(refs.smoke_answer)).unwrap();
        let mut found = None;
        r.visit_members(
            word(ARGUMENT, def + 24).unwrap(),
            usize::from(smoke),
            |_, row, _, code| {
                if row == answer {
                    found = Some(code);
                }
                Ok(())
            },
        )
        .unwrap();
        found.unwrap()
    }

    #[test]
    fn compiled_argument_and_constant_jni_profiles_remain_disjoint() {
        let refs = find_click_arg_jni_references(ARGUMENT).unwrap();
        assert_eq!((refs.smoke_answer, refs.native_answer), (10, 11));
        assert_eq!(
            &refs.click.on_click.code[11..14],
            &[0x1071, refs.smoke_answer, 2]
        );
        let r = Reader::new(ARGUMENT).unwrap();
        let body = r.concrete_code(answer_code(&refs), 1, 1).unwrap();
        assert_eq!(body.code, [0x1071, refs.native_answer, 0, 0x000a, 0x000f]);
        assert_eq!(CLICK_ARG_JNI_DEX_STEPS, 3);
        assert!(find_click_jni_references(ARGUMENT).is_err());
        assert!(find_click_arg_jni_references(CONSTANT).is_err());
        assert!(find_click_jni_references(CONSTANT).is_ok());
    }

    #[test]
    fn forwarding_requires_last_incoming_slot_and_matching_scalar_return() {
        let refs = find_click_arg_jni_references(ARGUMENT).unwrap();
        let pos = answer_code(&refs);
        let mut edited = ARGUMENT.to_vec();
        // With one local and one incoming register, v0 is now uninitialized.
        edited[pos..pos + 2].copy_from_slice(&2u16.to_le_bytes());
        let invalid_forward =
            DexError("click JNI Smoke must forward and return its exact native scalar result");
        assert_eq!(find_click_arg_jni_references(&edited), Err(invalid_forward));
        // Forward v1 and keep the scratch result in v0: identity, not a
        // preferred register number, is the security boundary.
        edited[pos + 20..pos + 22].copy_from_slice(&1u16.to_le_bytes());
        assert_eq!(find_click_arg_jni_references(&edited), Ok(refs));
        edited[pos + 24..pos + 26].copy_from_slice(&0x010fu16.to_le_bytes());
        assert_eq!(find_click_arg_jni_references(&edited), Err(invalid_forward));
    }

    #[test]
    fn forwarding_rejects_wrong_local_target_handlers_and_nonexact_frame() {
        let refs = find_click_arg_jni_references(ARGUMENT).unwrap();
        let pos = answer_code(&refs);
        let mut edited = ARGUMENT.to_vec();
        edited[pos + 18..pos + 20].copy_from_slice(&refs.smoke_answer.to_le_bytes());
        assert_eq!(
            find_click_arg_jni_references(&edited),
            Err(DexError(
                "click JNI Smoke must forward and return its exact native scalar result"
            ))
        );
        edited.copy_from_slice(ARGUMENT);
        edited[pos + 6] = 1;
        assert_eq!(
            find_click_arg_jni_references(&edited),
            Err(DexError("exception handlers unsupported"))
        );
        edited.copy_from_slice(ARGUMENT);
        edited[pos + 4] = 2;
        assert_eq!(
            find_click_arg_jni_references(&edited),
            Err(DexError(
                "unsupported click JNI forwarding frame or code size"
            ))
        );
    }
}

#[cfg(test)]
mod click_jni_reference_tests {
    use super::*;

    const COMPOSITE: &[u8] = include_bytes!("../fixtures/signed_click_jni/classes.dex");
    const STANDALONE: &[u8] = include_bytes!("../fixtures/signed_click/classes.dex");

    #[test]
    fn distinct_click_profiles_bind_only_the_actual_encoded_jni_helper() {
        let refs = find_click_jni_references(COMPOSITE).unwrap();
        assert_eq!((refs.smoke_answer, refs.native_answer), (10, 11));
        assert_eq!(refs.click.on_click.code[12], refs.smoke_answer);
        assert_eq!(
            find_static_native_i32(COMPOSITE, NATIVE_UI_SMOKE, "nativeAnswer"),
            Ok(refs.native_answer)
        );
        assert_eq!(
            find_click_references(COMPOSITE, CLICK_LAUNCHER),
            Err(DexError(
                "expected one click launcher class and two field IDs"
            ))
        );
        assert_eq!(
            find_click_jni_references(STANDALONE),
            Err(DexError("expected two click JNI classes and two field IDs"))
        );
        assert!(find_click_references(STANDALONE, CLICK_LAUNCHER).is_ok());
    }

    #[test]
    fn click_jni_rejects_framework_shadow_and_ambiguous_answer_rows() {
        let refs = find_click_jni_references(COMPOSITE).unwrap();
        let r = Reader::new(COMPOSITE).unwrap();
        let smoke = unique_click_jni_type(&r, NATIVE_UI_SMOKE).unwrap();
        let smoke_def = (0..r.tables[5].n)
            .map(|i| r.tables[5].at(i).unwrap())
            .find(|&p| word(COMPOSITE, p).unwrap() == usize::from(smoke))
            .unwrap();
        let mut edited = COMPOSITE.to_vec();
        edited[smoke_def..smoke_def + 4]
            .copy_from_slice(&u32::from(refs.click.button_type).to_le_bytes());
        assert_eq!(
            find_click_jni_references(&edited),
            Err(DexError("unexpected class definition in click JNI DEX"))
        );

        edited.copy_from_slice(COMPOSITE);
        let object = unique_click_jni_type(&r, OBJECT).unwrap();
        let other = (0..r.tables[4].n)
            .map(|i| r.tables[4].at(i).unwrap())
            .find(|&p| w16(COMPOSITE, p).unwrap() == object)
            .unwrap();
        let answer = r.tables[4].at(usize::from(refs.smoke_answer)).unwrap();
        edited.copy_within(answer..answer + 8, other);
        assert_eq!(
            find_click_jni_references(&edited),
            Err(DexError(
                "ambiguous or unsupported click JNI Smoke.answer reference"
            ))
        );
    }

    #[test]
    fn click_jni_requires_private_native_even_when_standalone_jni_allows_public() {
        let refs = find_click_jni_references(COMPOSITE).unwrap();
        let r = Reader::new(COMPOSITE).unwrap();
        let smoke = unique_click_jni_type(&r, NATIVE_UI_SMOKE).unwrap();
        let def = (0..r.tables[5].n)
            .map(|i| r.tables[5].at(i).unwrap())
            .find(|&p| word(COMPOSITE, p).unwrap() == usize::from(smoke))
            .unwrap();
        let data = word(COMPOSITE, def + 24).unwrap();
        let declarations = r.region(0x2000, data, 1).unwrap();
        let mut pos = 0;
        for _ in 0..4 {
            uleb(declarations, &mut pos).unwrap();
        }
        let mut id = 0;
        let mut flags_offset = None;
        for _ in 0..3 {
            id += uleb(declarations, &mut pos).unwrap();
            let at = pos;
            let flags = uleb(declarations, &mut pos).unwrap();
            let code = uleb(declarations, &mut pos).unwrap();
            if id == u32::from(refs.native_answer) {
                assert_eq!((flags, code), (0x10a, 0));
                flags_offset = Some(data + at);
            }
        }
        let mut edited = COMPOSITE.to_vec();
        edited[flags_offset.unwrap()] = 0x89; // 0x109 public static native
        assert_eq!(
            find_static_native_i32(&edited, NATIVE_UI_SMOKE, "nativeAnswer"),
            Ok(refs.native_answer)
        );
        assert_eq!(
            find_click_jni_references(&edited),
            Err(DexError(
                "expected one private static native click JNI Smoke.nativeAnswer(I)I declaration"
            ))
        );
    }
}

#[cfg(test)]
mod click_reference_tests {
    use super::*;

    const FIXTURE: &[u8] = include_bytes!("../fixtures/signed_click/classes.dex");

    #[test]
    fn standard_d8_click_binds_real_encoded_fields_methods_and_ui_symbols() {
        let refs = find_click_references(FIXTURE, CLICK_LAUNCHER).unwrap();
        let r = Reader::new(FIXTURE).unwrap();
        assert_eq!(
            refs.activity,
            find_activity_lifecycle(FIXTURE, CLICK_LAUNCHER).unwrap()
        );
        assert_eq!(
            [
                refs.button_field,
                refs.count_field,
                refs.button_ctor,
                refs.set_on_click_listener,
                refs.set_text,
                refs.on_click_id,
                refs.set_content_view,
                refs.integer_to_string
            ],
            [0, 1, 2, 3, 4, 6, 8, 9],
        );
        assert!(
            r.same_type(usize::from(refs.button_type), CLICK_BUTTON)
                .unwrap()
        );
        assert!(r.same_string(usize::from(refs.zero_string), "0").unwrap());
        assert_eq!(refs.activity.on_create.code[11], refs.zero_string);
        assert_eq!(refs.on_click.code[1], refs.button_field);
        assert_eq!(refs.on_click.code[6], refs.count_field);
        assert_eq!(refs.on_click.code[10], refs.count_field);
        assert_eq!(refs.on_click.code[12], refs.integer_to_string);
        assert_eq!(refs.on_click.code[16], refs.set_text);
    }

    #[test]
    fn click_requires_the_encoded_private_fields_and_exact_listener() {
        let refs = find_click_references(FIXTURE, CLICK_LAUNCHER).unwrap();
        let r = Reader::new(FIXTURE).unwrap();
        let def = r.tables[5].at(0).unwrap();
        let interfaces = word(FIXTURE, def + 12).unwrap();
        let data_off = word(FIXTURE, def + 24).unwrap();
        let mut b = FIXTURE.to_vec();
        b[interfaces + 4..interfaces + 6].copy_from_slice(&refs.button_type.to_le_bytes());
        assert_eq!(
            find_click_references(&b, CLICK_LAUNCHER),
            Err(DexError("expected sole View.OnClickListener interface"))
        );
        b.copy_from_slice(FIXTURE);
        let mut flags_at = data_off;
        for _ in 0..5 {
            uleb(FIXTURE, &mut flags_at).unwrap();
        }
        assert_eq!(b[flags_at], 2);
        b[flags_at] = 1;
        assert_eq!(
            find_click_references(&b, CLICK_LAUNCHER),
            Err(DexError("expected a private click instance field"))
        );
    }

    #[test]
    fn click_does_not_accept_duplicate_refs_or_wrong_actual_integer_prototype() {
        let refs = find_click_references(FIXTURE, CLICK_LAUNCHER).unwrap();
        let r = Reader::new(FIXTURE).unwrap();
        let setter = r.tables[4].at(usize::from(refs.set_content_view)).unwrap();
        let source = r.tables[4]
            .at(usize::from(refs.activity.super_on_create))
            .unwrap();
        let mut b = FIXTURE.to_vec();
        b.copy_within(setter..setter + 8, source);
        assert_eq!(
            find_click_references(&b, CLICK_LAUNCHER),
            Err(DexError("duplicate exact click method reference"))
        );
        b.copy_from_slice(FIXTURE);
        let integer = r.tables[4].at(usize::from(refs.integer_to_string)).unwrap();
        let proto = r.tables[2]
            .at(usize::from(w16(FIXTURE, integer + 2).unwrap()))
            .unwrap();
        let args = word(FIXTURE, proto + 8).unwrap();
        b[args + 4..args + 6].copy_from_slice(&refs.button_type.to_le_bytes());
        assert_eq!(
            find_click_references(&b, CLICK_LAUNCHER),
            Err(DexError("missing exact click method reference"))
        );
    }
}

const NATIVE_UI_LAUNCHER: &str = "Lcom/example/nativefixture/MainActivity;";
const NATIVE_UI_SMOKE: &str = "Lcom/example/nativefixture/Smoke;";

/// The file-local IDs admitted in the closed signed-JNI TextView profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NativeUiReferences {
    pub(crate) ui: UiReferences,
    pub(crate) smoke_answer: u16,
    pub(crate) integer_to_string: u16,
}

/// Resolve two exact static call targets in the same DEX as the launcher,
/// with the same inherited TextView owner proof as the ordinary UI profile.
/// Smoke.answer must be a valid, public static ()I declaration, and neither
/// Integer nor String may be supplied by this DEX as an app class.
pub(crate) fn find_native_ui_references(
    dex: &[u8],
    launcher_descriptor: &str,
) -> Result<NativeUiReferences, DexError> {
    check(
        launcher_descriptor == NATIVE_UI_LAUNCHER,
        "unsupported native UI launcher",
    )?;
    let r = Reader::new(dex)?;
    let ui = read_textview_references(&r, Some(launcher_descriptor))?;
    let string = |id: usize| {
        ui.strings
            .get(id)
            .map(|s| s.1.as_str())
            .ok_or(DexError("native UI string ID outside table"))
    };
    let wanted_types = [NATIVE_UI_SMOKE, INTEGER, STRING, "I"];
    let mut selected_types = [None; 4];
    for i in 0..r.tables[1].n {
        let descriptor = string(word(dex, r.tables[1].at(i)?)?)?;
        if let Some(k) = wanted_types.iter().position(|&v| v == descriptor) {
            check(
                selected_types[k].replace(i as u16).is_none(),
                "duplicate native UI type ID",
            )?;
        }
    }
    let [Some(smoke), Some(integer), Some(java_string), Some(int)] = selected_types else {
        return Err(DexError("missing native UI exact types"));
    };
    for i in 0..r.tables[5].n {
        let p = r.tables[5].at(i)?;
        let owner = word(dex, p)?;
        check(
            ![integer, java_string, int]
                .iter()
                .any(|&ty| owner == usize::from(ty)),
            "native UI framework type redefined",
        )?;
    }

    // This existing verifier requires the real, direct encoded declaration,
    // the exact ()I prototype, a concrete public static body, and no clinit.
    find_linked_static_i32_method(dex, NATIVE_UI_SMOKE, "answer")?;

    let mut smoke_answer = None;
    let mut integer_to_string = None;
    for i in 0..r.tables[4].n {
        let p = r.tables[4].at(i)?;
        let owner = w16(dex, p)?;
        let method_name = string(word(dex, p + 4)?)?;
        let proto_id = usize::from(w16(dex, p + 2)?);
        if owner == smoke && method_name == "answer" && r.matches_proto(proto_id)? {
            // Since the concrete declaration was proven above, requiring a
            // unique exact row also binds this ID to that declaration.
            check(
                smoke_answer.replace(i as u16).is_none(),
                "duplicate Smoke.answer()I method ID",
            )?;
        }
        if owner != integer || method_name != "toString" {
            continue;
        }
        let proto = r.tables[2].at(proto_id)?;
        let params = word(dex, proto + 8)?;
        if word(dex, proto + 4)? != usize::from(java_string)
            || string(word(dex, proto)?)? != "LI"
            || params == 0
        {
            continue;
        }
        let list = r.region(0x1001, params, 4)?;
        if word(list, 0)? != 1 || w16(list, 4)? != int {
            continue;
        }
        check(
            integer_to_string.replace(i as u16).is_none(),
            "duplicate Integer.toString(I)String method ID",
        )?;
    }

    let smoke_answer = smoke_answer.ok_or(DexError("missing exact Smoke.answer()I ID"))?;
    let integer_to_string =
        integer_to_string.ok_or(DexError("missing exact Integer.toString(I)String ID"))?;
    Ok(NativeUiReferences {
        ui,
        smoke_answer,
        integer_to_string,
    })
}

#[cfg(test)]
mod native_ui_reference_tests {
    use super::*;

    const FIXTURE: &[u8] = include_bytes!("../fixtures/signed_ui_jni/classes.dex");

    #[test]
    fn d8_declared_method_and_integer_conversion_match_real_guest_use() {
        let refs = find_native_ui_references(FIXTURE, NATIVE_UI_LAUNCHER).unwrap();
        let methods = find_activity_lifecycle(FIXTURE, NATIVE_UI_LAUNCHER).unwrap();
        let words = methods.on_create.code;
        assert_eq!(
            refs.ui,
            find_textview_references_for_activity(FIXTURE, NATIVE_UI_LAUNCHER).unwrap()
        );
        assert_eq!((refs.smoke_answer, refs.integer_to_string), (8, 10));
        assert_eq!(&words[8..12], &[0x0071, refs.smoke_answer, 0, 0x000a]);
        assert_eq!(&words[12..16], &[0x1071, refs.integer_to_string, 0, 0x000c]);
        assert_eq!(words[20], refs.ui.set_content_view);
        assert_eq!(
            find_native_ui_references(FIXTURE, NATIVE_UI_SMOKE),
            Err(DexError("unsupported native UI launcher"))
        );
    }

    #[test]
    fn native_ui_never_binds_a_reference_only_smoke_method() {
        let r = Reader::new(FIXTURE).unwrap();
        let mut edited = FIXTURE.to_vec();
        let def = (0..r.tables[5].n)
            .map(|i| r.tables[5].at(i).unwrap())
            .find(|&p| {
                r.same_type(word(FIXTURE, p).unwrap(), NATIVE_UI_SMOKE)
                    .unwrap()
            })
            .unwrap();
        edited[def + 24..def + 28].fill(0);
        assert_eq!(
            find_native_ui_references(&edited, NATIVE_UI_LAUNCHER),
            Err(DexError("linked declaring class has no code"))
        );
    }

    #[test]
    fn native_ui_rejects_duplicate_refs_wrong_return_and_guest_integer() {
        let refs = find_native_ui_references(FIXTURE, NATIVE_UI_LAUNCHER).unwrap();
        let methods = find_activity_lifecycle(FIXTURE, NATIVE_UI_LAUNCHER).unwrap();
        let r = Reader::new(FIXTURE).unwrap();
        let integer = r.tables[4].at(usize::from(refs.integer_to_string)).unwrap();
        let source = r.tables[4]
            .at(usize::from(methods.super_on_create))
            .unwrap();
        let mut edited = FIXTURE.to_vec();
        edited.copy_within(integer..integer + 8, source);
        assert_eq!(
            find_native_ui_references(&edited, NATIVE_UI_LAUNCHER),
            Err(DexError("duplicate Integer.toString(I)String method ID"))
        );
        edited.copy_from_slice(FIXTURE);
        let proto = r.tables[2]
            .at(usize::from(w16(FIXTURE, integer + 2).unwrap()))
            .unwrap();
        let list = word(FIXTURE, proto + 8).unwrap();
        let int_type = u32::from(w16(FIXTURE, list + 4).unwrap());
        // Preserve the published shorty but change the actual return type.
        edited[proto + 4..proto + 8].copy_from_slice(&int_type.to_le_bytes());
        assert_eq!(
            find_native_ui_references(&edited, NATIVE_UI_LAUNCHER),
            Err(DexError("missing exact Integer.toString(I)String ID"))
        );
        edited.copy_from_slice(FIXTURE);
        let smoke_def = (0..r.tables[5].n)
            .map(|i| r.tables[5].at(i).unwrap())
            .find(|&p| {
                r.same_type(word(FIXTURE, p).unwrap(), NATIVE_UI_SMOKE)
                    .unwrap()
            })
            .unwrap();
        let integer_type = u32::from(w16(FIXTURE, integer).unwrap());
        edited[smoke_def..smoke_def + 4].copy_from_slice(&integer_type.to_le_bytes());
        assert_eq!(
            find_native_ui_references(&edited, NATIVE_UI_LAUNCHER),
            Err(DexError("native UI framework type redefined"))
        );
    }
}

struct PreferenceMethod {
    owner: &'static str,
    name: &'static str,
    shorty: &'static str,
    ret: &'static str,
    args: &'static [&'static str],
}

const PREFERENCE_METHODS: [PreferenceMethod; 6] = [
    PreferenceMethod {
        owner: ACTIVITY,
        name: "getSharedPreferences",
        shorty: "LLI",
        ret: PREFS,
        args: &[STRING, "I"],
    },
    PreferenceMethod {
        owner: PREFS,
        name: "getInt",
        shorty: "ILI",
        ret: "I",
        args: &[STRING, "I"],
    },
    PreferenceMethod {
        owner: PREFS,
        name: "edit",
        shorty: "L",
        ret: EDITOR,
        args: &[],
    },
    PreferenceMethod {
        owner: EDITOR,
        name: "putInt",
        shorty: "LLI",
        ret: EDITOR,
        args: &[STRING, "I"],
    },
    PreferenceMethod {
        owner: EDITOR,
        name: "commit",
        shorty: "Z",
        ret: "Z",
        args: &[],
    },
    PreferenceMethod {
        owner: INTEGER,
        name: "toString",
        shorty: "LI",
        ret: STRING,
        args: &["I"],
    },
];

/// The profile accepts neither overloaded lookalikes nor declarations
/// supplied by a guest class in place of an external framework owner.
pub fn find_preferences_references(dex: &[u8]) -> Result<PreferencesReferences, DexError> {
    let r = Reader::new(dex)?;
    let ui = read_textview_references(&r, None)?;
    let string = |id: usize| {
        ui.strings
            .get(id)
            .map(|s| s.1.as_str())
            .ok_or(DexError("preferences string ID outside table"))
    };
    let mut types = Vec::with_capacity(r.tables[1].n);
    let mut protected = std::collections::BTreeSet::new();
    for i in 0..r.tables[1].n {
        let desc = string(word(dex, r.tables[1].at(i)?)?)?;
        if matches!(
            desc,
            ACTIVITY | PREFS | EDITOR | INTEGER | STRING | "I" | "Z"
        ) {
            check(protected.insert(desc), "duplicate preferences type ID")?;
        }
        types.push(desc);
    }
    let ty = |id: usize| {
        types
            .get(id)
            .copied()
            .ok_or(DexError("preferences type ID outside table"))
    };
    for i in 0..r.tables[5].n {
        let owner = ty(word(dex, r.tables[5].at(i)?)?)?;
        check(
            !protected.contains(owner),
            "preferences framework type redefined",
        )?;
    }

    let mut ids = [None; PREFERENCE_METHODS.len()];
    for i in 0..r.tables[4].n {
        let m = r.tables[4].at(i)?;
        let owner = ty(w16(dex, m)? as usize)?;
        let name = string(word(dex, m + 4)?)?;
        let Some((k, spec)) = PREFERENCE_METHODS
            .iter()
            .enumerate()
            .find(|(_, s)| (s.owner, s.name) == (owner, name))
        else {
            continue;
        };
        let p = r.tables[2].at(w16(dex, m + 2)? as usize)?;
        if string(word(dex, p)?)? != spec.shorty || ty(word(dex, p + 4)?)? != spec.ret {
            continue;
        }
        let off = word(dex, p + 8)?;
        if off == 0 {
            if !spec.args.is_empty() {
                continue;
            }
        } else {
            let list = r.region(0x1001, off, 4)?;
            let n = word(list, 0)?;
            if n != spec.args.len() {
                continue;
            }
            span(list, 4, 2 * n)?;
            let mut same = true;
            for (j, arg) in spec.args.iter().enumerate() {
                same &= ty(w16(list, 4 + j * 2)? as usize)? == *arg;
            }
            if !same {
                continue;
            }
        }
        check(
            ids[k].replace(i as u16).is_none(),
            "duplicate preferences method reference",
        )?;
    }
    let [
        Some(get_shared_preferences),
        Some(get_int),
        Some(edit),
        Some(put_int),
        Some(commit),
        Some(int_to_string),
    ] = ids
    else {
        return Err(DexError("missing exact preferences framework method"));
    };
    Ok(PreferencesReferences {
        ui,
        get_shared_preferences,
        get_int,
        edit,
        put_int,
        commit,
        int_to_string,
    })
}

#[cfg(test)]
mod ui_reference_tests {
    use super::*;
    fn fixture() -> &'static [u8] {
        crate::apk::extract_classes_dex(include_bytes!("../fixtures/textview/textview.apk"))
            .unwrap()
    }
    fn changed(f: impl FnOnce(&Reader<'_>, &mut [u8])) -> Result<UiReferences> {
        let orig = fixture();
        let mut b = orig.to_vec();
        f(&Reader::new(orig).unwrap(), &mut b);
        find_textview_references(&b)
    }
    #[test]
    fn d8_resource_overload_needs_framework_owner_actual_int_void_and_vi_shorty() {
        let dex = crate::apk::read_classes_dex(include_bytes!(
            "../fixtures/resource_ui/resource-ui-A.apk"
        ))
        .unwrap();
        let launcher = "Lcom/example/resourceui/MainActivity;";
        let refs = find_preview_references(&dex, launcher).unwrap();
        assert!(refs.set_text.chars.is_none());
        // A resource-only DEX must not pass the older literal/JNI binding.
        assert!(find_textview_references_for_activity(&dex, launcher).is_err());
        let r = Reader::new(&dex).unwrap();
        let setter = r.tables[4]
            .at(usize::from(refs.set_text.resource.unwrap()))
            .unwrap();
        let proto = r.tables[2]
            .at(usize::from(w16(&dex, setter + 2).unwrap()))
            .unwrap();
        let param = word(&dex, proto + 8).unwrap() + 4;
        let owner = word(&dex, r.tables[5].at(0).unwrap()).unwrap() as u16;
        let ctor = r.tables[4].at(usize::from(refs.textview_ctor)).unwrap();
        let ctor_proto = r.tables[2]
            .at(usize::from(w16(&dex, ctor + 2).unwrap()))
            .unwrap();
        for (at, bytes) in [
            (setter, owner.to_le_bytes().to_vec()), // guest lookalike
            (param, refs.textview_type.to_le_bytes().to_vec()), // VI but not int
            (proto, dex[ctor_proto..ctor_proto + 4].to_vec()), // actual int but shorty VL
            (proto + 4, u32::from(owner).to_le_bytes().to_vec()), // non-void return
        ] {
            let mut b = dex.to_vec();
            b[at..at + bytes.len()].copy_from_slice(&bytes);
            assert!(
                find_preview_references(&b, launcher).is_err(),
                "accepted change at {at}"
            );
        }
        let mut b = dex.to_vec();
        let mut spare = None;
        for i in 0..r.tables[4].n {
            let m = r.tables[4].at(i).unwrap();
            // Replace a non-UI metadata row without removing another required UI setter.
            if r.same_string(word(&dex, m + 4).unwrap(), "onCreate")
                .unwrap()
            {
                spare = Some(m);
                break;
            }
        }
        b.copy_within(setter..setter + 8, spare.unwrap());
        assert_eq!(
            find_preview_references(&b, launcher),
            Err(DexError("duplicate UI method reference"))
        );
    }

    #[test]
    fn resolves_ids_actually_used_by_launcher() {
        let refs = find_textview_references(fixture()).unwrap();
        let code = find_activity_lifecycle(fixture(), "Lcom/example/textview/MainActivity;")
            .unwrap()
            .on_create
            .code;
        assert_eq!(code[4], refs.textview_type);
        assert_eq!(code[6], refs.textview_ctor);
        assert_eq!(code[11], refs.set_text);
        assert_eq!(code[14], refs.set_content_view);
        assert_eq!(code[8] as u8, 0x1a);
        assert_eq!(
            refs.strings[usize::from(code[9])],
            (u32::from(code[9]), "Hello from APK".into())
        );
    }
    const D8_LAUNCHER: &str = "Lcom/example/d8launcher/MainActivity;";
    fn d8_fixture() -> &'static [u8] {
        crate::apk::extract_classes_dex(include_bytes!("../fixtures/d8_launcher/d8-launcher.apk"))
            .unwrap()
    }

    #[test]
    fn resolves_inherited_view_method_only_for_proved_launcher_owner() {
        assert_eq!(
            find_textview_references(d8_fixture()),
            Err(DexError("missing exact UI framework method"))
        );
        let methods = find_activity_lifecycle(d8_fixture(), D8_LAUNCHER).unwrap();
        let refs = find_textview_references_for_activity(d8_fixture(), D8_LAUNCHER).unwrap();
        assert_eq!(methods.on_create.code[14], refs.set_content_view);
        assert_eq!(
            find_textview_references_for_activity(d8_fixture(), "Lcom/example/Other;"),
            Err(DexError("UI launcher not defined"))
        );
        let old = find_textview_references(fixture()).unwrap();
        assert_eq!(
            find_textview_references_for_activity(fixture(), "Lcom/example/textview/MainActivity;"),
            Ok(old)
        );
    }

    #[test]
    fn inherited_alias_rejects_guest_override_and_wrong_superclass() {
        let orig = d8_fixture();
        let refs = find_textview_references_for_activity(orig, D8_LAUNCHER).unwrap();
        let r = Reader::new(orig).unwrap();
        let method = r.tables[4].at(usize::from(refs.set_content_view)).unwrap();
        let row = r.tables[5].at(0).unwrap();
        let owner = word(orig, row).unwrap();
        let mut on_create = None;
        r.visit_members(word(orig, row + 24).unwrap(), owner, |_, m, _, _| {
            if r.same_string(word(orig, m + 4)?, "onCreate")? {
                on_create = Some(m);
            }
            Ok(())
        })
        .unwrap();
        let mut edited = orig.to_vec();
        let on_create = on_create.unwrap();
        // The launcher already owns its onCreate declaration. Give that
        // declaration the exact View setter prototype and name instead.
        edited.copy_within(method + 2..method + 8, on_create + 2);
        assert_eq!(
            find_textview_references_for_activity(&edited, D8_LAUNCHER),
            Err(DexError("launcher declares setContentView(View)V"))
        );
        let proto = r.tables[2]
            .at(usize::from(w16(orig, method + 2).unwrap()))
            .unwrap();
        // Name and actual return/parameter types are the signature. A bogus
        // shorty string cannot make the override safe to ignore.
        edited.copy_within(method + 4..method + 8, proto);
        assert_eq!(
            find_textview_references_for_activity(&edited, D8_LAUNCHER),
            Err(DexError("launcher declares setContentView(View)V"))
        );
        edited.copy_from_slice(orig);
        edited.copy_within(row..row + 4, row + 8);
        assert_eq!(
            find_textview_references_for_activity(&edited, D8_LAUNCHER),
            Err(DexError(
                "expected one concrete UI launcher directly extending Activity"
            ))
        );
    }

    #[test]
    fn rejects_subclass_owner_overload_and_duplicate_entry() {
        let a = find_textview_references(fixture()).unwrap();
        assert!(
            changed(|r, b| {
                let guest = word(b, r.tables[5].at(0).unwrap()).unwrap() as u16;
                let p = r.tables[4].at(a.set_content_view.into()).unwrap();
                b[p..p + 2].copy_from_slice(&guest.to_le_bytes());
            })
            .is_err()
        );
        assert!(
            changed(|r, b| {
                let ctor = r.tables[4].at(a.textview_ctor.into()).unwrap();
                let p = r.tables[4].at(a.set_text.into()).unwrap();
                b.copy_within(ctor + 2..ctor + 4, p + 2); // VL but Context, not CharSequence
            })
            .is_err()
        );
        assert!(
            changed(|r, b| {
                let p = r.tables[4].at(a.set_content_view.into()).unwrap();
                let start = r.tables[4].at(0).unwrap();
                b.copy_within(p..p + 8, start);
            })
            .is_err()
        );
    }
    #[test]
    fn rejects_redefinition_and_invalid_literal_data() {
        let a = find_textview_references(fixture()).unwrap();
        assert!(
            changed(|r, b| {
                let p = r.tables[5].at(0).unwrap();
                b[p..p + 4].copy_from_slice(&u32::from(a.textview_type).to_le_bytes());
            })
            .is_err()
        );
        let label = a
            .strings
            .iter()
            .find(|s| s.1 == "Hello from APK")
            .unwrap()
            .0;
        for (delta, value) in [(1, 0), (1, 0xfe), (15, b'!'), (0, 0x7f)] {
            assert!(
                changed(|r, b| {
                    let p = word(b, r.tables[0].at(label as usize).unwrap()).unwrap();
                    b[p + delta] = value;
                })
                .is_err()
            );
        }
    }
}

#[cfg(test)]
mod preference_reference_tests {
    use super::*;

    fn fixture() -> &'static [u8] {
        crate::apk::extract_classes_dex(include_bytes!("../fixtures/preferences/preferences.apk"))
            .unwrap()
    }
    fn changed(f: impl FnOnce(&Reader<'_>, &mut [u8])) -> Result<PreferencesReferences> {
        let orig = fixture();
        let mut b = orig.to_vec();
        f(&Reader::new(orig).unwrap(), &mut b);
        find_preferences_references(&b)
    }

    #[test]
    fn fixtures_exact_references_match_independent_disassembly() {
        let refs = find_preferences_references(fixture()).unwrap();
        assert_eq!(
            [
                refs.get_shared_preferences,
                refs.get_int,
                refs.edit,
                refs.put_int,
                refs.commit,
                refs.int_to_string
            ],
            [1, 7, 6, 5, 4, 12]
        );
        assert_eq!(refs.ui, find_textview_references(fixture()).unwrap());
        let unrelated =
            crate::apk::extract_classes_dex(include_bytes!("../fixtures/textview/textview.apk"))
                .unwrap();
        assert!(find_preferences_references(unrelated).is_err());
    }

    #[test]
    fn each_method_requires_its_actual_framework_owner() {
        for id in [1, 7, 6, 5, 4, 12] {
            assert!(
                changed(|r, b| {
                    let guest = word(r.b, r.tables[5].at(0).unwrap()).unwrap() as u16;
                    let p = r.tables[4].at(id).unwrap();
                    b[p..p + 2].copy_from_slice(&guest.to_le_bytes());
                })
                .is_err()
            );
        }
    }

    #[test]
    fn shorty_alone_cannot_substitute_argument_or_return_type() {
        for ret in [false, true] {
            assert!(
                changed(|r, b| {
                    let m = r.tables[4].at(1).unwrap(); // getSharedPreferences(String,I)
                    let proto = r.tables[2].at(w16(r.b, m + 2).unwrap() as usize).unwrap();
                    let activity = w16(r.b, m).unwrap();
                    if ret {
                        b[proto + 4..proto + 8].copy_from_slice(&u32::from(activity).to_le_bytes());
                    } else {
                        let list = word(r.b, proto + 8).unwrap();
                        b[list + 4..list + 6].copy_from_slice(&activity.to_le_bytes());
                    }
                })
                .is_err()
            );
        }
    }

    #[test]
    fn duplicate_external_declaration_and_framework_class_definition_rejected() {
        assert!(
            changed(|r, b| {
                let src = r.tables[4].at(4).unwrap();
                let dst = r.tables[4].at(0).unwrap();
                b.copy_within(src..src + 8, dst);
            })
            .is_err()
        );
        assert!(
            changed(|r, b| {
                let editor = w16(r.b, r.tables[4].at(4).unwrap()).unwrap();
                let cls = r.tables[5].at(0).unwrap();
                b[cls..cls + 4].copy_from_slice(&u32::from(editor).to_le_bytes());
            })
            .is_err()
        );
    }
}

/// Resolved, bounded profile for the asynchronous heartbeat test application.
/// IDs come from the guest DEX. Neither the delay values nor the runnable
/// instructions are synthesized here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heartbeat {
    pub activity: AppMethods,
    pub handler_type: u16,
    pub handler_ctor: u16,
    pub tick_type: u16,
    pub tick_ctor: u16,
    pub post_delayed: u16,
    pub runnable: LifecycleMethod,
    pub count_field: u16,
}

impl Reader<'_> {
    fn heartbeat_proto(&self, id: u16, shorty: &str, ret: u16, args: &[u16]) -> Result<bool> {
        let p = self.tables[2].at(usize::from(id))?;
        if !self.same_string(word(self.b, p)?, shorty)? || word(self.b, p + 4)? != usize::from(ret)
        {
            return Ok(false);
        }
        let off = word(self.b, p + 8)?;
        if off == 0 {
            return Ok(args.is_empty());
        }
        let list = self.region(0x1001, off, 4)?;
        let n = word(list, 0)?;
        check(n <= u16::MAX as usize, "oversized heartbeat parameter list")?;
        span(list, 4, n * 2)?;
        if n != args.len() {
            return Ok(false);
        }
        for (j, expected) in args.iter().enumerate() {
            if w16(list, 4 + j * 2)? != *expected {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// Recognizes a narrow Handler/Runnable profile, not general class loading.
/// In particular, the VM can treat Tick.<init> as side-effect-free *only*
/// because we check its actual code calls Object.<init>(this) and returns.
pub fn find_heartbeat(dex: &[u8], activity_class: &str) -> Result<Heartbeat, DexError> {
    const HANDLER: &str = "Landroid/os/Handler;";
    const TICK: &str = "Lcom/example/heartbeat/Tick;";
    const RUNNABLE: &str = "Ljava/lang/Runnable;";
    const OBJECT: &str = "Ljava/lang/Object;";
    let activity = find_activity_lifecycle(dex, activity_class)?;
    let r = Reader::new(dex)?;
    let descriptors = [
        HANDLER,
        TICK,
        RUNNABLE,
        OBJECT,
        "J",
        "Z",
        "V",
        "I",
        ACTIVITY,
        BUNDLE,
        activity_class,
    ];
    let mut types = [None; 11];
    for i in 0..r.tables[1].n {
        for (k, name) in descriptors.iter().enumerate() {
            if r.same_type(i, name)? {
                check(
                    types[k].replace(i as u16).is_none(),
                    "duplicate heartbeat type",
                )?;
            }
        }
    }
    let [
        Some(handler_type),
        Some(tick_type),
        Some(iface),
        Some(object),
        Some(long),
        Some(boolean),
        Some(void),
        Some(int),
        Some(act),
        Some(bundle),
        Some(_launcher),
    ] = types
    else {
        return Err(DexError("missing exact heartbeat type"));
    };
    let mut class_data = None;
    for i in 0..r.tables[5].n {
        let p = r.tables[5].at(i)?;
        let owner = word(dex, p)?;
        check(
            ![
                handler_type,
                iface,
                object,
                long,
                boolean,
                void,
                int,
                act,
                bundle,
            ]
            .iter()
            .any(|id| usize::from(*id) == owner),
            "heartbeat framework class redefined",
        )?;
        if owner != usize::from(tick_type) {
            continue;
        }
        let flags = w32(dex, p + 4)?;
        check(
            flags & 1 != 0 && flags & !(1 | 0x10 | 0x1000) == 0,
            "expected concrete public Tick",
        )?;
        check(
            word(dex, p + 8)? == usize::from(object),
            "expected direct Object superclass",
        )?;
        let ilist = r.region(0x1001, word(dex, p + 12)?, 4)?;
        check(
            word(ilist, 0)? == 1 && w16(ilist, 4)? == iface,
            "Tick must implement Runnable",
        )?;
        check(
            word(dex, p + 28)? == 0,
            "explicit Tick static initializers unsupported",
        )?;
        check(
            class_data.replace(word(dex, p + 24)?).is_none(),
            "duplicate Tick definition",
        )?;
    }
    let data = class_data.ok_or(DexError("missing Tick definition"))?;

    let mut methods = [None; 5];
    for i in 0..r.tables[4].n {
        let m = r.tables[4].at(i)?;
        let owner = w16(dex, m)?;
        let proto = w16(dex, m + 2)?;
        let name = word(dex, m + 4)?;
        let which = if owner == handler_type
            && r.same_string(name, "postDelayed")?
            && r.heartbeat_proto(proto, "ZLJ", boolean, &[iface, long])?
        {
            Some(0)
        } else if owner == tick_type
            && r.same_string(name, "run")?
            && r.heartbeat_proto(proto, "V", void, &[])?
        {
            Some(1)
        } else if [handler_type, tick_type, object].contains(&owner)
            && r.same_string(name, "<init>")?
            && r.heartbeat_proto(proto, "V", void, &[])?
        {
            Some(if owner == handler_type {
                2
            } else if owner == tick_type {
                3
            } else {
                4
            })
        } else {
            None
        };
        if let Some(k) = which {
            check(
                methods[k].replace(i as u16).is_none(),
                "duplicate heartbeat method reference",
            )?;
        }
    }
    let [
        Some(post_delayed),
        Some(run_id),
        Some(handler_ctor),
        Some(tick_ctor),
        Some(object_ctor),
    ] = methods
    else {
        return Err(DexError("missing exact heartbeat method"));
    };
    let mut count_field = None;
    for i in 0..r.tables[3].n {
        let f = r.tables[3].at(i)?;
        if w16(dex, f)? == tick_type
            && w16(dex, f + 2)? == int
            && r.same_string(word(dex, f + 4)?, "count")?
        {
            check(
                count_field.replace(i as u16).is_none(),
                "duplicate Tick.count:I reference",
            )?;
        }
    }
    let count_field = count_field.ok_or(DexError("missing Tick.count:I"))?;
    // This first profile supports just one writable, zero-initialized
    // static field. Verify the field is declared, not merely referenced.
    let cd = r.region(0x2000, data, 1)?;
    let mut cursor = 0;
    check(
        uleb(cd, &mut cursor)? == 1 && uleb(cd, &mut cursor)? == 0,
        "unsupported Tick fields",
    )?;
    let _direct = uleb(cd, &mut cursor)?;
    let _virtual = uleb(cd, &mut cursor)?;
    check(
        uleb(cd, &mut cursor)? == u32::from(count_field),
        "Tick.count must be the declared static field",
    )?;
    let fflags = uleb(cd, &mut cursor)?;
    check(
        fflags & 8 != 0 && fflags & !(0x7 | 8 | 0x1000) == 0 && (fflags & 7).count_ones() <= 1,
        "unsupported Tick.count flags",
    )?;
    let mut run_code = None;
    let mut ctor_code = None;
    r.visit_members(data, usize::from(tick_type), |direct, p, flags, off| {
        check(
            !r.same_string(word(dex, p + 4)?, "<clinit>")?,
            "Tick class initializer unsupported",
        )?;
        let id = (p - r.tables[4].p) / r.tables[4].width;
        if id == usize::from(run_id) {
            check(
                !direct
                    && flags & 7 == 1
                    && flags & !(1 | 0x10 | 0x0800 | 0x1000) == 0
                    && off != 0
                    && run_code.replace(off).is_none(),
                "expected public concrete Tick.run()V",
            )?;
        } else if id == usize::from(tick_ctor) {
            check(
                direct
                    && flags & 0x10001 == 0x10001
                    && flags & !(0x10001 | 0x0800 | 0x1000) == 0
                    && off != 0
                    && ctor_code.replace(off).is_none(),
                "expected public direct Tick constructor",
            )?;
        }
        Ok(())
    })?;
    let ctor = r.concrete_code(
        ctor_code.ok_or(DexError("missing Tick constructor body"))?,
        1,
        1,
    )?;
    let receiver = ctor.registers - 1;
    check(
        receiver < 16 && ctor.code == [0x1070, object_ctor, receiver, 0x000e],
        "unsupported Tick constructor body",
    )?;
    let runnable = r.concrete_code(run_code.ok_or(DexError("missing Tick.run body"))?, 1, 0)?;
    Ok(Heartbeat {
        activity,
        handler_type,
        handler_ctor,
        tick_type,
        tick_ctor,
        post_delayed,
        runnable,
        count_field,
    })
}

#[cfg(test)]
mod heartbeat_reference_tests {
    use super::*;

    const MAIN: &str = "Lcom/example/heartbeat/MainActivity;";
    fn fixture() -> &'static [u8] {
        crate::apk::extract_classes_dex(include_bytes!("../fixtures/heartbeat/heartbeat.apk"))
            .unwrap()
    }
    fn change(f: impl FnOnce(&Reader<'_>, &Heartbeat, &mut [u8])) -> Result<Heartbeat> {
        let src = fixture();
        let r = Reader::new(src)?;
        let h = find_heartbeat(src, MAIN)?;
        let mut b = src.to_vec();
        f(&r, &h, &mut b);
        find_heartbeat(&b, MAIN)
    }
    fn tick_def(r: &Reader<'_>, h: &Heartbeat) -> usize {
        (0..r.tables[5].n)
            .map(|i| r.tables[5].at(i).unwrap())
            .find(|&p| word(r.b, p).unwrap() == usize::from(h.tick_type))
            .unwrap()
    }

    #[test]
    fn resolves_actual_heartbeat_package_and_leaf_with_zero_outs() {
        let h = find_heartbeat(fixture(), MAIN).unwrap();
        assert_ne!(h.handler_type, h.tick_type);
        assert_ne!(h.tick_ctor, h.handler_ctor);
        assert_eq!(h.runnable.registers, 2);
        assert_eq!(h.runnable.incoming, 1);
        assert_eq!(
            h.runnable.code,
            [0x60, h.count_field, 0xd8, 0x100, 0x67, h.count_field, 0x0e]
        );
        assert!(
            h.activity
                .on_create
                .code
                .windows(3)
                .any(|op| op[0] == 0x406e && op[1] == h.post_delayed)
        );
        assert!(find_heartbeat(fixture(), "Lcom/example/other/MainActivity;").is_err());
    }
    #[test]
    fn rejects_post_borrowed_from_tick_and_equal_shorty_with_wrong_reference_type() {
        assert!(
            change(|r, h, b| {
                let m = r.tables[4].at(usize::from(h.post_delayed)).unwrap();
                b[m..m + 2].copy_from_slice(&h.tick_type.to_le_bytes());
            })
            .is_err()
        );
        assert!(
            change(|r, h, b| {
                let m = r.tables[4].at(usize::from(h.post_delayed)).unwrap();
                let p = r.tables[2].at(w16(r.b, m + 2).unwrap() as usize).unwrap();
                let l = word(r.b, p + 8).unwrap();
                b[l + 4..l + 6].copy_from_slice(&h.tick_type.to_le_bytes());
            })
            .is_err()
        );
    }
    #[test]
    fn rejects_wrong_interface_and_static_initializer_and_field_flags() {
        assert!(
            change(|r, h, b| {
                let l = word(r.b, tick_def(r, h) + 12).unwrap();
                b[l + 4..l + 6].copy_from_slice(&h.handler_type.to_le_bytes());
            })
            .is_err()
        );
        assert!(
            change(|r, h, b| {
                let p = tick_def(r, h);
                b[p + 28..p + 32].copy_from_slice(&1u32.to_le_bytes());
            })
            .is_err()
        );
        assert!(
            change(|r, h, b| {
                let mut q = word(r.b, tick_def(r, h) + 24).unwrap();
                for _ in 0..5 {
                    uleb(r.b, &mut q).unwrap();
                }
                b[q] = 1; // member in static group but no ACC_STATIC flag
            })
            .is_err()
        );
    }
    #[test]
    fn constructor_cannot_stand_in_for_object_init_without_proof() {
        assert!(
            change(|r, h, b| {
                let data = word(r.b, tick_def(r, h) + 24).unwrap();
                r.visit_members(data, h.tick_type as usize, |_, m, _, off| {
                    if m == r.tables[4].at(h.tick_ctor as usize)? {
                        b[off + 18..off + 20].copy_from_slice(&h.handler_ctor.to_le_bytes());
                    }
                    Ok(())
                })
                .unwrap();
            })
            .is_err()
        );
    }
}

// Exact metadata for the first-party 7K profile. This is not a general Binder
// resolver. ID fields describe declarations; they do not prove any call ran.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BinderActivityMetadata {
    pub activity: AppMethods,
    pub service: ServiceMethods,
    pub intent_type: u16,
    pub service_type: u16,
    pub connection_type: u16,
    pub binder_type: u16,
    pub intent_ctor: u16,
    pub connection_ctor: u16,
    pub binder_ctor: u16,
    pub bind_service: u16,
    pub binder_super_ctor: u16,
    pub object_ctor: u16,
    pub connection_constructor: LifecycleMethod,
    pub binder_constructor: LifecycleMethod,
    pub on_transact: LifecycleMethod,
    pub descriptor_string: u16,
    pub enforce_interface: u16,
    pub read_int: u16,
    pub write_no_exception: u16,
    pub write_int: u16,
    pub write_string: u16,
    pub binder_super_transact: u16,
    pub mix: u16,
}

const BA_MAIN: &str = "Lcom/example/binderactivity/MainActivity;";
const BA_SERVICE: &str = "Lcom/example/binderactivity/EchoService;";
const BA_CONNECTION: &str = "Lcom/example/binderactivity/EchoConnection;";
const BA_BINDER: &str = "Lcom/example/binderactivity/EchoBinder;";
const BA_TOKEN: &str = "com.example.binderactivity.IEcho";
const BA_BINDER_FRAMEWORK: &str = "Landroid/os/Binder;";
const BA_INTERFACE: &str = "Landroid/content/ServiceConnection;";
const BA_PARCEL: &str = "Landroid/os/Parcel;";
const BA_STRING: &str = "Ljava/lang/String;";

impl Reader<'_> {
    fn binder_type_id(&self, want: &str) -> Result<u16> {
        let mut found = None;
        for i in 0..self.tables[1].n {
            if self.same_type(i, want)? {
                check(
                    found.replace(i as u16).is_none(),
                    "ambiguous Binder type ID",
                )?;
            }
        }
        found.ok_or(DexError("missing Binder type ID"))
    }

    fn binder_method_id(
        &self,
        owner: u16,
        name: &str,
        shorty: &str,
        ret: &str,
        args: &[&str],
    ) -> Result<u16> {
        let mut found = None;
        for i in 0..self.tables[4].n {
            let m = self.tables[4].at(i)?;
            if w16(self.b, m)? == owner
                && self.same_string(word(self.b, m + 4)?, name)?
                && self.matches_exact_proto(w16(self.b, m + 2)? as usize, shorty, ret, args)?
            {
                check(
                    found.replace(i as u16).is_none(),
                    "ambiguous Binder method reference",
                )?;
            }
        }
        found.ok_or(DexError("missing exact Binder method reference"))
    }

    // All four types must be concrete and have precisely the specified direct
    // parent and interfaces. Reject shadow definitions, including framework types.
    fn binder_class(&self, ty: u16, parent: u16, interface: Option<u16>) -> Result<usize> {
        let mut found = None;
        for i in 0..self.tables[5].n {
            let p = self.tables[5].at(i)?;
            if word(self.b, p)? != ty as usize {
                continue;
            }
            let flags = w32(self.b, p + 4)?;
            check(
                flags == 0x11 && word(self.b, p + 8)? == parent as usize,
                "wrong Binder class flags or superclass",
            )?;
            let ifaces = word(self.b, p + 12)?;
            if let Some(want) = interface {
                let list = self.region(0x1001, ifaces, 4)?;
                check(
                    word(list, 0)? == 1 && w16(list, 4)? == want,
                    "wrong Binder class interfaces",
                )?;
            } else {
                check(ifaces == 0, "unexpected Binder class interfaces")?;
            }
            let data = word(self.b, p + 24)?;
            check(
                data != 0 && found.replace(data).is_none(),
                "duplicate or empty Binder class",
            )?;
        }
        found.ok_or(DexError("missing Binder class"))
    }

    // Return only a concrete member with this exact declaration and dispatch.
    // Some connection callbacks use try/finally in D8 output: this check
    // identifies their declarations, but does not extract or execute handlers.
    fn binder_member(
        &self,
        data: usize,
        owner: u16,
        method: u16,
        flags: u32,
        direct: bool,
    ) -> Result<usize> {
        let target = self.tables[4].at(method as usize)?;
        let mut off = None;
        self.visit_members(data, owner as usize, |d, row, f, code| {
            check(
                !self.same_string(word(self.b, row + 4)?, "<clinit>")?,
                "Binder class initializer unsupported",
            )?;
            if row == target {
                check(
                    d == direct && f == flags && code != 0 && off.replace(code).is_none(),
                    "invalid Binder member dispatch, flags or body",
                )?;
            }
            Ok(())
        })?;
        let pos = off.ok_or(DexError("Binder method has no definition"))?;
        span(self.region(0x2001, pos, 4)?, 0, 16)?;
        Ok(pos)
    }
}

/// Resolve owned Binder/ServiceConnection declarations and exact typed call
/// IDs against DEX tables, not compiler-specific method or type indices.
pub fn find_binder_activity_metadata(dex: &[u8]) -> Result<BinderActivityMetadata, DexError> {
    let r = Reader::new(dex)?;
    read_binder_activity_metadata(&r, false)
}

fn validate_binder_profile_tables(r: &Reader<'_>) -> Result<()> {
    // Fixed, small teaching fixture, not an arbitrary application. These caps
    // also bound the work for the repeated exact-reference scans below.
    check(
        r.tables[5].n == 4 && r.tables[..5].iter().all(|t| t.n <= 256),
        "unexpected Binder profile table sizes",
    )
}

fn read_binder_activity_metadata(r: &Reader<'_>, ui: bool) -> Result<BinderActivityMetadata> {
    validate_binder_profile_tables(r)?;
    let dex = r.b;
    let main = r.binder_type_id(BA_MAIN)?;
    let service_type = r.binder_type_id(BA_SERVICE)?;
    let connection_type = r.binder_type_id(BA_CONNECTION)?;
    let binder_type = r.binder_type_id(BA_BINDER)?;
    let object = r.binder_type_id(OBJECT)?;
    let intent_type = r.binder_type_id(INTENT)?;
    let fw_binder = r.binder_type_id(BA_BINDER_FRAMEWORK)?;
    let parcel = r.binder_type_id(BA_PARCEL)?;
    let launcher_iface = ui.then(|| r.binder_type_id(CLICK_LISTENER)).transpose()?;
    let owner = r.binder_class(main, r.binder_type_id(ACTIVITY)?, launcher_iface)?;
    if !ui {
        // No UI fields or handlers can be smuggled into the old profile by
        // stripping the launcher interface from an otherwise different DEX.
        let row = r.binder_ui_class_row(main)?;
        check(
            word(dex, row + 28)? == 0,
            "unexpected Binder launcher static values",
        )?;
        let data = r.region(0x2000, owner, 1)?;
        let mut p = 0;
        let counts = [
            uleb(data, &mut p)?,
            uleb(data, &mut p)?,
            uleb(data, &mut p)?,
            uleb(data, &mut p)?,
        ];
        check(
            counts == [0, 0, 1, 1],
            "unexpected plain Binder launcher members",
        )?;
    }
    r.binder_class(service_type, r.binder_type_id(SERVICE)?, None)?;
    let connection = r.binder_class(
        connection_type,
        object,
        Some(r.binder_type_id(BA_INTERFACE)?),
    )?;
    let binder = r.binder_class(binder_type, fw_binder, None)?;
    let ctor = |ty| r.binder_method_id(ty, "<init>", "V", "V", &[]);
    let connection_ctor = ctor(connection_type)?;
    let binder_ctor = ctor(binder_type)?;
    let object_ctor = ctor(object)?;
    let binder_super_ctor = ctor(fw_binder)?;
    let intent_ctor = r.binder_method_id(
        intent_type,
        "<init>",
        "VLL",
        "V",
        &["Landroid/content/Context;", "Ljava/lang/Class;"],
    )?;
    let bind_service = r.binder_method_id(
        main,
        "bindService",
        "ZLLI",
        "Z",
        &[INTENT, BA_INTERFACE, "I"],
    )?;
    let bind_row = r.tables[4].at(bind_service as usize)?;
    // D8 names the launcher as the receiver owner of the inherited call.
    // A guest override would change dispatch and is not modeled here.
    r.visit_members(owner, main as usize, |_, row, _, _| {
        check(row != bind_row, "guest bindService override unsupported")
    })?;
    let transact_args = ["I", BA_PARCEL, BA_PARCEL, "I"];
    let txn = |ty| r.binder_method_id(ty, "onTransact", "ZILLI", "Z", &transact_args);
    let mut descriptor_string = None;
    for i in 0..r.tables[0].n {
        if r.same_string(i, BA_TOKEN)? {
            check(
                descriptor_string.replace(i as u16).is_none(),
                "ambiguous Binder descriptor literal",
            )?;
        }
    }
    let descriptor_string =
        descriptor_string.ok_or(DexError("missing Binder descriptor literal"))?;
    let mix = r.binder_method_id(binder_type, "mix", "II", "I", &["I"])?;
    let connected = r.binder_method_id(
        connection_type,
        "onServiceConnected",
        "VLL",
        "V",
        &["Landroid/content/ComponentName;", IBINDER],
    )?;
    let disconnected = r.binder_method_id(
        connection_type,
        "onServiceDisconnected",
        "VL",
        "V",
        &["Landroid/content/ComponentName;"],
    )?;
    r.binder_member(connection, connection_type, connected, 1, false)?;
    r.binder_member(connection, connection_type, disconnected, 1, false)?;
    r.binder_member(binder, binder_type, mix, 9, true)?;
    let ctor_body =
        |data, owner, id| r.concrete_code(r.binder_member(data, owner, id, 0x10001, true)?, 1, 1);
    Ok(BinderActivityMetadata {
        activity: find_activity_lifecycle(dex, BA_MAIN)?,
        service: find_service_methods(dex, BA_SERVICE)?,
        intent_type,
        service_type,
        connection_type,
        binder_type,
        intent_ctor,
        bind_service,
        connection_ctor,
        binder_ctor,
        binder_super_ctor,
        object_ctor,
        connection_constructor: ctor_body(connection, connection_type, connection_ctor)?,
        binder_constructor: ctor_body(binder, binder_type, binder_ctor)?,
        on_transact: r.concrete_code(
            r.binder_member(binder, binder_type, txn(binder_type)?, 4, false)?,
            5,
            5,
        )?,
        descriptor_string,
        mix,
        enforce_interface: r.binder_method_id(
            parcel,
            "enforceInterface",
            "VL",
            "V",
            &[BA_STRING],
        )?,
        read_int: r.binder_method_id(parcel, "readInt", "I", "I", &[])?,
        write_no_exception: r.binder_method_id(parcel, "writeNoException", "V", "V", &[])?,
        write_int: r.binder_method_id(parcel, "writeInt", "VI", "V", &["I"])?,
        write_string: r.binder_method_id(parcel, "writeString", "VL", "V", &[BA_STRING])?,
        binder_super_transact: txn(fw_binder)?,
    })
}

#[cfg(test)]
mod binder_activity_metadata_tests {
    use super::*;

    fn fixture() -> Vec<u8> {
        crate::apk::read_classes_dex(include_bytes!(
            "../fixtures/binder_activity/binder-activity.apk"
        ))
        .unwrap()
        .into_owned()
    }

    fn class_row(r: &Reader<'_>, desc: &str) -> usize {
        let id = usize::from(r.binder_type_id(desc).unwrap());
        (0..r.tables[5].n)
            .map(|i| r.tables[5].at(i).unwrap())
            .find(|p| word(r.b, *p).unwrap() == id)
            .unwrap()
    }

    fn mutation(dex: &[u8], pos: usize, value: &[u8], error: &str) {
        let mut copy = dex.to_vec();
        copy[pos..pos + value.len()].copy_from_slice(value);
        assert_eq!(find_binder_activity_metadata(&copy).unwrap_err().0, error);
    }

    #[test]
    fn real_d8_fixture_resolves_typed_dalvik_references() {
        let dex = fixture();
        let m = find_binder_activity_metadata(&dex).unwrap();
        assert_eq!(m.activity.on_create.incoming, 2);
        assert_eq!(m.service.on_bind.incoming, 2);
        assert_eq!(m.on_transact.incoming, 5);
        // D8 emits invoke-direct followed by return-void in these two
        // constructors. The target IDs must be the resolved framework owners.
        assert_eq!(
            m.connection_constructor.code,
            [0x1070, m.object_ctor, 0, 0x000e]
        );
        assert_eq!(
            m.binder_constructor.code,
            [0x1070, m.binder_super_ctor, 0, 0x000e]
        );
    }

    #[test]
    fn require_expected_concrete_class_and_sole_interface() {
        let dex = fixture();
        let r = Reader::new(&dex).unwrap();
        let b = class_row(&r, BA_BINDER);
        let c = class_row(&r, BA_CONNECTION);
        let object = r.binder_type_id(OBJECT).unwrap();
        let list = word(&dex, c + 12).unwrap();
        mutation(
            &dex,
            b + 8,
            &u32::from(object).to_le_bytes(),
            "wrong Binder class flags or superclass",
        );
        mutation(
            &dex,
            c + 4,
            &0x611u32.to_le_bytes(),
            "wrong Binder class flags or superclass",
        );
        mutation(
            &dex,
            list + 4,
            &object.to_le_bytes(),
            "wrong Binder class interfaces",
        );
        mutation(
            &dex,
            b + 12,
            &(list as u32).to_le_bytes(),
            "unexpected Binder class interfaces",
        );
    }

    #[test]
    fn reject_wrong_invoke_owner_signature_or_interface_callback() {
        let dex = fixture();
        let r = Reader::new(&dex).unwrap();
        let m = find_binder_activity_metadata(&dex).unwrap();
        let bind_row = r.tables[4].at(m.bind_service as usize).unwrap();
        let ctor_row = r.tables[4].at(m.intent_ctor as usize).unwrap();
        let wrong_owner = r.binder_type_id(ACTIVITY).unwrap();
        mutation(
            &dex,
            bind_row,
            &wrong_owner.to_le_bytes(),
            "missing exact Binder method reference",
        );
        mutation(
            &dex,
            bind_row + 2,
            &dex[ctor_row + 2..ctor_row + 4],
            "missing exact Binder method reference",
        );
        let callback = r
            .binder_method_id(
                m.connection_type,
                "onServiceDisconnected",
                "VL",
                "V",
                &["Landroid/content/ComponentName;"],
            )
            .unwrap();
        let cb = r.tables[4].at(callback as usize).unwrap();
        mutation(
            &dex,
            cb + 2,
            &dex[ctor_row + 2..ctor_row + 4],
            "missing exact Binder method reference",
        );
        let proto = r.tables[2]
            .at(w16(&dex, bind_row + 2).unwrap() as usize)
            .unwrap();
        let params = word(&dex, proto + 8).unwrap();
        mutation(
            &dex,
            params + 6,
            &m.service_type.to_le_bytes(),
            "missing exact Binder method reference",
        );
    }

    #[test]
    fn unrelated_owned_service_apk_is_not_binding_profile() {
        let dex = crate::apk::read_classes_dex(include_bytes!(
            "../fixtures/private_service/private-service.apk"
        ))
        .unwrap();
        assert_eq!(
            find_binder_activity_metadata(&dex).unwrap_err().0,
            "unexpected Binder profile table sizes"
        );
    }
}

/// The owned client's concrete methods and DEX-local references. The matching
/// VM verifies operand types, method dispatch and exception execution; this
/// extractor verifies declarations and code/exception table framing only.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BinderCallbackMetadata {
    pub round_trip: BinderCatchMethod,
    pub on_service_connected: BinderCatchMethod,
    pub on_service_disconnected: BinderCatchMethod,
    pub connection_type: u16,
    pub component_type: u16,
    pub ibinder_type: u16,
    pub parcel_type: u16,
    pub remote_exception_type: u16,
    pub illegal_state_type: u16,
    pub descriptor_string: u16,
    pub round_trip_id: u16,
    pub last_reply_field: u16,
    pub obtain: u16,
    pub write_interface_token: u16,
    pub write_int: u16,
    pub transact: u16,
    pub read_exception: u16,
    pub read_int: u16,
    pub recycle: u16,
    pub remote_exception_ctor: u16,
    pub illegal_state_ctor: u16,
    pub remote_failure_string: u16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BinderCatchMethod {
    pub method: LifecycleMethod,
    pub tries: Vec<BinderTry>,
}

/// Half-open protected interval in DEX code units.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BinderTry {
    pub start: usize,
    pub end: usize,
    pub handlers: Vec<BinderHandler>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BinderHandler {
    /// A DEX-local catch type, or None for an encoded catch-all.
    pub type_id: Option<u16>,
    /// Instruction start in DEX code units.
    pub target: usize,
}

const BA_COMPONENT: &str = "Landroid/content/ComponentName;";
const BA_REMOTE: &str = "Landroid/os/RemoteException;";
const BA_ILLEGAL_STATE: &str = "Ljava/lang/IllegalStateException;";
const BA_REMOTE_FAILURE: &str = "Owned echo transaction rejected";
const BINDER_CALLBACK_MAX_UNITS: usize = 128;
const BINDER_CALLBACK_MAX_REGISTERS: u16 = 16;

/// Read the actual bounded code items and handler tables of the owned
/// ServiceConnection, checking the precise incoming and outgoing ABI shape.
/// No branch, handler or finally path is executed by this function.
pub fn find_binder_callback_metadata(dex: &[u8]) -> Result<BinderCallbackMetadata, DexError> {
    // Reuse the exact class set and Activity/Service/Connection shape of 7K.
    let anchor = find_supported_binder_component_metadata(dex)?;
    let r = Reader::new(dex)?;
    let connection_type = anchor.connection_type;
    let data = r.binder_class(
        connection_type,
        r.binder_type_id(OBJECT)?,
        Some(r.binder_type_id(BA_INTERFACE)?),
    )?;
    let component_type = r.binder_type_id(BA_COMPONENT)?;
    let ibinder_type = r.binder_type_id(IBINDER)?;
    let parcel_type = r.binder_type_id(BA_PARCEL)?;
    let remote_exception_type = r.binder_type_id(BA_REMOTE)?;
    let illegal_state_type = r.binder_type_id(BA_ILLEGAL_STATE)?;
    let round_trip_id =
        r.binder_method_id(connection_type, "roundTrip", "ILI", "I", &[IBINDER, "I"])?;
    let connected = r.binder_method_id(
        connection_type,
        "onServiceConnected",
        "VLL",
        "V",
        &[BA_COMPONENT, IBINDER],
    )?;
    let disconnected = r.binder_method_id(
        connection_type,
        "onServiceDisconnected",
        "VL",
        "V",
        &[BA_COMPONENT],
    )?;
    let code_items = r.binder_callback_code_offsets()?;
    let code_item = |id, flags, direct| -> Result<&[u8]> {
        let pos = r.binder_member(data, connection_type, id, flags, direct)?;
        let mut code = r.region(0x2001, pos, 4)?;
        if let Some(next) = code_items.iter().copied().find(|offset| *offset > pos) {
            code = &code[..next - pos];
        }
        Ok(code)
    };
    Ok(BinderCallbackMetadata {
        round_trip: read_binder_catch_code(
            code_item(round_trip_id, 9, true)?,
            &r,
            2,
            5,
            Some((2, None)),
        )?,
        on_service_connected: read_binder_catch_code(
            code_item(connected, 1, false)?,
            &r,
            3,
            2,
            Some((1, Some(remote_exception_type))),
        )?,
        on_service_disconnected: read_binder_catch_code(
            code_item(disconnected, 1, false)?,
            &r,
            2,
            0,
            None,
        )?,
        connection_type,
        component_type,
        ibinder_type,
        parcel_type,
        remote_exception_type,
        illegal_state_type,
        descriptor_string: anchor.descriptor_string,
        round_trip_id,
        last_reply_field: r.binder_last_reply(data, connection_type)?,
        obtain: r.binder_method_id(parcel_type, "obtain", "L", BA_PARCEL, &[])?,
        write_interface_token: r.binder_method_id(
            parcel_type,
            "writeInterfaceToken",
            "VL",
            "V",
            &[BA_STRING],
        )?,
        write_int: anchor.write_int,
        transact: r.binder_method_id(
            ibinder_type,
            "transact",
            "ZILLI",
            "Z",
            &["I", BA_PARCEL, BA_PARCEL, "I"],
        )?,
        read_exception: r.binder_method_id(parcel_type, "readException", "V", "V", &[])?,
        read_int: anchor.read_int,
        recycle: r.binder_method_id(parcel_type, "recycle", "V", "V", &[])?,
        remote_exception_ctor: r.binder_method_id(
            remote_exception_type,
            "<init>",
            "VL",
            "V",
            &[BA_STRING],
        )?,
        illegal_state_ctor: r.binder_method_id(
            illegal_state_type,
            "<init>",
            "VL",
            "V",
            &["Ljava/lang/Throwable;"],
        )?,
        remote_failure_string: r.binder_failure_string()?,
    })
}

impl Reader<'_> {
    // Bound each code_item by the next concrete declaration as well as the
    // code section itself; handler offsets cannot reach into another method.
    fn binder_callback_code_offsets(&self) -> Result<Vec<usize>> {
        let mut offsets = Vec::new();
        for i in 0..self.tables[5].n {
            let row = self.tables[5].at(i)?;
            let owner = word(self.b, row)?;
            let data = word(self.b, row + 24)?;
            self.visit_members(data, owner, |_, _, _, code| {
                check(code != 0, "unexpected non-concrete Binder method")?;
                self.region(0x2001, code, 4)?;
                offsets.push(code);
                Ok(())
            })?;
        }
        offsets.sort_unstable();
        let section = self
            .sections
            .get(&0x2001)
            .ok_or(DexError("missing code section"))?;
        check(
            offsets.len() == section.count
                && offsets.first().copied() == Some(section.start)
                && offsets.windows(2).all(|pair| pair[0] < pair[1]),
            "Binder code items overlap or disagree with map",
        )?;
        Ok(offsets)
    }

    fn binder_last_reply(&self, data: usize, owner: u16) -> Result<u16> {
        let class = (0..self.tables[5].n)
            .find_map(|i| {
                let p = self.tables[5].at(i).ok()?;
                (word(self.b, p).ok()? == owner as usize).then_some(p)
            })
            .ok_or(DexError("missing lastReply declaring class"))?;
        check(
            word(self.b, class + 28)? == 0,
            "unexpected EchoConnection static values",
        )?;
        let class_data = self.region(0x2000, data, 1)?;
        let mut p = 0;
        let sizes = [
            uleb(class_data, &mut p)?,
            uleb(class_data, &mut p)?,
            uleb(class_data, &mut p)?,
            uleb(class_data, &mut p)?,
        ];
        check(sizes == [0, 1, 2, 2], "unexpected EchoConnection members")?;
        let id = uleb(class_data, &mut p)? as usize;
        let flags = uleb(class_data, &mut p)?;
        let row = self.tables[3].at(id)?;
        check(
            flags == 1
                && w16(self.b, row)? == owner
                && self.same_type(usize::from(w16(self.b, row + 2)?), "I")?
                && self.same_string(word(self.b, row + 4)?, "lastReply")?,
            "expected public instance lastReply:I",
        )?;
        // A matching field reference must be unique, even if another row with
        // the same owner/name/prototype would not have its own declaration.
        for i in 0..self.tables[3].n {
            if i != id {
                let other = self.tables[3].at(i)?;
                check(
                    w16(self.b, other)? != owner
                        || !self.same_type(usize::from(w16(self.b, other + 2)?), "I")?
                        || !self.same_string(word(self.b, other + 4)?, "lastReply")?,
                    "ambiguous lastReply reference",
                )?;
            }
        }
        Ok(id as u16)
    }

    fn binder_failure_string(&self) -> Result<u16> {
        let mut found = None;
        for id in 0..self.tables[0].n {
            if self.same_string(id, BA_REMOTE_FAILURE)? {
                check(
                    found.replace(id as u16).is_none(),
                    "ambiguous Binder failure string",
                )?;
            }
        }
        found.ok_or(DexError("missing Binder failure string"))
    }
}

// Boundaries only; control flow, register types, checked exceptions and
// invocation operands are the owning guest VM's responsibility.
fn binder_callback_boundaries(code: &[u16]) -> Result<Vec<bool>> {
    let mut pcs = vec![false; code.len() + 1];
    let mut pc = 0;
    while pc < code.len() {
        pcs[pc] = true;
        let width = match code[pc] as u8 {
            0x0a | 0x0c..=0x0f | 0x12 | 0x27 => 1,
            0x13 | 0x1a | 0x22 | 0x38 | 0x59 => 2,
            0x6e | 0x70..=0x72 => 3,
            _ => return Err(DexError("unsupported Binder callback instruction width")),
        };
        pc += width;
    }
    check(pc == code.len(), "truncated Binder callback instruction")?;
    pcs[pc] = true;
    Ok(pcs)
}

fn read_binder_catch_code(
    bytes: &[u8],
    reader: &Reader<'_>,
    incoming: u16,
    outgoing: u16,
    catch_profile: Option<(usize, Option<u16>)>,
) -> Result<BinderCatchMethod> {
    let registers = w16(bytes, 0)?;
    check(
        (incoming..=BINDER_CALLBACK_MAX_REGISTERS).contains(&registers)
            && w16(bytes, 2)? == incoming
            && w16(bytes, 4)? == outgoing,
        "invalid Binder callback frame",
    )?;
    let tries_count = usize::from(w16(bytes, 6)?);
    check(
        tries_count == catch_profile.map_or(0, |(count, _)| count),
        "wrong Binder callback try count",
    )?;
    let dbg = word(bytes, 8)?;
    if dbg != 0 {
        reader.region(0x2003, dbg, 1)?;
    }
    let count = word(bytes, 12)?;
    check(
        (1..=BINDER_CALLBACK_MAX_UNITS).contains(&count),
        "invalid Binder callback code length",
    )?;
    let code: Vec<_> = span(bytes, 16, 2 * count)?
        .as_chunks::<2>()
        .0
        .iter()
        .map(|bytes| u16::from_le_bytes(*bytes))
        .collect();
    let starts = binder_callback_boundaries(&code)?;
    let tries = if let Some((_, catch_type)) = catch_profile {
        let end = 16 + 2 * count;
        let padded = if count.is_multiple_of(2) {
            end
        } else {
            check(
                w16(bytes, end)? == 0,
                "invalid Binder try alignment padding",
            )?;
            end + 2
        };
        let table = span(bytes, padded, 8 * tries_count)?;
        let handlers = &bytes[padded + table.len()..];
        read_binder_handlers(table, handlers, &starts, &code, catch_type)?
    } else {
        check(
            !(0..code.len()).any(|pc| starts[pc] && code[pc] as u8 == 0x0d),
            "move-exception outside a Binder handler",
        )?;
        Vec::new()
    };
    Ok(BinderCatchMethod {
        method: LifecycleMethod {
            registers,
            incoming,
            code,
        },
        tries,
    })
}

fn read_binder_handlers(
    table: &[u8],
    handlers: &[u8],
    starts: &[bool],
    code: &[u16],
    catch_type: Option<u16>,
) -> Result<Vec<BinderTry>> {
    let mut p = 0;
    check(
        uleb(handlers, &mut p)? == 1,
        "expected one shared Binder handler",
    )?;
    let entry_offset = p;
    // For these profiles the only allowed SLEB128 counts are 0 (catch-all)
    // and +1 (one typed catch, no catch-all). Both are single-byte encodings.
    let size = *handlers
        .get(p)
        .ok_or(DexError("missing Binder handler size"))?;
    p += 1;
    let type_id = match catch_type {
        Some(ty) => {
            check(size == 1, "wrong typed Binder catch handler")?;
            let actual_type = uleb(handlers, &mut p)?;
            check(
                actual_type == u32::from(ty),
                "wrong typed Binder catch handler",
            )?;
            Some(actual_type as u16)
        }
        None => {
            check(size == 0, "expected Binder catch-all handler")?;
            None
        }
    };
    let target = uleb(handlers, &mut p)? as usize;
    let handler = BinderHandler { type_id, target };
    check(
        target < code.len() && starts[target] && code[target] as u8 == 0x0d,
        "Binder handler must start at move-exception",
    )?;
    check(
        !(0..code.len()).any(|pc| pc != target && starts[pc] && code[pc] as u8 == 0x0d),
        "move-exception outside a Binder handler",
    )?;
    let mut tries = Vec::new();
    let mut previous_end = 0;
    for i in (0..table.len()).step_by(8) {
        let start = word(table, i)?;
        let length = usize::from(w16(table, i + 4)?);
        let end = start
            .checked_add(length)
            .ok_or(DexError("Binder try range overflow"))?;
        check(
            length > 0
                && start >= previous_end
                && end <= code.len()
                && starts[start]
                && starts[end],
            "invalid Binder try range or instruction boundary",
        )?;
        check(
            !(start..end).contains(&target),
            "Binder handler lies within a protected range",
        )?;
        check(
            usize::from(w16(table, i + 6)?) == entry_offset,
            "Binder try handler does not reference its encoded entry",
        )?;
        tries.push(BinderTry {
            start,
            end,
            handlers: vec![handler],
        });
        previous_end = end;
    }
    Ok(tries)
}

#[cfg(test)]
mod binder_callback_metadata_tests {
    use super::*;

    fn fixture() -> Vec<u8> {
        crate::apk::read_classes_dex(include_bytes!(
            "../fixtures/binder_activity/binder-activity-v2.apk"
        ))
        .unwrap()
        .into_owned()
    }

    fn member_layout(dex: &[u8], id: u16, flags: u32, direct: bool) -> (usize, usize, usize) {
        let r = Reader::new(dex).unwrap();
        let conn = r.binder_type_id(BA_CONNECTION).unwrap();
        let data = r
            .binder_class(
                conn,
                r.binder_type_id(OBJECT).unwrap(),
                Some(r.binder_type_id(BA_INTERFACE).unwrap()),
            )
            .unwrap();
        let off = r.binder_member(data, conn, id, flags, direct).unwrap();
        let units = word(dex, off + 12).unwrap();
        let table = off + 16 + 4 * units.div_ceil(2);
        let handlers = table + 8 * usize::from(w16(dex, off + 6).unwrap());
        (off, table, handlers)
    }

    fn assert_rejected(dex: &[u8], pos: usize, payload: &[u8], error: &str) {
        let mut copy = dex.to_vec();
        copy[pos..pos + payload.len()].copy_from_slice(payload);
        assert_eq!(find_binder_callback_metadata(&copy).unwrap_err().0, error);
    }

    #[test]
    fn compiled_callbacks_resolve_actual_handlers_and_client_refs() {
        let dex = fixture();
        let m = find_binder_callback_metadata(&dex).unwrap();
        let catchall = vec![BinderHandler {
            type_id: None,
            target: 46,
        }];
        assert_eq!(
            m.round_trip.tries,
            [
                BinderTry {
                    start: 8,
                    end: 31,
                    handlers: catchall.clone()
                },
                BinderTry {
                    start: 38,
                    end: 46,
                    handlers: catchall
                },
            ],
        );
        assert_eq!(
            m.on_service_connected.tries,
            [BinderTry {
                start: 2,
                end: 8,
                handlers: vec![BinderHandler {
                    type_id: Some(m.remote_exception_type),
                    target: 9
                }],
            }],
        );
        assert!(m.on_service_disconnected.tries.is_empty());
        assert_eq!(m.round_trip.method.code[0x12] as u8, 0x72);
        assert_eq!(m.round_trip.method.code[0x13], m.transact);
        assert_eq!(m.on_service_connected.method.code[3], m.round_trip_id);
        assert_eq!(m.on_service_connected.method.code[7], m.last_reply_field);
        assert_eq!(m.on_service_disconnected.method.code[2], m.last_reply_field);
    }

    #[test]
    fn real_try_records_need_valid_instruction_ranges_and_handler_offsets() {
        let dex = fixture();
        let m = find_binder_callback_metadata(&dex).unwrap();
        let (code, table, handlers) = member_layout(&dex, m.round_trip_id, 9, true);
        assert_rejected(
            &dex,
            code + 6,
            &1u16.to_le_bytes(),
            "wrong Binder callback try count",
        );
        assert_rejected(
            &dex,
            table,
            &9u32.to_le_bytes(),
            "invalid Binder try range or instruction boundary",
        );
        assert_rejected(
            &dex,
            table + 4,
            &0u16.to_le_bytes(),
            "invalid Binder try range or instruction boundary",
        );
        assert_rejected(
            &dex,
            table + 14,
            &2u16.to_le_bytes(),
            "Binder try handler does not reference its encoded entry",
        );
        assert_rejected(&dex, handlers, &[2], "expected one shared Binder handler");
        assert_rejected(
            &dex,
            handlers + 1,
            &[1],
            "expected Binder catch-all handler",
        );
        assert_rejected(
            &dex,
            handlers + 2,
            &[47],
            "Binder handler must start at move-exception",
        );
        assert_rejected(
            &dex,
            code + 16 + 46 * 2,
            &[0x12],
            "Binder handler must start at move-exception",
        );
    }

    #[test]
    fn connected_catches_only_exact_declared_remote_exception() {
        let dex = fixture();
        let m = find_binder_callback_metadata(&dex).unwrap();
        let r = Reader::new(&dex).unwrap();
        let connected = r
            .binder_method_id(
                m.connection_type,
                "onServiceConnected",
                "VLL",
                "V",
                &[BA_COMPONENT, IBINDER],
            )
            .unwrap();
        let (_, _, handlers) = member_layout(&dex, connected, 1, false);
        assert!(m.illegal_state_type < 128);
        assert_rejected(
            &dex,
            handlers + 2,
            &[m.illegal_state_type as u8],
            "wrong typed Binder catch handler",
        );
        assert_rejected(&dex, handlers + 1, &[0], "wrong typed Binder catch handler");
        assert_rejected(
            &dex,
            handlers + 3,
            &[6],
            "Binder handler must start at move-exception",
        );
    }

    #[test]
    fn client_field_and_invoke_need_exact_abi_not_similar_reference() {
        let dex = fixture();
        let m = find_binder_callback_metadata(&dex).unwrap();
        let r = Reader::new(&dex).unwrap();
        let field = r.tables[3].at(m.last_reply_field as usize).unwrap();
        assert_rejected(
            &dex,
            field + 2,
            &m.parcel_type.to_le_bytes(),
            "expected public instance lastReply:I",
        );
        let txn = r.tables[4].at(m.transact as usize).unwrap();
        assert_rejected(
            &dex,
            txn,
            &m.parcel_type.to_le_bytes(),
            "missing exact Binder method reference",
        );
        let txn_proto = r.tables[2]
            .at(usize::from(w16(&dex, txn + 2).unwrap()))
            .unwrap();
        let list = word(&dex, txn_proto + 8).unwrap();
        assert_rejected(
            &dex,
            list + 6,
            &m.ibinder_type.to_le_bytes(),
            "missing exact Binder method reference",
        );
    }
}

/// Exact launch surface of the 7N Button/Binder fixture. Reference IDs are
/// resolved from this DEX; this is not a verifier or a framework UI runtime.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BinderUiMetadata {
    pub activity: BinderActivityMetadata,
    pub on_click: LifecycleMethod,
    pub render: LifecycleMethod,
    pub activity_type: u16,
    pub button_type: u16,
    pub view_type: u16,
    pub listener_type: u16,
    pub button_ctor: u16,
    pub set_on_click_listener: u16,
    pub set_content_view: u16,
    pub set_text: u16,
    pub on_click_id: u16,
    pub render_id: u16,
    pub integer_to_string: u16,
    pub button_field: u16,
    pub connection_field: u16,
    pub taps_field: u16,
    pub last_reply_field: u16,
}

/// Resolve the final launcher implementing precisely View.OnClickListener,
/// its concrete entry bodies and declared fields, and the exact framework
/// calls. The guest VM still validates operands, ordering and execution.
pub fn find_binder_ui_metadata(dex: &[u8]) -> Result<BinderUiMetadata, DexError> {
    read_binder_ui_metadata(&Reader::new(dex)?)
}

/// The unchanged Binder service, callback and endpoint components work with
/// either exact launcher profile. The old launcher VM still has the strict
/// no-interface accessor, and this selects only the validated Button profile
/// when a launcher declares interfaces.
pub(crate) fn find_supported_binder_component_metadata(
    dex: &[u8],
) -> Result<BinderActivityMetadata, DexError> {
    let r = Reader::new(dex)?;
    validate_binder_profile_tables(&r)?;
    let launcher = r.binder_ui_class_row(r.binder_type_id(BA_MAIN)?)?;
    if word(dex, launcher + 12)? == 0 {
        read_binder_activity_metadata(&r, false)
    } else {
        read_binder_ui_metadata(&r).map(|m| m.activity)
    }
}

fn read_binder_ui_metadata(r: &Reader<'_>) -> Result<BinderUiMetadata> {
    let mut activity = read_binder_activity_metadata(r, true)?;
    let activity_type = r.binder_type_id(BA_MAIN)?;
    let button_type = r.binder_type_id(CLICK_BUTTON)?;
    let view_type = r.binder_type_id(CLICK_VIEW)?;
    let listener_type = r.binder_type_id(CLICK_LISTENER)?;
    let integer = r.binder_type_id("Ljava/lang/Integer;")?;
    let launcher = r.binder_ui_class_row(activity_type)?;
    check(
        word(r.b, launcher + 28)? == 0,
        "unexpected Binder UI static values",
    )?;
    // The shared metadata validator established the exact superclass,
    // interface, final flags and nonempty class-data region.
    let launcher_data = word(r.b, launcher + 24)?;
    let [button_field, connection_field, taps_field] = r.binder_ui_fields(
        launcher_data,
        activity_type,
        [
            ("button", button_type),
            ("connection", activity.connection_type),
            ("taps", r.binder_type_id("I")?),
        ],
    )?;
    let code_items = r.binder_callback_code_offsets()?;
    let body = |id, flags, direct, incoming, outgoing| {
        let pos = r.binder_member(launcher_data, activity_type, id, flags, direct)?;
        let mut item = r.region(0x2001, pos, 4)?;
        if let Some(next) = code_items.iter().copied().find(|offset| *offset > pos) {
            item = &item[..next - pos];
        }
        let units = word(item, 12)?;
        let registers = w16(item, 0)?;
        check(
            (1..=128).contains(&units)
                && (incoming..=16).contains(&registers)
                && w16(item, 4)? == outgoing,
            "invalid Binder UI code item bounds or outgoing frame",
        )?;
        span(item, 16, units * 2)?;
        r.concrete_code(pos, incoming, outgoing)
    };
    let constructor = r.binder_method_id(activity_type, "<init>", "V", "V", &[])?;
    let on_create_id = r.binder_method_id(activity_type, "onCreate", "VL", "V", &[BUNDLE])?;
    let on_click_id = r.binder_method_id(activity_type, "onClick", "VL", "V", &[CLICK_VIEW])?;
    let render_id = r.binder_method_id(activity_type, "render", "V", "V", &[])?;
    activity.activity.constructor = body(constructor, 0x10001, true, 1, 1)?;
    activity.activity.on_create = body(on_create_id, 1, false, 2, 4)?;
    let connection = r.binder_class(
        activity.connection_type,
        r.binder_type_id(OBJECT)?,
        Some(r.binder_type_id(BA_INTERFACE)?),
    )?;
    Ok(BinderUiMetadata {
        last_reply_field: r.binder_last_reply(connection, activity.connection_type)?,
        activity,
        on_click: body(on_click_id, 1, false, 2, 1)?,
        render: body(render_id, 2, true, 1, 2)?,
        activity_type,
        button_type,
        view_type,
        listener_type,
        button_ctor: r.binder_method_id(
            button_type,
            "<init>",
            "VL",
            "V",
            &["Landroid/content/Context;"],
        )?,
        set_on_click_listener: r.binder_method_id(
            button_type,
            "setOnClickListener",
            "VL",
            "V",
            &[CLICK_LISTENER],
        )?,
        set_content_view: r.binder_method_id(
            activity_type,
            "setContentView",
            "VL",
            "V",
            &[CLICK_VIEW],
        )?,
        set_text: r.binder_method_id(
            button_type,
            "setText",
            "VL",
            "V",
            &["Ljava/lang/CharSequence;"],
        )?,
        on_click_id,
        render_id,
        integer_to_string: r.binder_method_id(integer, "toString", "LI", BA_STRING, &["I"])?,
        button_field,
        connection_field,
        taps_field,
    })
}

impl Reader<'_> {
    fn binder_ui_class_row(&self, owner: u16) -> Result<usize> {
        let mut found = None;
        for i in 0..self.tables[5].n {
            let p = self.tables[5].at(i)?;
            if word(self.b, p)? == owner as usize {
                check(found.replace(p).is_none(), "duplicate Binder UI class")?;
            }
        }
        found.ok_or(DexError("missing Binder UI class"))
    }

    fn binder_ui_fields(
        &self,
        offset: usize,
        owner: u16,
        specs: [(&str, u16); 3],
    ) -> Result<[u16; 3]> {
        let b = self.region(0x2000, offset, 1)?;
        let mut p = 0;
        let counts = [
            uleb(b, &mut p)?,
            uleb(b, &mut p)?,
            uleb(b, &mut p)?,
            uleb(b, &mut p)?,
        ];
        // Exact counts leave no slot for an override of the inherited
        // setContentView/bindService references or any additional state.
        check(counts == [0, 3, 2, 2], "unexpected Binder UI class members")?;
        let mut by_name = [None; 3];
        let mut field_id = 0usize;
        for index in 0..3 {
            let delta = uleb(b, &mut p)? as usize;
            check(index == 0 || delta > 0, "duplicate Binder UI field index")?;
            field_id = field_id
                .checked_add(delta)
                .ok_or(DexError("Binder UI field index overflow"))?;
            let flags = uleb(b, &mut p)?;
            let row = self.tables[3].at(field_id)?;
            check(
                flags == 2 && w16(self.b, row)? == owner,
                "expected private Binder UI instance field",
            )?;
            let name_id = word(self.b, row + 4)?;
            let mut matched = false;
            for (slot, (name, ty)) in specs.into_iter().enumerate() {
                if self.same_string(name_id, name)? {
                    check(
                        w16(self.b, row + 2)? == ty
                            && by_name[slot].replace(field_id as u16).is_none(),
                        "wrong or duplicate Binder UI field type",
                    )?;
                    matched = true;
                    break;
                }
            }
            check(matched, "unexpected Binder UI field name")?;
        }
        let [Some(button), Some(connection), Some(taps)] = by_name else {
            return Err(DexError("missing Binder UI field"));
        };
        let ids = [button, connection, taps];
        for index in 0..self.tables[3].n {
            let row = self.tables[3].at(index)?;
            if w16(self.b, row)? != owner {
                continue;
            }
            for (slot, (name, _)) in specs.into_iter().enumerate() {
                if self.same_string(word(self.b, row + 4)?, name)? {
                    check(
                        index == ids[slot] as usize,
                        "ambiguous Binder UI field reference",
                    )?;
                }
            }
        }
        Ok(ids)
    }
}

#[cfg(test)]
mod binder_ui_metadata_tests {
    use super::*;

    fn dex_of(apk: &[u8]) -> Vec<u8> {
        crate::apk::read_classes_dex(apk).unwrap().into_owned()
    }

    fn fixture() -> Vec<u8> {
        dex_of(include_bytes!("../fixtures/binder_ui/binder-ui-v2.apk"))
    }

    fn mutated(dex: &[u8], offset: usize, bytes: &[u8]) -> Vec<u8> {
        let mut result = dex.to_vec();
        result[offset..offset + bytes.len()].copy_from_slice(bytes);
        result
    }

    #[test]
    fn real_signed_ui_resolves_compiled_references_and_distinct_launcher_profiles() {
        let dex = fixture();
        let m = find_binder_ui_metadata(&dex).unwrap();
        assert_eq!(m.on_click.incoming, 2);
        assert_eq!(m.render.incoming, 1);
        assert_eq!(m.activity.activity.on_create.incoming, 2);
        // Actual code words must point at IDs resolved by declaration and
        // prototype, not a hardcoded compiler-assigned numeric table index.
        assert_eq!(m.activity.activity.on_create.code[0x4], m.button_type);
        assert_eq!(m.activity.activity.on_create.code[0x6], m.button_ctor);
        assert_eq!(m.activity.activity.on_create.code[0x9], m.button_field);
        assert_eq!(
            m.activity.activity.on_create.code[0xb],
            m.set_on_click_listener
        );
        assert_eq!(m.activity.activity.on_create.code[0x10], m.set_content_view);
        assert_eq!(
            m.activity.activity.on_create.code[0x1c],
            m.activity.service_type
        );
        assert_eq!(
            m.activity.activity.on_create.code[0x24],
            m.activity.bind_service
        );
        assert_eq!(m.on_click.code[1], m.taps_field);
        assert_eq!(m.on_click.code[7], m.render_id);
        assert_eq!(m.render.code[3], m.connection_field);
        assert_eq!(m.render.code[5], m.last_reply_field);
        assert_eq!(m.render.code[0xa], m.integer_to_string);
        assert_eq!(m.render.code[0xe], m.set_text);
        assert_eq!(
            find_supported_binder_component_metadata(&dex).unwrap(),
            m.activity
        );
        assert_eq!(
            find_binder_callback_metadata(&dex)
                .unwrap()
                .last_reply_field,
            m.last_reply_field
        );
        assert_eq!(
            find_binder_activity_metadata(&dex).unwrap_err().0,
            "unexpected Binder class interfaces"
        );

        let legacy = dex_of(include_bytes!(
            "../fixtures/binder_activity/binder-activity-v2.apk"
        ));
        let old = find_binder_activity_metadata(&legacy).unwrap();
        assert_eq!(
            find_supported_binder_component_metadata(&legacy).unwrap(),
            old
        );
        assert!(find_binder_ui_metadata(&legacy).is_err());
    }

    #[test]
    fn reject_wrong_or_removed_launcher_interface_without_plain_fallback() {
        let dex = fixture();
        let r = Reader::new(&dex).unwrap();
        let m = find_binder_ui_metadata(&dex).unwrap();
        let row = r.binder_ui_class_row(m.activity_type).unwrap();
        let list = word(&dex, row + 12).unwrap();
        let wrong = mutated(&dex, list + 4, &m.view_type.to_le_bytes());
        assert_eq!(
            find_binder_ui_metadata(&wrong).unwrap_err().0,
            "wrong Binder class interfaces"
        );
        assert!(find_supported_binder_component_metadata(&wrong).is_err());
        let absent = mutated(&dex, row + 12, &[0; 4]);
        assert!(find_binder_ui_metadata(&absent).is_err());
        assert_eq!(
            find_supported_binder_component_metadata(&absent)
                .unwrap_err()
                .0,
            "unexpected plain Binder launcher members",
        );
    }

    #[test]
    fn reject_wrong_field_type_or_flags_and_exact_inherited_method_owner() {
        let dex = fixture();
        let r = Reader::new(&dex).unwrap();
        let m = find_binder_ui_metadata(&dex).unwrap();
        let field = r.tables[3].at(m.taps_field as usize).unwrap();
        let wrong = mutated(&dex, field + 2, &m.button_type.to_le_bytes());
        assert_eq!(
            find_binder_ui_metadata(&wrong).unwrap_err().0,
            "wrong or duplicate Binder UI field type"
        );

        let class = r.binder_ui_class_row(m.activity_type).unwrap();
        let data = word(&dex, class + 24).unwrap();
        let mut flags = data;
        for _ in 0..5 {
            uleb(&dex, &mut flags).unwrap(); // sizes then first field index delta
        }
        let not_private = mutated(&dex, flags, &[1]);
        assert_eq!(
            find_binder_ui_metadata(&not_private).unwrap_err().0,
            "expected private Binder UI instance field"
        );

        let call = r.tables[4].at(m.set_text as usize).unwrap();
        let wrong_owner = mutated(&dex, call, &m.view_type.to_le_bytes());
        assert_eq!(
            find_binder_ui_metadata(&wrong_owner).unwrap_err().0,
            "missing exact Binder method reference"
        );
    }

    #[test]
    fn outgoing_frames_must_cover_real_ui_invocations() {
        let dex = fixture();
        let r = Reader::new(&dex).unwrap();
        let m = find_binder_ui_metadata(&dex).unwrap();
        let class = r.binder_ui_class_row(m.activity_type).unwrap();
        let data = word(&dex, class + 24).unwrap();
        let on_create = r
            .binder_method_id(m.activity_type, "onCreate", "VL", "V", &[BUNDLE])
            .unwrap();
        let item = r
            .binder_member(data, m.activity_type, on_create, 1, false)
            .unwrap();
        let too_small = mutated(&dex, item + 4, &3u16.to_le_bytes());
        assert_eq!(
            find_binder_ui_metadata(&too_small).unwrap_err().0,
            "invalid Binder UI code item bounds or outgoing frame"
        );
    }
}

/// DEX-local declarations and symbolic references for the bounded portable
/// integer profile. Retain original table IDs across unit boundaries; a
/// runtime must link descriptors/signatures, not reuse numeric IDs in a
/// different unit. A symbolic reference alone does not authorize a call.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PortableDexUnit {
    /// DEX-local string pool, including real Unicode literals.
    pub strings: Vec<String>,
    pub types: Vec<String>,
    pub methods: Vec<PortableMethodRef>,
    pub fields: Vec<PortableFieldRef>,
    pub classes: Vec<PortableClass>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum PortableReturn {
    Void,
    Int,
    String,
    Intent,
    StringBuilder,
    Integer,
    View,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum PortableParamKind {
    Ints,
    // DEX-local first-parameter type ID before linking; exact relocated
    // owned class ID in a linked program. The second parameter is an int.
    OwnedObjectInt(u16),
    // Exact owned object parameter for the one-reference, void static form.
    OwnedObjectVoid(u16),
    IntObjectArray,
    String,
    StringInt,
    Bundle,
    Context,
    ContextClass,
    Intent,
    CharSequence,
    View,
    OnClickListener,
}

impl PortableParamKind {
    pub(crate) fn owned_object_parameter(self) -> Option<u16> {
        match self {
            Self::OwnedObjectInt(parameter) | Self::OwnedObjectVoid(parameter) => Some(parameter),
            _ => None,
        }
    }

    pub(crate) fn is_owned_object_static(self, params: u8, returns: PortableReturn) -> bool {
        matches!((self, params, returns),
            (Self::OwnedObjectInt(_), 2, PortableReturn::Int)
                | (Self::OwnedObjectVoid(_), 1, PortableReturn::Void))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PortableMethodRef {
    pub owner: u16,
    pub name: String,
    /// Number of argument words (not counting the receiver).
    pub params: u8,
    pub returns: PortableReturn,
    pub param_kind: PortableParamKind,
    /// The exact onCreate(Bundle)V form, not one integer argument.
    pub bundle_param: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PortableClass {
    pub type_id: u16,
    pub super_type: u16,
    /// The sole supported direct interface, View$OnClickListener.
    pub interface: Option<u16>,
    pub flags: u32,
    pub fields: Vec<PortableField>,
    pub members: Vec<PortableMethod>,
}

/// A symbolic field reference. An inherited use may name a subclass as
/// owner; a declaration still names its exact declaring class.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PortableFieldRef {
    pub owner: u16,
    pub name: String,
    pub type_id: u16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PortableField {
    pub id: u16,
    pub flags: u32,
    /// Explicit encoded value of a supported public static int; absent for instance fields.
    pub initial_int: Option<i32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PortableMethodKind {
    Constructor,
    Static,
    Virtual,
    PrivateDirect,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PortableMethod {
    pub id: u16,
    pub flags: u32,
    pub kind: PortableMethodKind,
    pub outgoing: u16,
    pub body: LifecycleMethod,
}

const PORTABLE_FILE_LIMIT: usize = 8 << 20;
const PORTABLE_TABLE_LIMIT: usize = 4096;
const PORTABLE_CLASS_LIMIT: usize = 128;
const PORTABLE_NAME_LIMIT: usize = 512;
const PORTABLE_STRING_LIMIT: usize = 4096;
const PORTABLE_STRING_BUDGET: usize = 1 << 18; // UTF-16 code units
const PORTABLE_CONTEXT: &str = "Landroid/content/Context;";
const PORTABLE_VIEW: &str = "Landroid/view/View;";
const PORTABLE_CLICK_LISTENER: &str = "Landroid/view/View$OnClickListener;";
const PORTABLE_BUTTON: &str = "Landroid/widget/Button;";
const PORTABLE_CHAR_SEQUENCE: &str = "Ljava/lang/CharSequence;";
pub(crate) fn portable_set_text_resource(
    owner: &str,
    name: &str,
    params: u8,
    returns: PortableReturn,
    kind: PortableParamKind,
) -> bool {
    owner == TEXT_VIEW
        && name == "setText"
        && params == 1
        && returns == PortableReturn::Void
        && kind == PortableParamKind::Ints
}

pub(crate) const PORTABLE_LINEAR_LAYOUT: &str = "Landroid/widget/LinearLayout;";

pub(crate) fn portable_linear_layout_reference(
    owner: &str,
    name: &str,
    params: u8,
    returns: PortableReturn,
    kind: PortableParamKind,
) -> bool {
    owner == PORTABLE_LINEAR_LAYOUT
        && params == 1
        && returns == PortableReturn::Void
        && matches!(
            (name, kind),
            ("<init>", PortableParamKind::Context)
                | ("setOrientation", PortableParamKind::Ints)
                | ("addView", PortableParamKind::View)
        )
}

pub(crate) const PORTABLE_INTEGER: &str = "Ljava/lang/Integer;";
pub(crate) const PORTABLE_BUNDLE: &str = BUNDLE;

pub(crate) fn portable_owned_class_descriptor(descriptor: &str) -> bool {
    ascii_class_descriptor(descriptor.as_bytes())
        && !["Ljava/", "Ljavax/", "Landroid/", "Ldalvik/"]
            .iter().any(|prefix| descriptor.starts_with(prefix))
}

pub(crate) fn portable_owned_object_static_flags(flags: u32) -> bool {
    flags & 8 != 0 && flags & !(0x1f | 0x1000) == 0 && (flags & 7).count_ones() <= 1
}

pub(crate) fn portable_private_direct_definition(reference: &PortableMethodRef, flags: u32) -> bool {
    flags == 0x0002 && !reference.name.starts_with('<') && !reference.bundle_param
        && reference.params == 0 && reference.returns == PortableReturn::Void
        && reference.param_kind == PortableParamKind::Ints
}

pub(crate) fn portable_bundle_reference(
    owner: &str,
    name: &str,
    params: u8,
    returns: PortableReturn,
    kind: PortableParamKind,
) -> bool {
    owner == BUNDLE && matches!((name, params, returns, kind),
        ("<init>", 0, PortableReturn::Void, PortableParamKind::Ints)
        | ("getInt", 1, PortableReturn::Int, PortableParamKind::String)
        | ("putInt", 2, PortableReturn::Void, PortableParamKind::StringInt)
    )
}

pub(crate) const PORTABLE_OBJECT_ARRAY: &str = "[Ljava/lang/Object;";

pub(crate) fn portable_integer_value_of_reference(
    owner: &str,
    name: &str,
    params: u8,
    returns: PortableReturn,
    kind: PortableParamKind,
) -> bool {
    owner == PORTABLE_INTEGER
        && name == "valueOf"
        && params == 1
        && returns == PortableReturn::Integer
        && kind == PortableParamKind::Ints
}

pub(crate) fn portable_activity_layout_lookup(
    name: &str, params: u8, returns: PortableReturn, kind: PortableParamKind,
) -> bool {
    name == "findViewById" && params == 1 && returns == PortableReturn::View
        && kind == PortableParamKind::Ints
}

pub(crate) fn portable_activity_layout_attach(
    name: &str, params: u8, returns: PortableReturn, kind: PortableParamKind,
) -> bool {
    name == "setContentView" && params == 1 && returns == PortableReturn::Void
        && kind == PortableParamKind::Ints
}

pub(crate) fn portable_activity_formatted_get_string(
    name: &str,
    params: u8,
    returns: PortableReturn,
    kind: PortableParamKind,
) -> bool {
    name == "getString" && params == 2 && returns == PortableReturn::String
        && kind == PortableParamKind::IntObjectArray
}

pub(crate) fn portable_integer_to_string_reference(
    owner: &str,
    name: &str,
    params: u8,
    returns: PortableReturn,
    kind: PortableParamKind,
) -> bool {
    owner == PORTABLE_INTEGER
        && name == "toString"
        && params == 1
        && returns == PortableReturn::String
        && kind == PortableParamKind::Ints
}

pub(crate) const PORTABLE_STRING_BUILDER: &str = "Ljava/lang/StringBuilder;";

pub(crate) fn portable_string_builder_reference(
    owner: &str,
    name: &str,
    params: u8,
    returns: PortableReturn,
    kind: PortableParamKind,
) -> bool {
    owner == PORTABLE_STRING_BUILDER
        && matches!(
            (name, params, returns, kind),
            ("<init>", 0, PortableReturn::Void, PortableParamKind::Ints)
                | ("toString", 0, PortableReturn::String, PortableParamKind::Ints)
                | ("append", 1, PortableReturn::StringBuilder, PortableParamKind::Ints)
                | ("append", 1, PortableReturn::StringBuilder, PortableParamKind::String)
        )
}

pub(crate) const PORTABLE_INTENT: &str = "Landroid/content/Intent;";

pub(crate) fn portable_activity_start_activity(
    name: &str,
    params: u8,
    returns: PortableReturn,
    kind: PortableParamKind,
) -> bool {
    name == "startActivity"
        && params == 1
        && returns == PortableReturn::Void
        && kind == PortableParamKind::Intent
}

pub(crate) fn portable_activity_get_intent(
    name: &str,
    params: u8,
    returns: PortableReturn,
    kind: PortableParamKind,
) -> bool {
    name == "getIntent"
        && params == 0
        && returns == PortableReturn::Intent
        && kind == PortableParamKind::Ints
}

pub(crate) fn portable_intent_context_class_constructor(
    owner: &str,
    name: &str,
    params: u8,
    returns: PortableReturn,
    kind: PortableParamKind,
) -> bool {
    owner == PORTABLE_INTENT
        && name == "<init>"
        && params == 2
        && returns == PortableReturn::Void
        && kind == PortableParamKind::ContextClass
}

pub(crate) fn portable_intent_reference(
    owner: &str,
    name: &str,
    params: u8,
    returns: PortableReturn,
    kind: PortableParamKind,
) -> bool {
    owner == PORTABLE_INTENT
        && matches!(
            (name, params, returns, kind),
            ("<init>", 0, PortableReturn::Void, PortableParamKind::Ints)
                | ("getIntExtra", 2, PortableReturn::Int, PortableParamKind::StringInt)
                | ("putExtra", 2, PortableReturn::Intent, PortableParamKind::StringInt)
        )
}

const PORTABLE_STRING: &str = "Ljava/lang/String;";
const PORTABLE_CODE_BUDGET: usize = 1 << 16;
const PORTABLE_METHOD_CODE_LIMIT: usize = 4096;
const PORTABLE_REGISTERS: u16 = 128;
const PORTABLE_ARGS: u16 = 4;

struct PortableClassRow {
    ty: u16,
    parent: u16,
    interface: Option<u16>,
    flags: u32,
    data: usize,
    static_values: usize,
}

struct PortableClassData {
    fields: Vec<PortableField>,
    methods: Vec<PortableMemberRow>,
}

struct PortableMemberRow {
    id: u16,
    flags: u32,
    kind: PortableMethodKind,
    code: usize,
}

/// Extract supported class, method and instance field IDs from a bounded DEX
/// 035 with only the exact OnClickListener interface and no executable initializers. Fields are ints
/// or owned references. This reader does not turn symbolic references into
/// calls; inheritance checks, access and execution belong to the runtime.
pub fn read_portable_unit(dex: &[u8]) -> Result<PortableDexUnit, DexError> {
    read_portable_unit_with_type_diagnostic(dex, false).map_err(|(error, _)| error)
}

/// Parse local classes and symbols for the package linker. Only field
/// ownership/type resolution and lifecycle ancestry may be cross-unit.
#[cfg(test)]
pub(crate) fn read_portable_unit_for_link(dex: &[u8]) -> Result<PortableDexUnit, DexError> {
    read_portable_unit_with_type_diagnostic(dex, true).map_err(|(error, _)| error)
}

/// Only report fixed primitive tokens. Never copy arbitrary DEX name bytes
/// into the worker diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PortableTypeRejection {
    pub(crate) index: usize,
    pub(crate) primitive: Option<&'static str>,
}

impl PortableTypeRejection {
    fn new(index: usize, descriptor: &str) -> Self {
        let primitive = match descriptor {
            "B" => Some("B"),
            "C" => Some("C"),
            "D" => Some("D"),
            "F" => Some("F"),
            "J" => Some("J"),
            "S" => Some("S"),
            "Z" => Some("Z"),
            _ => None,
        };
        Self { index, primitive }
    }
}

pub(crate) fn read_portable_unit_with_type_diagnostic(
    dex: &[u8],
    cross_unit: bool,
) -> Result<PortableDexUnit, (DexError, Option<PortableTypeRejection>)> {
    let mut rejection = None;
    read_portable_unit_profile(dex, cross_unit, &mut rejection).map_err(|error| (error, rejection))
}

fn read_portable_unit_profile(
    dex: &[u8],
    cross_unit: bool,
    rejection: &mut Option<PortableTypeRejection>,
) -> Result<PortableDexUnit, DexError> {
    use std::collections::BTreeSet;

    check(
        dex.len() <= PORTABLE_FILE_LIMIT,
        "portable DEX file too large",
    )?;
    let r = Reader::new(dex)?;
    check(
        r.tables[..5].iter().all(|t| t.n <= PORTABLE_TABLE_LIMIT)
            && (1..=PORTABLE_CLASS_LIMIT).contains(&r.tables[5].n),
        "unsupported portable DEX table sizes",
    )?;
    let strings = r.portable_strings()?;
    let mut types = Vec::with_capacity(r.tables[1].n);
    let mut unique_types = BTreeSet::new();
    for i in 0..r.tables[1].n {
        let desc = r.linked_name(word(dex, r.tables[1].at(i)?)?)?;
        if !(desc.len() <= PORTABLE_NAME_LIMIT
            && (matches!(desc, "I" | "V" | PORTABLE_OBJECT_ARRAY)
                || ascii_class_descriptor(desc.as_bytes())))
        {
            *rejection = Some(PortableTypeRejection::new(i, desc));
            return Err(DexError("unsupported portable DEX type"));
        }
        check(
            unique_types.insert(desc),
            "duplicate portable type descriptor",
        )?;
        types.push(desc.to_owned());
    }

    let type_lists = r.portable_type_lists()?;
    let class_rows = r.portable_class_rows(&types, &type_lists)?;
    let owned: BTreeSet<_> = class_rows.iter().map(|c| c.ty).collect();
    let fields = r.portable_field_refs(&types, &owned, cross_unit)?;
    let mut prototypes = Vec::with_capacity(r.tables[2].n);
    let mut unique_protos = BTreeSet::new();
    for i in 0..r.tables[2].n {
        let proto = r.portable_prototype(i, &types, &type_lists)?;
        check(unique_protos.insert(proto), "duplicate portable prototype")?;
        prototypes.push(proto);
    }

    let mut methods = Vec::with_capacity(r.tables[4].n);
    let mut unique_methods = BTreeSet::new();
    for i in 0..r.tables[4].n {
        let row = r.tables[4].at(i)?;
        let owner = w16(dex, row)?;
        let owner_type = portable_type(&types, usize::from(owner))?;
        check(
            owner_type.starts_with('L'),
            "portable method owner is not a class",
        )?;
        let proto = usize::from(w16(dex, row + 2)?);
        let &(params, returns, param_kind) = prototypes
            .get(proto)
            .ok_or(DexError("portable prototype index outside table"))?;
        let name = r.linked_name(word(dex, row + 4)?)?;
        let bundle_param = param_kind == PortableParamKind::Bundle;
        if let Some(argument) = param_kind.owned_object_parameter() {
            check(
                portable_owned_class_descriptor(owner_type)
                    && (cross_unit || (owned.contains(&owner) && owned.contains(&argument)))
                    && name != "<init>",
                "portable typed static method owner and parameter must be owned",
            )?;
        }
        let activity_owner = || {
            cross_unit
                || owner_type == ACTIVITY
                || portable_activity_owner(owner, &class_rows, &types)
        };
        let get_intent = owner_type != PORTABLE_INTENT
            && portable_activity_get_intent(name, params, returns, param_kind)
            && activity_owner();
        let start_activity = owner_type != PORTABLE_INTENT
            && portable_activity_start_activity(name, params, returns, param_kind)
            && activity_owner();
        check(
            param_kind != PortableParamKind::Intent || start_activity,
            "unsupported portable startActivity method reference",
        )?;
        let bundle_call = portable_bundle_reference(owner_type, name, params, returns, param_kind);
        check(
            owner_type != BUNDLE || bundle_call,
            "unsupported portable Bundle integer method reference",
        )?;
        let intent_context_class =
            portable_intent_context_class_constructor(owner_type, name, params, returns, param_kind);
        check(
            (owner_type != PORTABLE_INTENT
                && !matches!(
                    param_kind,
                    PortableParamKind::StringInt | PortableParamKind::ContextClass
                )
                && returns != PortableReturn::Intent)
                || portable_intent_reference(owner_type, name, params, returns, param_kind)
                || intent_context_class
                || get_intent
                || bundle_call,
            "unsupported portable Intent method reference",
        )?;
        let string_builder =
            portable_string_builder_reference(owner_type, name, params, returns, param_kind);
        check(
            (owner_type != PORTABLE_STRING_BUILDER
                && param_kind != PortableParamKind::String
                && returns != PortableReturn::StringBuilder
                && !(returns == PortableReturn::String && params == 0))
                || string_builder
                || bundle_call,
            "unsupported portable StringBuilder method reference",
        )?;
        let integer_to_string =
            portable_integer_to_string_reference(owner_type, name, params, returns, param_kind);
        let integer_box =
            portable_integer_value_of_reference(owner_type, name, params, returns, param_kind);
        check(
            (owner_type != PORTABLE_INTEGER && returns != PortableReturn::Integer)
                || integer_to_string
                || integer_box,
            "unsupported portable Integer method reference",
        )?;
        let linear_layout =
            portable_linear_layout_reference(owner_type, name, params, returns, param_kind);
        check(
            owner_type != PORTABLE_LINEAR_LAYOUT || linear_layout,
            "unsupported portable LinearLayout method reference",
        )?;
        let text_ctor = name == "<init>"
            && params == 1
            && returns == PortableReturn::Void
            && param_kind == PortableParamKind::Context
            && matches!(owner_type, TEXT_VIEW | PORTABLE_BUTTON);
        let text_set_resource =
            portable_set_text_resource(owner_type, name, params, returns, param_kind);
        let text_set = name == "setText"
            && params == 1
            && returns == PortableReturn::Void
            && param_kind == PortableParamKind::CharSequence
            && matches!(owner_type, TEXT_VIEW | PORTABLE_BUTTON);
        let register_listener = name == "setOnClickListener"
            && params == 1
            && returns == PortableReturn::Void
            && param_kind == PortableParamKind::OnClickListener
            && matches!(owner_type, PORTABLE_VIEW | TEXT_VIEW | PORTABLE_BUTTON);
        let on_click = name == "onClick"
            && params == 1
            && returns == PortableReturn::Void
            && param_kind == PortableParamKind::View
            && (cross_unit || portable_listener_owner(owner, &class_rows));
        let get_string = name == "getString"
            && params == 1
            && returns == PortableReturn::String
            && param_kind == PortableParamKind::Ints
            && activity_owner();
        let formatted_get_string =
            portable_activity_formatted_get_string(name, params, returns, param_kind)
                && activity_owner();
        check(
            param_kind != PortableParamKind::IntObjectArray || formatted_get_string,
            "unsupported formatted resource method reference",
        )?;
        let lookup_view = portable_activity_layout_lookup(name, params, returns, param_kind)
            && activity_owner();
        let attach_layout = portable_activity_layout_attach(name, params, returns, param_kind)
            && activity_owner();
        check(returns != PortableReturn::View || lookup_view,
            "unsupported portable View return method reference")?;
        let set_content = name == "setContentView"
            && params == 1
            && returns == PortableReturn::Void
            && param_kind == PortableParamKind::View
            && activity_owner();
        check(
            if name == "<init>" {
                text_ctor
                    || linear_layout
                    || intent_context_class
                    || (returns == PortableReturn::Void
                        && params == 0
                        && param_kind == PortableParamKind::Ints)
            } else {
                name.len() <= PORTABLE_NAME_LIMIT && linked_method_name(name)
            },
            "unsupported portable method name or constructor signature",
        )?;
        check(
            !bundle_param || (name == "onCreate" && activity_owner()),
            "unsupported Bundle method reference",
        )?;
        check(
            (!matches!(
                param_kind,
                PortableParamKind::Context
                    | PortableParamKind::CharSequence
                    | PortableParamKind::View
                    | PortableParamKind::OnClickListener
            ) && returns != PortableReturn::String)
                || text_ctor
                || linear_layout
                || text_set
                || get_string
                || formatted_get_string
                || string_builder
                || integer_to_string
                || set_content
                || register_listener
                || on_click,
            "unsupported portable text method reference",
        )?;
        check(
            owner_type != ACTIVITY
                || name == "<init>"
                || bundle_param
                || get_string
                || formatted_get_string
                || set_content
                || lookup_view
                || attach_layout
                || get_intent
                || start_activity,
            "unsupported framework Activity reference",
        )?;
        check(
            !matches!(owner_type, TEXT_VIEW | PORTABLE_BUTTON | PORTABLE_VIEW)
                || text_ctor
                || text_set
                || text_set_resource
                || register_listener,
            "unsupported framework view reference",
        )?;
        check(
            unique_methods.insert((owner, name, params, returns, param_kind)),
            "duplicate portable method reference",
        )?;
        methods.push(PortableMethodRef {
            owner,
            name: name.to_owned(),
            params,
            returns,
            param_kind,
            bundle_param,
        });
    }
    let class_data_offsets =
        r.portable_offsets(0x2000, class_rows.iter().map(|class| class.data), 1)?;
    let static_value_starts = || {
        class_rows
            .iter()
            .map(|class| class.static_values)
            .filter(|&off| off != 0)
    };
    let static_value_offsets =
        if r.sections.contains_key(&0x2005) || static_value_starts().next().is_some() {
            r.portable_offsets(0x2005, static_value_starts(), 1)?
        } else {
            Vec::new()
        };
    let mut by_class = Vec::with_capacity(class_rows.len());
    let mut method_ids = BTreeSet::new();
    for class in &class_rows {
        by_class.push(r.portable_member_rows(
            class,
            &class_data_offsets,
            &static_value_offsets,
            &types,
            &fields,
            &methods,
            &mut method_ids,
        )?);
    }
    let code_offsets = r.portable_offsets(
        0x2001,
        by_class
            .iter()
            .flat_map(|class| &class.methods)
            .map(|member| member.code),
        4,
    )?;
    let mut classes = Vec::with_capacity(class_rows.len());
    let mut code_budget = PORTABLE_CODE_BUDGET;
    for (class, data) in class_rows.into_iter().zip(by_class) {
        let members = data
            .methods
            .into_iter()
            .map(|member| {
                let declaration = &methods[usize::from(member.id)];
                let incoming = u16::from(declaration.params)
                    + u16::from(member.kind != PortableMethodKind::Static);
                let (body, outgoing) =
                    r.portable_body(member.code, &code_offsets, incoming, &mut code_budget)?;
                Ok(PortableMethod {
                    id: member.id,
                    flags: member.flags,
                    kind: member.kind,
                    outgoing,
                    body,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        classes.push(PortableClass {
            type_id: class.ty,
            super_type: class.parent,
            interface: class.interface,
            flags: class.flags,
            fields: data.fields,
            members,
        });
    }
    Ok(PortableDexUnit {
        strings,
        types,
        methods,
        fields,
        classes,
    })
}

// Check only the lifecycle capability here. The VM checks the complete
// hierarchy and detects cycles for ordinary class linking.
fn portable_activity_owner(mut owner: u16, classes: &[PortableClassRow], types: &[String]) -> bool {
    for _ in 0..classes.len() {
        let Some(class) = classes.iter().find(|c| c.ty == owner) else {
            break;
        };
        if types[usize::from(class.parent)] == ACTIVITY {
            return true;
        }
        owner = class.parent;
    }
    false
}

fn portable_listener_owner(mut owner: u16, classes: &[PortableClassRow]) -> bool {
    for _ in 0..classes.len() {
        let Some(class) = classes.iter().find(|c| c.ty == owner) else {
            break;
        };
        if class.interface.is_some() {
            return true;
        }
        owner = class.parent;
    }
    false
}

fn portable_type(types: &[String], index: usize) -> Result<&str> {
    types
        .get(index)
        .map(String::as_str)
        .ok_or(DexError("portable type index outside table"))
}

// DEX strings are modified UTF-8. Declared length counts UTF-16 code
// units; raw zero terminates the item and C0 80 encodes a literal NUL.
fn portable_mutf8(bytes: &[u8], budget: &mut usize) -> Result<String> {
    let mut p = 0;
    let count = uleb(bytes, &mut p)? as usize;
    check(
        count <= PORTABLE_STRING_LIMIT && count <= *budget,
        "portable string budget exceeded",
    )?;
    *budget -= count;
    let mut out = Vec::with_capacity(count);
    let next = |p: &mut usize| -> Result<u8> {
        let byte = *bytes.get(*p).ok_or(DexError("truncated portable string"))?;
        *p += 1;
        Ok(byte)
    };
    let trail = |p: &mut usize| -> Result<u16> {
        let b = next(p)?;
        check(b & 0xc0 == 0x80, "invalid portable string continuation")?;
        Ok(u16::from(b & 0x3f))
    };
    for _ in 0..count {
        let leading = next(&mut p)?;
        let unit = match leading {
            1..=0x7f => u16::from(leading),
            0xc0..=0xdf => {
                let unit = (u16::from(leading & 0x1f) << 6) | trail(&mut p)?;
                check(
                    unit == 0 || unit >= 0x80,
                    "overlong portable string encoding",
                )?;
                unit
            }
            0xe0..=0xef => {
                let unit =
                    (u16::from(leading & 0x0f) << 12) | (trail(&mut p)? << 6) | trail(&mut p)?;
                check(unit >= 0x800, "overlong portable string encoding")?;
                unit
            }
            _ => return Err(DexError("invalid portable string leading byte")),
        };
        out.push(unit);
    }
    check(
        bytes.get(p) == Some(&0),
        "portable string length or terminator mismatch",
    )?;
    String::from_utf16(&out).map_err(|_| DexError("unpaired surrogate in portable string"))
}

impl<'a> Reader<'a> {
    fn portable_strings(&self) -> Result<Vec<String>> {
        let table = self.tables[0];
        let raw_offsets = (0..table.n)
            .map(|i| word(self.b, table.at(i)?))
            .collect::<Result<Vec<_>>>()?;
        let starts = self.portable_offsets(0x2002, raw_offsets.iter().copied(), 1)?;
        let mut budget = PORTABLE_STRING_BUDGET;
        let strings = raw_offsets
            .into_iter()
            .map(|p| portable_mutf8(self.portable_item(0x2002, &starts, p, 1)?, &mut budget))
            .collect::<Result<Vec<_>>>()?;
        let unique: std::collections::BTreeSet<_> = strings.iter().collect();
        check(
            unique.len() == strings.len(),
            "duplicate portable string ID",
        )?;
        check(
            strings
                .windows(2)
                .all(|pair| pair[0].encode_utf16().cmp(pair[1].encode_utf16()).is_lt()),
            "portable string IDs are not in UTF-16 order",
        )?;
        Ok(strings)
    }

    fn portable_field_refs(
        &self,
        types: &[String],
        owned: &std::collections::BTreeSet<u16>,
        cross_unit: bool,
    ) -> Result<Vec<PortableFieldRef>> {
        let mut keys = std::collections::BTreeSet::new();
        let mut fields = Vec::with_capacity(self.tables[3].n);
        for i in 0..self.tables[3].n {
            let row = self.tables[3].at(i)?;
            let owner = w16(self.b, row)?;
            let type_id = w16(self.b, row + 2)?;
            let descriptor = portable_type(types, usize::from(type_id))?;
            check(
                if cross_unit {
                    portable_type(types, usize::from(owner))?.starts_with('L')
                } else {
                    owned.contains(&owner)
                },
                "portable field owner is not an owned class",
            )?;
            check(
                descriptor == "I"
                    || matches!(descriptor, PORTABLE_BUTTON | TEXT_VIEW)
                    || if cross_unit {
                        descriptor.starts_with('L')
                    } else {
                        owned.contains(&type_id)
                    },
                "unsupported portable field type",
            )?;
            let name = self.linked_name(word(self.b, row + 4)?)?;
            check(
                name.len() <= PORTABLE_NAME_LIMIT && linked_method_name(name),
                "unsupported portable field name",
            )?;
            check(
                keys.insert((owner, type_id, name)),
                "duplicate portable field reference",
            )?;
            fields.push(PortableFieldRef {
                owner,
                name: name.to_owned(),
                type_id,
            });
        }
        Ok(fields)
    }

    // Only these validated starts are public type_list references. A pointer
    // into an item or its alignment padding cannot declare a callback ABI.
    fn portable_type_lists(&self) -> Result<BTreeMap<usize, Vec<u16>>> {
        let mut lists = BTreeMap::new();
        let Some(section) = self.sections.get(&0x1001) else {
            return Ok(lists);
        };
        check(
            section.count <= PORTABLE_TABLE_LIMIT,
            "oversized portable type-list section",
        )?;
        let mut pos = section.start;
        for i in 0..section.count {
            let bytes = self.region(0x1001, pos, 4)?;
            let size = word(bytes, 0)?;
            check(
                (1..=3).contains(&size),
                "unsupported portable type-list size",
            )?;
            let mut ids = Vec::with_capacity(size);
            for n in 0..size {
                let id = w16(bytes, 4 + 2 * n)?;
                self.tables[1].at(usize::from(id))?;
                ids.push(id);
            }
            lists.insert(pos, ids);
            let end = 4 + 2 * size;
            if i + 1 < section.count && !end.is_multiple_of(4) {
                check(w16(bytes, end)? == 0, "nonzero portable type-list padding")?;
            }
            pos += end.next_multiple_of(4);
        }
        Ok(lists)
    }

    fn portable_prototype(
        &self,
        i: usize,
        types: &[String],
        type_lists: &BTreeMap<usize, Vec<u16>>,
    ) -> Result<(u8, PortableReturn, PortableParamKind)> {
        let row = self.tables[2].at(i)?;
        let result = portable_type(types, word(self.b, row + 4)?)?;
        let returns = match result {
            "I" => PortableReturn::Int,
            "V" => PortableReturn::Void,
            PORTABLE_STRING => PortableReturn::String,
            PORTABLE_INTENT => PortableReturn::Intent,
            PORTABLE_STRING_BUILDER => PortableReturn::StringBuilder,
            PORTABLE_INTEGER => PortableReturn::Integer,
            PORTABLE_VIEW => PortableReturn::View,
            _ => return Err(DexError("unsupported portable return type")),
        };
        let off = word(self.b, row + 8)?;
        if returns == PortableReturn::View {
            let Some([parameter]) = type_lists.get(&off).map(Vec::as_slice) else {
                return Err(DexError("unsupported portable View return prototype"));
            };
            check(portable_type(types, usize::from(*parameter))? == "I"
                && self.same_string(word(self.b, row)?, "LI")?,
                "unsupported portable View return prototype")?;
            return Ok((1, returns, PortableParamKind::Ints));
        }

        // These two prototype shapes are admitted only for exact Bundle
        // owners and names by method-reference and package-link checks.
        if returns == PortableReturn::Int
            && let Some([key]) = type_lists.get(&off).map(Vec::as_slice)
            && portable_type(types, usize::from(*key))? == PORTABLE_STRING
        {
            check(self.same_string(word(self.b, row)?, "IL")?,
                "portable shorty does not match prototype")?;
            return Ok((1, returns, PortableParamKind::String));
        }
        if returns == PortableReturn::Void
            && let Some([key, value]) = type_lists.get(&off).map(Vec::as_slice)
            && portable_type(types, usize::from(*key))? == PORTABLE_STRING
            && portable_type(types, usize::from(*value))? == "I"
        {
            check(self.same_string(word(self.b, row)?, "VLI")?,
                "portable shorty does not match prototype")?;
            return Ok((2, returns, PortableParamKind::StringInt));
        }
        if returns == PortableReturn::Void
            && let Some([object]) = type_lists.get(&off).map(Vec::as_slice)
            && portable_owned_class_descriptor(portable_type(types, usize::from(*object))?)
        {
            check(self.same_string(word(self.b, row)?, "VL")?,
                "portable shorty does not match prototype")?;
            return Ok((1, returns, PortableParamKind::OwnedObjectVoid(*object)));
        }
        if returns == PortableReturn::Void
            && let Some([object, value]) = type_lists.get(&off).map(Vec::as_slice)
            && portable_owned_class_descriptor(portable_type(types, usize::from(*object))?)
            && portable_type(types, usize::from(*value))? == "I"
        {
            return Err(DexError("unsupported portable owned object-plus-int void prototype"));
        }
        if returns == PortableReturn::Int
            && let Some([object, value]) = type_lists.get(&off).map(Vec::as_slice)
            && portable_type(types, usize::from(*object))?.starts_with('L')
            && portable_type(types, usize::from(*object))? != PORTABLE_STRING
            && portable_type(types, usize::from(*value))? == "I"
        {
            check(
                portable_owned_class_descriptor(portable_type(types, usize::from(*object))?),
                "unsupported portable object-plus-int parameter prototype",
            )?;
            check(self.same_string(word(self.b, row)?, "ILI")?,
                "portable shorty does not match prototype")?;
            return Ok((2, returns, PortableParamKind::OwnedObjectInt(*object)));
        }
        if returns == PortableReturn::Void
            && let Some(list) = type_lists.get(&off)
            && let [context, class] = list.as_slice()
            && portable_type(types, usize::from(*context))? == PORTABLE_CONTEXT
            && portable_type(types, usize::from(*class))? == "Ljava/lang/Class;"
        {
            check(
                self.same_string(word(self.b, row)?, "VLL")?,
                "portable shorty does not match prototype",
            )?;
            return Ok((2, returns, PortableParamKind::ContextClass));
        }
        if returns == PortableReturn::Void
            && let Some(list) = type_lists.get(&off)
            && let [parameter] = list.as_slice()
            && portable_type(types, usize::from(*parameter))? == PORTABLE_INTENT
        {
            check(
                self.same_string(word(self.b, row)?, "VL")?,
                "portable shorty does not match prototype",
            )?;
            return Ok((1, returns, PortableParamKind::Intent));
        }
        if matches!(returns, PortableReturn::Int | PortableReturn::Intent)
            && let Some(list) = type_lists.get(&off)
            && let [text, int] = list.as_slice()
            && portable_type(types, usize::from(*text))? == PORTABLE_STRING
            && portable_type(types, usize::from(*int))? == "I"
        {
            let shorty = if returns == PortableReturn::Intent {
                "LLI"
            } else {
                "ILI"
            };
            check(
                self.same_string(word(self.b, row)?, shorty)?,
                "portable shorty does not match prototype",
            )?;
            return Ok((2, returns, PortableParamKind::StringInt));
        }
        if returns == PortableReturn::String
            && let Some([res_id, args]) = type_lists.get(&off).map(Vec::as_slice)
            && portable_type(types, usize::from(*res_id))? == "I"
            && portable_type(types, usize::from(*args))? == PORTABLE_OBJECT_ARRAY
        {
            check(
                self.same_string(word(self.b, row)?, "LIL")?,
                "portable shorty does not match prototype",
            )?;
            return Ok((2, returns, PortableParamKind::IntObjectArray));
        }
        if returns == PortableReturn::Integer {
            let Some([parameter]) = type_lists.get(&off).map(Vec::as_slice) else {
                return Err(DexError("unsupported portable Integer return prototype"));
            };
            check(
                portable_type(types, usize::from(*parameter))? == "I"
                    && self.same_string(word(self.b, row)?, "LI")?,
                "unsupported portable Integer return prototype",
            )?;
            return Ok((1, returns, PortableParamKind::Ints));
        }
        if returns == PortableReturn::StringBuilder {
            let Some([parameter]) = type_lists.get(&off).map(Vec::as_slice) else {
                return Err(DexError("unsupported portable StringBuilder return prototype"));
            };
            let (kind, shorty) = match portable_type(types, usize::from(*parameter))? {
                "I" => (PortableParamKind::Ints, "LI"),
                PORTABLE_STRING => (PortableParamKind::String, "LL"),
                _ => return Err(DexError("unsupported portable StringBuilder parameter type")),
            };
            check(
                self.same_string(word(self.b, row)?, shorty)?,
                "portable shorty does not match prototype",
            )?;
            return Ok((1, returns, kind));
        }
        if returns == PortableReturn::Intent && off == 0 {
            check(
                self.same_string(word(self.b, row)?, "L")?,
                "portable shorty does not match prototype",
            )?;
            return Ok((0, returns, PortableParamKind::Ints));
        }
        check(
            returns != PortableReturn::Intent,
            "unsupported portable Intent return prototype",
        )?;
        let mut param_kind = PortableParamKind::Ints;
        let params = if off == 0 {
            0
        } else {
            let list = type_lists.get(&off).ok_or(DexError(
                "portable prototype is not at a mapped type-list boundary",
            ))?;
            let count = list.len();
            for &type_id in list {
                let param = portable_type(types, usize::from(type_id))?;
                if param == "I" {
                    continue;
                }
                check(
                    count == 1 && returns == PortableReturn::Void,
                    "unsupported portable parameter type",
                )?;
                param_kind = match param {
                    BUNDLE => PortableParamKind::Bundle,
                    PORTABLE_CONTEXT => PortableParamKind::Context,
                    PORTABLE_CHAR_SEQUENCE => PortableParamKind::CharSequence,
                    PORTABLE_VIEW => PortableParamKind::View,
                    PORTABLE_CLICK_LISTENER => PortableParamKind::OnClickListener,
                    _ => return Err(DexError("unsupported portable parameter type")),
                };
            }
            count
        };
        check(
            returns != PortableReturn::String || params <= 1,
            "unsupported portable reference return prototype",
        )?;
        let mut shorty = [b'I'; 4];
        shorty[0] = if returns == PortableReturn::String {
            b'L'
        } else {
            result.as_bytes()[0]
        };
        if param_kind != PortableParamKind::Ints {
            shorty[1] = b'L';
        }
        let shorty = std::str::from_utf8(&shorty[..1 + params])
            .map_err(|_| DexError("invalid portable shorty"))?;
        check(
            self.same_string(word(self.b, row)?, shorty)?,
            "portable shorty does not match prototype",
        )?;
        Ok((params as u8, returns, param_kind))
    }

    fn portable_class_rows(
        &self,
        types: &[String],
        type_lists: &BTreeMap<usize, Vec<u16>>,
    ) -> Result<Vec<PortableClassRow>> {
        let mut rows = Vec::with_capacity(self.tables[5].n);
        let mut seen = std::collections::BTreeSet::new();
        for i in 0..self.tables[5].n {
            let p = self.tables[5].at(i)?;
            let ty = word(self.b, p)?;
            let parent = word(self.b, p + 8)?;
            let flags = w32(self.b, p + 4)?;
            let desc = portable_type(types, ty)?;
            check(
                desc.starts_with('L')
                    && !["Ljava/", "Ljavax/", "Landroid/", "Ldalvik/"]
                        .iter()
                        .any(|prefix| desc.starts_with(prefix))
                    && portable_type(types, parent)?.starts_with('L'),
                "unsupported portable class or superclass",
            )?;
            check(seen.insert(ty), "duplicate portable class definition")?;
            check(
                flags & !0x11 == 0,
                "unsupported portable class flags",
            )?;
            let interface_off = word(self.b, p + 12)?;
            let interface = if interface_off == 0 {
                None
            } else {
                let list = type_lists.get(&interface_off).ok_or(DexError(
                    "portable interface is not at a mapped type-list boundary",
                ))?;
                let [id] = list.as_slice() else {
                    return Err(DexError("only one portable interface is supported"));
                };
                check(
                    portable_type(types, usize::from(*id))? == PORTABLE_CLICK_LISTENER,
                    "unsupported portable listener interface",
                )?;
                Some(*id)
            };
            let source = word(self.b, p + 16)?;
            if source != u32::MAX as usize {
                self.tables[0].at(source)?;
            }
            let annotations = word(self.b, p + 20)?;
            if annotations != 0 {
                self.region(0x2006, annotations, 4)?;
            }
            rows.push(PortableClassRow {
                ty: ty as u16,
                parent: parent as u16,
                interface,
                flags,
                data: word(self.b, p + 24)?,
                static_values: word(self.b, p + 28)?,
            });
        }
        Ok(rows)
    }

    // The profile requires that all defined class_data/code item starts are
    // distinct and accounted for by the DEX map (with bounded sizes).
    fn portable_offsets(
        &self,
        section: u16,
        source: impl Iterator<Item = usize>,
        align: usize,
    ) -> Result<Vec<usize>> {
        let mapped = self
            .sections
            .get(&section)
            .ok_or(DexError("missing portable item section"))?;
        let mut offsets: Vec<_> = source.collect();
        offsets.sort_unstable();
        check(
            offsets.len() == mapped.count
                && offsets.first().copied() == Some(mapped.start)
                && offsets.windows(2).all(|pair| pair[0] < pair[1]),
            "portable item starts disagree with DEX map",
        )?;
        for &offset in &offsets {
            self.region(section, offset, align)?;
        }
        Ok(offsets)
    }

    fn portable_item(
        &self,
        map: u16,
        offsets: &[usize],
        start: usize,
        align: usize,
    ) -> Result<&'a [u8]> {
        let index = offsets
            .binary_search(&start)
            .map_err(|_| DexError("missing portable item start"))?;
        let region = self.region(map, start, align)?;
        Ok(if let Some(&end) = offsets.get(index + 1) {
            &region[..end - start]
        } else {
            region
        })
    }

    fn portable_member_rows(
        &self,
        class: &PortableClassRow,
        offsets: &[usize],
        static_value_offsets: &[usize],
        types: &[String],
        field_refs: &[PortableFieldRef],
        refs: &[PortableMethodRef],
        seen: &mut std::collections::BTreeSet<usize>,
    ) -> Result<PortableClassData> {
        let item = self.portable_item(0x2000, offsets, class.data, 1)?;
        let mut p = 0;
        let ns = uleb(item, &mut p)? as usize;
        let ni = uleb(item, &mut p)? as usize;
        let nd = uleb(item, &mut p)? as usize;
        let nv = uleb(item, &mut p)? as usize;
        let remaining = refs.len() - seen.len();
        check(
            ns <= field_refs.len()
                && ni <= field_refs.len() - ns
                && nd > 0
                && nd <= remaining
                && nv <= remaining - nd,
            "unsupported portable class members",
        )?;
        check(
            (ns == 0) == (class.static_values == 0),
            "portable static fields require explicit encoded values",
        )?;
        let initial_values = if ns == 0 {
            Vec::new()
        } else {
            let values = self.portable_item(0x2005, static_value_offsets, class.static_values, 1)?;
            let allow_padding = static_value_offsets.last() == Some(&class.static_values);
            portable_static_int_values(values, ns, allow_padding)?
        };
        let mut fields = Vec::with_capacity(ns + ni);
        for (is_static, count) in [(true, ns), (false, ni)] {
            let mut field_id = 0usize;
            for index in 0..count {
                let delta = uleb(item, &mut p)? as usize;
                check(index == 0 || delta > 0, "duplicate portable field declaration")?;
                field_id = field_id.checked_add(delta)
                    .ok_or(DexError("portable field index overflow"))?;
                let reference = field_refs.get(field_id)
                    .ok_or(DexError("portable field index outside table"))?;
                check(reference.owner == class.ty, "portable field belongs to another class")?;
                let flags = uleb(item, &mut p)?;
                let initial_int = if is_static {
                    check(
                        flags == 0x09 && portable_type(types, usize::from(reference.type_id))? == "I",
                        "unsupported portable static field type or flags",
                    )?;
                    Some(initial_values[index])
                } else {
                    check(
                        flags & !0x17 == 0 && (flags & 7).count_ones() <= 1,
                        "unsupported portable instance field flags",
                    )?;
                    None
                };
                fields.push(PortableField { id: field_id as u16, flags, initial_int });
            }
        }
        // The static and instance delta lists are independent; no ID may occur in both.
        fields.sort_unstable_by_key(|field| field.id);
        check(
            fields.windows(2).all(|pair| pair[0].id != pair[1].id),
            "duplicate portable field declaration",
        )?;
        let mut found_ctor = false;
        let mut found_callback = false;
        let mut members = Vec::with_capacity(nd + nv);
        for (direct, count) in [(true, nd), (false, nv)] {
            let mut id = 0usize;
            for j in 0..count {
                let delta = uleb(item, &mut p)? as usize;
                check(j == 0 || delta > 0, "duplicate portable member index")?;
                id = id
                    .checked_add(delta)
                    .ok_or(DexError("portable member index overflow"))?;
                let reference = refs
                    .get(id)
                    .ok_or(DexError("portable member index outside table"))?;
                check(
                    reference.owner == class.ty,
                    "portable member belongs to another class",
                )?;
                check(seen.insert(id), "duplicate portable member definition")?;
                let flags = uleb(item, &mut p)?;
                let code = uleb(item, &mut p)? as usize;
                let typed_static = reference.param_kind.is_owned_object_static(reference.params, reference.returns);
                check(
                    !typed_static || (direct && portable_owned_object_static_flags(flags)),
                    "portable typed object definition must be an ordinary owned static method",
                )?;
                let is_callback =
                    reference.param_kind == PortableParamKind::View && reference.name == "onClick";
                let is_get_intent = portable_activity_get_intent(
                    &reference.name,
                    reference.params,
                    reference.returns,
                    reference.param_kind,
                );
                let is_start_activity = portable_activity_start_activity(
                    &reference.name,
                    reference.params,
                    reference.returns,
                    reference.param_kind,
                );
                check(
                    is_get_intent
                        || is_start_activity
                        || typed_static
                        || ((is_callback
                            || matches!(
                                reference.param_kind,
                                PortableParamKind::Ints | PortableParamKind::Bundle
                            ))
                            && !matches!(
                                reference.returns,
                                PortableReturn::String
                                    | PortableReturn::Intent
                                    | PortableReturn::StringBuilder
                                    | PortableReturn::Integer
                                    | PortableReturn::View
                            )),
                    "guest definition of a modeled text method is unsupported",
                )?;
                check(
                    !is_get_intent || (!direct && flags & 1 != 0 && flags & !0x11 == 0),
                    "portable getIntent override must be public virtual",
                )?;
                check(
                    !is_start_activity || (!direct && flags & 1 != 0 && flags & !0x11 == 0),
                    "portable startActivity override must be public virtual",
                )?;
                let ctor = reference.name == "<init>";
                check(
                    (flags & 7).count_ones() <= 1 && code != 0,
                    "invalid portable method access or missing code",
                )?;
                let kind = if ctor {
                    check(
                        direct
                            && !found_ctor
                            && flags & 0x10000 != 0
                            && flags & !(0x10000 | 7) == 0,
                        "invalid portable constructor flags or dispatch",
                    )?;
                    found_ctor = true;
                    PortableMethodKind::Constructor
                } else if flags & 8 != 0 {
                    check(
                        direct && (flags & !0x1f == 0 || typed_static),
                        "invalid portable static method flags or dispatch",
                    )?;
                    PortableMethodKind::Static
                } else if direct && portable_private_direct_definition(reference, flags) {
                    PortableMethodKind::PrivateDirect
                } else {
                    check(
                        !direct && flags & !(0x10 | 1 | 4) == 0,
                        "invalid portable virtual method flags or dispatch",
                    )?;
                    PortableMethodKind::Virtual
                };
                check(
                    !reference.bundle_param
                        || (kind == PortableMethodKind::Virtual && flags & (1 | 4) != 0),
                    "Bundle onCreate must be public or protected virtual",
                )?;
                if is_callback {
                    check(
                        class.interface.is_some()
                            && !found_callback
                            && kind == PortableMethodKind::Virtual
                            && flags & 1 != 0,
                        "onClick must be public virtual on an exact listener class",
                    )?;
                    found_callback = true;
                }
                members.push(PortableMemberRow {
                    id: id as u16,
                    flags,
                    kind,
                    code,
                });
            }
        }
        check(found_ctor, "missing concrete portable constructor")?;
        check(
            class.interface.is_none() || found_callback,
            "portable listener class has no concrete onClick(View)V",
        )?;
        Ok(PortableClassData {
            fields,
            methods: members,
        })
    }

    fn portable_body(
        &self,
        pos: usize,
        offsets: &[usize],
        incoming: u16,
        code_budget: &mut usize,
    ) -> Result<(LifecycleMethod, u16)> {
        let item = self.portable_item(0x2001, offsets, pos, 4)?;
        let regs = w16(item, 0)?;
        let outgoing = w16(item, 4)?;
        let count = word(item, 12)?;
        check(
            (incoming..=PORTABLE_REGISTERS).contains(&regs)
                && outgoing <= PORTABLE_ARGS
                && (1..=PORTABLE_METHOD_CODE_LIMIT).contains(&count)
                && count <= *code_budget,
            "unsupported portable code or register budget",
        )?;
        span(item, 16, 2 * count)?;
        let code = self.concrete_code(pos, incoming, 0)?;
        *code_budget -= count;
        // The owning VM validates opcodes and outgoing arity against this header.
        Ok((code, outgoing))
    }
}

fn portable_static_int_values(item: &[u8], count: usize, allow_padding: bool) -> Result<Vec<i32>> {
    let mut p = 0;
    check(
        count != 0 && uleb(item, &mut p)? as usize == count && count <= (item.len() - p) / 2,
        "portable static encoded-array count must match declared fields",
    )?;
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        let header = *item.get(p).ok_or(DexError("truncated portable static value"))?;
        p += 1;
        let width = usize::from(header >> 5) + 1;
        check(header & 0x1f == 0x04 && width <= 4, "unsupported portable static value encoding")?;
        let value = item.get(p..p + width).ok_or(DexError("truncated portable static int"))?;
        p += width;
        let extension = if value[width - 1] & 0x80 != 0 { 0xff } else { 0 };
        let mut bytes = [extension; 4];
        bytes[..width].copy_from_slice(value);
        values.push(i32::from_le_bytes(bytes));
    }
    let trailing = &item[p..];
    check(
        trailing.is_empty() || (allow_padding && trailing.len() <= 3 && trailing.iter().all(|&b| b == 0)),
        "unexpected bytes after portable static encoded array",
    )?;
    Ok(values)
}

#[cfg(test)]
mod portable_static_value_tests {
    use super::portable_static_int_values;

    #[test]
    fn portable_static_values_decode_all_signed_int_widths() {
        let values = [
            5, 0x04, 0x80, 0x24, 0x80, 0x00, 0x44, 0x00, 0x00, 0x80, 0x64, 0, 0, 1, 0x7f,
            0x64, 0, 0, 0, 0x80,
        ];
        assert_eq!(
            portable_static_int_values(&values, 5, false).unwrap(),
            [-128, 128, -8_388_608, 0x7f010000, i32::MIN],
        );
    }

    #[test]
    fn portable_static_values_reject_unsupported_or_incomplete_arrays() {
        for (invalid, count) in [
            (&[0][..], 1),
            (&[1, 0x04, 0][..], 2),
            (&[2, 0x04, 0][..], 2),
            (&[1, 0x24, 0][..], 1),
            (&[1, 0x84, 0, 0, 0, 0, 0][..], 1),
            (&[1, 0x06, 0][..], 1),
            (&[1, 0x04, 0, 0][..], 1),
        ] {
            assert!(portable_static_int_values(invalid, count, false).is_err());
        }
        assert_eq!(portable_static_int_values(&[1, 4, 3, 0], 1, true).unwrap(), [3]);
        assert!(portable_static_int_values(&[1, 4, 3, 1], 1, true).is_err());
        assert!(portable_static_int_values(&[1, 4, 3, 0, 0, 0, 0], 1, true).is_err());
    }
}

#[cfg(test)]
mod portable_explicit_intent_metadata_tests {
    use super::*;

    #[test]
    fn portable_start_activity_requires_exact_typed_intent_prototype() {
        let mut bytes = [0; 24];
        bytes[..4].copy_from_slice(&16u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&20u32.to_le_bytes());
        bytes[16..20].copy_from_slice(b"\x02VL\0");
        let mut tables = [Table { n: 0, p: 0, width: 0 }; 6];
        tables[0] = Table { n: 1, p: 0, width: 4 };
        tables[2] = Table { n: 1, p: 4, width: 12 };
        let reader = Reader {
            b: &bytes,
            tables,
            sections: BTreeMap::from([(0x2002, Section { count: 1, start: 16, end: 20 })]),
        };
        let types = ["V", PORTABLE_INTENT].map(str::to_owned);
        let (params, returns, kind) = reader
            .portable_prototype(0, &types, &BTreeMap::from([(20, vec![1])]))
            .unwrap();
        assert!(portable_activity_start_activity("startActivity", params, returns, kind));
        assert!(!portable_activity_start_activity("otherMethod", params, returns, kind));
        assert!(reader.portable_prototype(0, &types, &BTreeMap::from([(20, vec![1, 1])])).is_err());
    }

    #[test]
    fn portable_explicit_intent_context_class_has_exact_proto_and_symbol() {
        let mut bytes = [0; 24];
        bytes[..4].copy_from_slice(&16u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&20u32.to_le_bytes());
        bytes[16..21].copy_from_slice(b"\x03VLL\0");
        let mut tables = [Table { n: 0, p: 0, width: 0 }; 6];
        tables[0] = Table { n: 1, p: 0, width: 4 };
        tables[2] = Table { n: 1, p: 4, width: 12 };
        let reader = Reader {
            b: &bytes,
            tables,
            sections: BTreeMap::from([(0x2002, Section { count: 1, start: 16, end: 21 })]),
        };
        let types = ["V", PORTABLE_CONTEXT, "Ljava/lang/Class;", PORTABLE_INTENT].map(str::to_owned);
        let (params, returns, kind) = reader
            .portable_prototype(0, &types, &BTreeMap::from([(20, vec![1, 2])]))
            .unwrap();
        assert_eq!(
            (params, returns, kind),
            (2, PortableReturn::Void, PortableParamKind::ContextClass)
        );
        assert!(portable_intent_context_class_constructor(
            PORTABLE_INTENT, "<init>", params, returns, kind,
        ));
        for (owner, name) in [
            ("Lexample/Intent;", "<init>"),
            (PORTABLE_CONTEXT, "<init>"),
            (PORTABLE_INTENT, "startActivity"),
        ] {
            assert!(!portable_intent_context_class_constructor(owner, name, params, returns, kind));
        }
        assert_eq!(
            reader.portable_prototype(0, &types, &BTreeMap::from([(20, vec![3])])),
            Err(DexError("portable shorty does not match prototype"))
        );
        for invalid in [vec![2, 1], vec![1, 3], vec![1], vec![3], vec![1, 2, 3]] {
            assert!(!matches!(
                reader.portable_prototype(0, &types, &BTreeMap::from([(20, invalid)])),
                Ok((_, _, PortableParamKind::ContextClass))
            ));
        }
    }
}

#[cfg(test)]
mod portable_metadata_tests {
    use super::*;

    fn alpha() -> Vec<u8> {
        crate::apk::read_classes_dex(include_bytes!(
            "../fixtures/portable_dex/portable-alpha-v2.apk"
        ))
        .unwrap()
        .into_owned()
    }

    fn beta() -> Vec<u8> {
        crate::apk::read_classes_dex(include_bytes!(
            "../fixtures/portable_dex/portable-beta-v2.apk"
        ))
        .unwrap()
        .into_owned()
    }

    #[test]
    fn portable_type_diagnostics_report_only_fixed_primitive_tokens() {
        for token in ["B", "C", "D", "F", "J", "S", "Z"] {
            let detail = PortableTypeRejection::new(17, token);
            assert_eq!(detail.index, 17);
            assert_eq!(detail.primitive, Some(token));
        }
        for other in ["", "[I", "LFoo/Name;", "F\nother line", "FFFF"] {
            assert_eq!(PortableTypeRejection::new(2, other).primitive, None);
        }
        let dex = alpha();
        let legacy = read_portable_unit(&dex).unwrap();
        assert_eq!(
            read_portable_unit_with_type_diagnostic(&dex, false),
            Ok(legacy),
        );
        let failure = read_portable_unit_with_type_diagnostic(&[], true).unwrap_err();
        assert_eq!(failure.1, None); // unrelated parse failures get no invented location
    }

    fn class<'a>(unit: &'a PortableDexUnit, desc: &str) -> &'a PortableClass {
        unit.classes
            .iter()
            .find(|c| unit.types[c.type_id as usize] == desc)
            .unwrap()
    }

    fn id(unit: &PortableDexUnit, owner: &str, name: &str) -> u16 {
        unit.methods
            .iter()
            .position(|m| unit.types[m.owner as usize] == owner && m.name == name)
            .unwrap() as u16
    }

    fn member_site(dex: &[u8], wanted: u16) -> (usize, usize) {
        let r = Reader::new(dex).unwrap();
        let owner = w16(dex, r.tables[4].at(wanted as usize).unwrap()).unwrap();
        let class = r.binder_ui_class_row(owner).unwrap();
        let mut p = word(dex, class + 24).unwrap();
        assert_eq!(
            [uleb(dex, &mut p).unwrap(), uleb(dex, &mut p).unwrap()],
            [0, 0]
        );
        let direct = uleb(dex, &mut p).unwrap();
        let virtuals = uleb(dex, &mut p).unwrap();
        for count in [direct, virtuals] {
            let mut id = 0;
            for _ in 0..count {
                id += uleb(dex, &mut p).unwrap();
                let flags = p;
                uleb(dex, &mut p).unwrap();
                let code = uleb(dex, &mut p).unwrap() as usize;
                if id == u32::from(wanted) {
                    return (flags, code);
                }
            }
        }
        panic!("missing method definition");
    }

    fn reject(dex: &[u8], p: usize, bytes: &[u8], message: &str) {
        let mut corrupt = dex.to_vec();
        corrupt[p..p + bytes.len()].copy_from_slice(bytes);
        assert_eq!(read_portable_unit(&corrupt).unwrap_err().0, message);
    }

    #[test]
    fn two_owned_units_keep_local_ids_and_real_descriptors() {
        let a = read_portable_unit(&alpha()).unwrap();
        let b = read_portable_unit(&beta()).unwrap();
        assert_eq!(a.classes.len(), 4);
        assert_eq!(b.classes.len(), 5);

        let times = class(&a, "Lcom/example/portablealpha/Times;");
        assert_eq!(times.flags, 0x10);
        assert_eq!(
            a.types[times.super_type as usize],
            "Lcom/example/portablealpha/Transform;"
        );
        let scale = id(&a, "Lcom/example/portablealpha/Times;", "scale");
        assert!(
            times
                .members
                .iter()
                .any(|m| m.id == scale && m.kind == PortableMethodKind::Static && m.flags == 8)
        );
        let tip = class(&b, "Lcom/example/portablebeta/Tip;");
        let middle = class(&b, &b.types[tip.super_type as usize]);
        assert_eq!(
            b.types[middle.type_id as usize],
            "Lcom/example/portablebeta/Middle;"
        );
        assert_eq!(
            b.types[middle.super_type as usize],
            "Lcom/example/portablebeta/Root;"
        );
        assert_eq!(tip.members.len(), 1);
        assert_eq!(tip.members[0].kind, PortableMethodKind::Constructor);

        let helper =
            &b.methods[id(&b, "Lcom/example/portablebeta/Arithmetic;", "combine") as usize];
        assert_eq!((helper.params, helper.returns), (2, PortableReturn::Int));
        let external = &a.methods[id(&a, "Ljava/lang/Math;", "abs") as usize];
        assert_eq!(
            (external.params, external.returns),
            (1, PortableReturn::Int)
        );
        assert!(!a.classes.iter().any(|c| c.type_id == external.owner));
        let ctor = &a.methods[id(&a, OBJECT, "<init>") as usize];
        assert_eq!((ctor.params, ctor.returns), (0, PortableReturn::Void));
        assert!(!a.classes.iter().any(|c| c.type_id == ctor.owner));
    }

    #[test]
    fn bad_member_dispatch_exception_table_and_outgoing_frame_fail() {
        let dex = alpha();
        let a = read_portable_unit(&dex).unwrap();
        let run = id(&a, "Lcom/example/portablealpha/Entry;", "run");
        let (flags, code) = member_site(&dex, run);
        reject(
            &dex,
            flags,
            &[1],
            "invalid portable virtual method flags or dispatch",
        );
        reject(
            &dex,
            code + 4,
            &5u16.to_le_bytes(),
            "unsupported portable code or register budget",
        );
        reject(
            &dex,
            code + 6,
            &1u16.to_le_bytes(),
            "exception handlers unsupported",
        );
    }

    #[test]
    fn wrong_prototype_and_duplicate_method_symbol_fail() {
        let dex = beta();
        let b = read_portable_unit(&dex).unwrap();
        let r = Reader::new(&dex).unwrap();
        let combine = r.tables[4]
            .at(id(&b, "Lcom/example/portablebeta/Arithmetic;", "combine") as usize)
            .unwrap();
        let proto = r.tables[2]
            .at(w16(&dex, combine + 2).unwrap() as usize)
            .unwrap();
        let params = word(&dex, proto + 8).unwrap();
        let void = b.types.iter().position(|desc| desc == "V").unwrap() as u16;
        reject(
            &dex,
            params + 6,
            &void.to_le_bytes(),
            "unsupported portable parameter type",
        );

        let dex = alpha();
        let a = read_portable_unit(&dex).unwrap();
        let r = Reader::new(&dex).unwrap();
        let run = r.tables[4]
            .at(id(&a, "Lcom/example/portablealpha/Entry;", "run") as usize)
            .unwrap();
        let other = r.tables[4]
            .at(id(&a, "Lcom/example/portablealpha/Entry;", "unsupported") as usize)
            .unwrap();
        reject(
            &dex,
            other + 4,
            &dex[run + 4..run + 8],
            "duplicate portable method reference",
        );
    }

    #[test]
    fn portable_fields_does_not_enable_binder_ui_apk() {
        let dex =
            crate::apk::read_classes_dex(include_bytes!("../fixtures/binder_ui/binder-ui-v2.apk"))
                .unwrap();
        assert!(read_portable_unit(&dex).is_err());
    }
}

#[cfg(test)]
mod portable_field_metadata_tests {
    use super::*;

    fn field_alpha() -> Vec<u8> {
        crate::apk::read_classes_dex(include_bytes!(
            "../fixtures/portable_fields/portable-fields-alpha-v2.apk"
        ))
        .unwrap()
        .into_owned()
    }

    fn field_activity() -> Vec<u8> {
        crate::apk::read_classes_dex(include_bytes!(
            "../fixtures/portable_fields/portable-fields-activity-v2.apk"
        ))
        .unwrap()
        .into_owned()
    }

    fn type_id(unit: &PortableDexUnit, name: &str) -> u16 {
        unit.types.iter().position(|t| t == name).unwrap() as u16
    }

    fn field_id(unit: &PortableDexUnit, owner: u16, name: &str) -> u16 {
        unit.fields
            .iter()
            .position(|f| f.owner == owner && f.name == name)
            .unwrap() as u16
    }

    fn reject(dex: &[u8], offset: usize, bytes: &[u8], error: &str) {
        let mut copy = dex.to_vec();
        copy[offset..offset + bytes.len()].copy_from_slice(bytes);
        assert_eq!(read_portable_unit(&copy).unwrap_err().0, error);
    }

    #[test]
    fn portable_text_view_field_parser_matches_exact_framework_descriptor() {
        let bytes = field_alpha();
        let unit = read_portable_unit(&bytes).unwrap();
        let reader = Reader::new(&bytes).unwrap();
        let owned = unit.classes.iter().map(|class| class.type_id).collect();
        let field = field_id(&unit, type_id(&unit, "Lcom/example/fieldalpha/BaseValue;"), "amount");
        let int = usize::from(unit.fields[usize::from(field)].type_id);
        let mut types = unit.types;
        assert_eq!(types[int], "I");
        types[int] = TEXT_VIEW.into();
        let fields = reader.portable_field_refs(&types, &owned, false).unwrap();
        assert_eq!(types[usize::from(fields[usize::from(field)].type_id)], TEXT_VIEW);

        types[int] = "Landroid/widget/TextViewLookalike;".into();
        assert_eq!(
            reader.portable_field_refs(&types, &owned, false).unwrap_err().0,
            "unsupported portable field type",
        );
    }

    #[test]
    fn inherited_field_names_keep_exact_declaring_classes() {
        let alpha = read_portable_unit(&field_alpha()).unwrap();
        let base = type_id(&alpha, "Lcom/example/fieldalpha/BaseValue;");
        let child = type_id(&alpha, "Lcom/example/fieldalpha/ChildValue;");
        let base_id = field_id(&alpha, base, "amount");
        let child_id = field_id(&alpha, child, "amount");
        assert_ne!(base_id, child_id);
        for (owner, id) in [(base, base_id), (child, child_id)] {
            assert_eq!(alpha.fields[id as usize].type_id, type_id(&alpha, "I"));
            let declaring = alpha.classes.iter().find(|c| c.type_id == owner).unwrap();
            assert!(declaring.fields.contains(&PortableField { id, flags: 0, initial_int: None }));
        }
    }

    #[test]
    fn exact_activity_bundle_signature_and_owned_reference_type() {
        const LEDGER: &str = "Lcom/example/fieldlifecycle/LedgerScreen;";
        const FACTOR: &str = "Lcom/example/fieldlifecycle/Factor;";
        const BOOK: &str = "Lcom/example/fieldlifecycle/Book;";
        let unit = read_portable_unit(&field_activity()).unwrap();
        let activity = type_id(&unit, ACTIVITY);
        let ledger = type_id(&unit, LEDGER);
        let book = type_id(&unit, BOOK);
        let field = field_id(&unit, book, "operation");
        assert_eq!(unit.fields[field as usize].type_id, type_id(&unit, FACTOR));
        let class = unit.classes.iter().find(|c| c.type_id == ledger).unwrap();
        assert_eq!(class.super_type, activity);
        assert!(class.fields.contains(&PortableField {
            id: field_id(&unit, ledger, "output"),
            flags: 2,
            initial_int: None,
        }));
        let (on_create, callback) = unit
            .methods
            .iter()
            .enumerate()
            .find(|(_, m)| m.owner == ledger && m.name == "onCreate")
            .unwrap();
        assert_eq!(
            (callback.bundle_param, callback.params, callback.returns),
            (true, 1, PortableReturn::Void)
        );
        let definition = class
            .members
            .iter()
            .find(|member| member.id as usize == on_create)
            .unwrap();
        assert_eq!(definition.kind, PortableMethodKind::Virtual);
        assert_eq!(definition.body.incoming, 2);
        assert!(
            unit.methods
                .iter()
                .any(|m| m.owner == activity && m.name == "onCreate" && m.bundle_param)
        );
    }

    #[test]
    fn rejects_static_field_sets_wrong_access_and_duplicate_symbol() {
        let dex = field_alpha();
        let unit = read_portable_unit(&dex).unwrap();
        let r = Reader::new(&dex).unwrap();
        let base = type_id(&unit, "Lcom/example/fieldalpha/BaseValue;");
        let child = type_id(&unit, "Lcom/example/fieldalpha/ChildValue;");
        let field_row = r.tables[3]
            .at(field_id(&unit, child, "amount") as usize)
            .unwrap();
        reject(
            &dex,
            field_row,
            &base.to_le_bytes(),
            "duplicate portable field reference",
        );
        let class = r.binder_ui_class_row(child).unwrap();
        let data = word(&dex, class + 24).unwrap();
        reject(&dex, data, &[1], "portable static fields require explicit encoded values");
        let mut flags = data;
        for _ in 0..5 {
            uleb(&dex, &mut flags).unwrap();
        }
        reject(
            &dex,
            flags,
            &[0x03],
            "unsupported portable instance field flags",
        );
        reject(
            &dex,
            flags,
            &[0x08],
            "unsupported portable instance field flags",
        );
    }

    #[test]
    fn rejects_framework_field_type_and_forged_lifecycle_owner_or_shorty() {
        let dex = field_activity();
        let unit = read_portable_unit(&dex).unwrap();
        let r = Reader::new(&dex).unwrap();
        let book = type_id(&unit, "Lcom/example/fieldlifecycle/Book;");
        let ledger = type_id(&unit, "Lcom/example/fieldlifecycle/LedgerScreen;");
        let bundle = type_id(&unit, BUNDLE);
        let object = type_id(&unit, OBJECT);
        let class = r.binder_ui_class_row(ledger).unwrap();
        let field = r.tables[3]
            .at(field_id(&unit, book, "operation") as usize)
            .unwrap();
        reject(
            &dex,
            field + 2,
            &bundle.to_le_bytes(),
            "unsupported portable field type",
        );
        reject(
            &dex,
            class + 8,
            &u32::from(object).to_le_bytes(),
            "unsupported Bundle method reference",
        );
        let method = |owner, name| {
            r.tables[4]
                .at(unit
                    .methods
                    .iter()
                    .position(|m| m.owner == owner && m.name == name)
                    .unwrap())
                .unwrap()
        };
        let proto = |row| {
            r.tables[2]
                .at(w16(&dex, row + 2).unwrap() as usize)
                .unwrap()
        };
        let callback = method(ledger, "onCreate");
        let ctor = method(ledger, "<init>");
        reject(
            &dex,
            callback,
            &book.to_le_bytes(),
            "unsupported Bundle method reference",
        );
        reject(
            &dex,
            proto(callback),
            &dex[proto(ctor)..proto(ctor) + 4],
            "portable shorty does not match prototype",
        );
    }
}

#[cfg(test)]
mod portable_text_metadata_tests {
    use super::*;

    fn bytes(apk: &[u8]) -> Vec<u8> {
        crate::apk::read_classes_dex(apk).unwrap().into_owned()
    }

    const LITERAL: &[u8] =
        include_bytes!("../fixtures/portable_android_view/portable-view-literal-v2.apk");
    const RESOURCE: &[u8] =
        include_bytes!("../fixtures/portable_android_view/portable-view-resource-a-v2.apk");

    #[test]
    fn portable_integer_to_string_requires_exact_owner_and_descriptor() {
        assert!(portable_integer_to_string_reference(
            PORTABLE_INTEGER, "toString", 1, PortableReturn::String, PortableParamKind::Ints,
        ));
        for (owner, name, params, returns, kind) in [
            ("Ljava/lang/Long;", "toString", 1, PortableReturn::String, PortableParamKind::Ints),
            ("Lexample/Integer;", "toString", 1, PortableReturn::String, PortableParamKind::Ints),
            (PORTABLE_INTEGER, "toHexString", 1, PortableReturn::String, PortableParamKind::Ints),
            (PORTABLE_INTEGER, "toString", 2, PortableReturn::String, PortableParamKind::Ints),
            (PORTABLE_INTEGER, "toString", 1, PortableReturn::Int, PortableParamKind::Ints),
            (PORTABLE_INTEGER, "toString", 1, PortableReturn::String, PortableParamKind::String),
        ] {
            assert!(!portable_integer_to_string_reference(owner, name, params, returns, kind));
        }
    }

    #[test]
    fn portable_text_resource_requires_exact_textview_integer_overload() {
        use super::{PortableParamKind, PortableReturn, portable_set_text_resource};
        assert!(portable_set_text_resource(
            "Landroid/widget/TextView;",
            "setText",
            1,
            PortableReturn::Void,
            PortableParamKind::Ints,
        ));
        for (owner, name, count, returns, kind) in [
            ("Landroid/widget/Button;", "setText", 1, PortableReturn::Void, PortableParamKind::Ints),
            ("Landroid/widget/TextView;", "setText", 2, PortableReturn::Void, PortableParamKind::Ints),
            ("Landroid/widget/TextView;", "setText", 1, PortableReturn::Int, PortableParamKind::Ints),
            ("Landroid/widget/TextView;", "setText", 1, PortableReturn::Void, PortableParamKind::CharSequence),
            ("Landroid/widget/TextView;", "other", 1, PortableReturn::Void, PortableParamKind::Ints),
        ] {
            assert!(!portable_set_text_resource(owner, name, count, returns, kind));
        }
    }

    #[test]
    fn mutf8_preserves_nul_and_astral_guest_literal_without_accepting_utf8_or_overlong_sequences() {
        let mut budget = 20;
        let raw = [
            5, b'A', 0xc0, 0x80, 0xed, 0xa0, 0xbd, 0xed, 0xb8, 0x80, b'Z', 0,
        ];
        assert_eq!(portable_mutf8(&raw, &mut budget).unwrap(), "A\0\u{1f600}Z");
        assert_eq!(budget, 15);
        for (wire, expected) in [
            (
                &[2, 0xf0, 0x9f, 0x98, 0x80, 0][..],
                "invalid portable string leading byte",
            ),
            (&[1, 0xc1, 0x81, 0][..], "overlong portable string encoding"),
            (
                &[1, 0xed, 0xa0, 0xbd, 0][..],
                "unpaired surrogate in portable string",
            ),
            (
                &[1, b'A', b'B', 0][..],
                "portable string length or terminator mismatch",
            ),
        ] {
            assert_eq!(portable_mutf8(wire, &mut 32).unwrap_err().0, expected);
        }
        assert!(portable_mutf8(&raw, &mut 3).is_err());
    }

    #[test]
    fn compiled_signed_views_resolve_unicode_and_exact_framework_signatures() {
        let raw = bytes(LITERAL);
        let literal = read_portable_unit(&raw).unwrap();
        let pos = literal
            .strings
            .iter()
            .position(|s| s.contains("<tag>&"))
            .unwrap();
        assert!(literal.strings[pos].starts_with("Ch\u{e0}o"));
        let body = literal
            .classes
            .iter()
            .flat_map(|c| &c.members)
            .find(|m| literal.methods[usize::from(m.id)].name == "onCreate")
            .unwrap();
        let code = crate::dex_decode::decode(body.body.registers, &body.body.code).unwrap();
        assert!(code.instructions().iter().any(|i| matches!(
            i.op,crate::dex_decode::Op::ConstString {string,..} if string.0 as usize == pos,
        )));
        let modeled = |unit: &PortableDexUnit, name, kind, returns| {
            unit.methods.iter().any(|m| {
                m.name == name && m.param_kind == kind && m.returns == returns && m.params == 1
            })
        };
        assert!(modeled(
            &literal,
            "<init>",
            PortableParamKind::Context,
            PortableReturn::Void
        ));
        assert!(modeled(
            &literal,
            "setText",
            PortableParamKind::CharSequence,
            PortableReturn::Void
        ));
        assert!(modeled(
            &literal,
            "setContentView",
            PortableParamKind::View,
            PortableReturn::Void
        ));
        let resource = read_portable_unit(&bytes(RESOURCE)).unwrap();
        assert!(modeled(
            &resource,
            "getString",
            PortableParamKind::Ints,
            PortableReturn::String
        ));
        assert!(!resource.strings.iter().any(|s| s.contains("<tag>&")));
    }

    #[test]
    fn spoofed_framework_receiver_or_inherited_activity_owner_is_rejected() {
        let raw = bytes(LITERAL);
        let unit = read_portable_unit(&raw).unwrap();
        let r = Reader::new(&raw).unwrap();
        let class = unit
            .classes
            .iter()
            .find(|c| unit.types[usize::from(c.type_id)].ends_with("/UnicodeScreen;"))
            .unwrap();
        let method = unit
            .methods
            .iter()
            .position(|m| m.param_kind == PortableParamKind::CharSequence)
            .unwrap();
        let mut spoofed = raw.clone();
        let row = r.tables[4].at(method).unwrap();
        spoofed[row..row + 2].copy_from_slice(&class.type_id.to_le_bytes());
        assert_eq!(
            read_portable_unit(&spoofed).unwrap_err().0,
            "unsupported portable text method reference"
        );

        let id = unit.types.iter().position(|s| s == TEXT_VIEW).unwrap();
        let set_content = unit
            .methods
            .iter()
            .position(|m| m.param_kind == PortableParamKind::View)
            .unwrap();
        let view_row = r.tables[4].at(set_content).unwrap();
        let mut unrelated = raw.clone();
        unrelated[view_row..view_row + 2].copy_from_slice(&(id as u16).to_le_bytes());
        assert_eq!(
            read_portable_unit(&unrelated).unwrap_err().0,
            "unsupported portable text method reference"
        );
    }
}

#[cfg(test)]
mod portable_bundle_metadata_tests {
    use super::*;

    #[test]
    #[ignore = "supply SHA-256 verified original Pocket Rally classes2.dex"]
    fn pinned_pocket_rally_bundle_shapes_and_next_unsupported_prototype() {
        let raw = std::fs::read(std::env::var_os("A64_WAVE34_POCKET_DEX").unwrap()).unwrap();
        let reader = Reader::new(&raw).unwrap();
        let types = (0..reader.tables[1].n).map(|i| {
            let offset = reader.tables[1].at(i).unwrap();
            reader.linked_name(word(&raw, offset).unwrap()).unwrap().to_owned()
        }).collect::<Vec<_>>();
        let lists = reader.portable_type_lists().unwrap();
        for (method_id, owner, name, proto) in [
            (3, PORTABLE_BUNDLE, "getInt", 0),
            (9, "Lorg/a64runtime/scoreboard/ScoreActivity$1;", "<init>", 14),
            (4, PORTABLE_BUNDLE, "putInt", 12),
            (12, "Lorg/a64runtime/scoreboard/ScoreActivity;", "access$012", 1),
            (13, "Lorg/a64runtime/scoreboard/ScoreActivity;", "access$100", 13),
            (15, "Lorg/a64runtime/scoreboard/ScoreActivity;", "findViewById", 2),
            (19, "Lorg/a64runtime/scoreboard/ScoreActivity;", "render", 5),
            (20, "Lorg/a64runtime/scoreboard/ScoreActivity;", "setContentView", 6),
        ] {
            let row = reader.tables[4].at(method_id).unwrap();
            assert_eq!(types[usize::from(w16(&raw, row).unwrap())], owner);
            assert_eq!(w16(&raw, row + 2).unwrap(), proto);
            assert_eq!(reader.linked_name(word(&raw, row + 4).unwrap()).unwrap(), name);
        }
        assert_eq!(reader.portable_prototype(0, &types, &lists),
            Ok((1, PortableReturn::Int, PortableParamKind::String)));
        assert_eq!(reader.portable_prototype(12, &types, &lists),
            Ok((2, PortableReturn::Void, PortableParamKind::StringInt)));
        let activity = types.iter().position(|ty| ty == "Lorg/a64runtime/scoreboard/ScoreActivity;").unwrap();
        assert_eq!(reader.portable_prototype(1, &types, &lists),
            Ok((2, PortableReturn::Int, PortableParamKind::OwnedObjectInt(activity as u16))));
        assert_eq!(reader.portable_prototype(2, &types, &lists),
            Ok((1, PortableReturn::View, PortableParamKind::Ints)));
        assert_eq!(reader.portable_prototype(13, &types, &lists),
            Ok((1, PortableReturn::Void, PortableParamKind::OwnedObjectVoid(activity as u16))));
        assert_eq!(reader.portable_prototype(14, &types, &lists).unwrap_err().0,
            "unsupported portable owned object-plus-int void prototype");
        assert_eq!(read_portable_unit_for_link(&raw).unwrap_err().0,
            "unsupported portable owned object-plus-int void prototype");
        let classes = reader.portable_class_rows(&types, &lists).unwrap();
        let screen = classes.iter().find(|row| usize::from(row.ty) == activity).unwrap();
        let class_data = reader.region(0x2000, screen.data, 1).unwrap();
        let mut at = 0;
        let (static_fields, fields, direct_methods, _) = (
            uleb(class_data, &mut at).unwrap(), uleb(class_data, &mut at).unwrap(),
            uleb(class_data, &mut at).unwrap(), uleb(class_data, &mut at).unwrap(),
        );
        for _ in 0..static_fields + fields {
            uleb(class_data, &mut at).unwrap();
            uleb(class_data, &mut at).unwrap();
        }
        let mut index = 0;
        let mut accessors = Vec::new();
        for _ in 0..direct_methods {
            index += uleb(class_data, &mut at).unwrap();
            let flags = uleb(class_data, &mut at).unwrap();
            let code = uleb(class_data, &mut at).unwrap();
            if matches!(index, 12 | 13 | 19) {
                accessors.push((index, flags, code));
            }
        }
        assert_eq!(accessors, [(12, 0x1008, 0x3f4), (13, 0x1008, 0x428), (19, 0x2, 0x500)]);
        assert_eq!((w16(&raw, 0x3f4).unwrap(), w16(&raw, 0x3f6).unwrap(),
            w16(&raw, 0x3f8).unwrap(), word(&raw, 0x3f4 + 12).unwrap()), (3, 2, 0, 6));
        let insn = |code: usize, pc: usize| w16(&raw, code + 16 + 2 * pc).unwrap();
        assert_eq!((0..6).map(|pc| insn(0x3f4, pc)).collect::<Vec<_>>(),
            [0x1052, 7, 0x20b0, 0x1059, 7, 0x000f]);
        assert_eq!((4..7).map(|pc| insn(0x3c8, pc)).collect::<Vec<_>>(),
            [0x2071, 12, 0x0010]);
        assert_eq!((9..12).map(|pc| insn(0x3c8, pc)).collect::<Vec<_>>(),
            [0x1071, 13, 0]);
        assert_eq!((5..8).map(|pc| insn(0x46c, pc)).collect::<Vec<_>>(),
            [0x206e, 20, 0x0002]);
        assert_eq!((10..16).map(|pc| insn(0x46c, pc)).collect::<Vec<_>>(),
            [0x206e, 15, 0x0002, 0x000c, 0x001f, 5]);
        assert_eq!((0..4).map(|pc| insn(0x428, pc)).collect::<Vec<_>>(),
            [0x1070, 19, 0, 0x000e]);
        assert_eq!(insn(0x500, 0), 0x5054);
        assert_eq!(insn(0x500, 23), 0x000e);
        println!("Pocket Rally classes2.dex: listener invoke-static #13/access$100 → invoke-direct #19/render (private); prototype #13 recognized, first rejected #14 ScoreActivity$1.<init>(ScoreActivity,int):void");
    }
}

#[cfg(test)]
mod portable_button_metadata_tests {
    use super::*;

    fn fixture() -> Vec<u8> {
        crate::apk::read_classes_dex(include_bytes!(
            "../fixtures/portable_button/portable-button-taps-v2.apk"
        ))
        .unwrap()
        .into_owned()
    }

    fn reject(dex: &[u8], pos: usize, bytes: &[u8], reason: &str) {
        let mut changed = dex.to_vec();
        changed[pos..pos + bytes.len()].copy_from_slice(bytes);
        assert_eq!(read_portable_unit(&changed).unwrap_err().0, reason);
    }

    #[test]
    fn signed_activity_declares_exact_public_listener_and_button_field() {
        let unit = read_portable_unit(&fixture()).unwrap();
        let [class] = unit.classes.as_slice() else {
            panic!("unexpected class set")
        };
        assert_eq!(
            unit.types[usize::from(class.interface.unwrap())],
            PORTABLE_CLICK_LISTENER
        );
        let callback = class
            .members
            .iter()
            .find(|member| unit.methods[usize::from(member.id)].name == "onClick")
            .unwrap();
        let m = &unit.methods[usize::from(callback.id)];
        assert_eq!(m.param_kind, PortableParamKind::View);
        assert_eq!(m.returns, PortableReturn::Void);
        assert_eq!(callback.kind, PortableMethodKind::Virtual);
        assert_eq!(callback.flags, 1);
        assert_eq!(callback.body.incoming, 2);
        assert!(class.fields.iter().any(|field| {
            let sig = &unit.fields[usize::from(field.id)];
            sig.name == "button" && unit.types[usize::from(sig.type_id)] == PORTABLE_BUTTON
        }));
        assert!(
            unit.methods
                .iter()
                .any(|sig| sig.name == "setOnClickListener"
                    && sig.param_kind == PortableParamKind::OnClickListener
                    && unit.types[usize::from(sig.owner)] == PORTABLE_BUTTON)
        );
    }

    #[test]
    fn interface_requires_actual_single_mapped_type_list_boundary() {
        let dex = fixture();
        let unit = read_portable_unit(&dex).unwrap();
        let r = Reader::new(&dex).unwrap();
        let class = r.binder_ui_class_row(unit.classes[0].type_id).unwrap();
        let offset = word(&dex, class + 12).unwrap();
        reject(
            &dex,
            class + 12,
            &((offset + 4) as u32).to_le_bytes(),
            "portable interface is not at a mapped type-list boundary",
        );
        reject(
            &dex,
            offset,
            &2u32.to_le_bytes(),
            "only one portable interface is supported",
        );
        let view = unit
            .types
            .iter()
            .position(|desc| desc == PORTABLE_VIEW)
            .unwrap() as u16;
        reject(
            &dex,
            offset + 4,
            &view.to_le_bytes(),
            "unsupported portable listener interface",
        );
        reject(
            &dex,
            class + 12,
            &0u32.to_le_bytes(),
            "unsupported portable text method reference",
        );
    }

    #[test]
    fn callback_and_button_framework_reference_cannot_be_spoofed() {
        let dex = fixture();
        let unit = read_portable_unit(&dex).unwrap();
        let r = Reader::new(&dex).unwrap();
        let class = &unit.classes[0];
        let setter = unit
            .methods
            .iter()
            .position(|m| m.name == "setOnClickListener")
            .unwrap();
        let setter_row = r.tables[4].at(setter).unwrap();
        reject(
            &dex,
            setter_row,
            &class.type_id.to_le_bytes(),
            "unsupported portable text method reference",
        );
        let callback = unit
            .methods
            .iter()
            .position(|m| m.name == "onClick")
            .unwrap();
        let class_row = r.binder_ui_class_row(class.type_id).unwrap();
        let mut p = word(&dex, class_row + 24).unwrap();
        let counts: [u32; 4] = std::array::from_fn(|_| uleb(&dex, &mut p).unwrap());
        for _ in 0..counts[0] + counts[1] {
            uleb(&dex, &mut p).unwrap();
            uleb(&dex, &mut p).unwrap();
        }
        for count in &counts[2..] {
            let mut id = 0;
            for _ in 0..*count {
                id += uleb(&dex, &mut p).unwrap();
                let flag_pos = p;
                uleb(&dex, &mut p).unwrap();
                uleb(&dex, &mut p).unwrap();
                if id as usize == callback {
                    reject(
                        &dex,
                        flag_pos,
                        &[4],
                        "onClick must be public virtual on an exact listener class",
                    );
                    return;
                }
            }
        }
        panic!("missing actual encoded onClick");
    }
}
