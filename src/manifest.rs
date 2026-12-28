//! Bounded inspector for the compiled AndroidManifest.xml in a local APK.
//! Reads launcher and package declarations, not a PackageManager or an OS launch.
//! No resource resolution, aliases, component overrides, runtime grants, or text XML.

use std::collections::HashSet;
use std::fmt;

const NO: u32 = u32::MAX;
const ANDROID: &str = "http://schemas.android.com/apk/res/android";
const INTERNET: &str = "android.permission.INTERNET";
const ANDROID_LABEL: u32 = 0x01010001;
const ANDROID_NAME: u32 = 0x01010003;
const ANDROID_EXPORTED: u32 = 0x01010010;
const ANDROID_PROCESS: u32 = 0x01010011;
const ANDROID_PERMISSION: u32 = 0x01010006;
const MAX_INPUT: usize = 4 * 1024 * 1024;
const MAX_STRINGS: usize = 65_536;
const MAX_CHUNKS: usize = 65_536;
const MAX_DEPTH: usize = 128;
const MAX_ATTRS: usize = 1024;
const MAX_SERVICES: usize = 64;
const MAX_ACTIVITY_DESTINATIONS: usize = 64;

#[derive(Debug, PartialEq, Eq)]
pub struct ManifestInfo {
    pub package: String,
    pub launcher: Option<String>,
}

/// Declared direct `<activity>` under the sole direct `<application>` element.
/// Metadata only; does not launch, check target-SDK exported rules, or resolve aliases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestActivity {
    pub class_name: String,
    pub enabled: bool,
    pub exported: bool,
    pub is_launcher: bool,
}

/// Declared non-exported service with an explicit package-local process name.
/// This is metadata only, not evidence that a service is enabled, started, or isolated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateService {
    pub class_name: String,
    pub process_name: String,
}

/// Unauthenticated metadata declared by the manifest root, not a signing identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageIdentity {
    pub package: String,
    /// None designates a base APK. An explicit empty split is invalid in this subset.
    pub split: Option<String>,
    /// Low 32 bits only; a declared versionCodeMajor is unsupported (never ignored).
    pub version_code: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManifestError(pub &'static str);
impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for ManifestError {}
type R<T> = Result<T, ManifestError>;
fn bad<T>(msg: &'static str) -> R<T> {
    Err(ManifestError(msg))
}
fn read16(b: &[u8], p: usize) -> R<u16> {
    let s = b
        .get(p..p.checked_add(2).ok_or(ManifestError("offset overflow"))?)
        .ok_or(ManifestError("truncated u16"))?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}
fn read32(b: &[u8], p: usize) -> R<u32> {
    let s = b
        .get(p..p.checked_add(4).ok_or(ManifestError("offset overflow"))?)
        .ok_or(ManifestError("truncated u32"))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn chunk(b: &[u8]) -> R<(u16, usize, &[u8])> {
    let ty = read16(b, 0)?;
    let h = read16(b, 2)? as usize;
    let n = read32(b, 4)? as usize;
    if h < 8 || n < h || n > b.len() || !n.is_multiple_of(4) || !h.is_multiple_of(4) {
        return bad("invalid chunk bounds");
    }
    Ok((ty, h, &b[..n]))
}
fn str8_len(b: &[u8], p: &mut usize) -> R<usize> {
    let a = *b.get(*p).ok_or(ManifestError("missing string length"))?;
    *p += 1;
    if a & 0x80 == 0 {
        return Ok(a as usize);
    }
    let e = *b.get(*p).ok_or(ManifestError("short string length"))?;
    *p += 1;
    Ok((((a & 0x7f) as usize) << 8) | e as usize)
}
fn str16_len(b: &[u8], p: &mut usize) -> R<usize> {
    let a = read16(b, *p)?;
    *p += 2;
    if a & 0x8000 == 0 {
        return Ok(a as usize);
    }
    let e = read16(b, *p)?;
    *p += 2;
    Ok((((a & 0x7fff) as usize) << 16) | e as usize)
}
fn strings(c: &[u8], h: usize) -> R<Vec<String>> {
    if h != 28 {
        return bad("unsupported string pool header");
    }
    let count = read32(c, 8)? as usize;
    let flags = read32(c, 16)?;
    if count > MAX_STRINGS || flags & !0x101 != 0 || read32(c, 12)? != 0 || read32(c, 24)? != 0 {
        return bad("unsupported or oversized string pool");
    }
    let start = read32(c, 20)? as usize;
    if start < h + count * 4 || start > c.len() {
        return bad("invalid string data offset");
    }
    let data = &c[start..];
    let mut out = Vec::with_capacity(count);
    let mut budget = MAX_INPUT * 2;
    for i in 0..count {
        let mut p = read32(c, h + 4 * i)? as usize;
        if p >= data.len() {
            return bad("string offset outside pool");
        }
        let val = if flags & 0x100 != 0 {
            let utf16_units = str8_len(data, &mut p)?;
            let len = str8_len(data, &mut p)?;
            if len > budget || len >= data.len() - p {
                return bad("oversized or truncated UTF-8 string");
            }
            budget -= len;
            let v = std::str::from_utf8(&data[p..p + len])
                .map_err(|_| ManifestError("invalid UTF-8"))?;
            if data[p + len] != 0 || v.encode_utf16().count() != utf16_units || v.contains('\0') {
                return bad("malformed UTF-8 string");
            }
            v.to_owned()
        } else {
            let units = str16_len(data, &mut p)?;
            if units > budget / 2 || units > (data.len() - p) / 2 {
                return bad("oversized or truncated UTF-16 string");
            }
            budget -= units * 2;
            if read16(data, p + units * 2)? != 0 {
                return bad("missing UTF-16 terminator");
            }
            let mut v = String::new();
            let words = data[p..p + units * 2]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes([c[0], c[1]]));
            for ch in char::decode_utf16(words) {
                let ch = ch.map_err(|_| ManifestError("invalid UTF-16"))?;
                if ch == '\0' {
                    return bad("embedded NUL");
                }
                v.push(ch);
            }
            v
        };
        out.push(val);
    }
    Ok(out)
}
fn lookup(s: &[String], idx: u32) -> R<&str> {
    s.get(idx as usize)
        .map(String::as_str)
        .ok_or(ManifestError("bad string reference"))
}
fn optional(s: &[String], idx: u32) -> R<Option<&str>> {
    if idx == NO {
        Ok(None)
    } else {
        lookup(s, idx).map(Some)
    }
}
fn ident(s: &str, dollar: bool) -> bool {
    !s.is_empty()
        && s.split('.').all(|part| {
            let mut cs = part.bytes();
            let letter = |c: u8| c.is_ascii_alphabetic() || c == b'_' || (dollar && c == b'$');
            cs.next().is_some_and(letter) && cs.all(|c| letter(c) || c.is_ascii_digit())
        })
}
fn classname(pkg: &str, name: &str) -> Option<String> {
    let rel = name.strip_prefix('.');
    if !ident(rel.unwrap_or(name), true) {
        return None;
    }
    Some(if rel.is_some() || !name.contains('.') {
        format!("{pkg}.{}", rel.unwrap_or(name))
    } else {
        name.to_owned()
    })
}
#[derive(Default)]
struct NodeAttrs<'a> {
    package: Option<&'a str>,
    split: Option<&'a str>,
    version_code: Option<u32>,
    name: Option<&'a str>,
    target_activity: Option<&'a str>,
    enabled: Option<bool>,
    exported: Option<bool>,
    process: Option<&'a str>,
    label_reference: Option<u32>,
    navigation_restricted: bool,
}
#[derive(Debug)]
enum Kind {
    Manifest,
    Application(bool),
    ServiceApplication,
    Activity(String, bool),
    Filter(bool, bool),
    Other,
}
struct Frame {
    ns: u32,
    name: u32,
    kind: Kind,
}

fn xml_name(strings: &[String], i: u32) -> R<&str> {
    let name = lookup(strings, i)?;
    if name.is_empty() || name.len() > 512 {
        return bad("invalid or oversized XML name");
    }
    Ok(name)
}
fn namespace<'a>(
    strings: &'a [String],
    i: u32,
    ns: &[(u32, u32, usize)],
    allow_implicit_android: bool,
) -> R<Option<&'a str>> {
    if i == NO {
        return Ok(None);
    }
    let uri = xml_name(strings, i)?;
    if !ns.iter().any(|&(_, u, _)| strings[u as usize] == uri)
        && !(allow_implicit_android
            && matches!(
                uri,
                ANDROID
                    | "http://schemas.android.com/apk/distribution"
                    | "http://schemas.android.com/apk/res-auto"
                    | "http://schemas.android.com/tools"
            ))
    {
        return bad("undeclared namespace URI");
    }
    Ok(Some(uri))
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttrMode {
    Generic,
    Identity,
    Permission,
    ApplicationLabel,
    PrivateServiceRoot,
    PrivateService,
    NavigationRoot,
    NavigationComponent,
}

fn attrs<'a>(
    c: &[u8],
    h: usize,
    sp: &'a [String],
    ns: &[(u32, u32, usize)],
    tag: Option<&str>,
    map: &[u32],
    mode: AttrMode,
    allow_implicit_android: bool,
) -> R<NodeAttrs<'a>> {
    let identity_root = mode == AttrMode::Identity;
    let declaration = mode == AttrMode::Permission;
    let off = read16(c, h + 8)? as usize;
    let size = read16(c, h + 10)? as usize;
    let count = read16(c, h + 12)? as usize;
    if count > MAX_ATTRS || off != 20 || size != 20 || h + off + size * count != c.len() {
        return bad("invalid or unsupported attribute layout");
    }
    for p in [14, 16, 18] {
        if read16(c, h + p)? as usize > count {
            return bad("invalid special attribute index");
        }
    }
    let mut a = NodeAttrs::default();
    let mut seen = HashSet::new();
    for i in 0..count {
        let p = h + off + size * i;
        let uri = namespace(sp, read32(c, p)?, ns, allow_implicit_android)?;
        let name_idx = read32(c, p + 4)?;
        let name = xml_name(sp, name_idx)?;
        if !seen.insert((uri, name)) {
            return bad("duplicate XML attribute");
        }
        let raw = read32(c, p + 8)?;
        let _ = optional(sp, raw)?;
        if read16(c, p + 12)? != 8 || c[p + 14] != 0 {
            return bad("invalid typed value");
        }
        let ty = c[p + 15];
        let data = read32(c, p + 16)?;
        let value = if ty == 3 {
            Some(lookup(sp, data)?)
        } else {
            None
        };
        let text = || -> R<&str> {
            let v = value.ok_or(ManifestError("selected attribute is not a literal string"))?;
            if v.len() > 1024 || (raw != NO && raw != data && lookup(sp, raw)? != v) {
                return bad("inconsistent or oversized selected attribute");
            }
            Ok(v)
        };
        let boolean = || -> R<bool> {
            if ty == 0x12 {
                return Ok(data != 0);
            }
            match text()? {
                "true" => Ok(true),
                "false" => Ok(false),
                _ => bad("expected literal boolean"),
            }
        };
        let attr_id = map.get(name_idx as usize).copied().unwrap_or(0);
        let guarded = match (uri, name) {
            (Some(ANDROID), "name") => ANDROID_NAME,
            (Some(ANDROID), "enabled") => 0x0101000e,
            (Some(ANDROID), "exported") => ANDROID_EXPORTED,
            (Some(ANDROID), "versionCode") if identity_root => 0x0101021b,
            (Some(ANDROID), "versionCodeMajor") if identity_root => 0x01010576,
            (Some(ANDROID), "maxSdkVersion") if declaration => 0x01010271,
            _ => 0,
        };
        if guarded != 0 && attr_id != 0 && guarded != attr_id {
            return bad("attribute resource ID disagrees with name");
        }
        if matches!(attr_id, ANDROID_NAME | 0x0101000e | ANDROID_EXPORTED) && guarded != attr_id {
            return bad("attribute identity disagrees with resource ID");
        }
        if mode == AttrMode::NavigationRoot && name == "package" && (uri.is_some() || attr_id != 0)
        {
            return bad("navigation package identity must be unqualified");
        }
        if mode == AttrMode::NavigationComponent {
            if name == "name" && (uri != Some(ANDROID) || attr_id != ANDROID_NAME) {
                return bad("navigation name must match its android resource-map identity");
            }
            if matches!(name, "permission" | "process")
                || matches!(attr_id, ANDROID_PERMISSION | ANDROID_PROCESS)
            {
                // This registry models neither inherited permissions nor
                // cross-process Activities, even when an attribute is null.
                a.navigation_restricted = true;
            }
            if name == "enabled" || attr_id == 0x0101000e {
                if uri != Some(ANDROID)
                    || name != "enabled"
                    || attr_id != 0x0101000e
                    || ty != 0x12
                    || !matches!(data, 0 | 1 | u32::MAX)
                {
                    return bad("navigation enabled attribute is not an exact typed boolean");
                }
                if let Some(raw) = optional(sp, raw)?
                    && raw != if data == 0 { "false" } else { "true" }
                {
                    return bad("navigation enabled raw and typed values disagree");
                }
            }
        }
        if mode == AttrMode::PrivateServiceRoot
            && name == "package"
            && (uri.is_some() || attr_id != 0)
        {
            return bad("service package identity must be unqualified");
        }
        if mode == AttrMode::PrivateService {
            let expected = match name {
                "name" => ANDROID_NAME,
                "exported" => ANDROID_EXPORTED,
                "process" => ANDROID_PROCESS,
                _ => 0,
            };
            if expected != 0 || matches!(attr_id, ANDROID_NAME | ANDROID_EXPORTED | ANDROID_PROCESS)
            {
                if uri != Some(ANDROID) || expected != attr_id {
                    return bad("service attribute must match its android resource-map identity");
                }
                match expected {
                    ANDROID_NAME => a.name = Some(text()?),
                    ANDROID_PROCESS => a.process = Some(text()?),
                    ANDROID_EXPORTED => {
                        if ty != 0x12 {
                            return bad("service android:exported must be a typed boolean");
                        }
                        let v = data != 0;
                        if let Some(raw) = optional(sp, raw)?
                            && raw != if v { "true" } else { "false" }
                        {
                            return bad("service android:exported raw and typed values disagree");
                        }
                        a.exported = Some(v);
                    }
                    _ => unreachable!(),
                }
            }
        }
        if mode == AttrMode::ApplicationLabel && (name == "label" || attr_id == ANDROID_LABEL) {
            if name != "label" || uri != Some(ANDROID) || attr_id != ANDROID_LABEL {
                return bad("application label must match its android resource-map identity");
            }
            if ty != 0x01 || raw != NO || data >> 24 == 0 || (data >> 16) & 0xff == 0 {
                return bad("application label must be an unambiguous typed resource reference");
            }
            a.label_reference = Some(data);
        }
        if declaration {
            if attr_id == 0x01010271 && attr_id != guarded {
                return bad("maxSdkVersion attribute identity disagrees with resource ID");
            }
            match (uri, name) {
                (Some(ANDROID), "name") => {
                    let value = text()?;
                    if !ident(value, false) {
                        return bad("unsupported permission name");
                    }
                    a.name = Some(value);
                }
                (Some(ANDROID), "maxSdkVersion") => {
                    if !matches!(ty, 0x10 | 0x11) || data > i32::MAX as u32 {
                        return bad("maxSdkVersion must be a nonnegative typed integer");
                    }
                    if let Some(v) = optional(sp, raw)? {
                        let v = v
                            .strip_prefix("0x")
                            .or_else(|| v.strip_prefix("0X"))
                            .map_or_else(|| v.parse::<u32>(), |hex| u32::from_str_radix(hex, 16));
                        if v != Ok(data) {
                            return bad("maxSdkVersion raw and typed values disagree");
                        }
                    }
                }
                (_, "name" | "maxSdkVersion") => {
                    return bad("permission attributes must use android namespace");
                }
                _ => (),
            }
        }
        if mode == AttrMode::Generic
            && tag == Some("manifest")
            && uri.is_none()
            && name == "split"
            && let Ok(split) = text()
        {
            a.split = Some(split);
        }
        if identity_root {
            if matches!(attr_id, 0x0101021b | 0x01010576) && attr_id != guarded {
                return bad("version attribute identity disagrees with resource ID");
            }
            if uri.is_none() && matches!(name, "package" | "split") && attr_id != 0 {
                return bad("unqualified identity attribute has a resource ID");
            }
            match (uri, name) {
                (Some(_), "package" | "split") => {
                    return bad("package and split must be unqualified");
                }
                (ns, "versionCode" | "versionCodeMajor") if ns != Some(ANDROID) => {
                    return bad("version attributes must use android namespace");
                }
                (None, "split") => {
                    let split = text()?;
                    if !ident(split, false) {
                        return bad("unsupported split identifier");
                    }
                    a.split = Some(split);
                }
                (Some(ANDROID), "versionCode") => {
                    if !matches!(ty, 0x10 | 0x11) {
                        return bad("versionCode must be a typed integer");
                    }
                    if let Some(v) = optional(sp, raw)? {
                        let v = v
                            .strip_prefix("0x")
                            .or_else(|| v.strip_prefix("0X"))
                            .map_or_else(|| v.parse::<u32>(), |hex| u32::from_str_radix(hex, 16));
                        if v != Ok(data) {
                            return bad("versionCode raw and typed values disagree");
                        }
                    }
                    a.version_code = Some(data);
                }
                (Some(ANDROID), "versionCodeMajor") => return bad("versionCodeMajor unsupported"),
                _ => (),
            }
        }
        match (tag, uri, name) {
            (Some("manifest"), None, "package") => a.package = Some(text()?),
            (
                Some("application" | "activity" | "activity-alias" | "action" | "category"),
                Some(ANDROID),
                "name",
            ) => a.name = Some(text()?),
            (Some("activity-alias"), Some(ANDROID), "targetActivity") => {
                a.target_activity = Some(text()?)
            }
            (Some("application" | "activity" | "activity-alias"), Some(ANDROID), "enabled") => {
                a.enabled = Some(boolean()?)
            }
            (Some("activity" | "activity-alias"), Some(ANDROID), "exported") => {
                a.exported = Some(boolean()?)
            }
            _ => (),
        }
    }
    Ok(a)
}

/// Inspect binary XML for one explicit MAIN/LAUNCHER activity declared under application.
/// Relative class names are expanded. Explicitly disabled/non-exported activities are excluded.
/// Missing exported is not target-SDK validated; this is metadata discovery, not installability.
pub fn inspect_manifest(bytes: &[u8]) -> R<ManifestInfo> {
    let doc = inspect_document(bytes, Inspect::Launcher)?;
    Ok(ManifestInfo {
        package: doc.identity.package,
        launcher: doc.launcher,
    })
}

/// Inspect only the root's unqualified package/split and android:versionCode.
/// The full bounded XML document must be structurally valid, but no launcher is required.
/// Missing version stays unknown; resource references, wrong-namespace identity fields,
/// and versionCodeMajor are rejected.
/// This API does not authenticate signatures or assert that an APK can be installed or run.
pub fn inspect_identity(bytes: &[u8]) -> Result<PackageIdentity, ManifestError> {
    Ok(inspect_document(bytes, Inspect::Identity)?.identity)
}

/// Inspect `(package, split)` from a base or feature-split APK binary manifest while
/// allowing implicit `schemas.android.com` namespaces (`android`, `distribution`, `res-auto`,
/// `tools`) used by bundletool-compiled feature splits without `0x100` namespace chunks.
pub fn inspect_split_manifest_name(
    bytes: &[u8],
) -> Result<(String, Option<String>), ManifestError> {
    let doc = inspect_document(bytes, Inspect::Launcher)?;
    Ok((doc.identity.package, doc.identity.split))
}

/// Reports one unqualified, direct `<uses-permission>` declaration with a
/// literal `android:name="android.permission.INTERNET"` in a bounded binary
/// manifest. Nested tags, other namespaces, and SDK-specific declaration tags
/// do not count. This does not infer runtime grants, SDK applicability, or
/// authorization to use a network.
pub fn declares_internet_permission(bytes: &[u8]) -> Result<bool, ManifestError> {
    Ok(inspect_document(bytes, Inspect::Internet)?.internet)
}

pub(crate) fn declares_manage_storage(bytes: &[u8]) -> Result<bool, ManifestError> {
    Ok(inspect_document(bytes, Inspect::ManageStorage)?.manage_storage)
}

/// Read a typed android:label reference from the sole direct, unqualified
/// application element in binary XML. Requires the mapped framework attribute
/// ID and an unambiguous static reference (no raw text, attribute lookup,
/// dynamic ID, or null). This does not resolve or authenticate the resource.
pub fn application_label_reference(bytes: &[u8]) -> Result<u32, ManifestError> {
    inspect_document(bytes, Inspect::ApplicationLabel)?
        .label_reference
        .ok_or(ManifestError("application lacks typed android:label"))
}

/// Inspect direct service declarations in the sole direct application of a
/// bounded binary manifest. Returns only services declaring a typed
/// android:exported=false and a literal android:process of the form :suffix.
/// Missing or true exported, missing process, and global processes do not
/// match. Malformed declarations and duplicate service names are errors.
/// Does not resolve application defaults, enabled state, UID, or runtime isolation.
pub fn inspect_private_services(bytes: &[u8]) -> Result<Vec<PrivateService>, ManifestError> {
    Ok(inspect_document(bytes, Inspect::PrivateServices)?.private_services)
}

/// Inspect all direct `<activity>` declarations in the sole direct `<application>`
/// element of a bounded binary manifest. Expands relative class names, tracks
/// effective `enabled` (application && activity), `exported`, and whether an
/// activity carries a MAIN/LAUNCHER intent-filter. Duplicate names are rejected.
pub fn inspect_activities(bytes: &[u8]) -> Result<Vec<ManifestActivity>, ManifestError> {
    Ok(inspect_document(bytes, Inspect::Activities)?.activities)
}

/// Collect candidate DEX descriptors for direct, enabled, package-local
/// Activities without permission or process overrides. This metadata is not
/// authenticated here and is not proof of linked class ancestry or launchability.
pub(crate) fn direct_activity_destinations(bytes: &[u8]) -> R<Vec<String>> {
    Ok(inspect_document(bytes, Inspect::Navigation)?.destinations)
}

/// Read the optional literal `android:name` from the sole direct, unqualified
/// `<application>` element in binary XML, resolving leading `.` relative to the
/// manifest `package`. Does not validate DEX presence or launch the class.
pub fn application_name(bytes: &[u8]) -> Result<Option<String>, ManifestError> {
    Ok(inspect_document(bytes, Inspect::ApplicationName)?.application_name)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Inspect {
    Launcher,
    Identity,
    Internet,
    ManageStorage,
    ApplicationLabel,
    ApplicationName,
    PrivateServices,
    Activities,
    Navigation,
}

struct Document {
    identity: PackageIdentity,
    launcher: Option<String>,
    internet: bool,
    manage_storage: bool,
    label_reference: Option<u32>,
    application_name: Option<String>,
    private_services: Vec<PrivateService>,
    activities: Vec<ManifestActivity>,
    destinations: Vec<String>,
}

fn inspect_document(bytes: &[u8], inspect: Inspect) -> R<Document> {
    let navigation = inspect == Inspect::Navigation;
    let find_launcher = matches!(
        inspect,
        Inspect::Launcher | Inspect::Activities | Inspect::Navigation
    );
    if bytes.len() > MAX_INPUT {
        return bad("manifest exceeds limit");
    }
    let (t, h, whole) = chunk(bytes)?;
    if t != 3 || h != 8 || whole.len() != bytes.len() {
        return bad("expected one complete binary XML document");
    }
    let mut cursor = h;
    let mut sp: Option<Vec<String>> = None;
    let mut map: Option<Vec<u32>> = None;
    let mut ns = Vec::<(u32, u32, usize)>::new();
    let mut stack = Vec::<Frame>::new();
    let mut package: Option<String> = None;
    let mut split = None;
    let mut version_code = None;
    let mut launcher: Option<String> = None;
    let mut internet = false;
    let mut manage_storage = false;
    let mut application = false;
    let mut label_reference = None;
    let mut application_name = None;
    let mut service_names = HashSet::new();
    let mut private_services = Vec::new();
    let mut activity_names = HashSet::new();
    let mut declared_activities = HashSet::new();
    let mut alias_targets = Vec::<String>::new();
    let mut activities = Vec::<ManifestActivity>::new();
    let mut destinations = Vec::new();
    let mut application_navigation_restricted = false;
    let mut count = 0;
    let mut tree = false;
    while cursor < whole.len() {
        count += 1;
        if count > MAX_CHUNKS {
            return bad("too many manifest chunks");
        }
        let (ty, head, c) = chunk(&whole[cursor..])?;
        cursor += c.len();
        if ty == 1 {
            if sp.is_some() || tree {
                return bad("duplicate or misplaced string pool");
            }
            sp = Some(strings(c, head)?);
            continue;
        }
        let pool = sp
            .as_deref()
            .ok_or(ManifestError("missing leading string pool"))?;
        if ty == 0x180 {
            if head != 8 || tree || map.is_some() || (c.len() - head) / 4 > pool.len() {
                return bad("invalid resource map");
            }
            map = Some(
                (head..c.len())
                    .step_by(4)
                    .map(|i| read32(c, i))
                    .collect::<R<Vec<_>>>()?,
            );
            continue;
        }
        tree = true;
        if head != 16 {
            return bad("unsupported XML node header");
        }
        let _ = optional(pool, read32(c, 12)?)?;
        match ty {
            0x100 | 0x101 => {
                if c.len() != 24 {
                    return bad("invalid namespace chunk");
                }
                let pre = read32(c, head)?;
                let uri = read32(c, head + 4)?;
                if pre != NO {
                    let _ = xml_name(pool, pre)?;
                }
                let _ = xml_name(pool, uri)?;
                let entry = (pre, uri, stack.len());
                if ty == 0x100 {
                    if ns.len() >= MAX_DEPTH || (stack.is_empty() && package.is_some()) {
                        return bad("misplaced or deeply nested namespace");
                    }
                    ns.push(entry);
                } else if ns.pop() != Some(entry) {
                    return bad("unbalanced namespace declaration");
                }
            }
            0x102 => {
                if stack.len() >= MAX_DEPTH {
                    return bad("XML nesting exceeds limit");
                }
                let ixns = read32(c, head)?;
                let ixname = read32(c, head + 4)?;
                let allow_implicit_android = matches!(
                    inspect,
                    Inspect::Launcher | Inspect::ApplicationName | Inspect::Activities
                );
                let uri = namespace(pool, ixns, &ns, allow_implicit_android)?;
                let tag = xml_name(pool, ixname)?;
                let tag = if uri.is_none() { Some(tag) } else { None };
                let direct_manifest_child = matches!(
                    stack.as_slice(),
                    [Frame {
                        kind: Kind::Manifest,
                        ..
                    }]
                );
                let declaration = matches!(inspect, Inspect::Internet | Inspect::ManageStorage)
                    && tag == Some("uses-permission")
                    && direct_manifest_child;
                let label_application = inspect == Inspect::ApplicationLabel
                    && tag == Some("application")
                    && direct_manifest_child;
                let service_application = inspect == Inspect::PrivateServices
                    && tag == Some("application")
                    && direct_manifest_child;
                let service = inspect == Inspect::PrivateServices
                    && tag == Some("service")
                    && matches!(
                        stack.as_slice(),
                        [
                            Frame {
                                kind: Kind::Manifest,
                                ..
                            },
                            Frame {
                                kind: Kind::ServiceApplication,
                                ..
                            }
                        ]
                    );
                let navigation_component = navigation
                    && ((tag == Some("application") && direct_manifest_child)
                        || (matches!(tag, Some("activity" | "activity-alias"))
                            && matches!(
                                stack.as_slice(),
                                [
                                    Frame {
                                        kind: Kind::Manifest,
                                        ..
                                    },
                                    Frame {
                                        kind: Kind::Application(_),
                                        ..
                                    }
                                ]
                            )));
                let mode = if navigation && stack.is_empty() {
                    AttrMode::NavigationRoot
                } else if navigation_component {
                    AttrMode::NavigationComponent
                } else if declaration {
                    AttrMode::Permission
                } else if label_application {
                    AttrMode::ApplicationLabel
                } else if service {
                    AttrMode::PrivateService
                } else if inspect == Inspect::PrivateServices && stack.is_empty() {
                    AttrMode::PrivateServiceRoot
                } else if inspect == Inspect::Identity
                    && stack.is_empty()
                    && tag == Some("manifest")
                {
                    AttrMode::Identity
                } else {
                    AttrMode::Generic
                };
                // Only launcher inspection resolves launcher-related descendants.
                let tag = if find_launcher
                    || stack.is_empty()
                    || (inspect == Inspect::ApplicationName && direct_manifest_child)
                {
                    tag
                } else {
                    None
                };
                let a = attrs(
                    c,
                    head,
                    pool,
                    &ns,
                    tag,
                    map.as_deref().unwrap_or(&[]),
                    mode,
                    allow_implicit_android,
                )?;
                if label_application || service_application {
                    if application {
                        return bad("multiple applications");
                    }
                    application = true;
                    label_reference = a.label_reference;
                }
                if service {
                    if service_names.len() >= MAX_SERVICES {
                        return bad("too many service declarations");
                    }
                    let p = package.as_deref().ok_or(ManifestError("missing package"))?;
                    let name = a
                        .name
                        .ok_or(ManifestError("service missing android:name"))?;
                    let class_name = classname(p, name)
                        .ok_or(ManifestError("unsupported service class name"))?;
                    if !service_names.insert(class_name.clone()) {
                        return bad("duplicate service class name");
                    }
                    if let Some(suffix) = a.process.and_then(|v| v.strip_prefix(':')) {
                        if !ident(suffix, false) {
                            return bad("unsupported private process name");
                        }
                        if a.exported == Some(false) {
                            private_services.push(PrivateService {
                                class_name,
                                process_name: format!("{p}:{suffix}"),
                            });
                        }
                    }
                }
                if declaration {
                    let name = a
                        .name
                        .ok_or(ManifestError("uses-permission lacks literal android:name"))?;
                    if inspect == Inspect::ManageStorage
                        && name == "android.permission.MANAGE_EXTERNAL_STORAGE"
                    {
                        if manage_storage {
                            return bad("duplicate storage permission");
                        }
                        manage_storage = true;
                    }
                    if inspect == Inspect::Internet && name == INTERNET {
                        if internet {
                            return bad("duplicate INTERNET permission declaration");
                        }
                        internet = true;
                    }
                }
                let parent = stack.last_mut().map(|f| &mut f.kind);
                let kind = match (parent, tag) {
                    (None, Some("manifest")) if package.is_none() => {
                        let p = a
                            .package
                            .ok_or(ManifestError("manifest lacks literal package"))?;
                        if !ident(p, false) {
                            return bad("unsupported package identifier");
                        }
                        package = Some(p.to_owned());
                        split = a.split.map(str::to_owned);
                        version_code = a.version_code;
                        Kind::Manifest
                    }
                    (None, _) => return bad("unexpected or duplicate XML root"),
                    (Some(Kind::Manifest), _) if service_application => Kind::ServiceApplication,
                    (Some(Kind::Manifest), Some("application")) => {
                        if application {
                            return bad("multiple applications");
                        }
                        application = true;
                        if inspect == Inspect::ApplicationName
                            && let Some(raw_name) = a.name
                        {
                            let p = package.as_deref().ok_or(ManifestError("missing package"))?;
                            let resolved = classname(p, raw_name)
                                .ok_or(ManifestError("unsupported application class name"))?;
                            application_name = Some(resolved);
                        }
                        if navigation {
                            application_navigation_restricted = a.navigation_restricted;
                        }
                        Kind::Application(a.enabled.unwrap_or(true))
                    }
                    (Some(Kind::Application(enabled)), Some("activity-alias")) => {
                        let name = a
                            .name
                            .ok_or(ManifestError("activity-alias missing android:name"))?;
                        let target = a.target_activity.ok_or(ManifestError(
                            "activity-alias missing android:targetActivity",
                        ))?;
                        let p = package.as_deref().ok_or(ManifestError("missing package"))?;
                        let alias_class = classname(p, name)
                            .ok_or(ManifestError("unsupported activity-alias class name"))?;
                        let target_class = classname(p, target)
                            .ok_or(ManifestError("unsupported activity-alias targetActivity"))?;
                        let eff_enabled = *enabled && a.enabled.unwrap_or(true);
                        let exported = a.exported.unwrap_or(true);
                        alias_targets.push(target_class.clone());
                        if navigation
                            && (activity_names.len() >= MAX_ACTIVITY_DESTINATIONS
                                || !activity_names.insert(alias_class.clone()))
                        {
                            return bad("duplicate or excessive navigation activity declarations");
                        }
                        if inspect == Inspect::Activities {
                            if !activity_names.insert(alias_class.clone()) {
                                return bad("duplicate activity declaration");
                            }
                            activities.push(ManifestActivity {
                                class_name: alias_class,
                                enabled: eff_enabled,
                                exported,
                                is_launcher: false,
                            });
                        }
                        Kind::Activity(target_class, eff_enabled && exported)
                    }
                    (Some(Kind::Application(enabled)), Some("activity")) => {
                        let name = a
                            .name
                            .ok_or(ManifestError("activity missing android:name"))?;
                        let p = package.as_deref().ok_or(ManifestError("missing package"))?;
                        let class_name = classname(p, name)
                            .ok_or(ManifestError("unsupported activity class name"))?;
                        let eff_enabled = *enabled && a.enabled.unwrap_or(true);
                        let exported = a.exported.unwrap_or(true);
                        declared_activities.insert(class_name.clone());
                        if navigation {
                            if activity_names.len() >= MAX_ACTIVITY_DESTINATIONS
                                || !activity_names.insert(class_name.clone())
                            {
                                return bad(
                                    "duplicate or excessive navigation activity declarations",
                                );
                            }
                            if eff_enabled
                                && !application_navigation_restricted
                                && !a.navigation_restricted
                                && class_name
                                    .strip_prefix(p)
                                    .is_some_and(|suffix| suffix.starts_with('.'))
                            {
                                destinations.push(format!("L{};", class_name.replace('.', "/")));
                            }
                        }
                        if inspect == Inspect::Activities {
                            if !activity_names.insert(class_name.clone()) {
                                return bad("duplicate activity declaration");
                            }
                            activities.push(ManifestActivity {
                                class_name: class_name.clone(),
                                enabled: eff_enabled,
                                exported,
                                is_launcher: false,
                            });
                        }
                        Kind::Activity(class_name, eff_enabled && exported)
                    }
                    (Some(Kind::Activity(_, _)), Some("intent-filter")) => {
                        Kind::Filter(false, false)
                    }
                    (Some(Kind::Filter(main, _)), Some("action")) => {
                        if a.name.ok_or(ManifestError("action missing android:name"))?
                            == "android.intent.action.MAIN"
                        {
                            *main = true;
                        }
                        Kind::Other
                    }
                    (Some(Kind::Filter(_, launch)), Some("category")) => {
                        if a.name
                            .ok_or(ManifestError("category missing android:name"))?
                            == "android.intent.category.LAUNCHER"
                        {
                            *launch = true;
                        }
                        Kind::Other
                    }
                    _ => Kind::Other,
                };
                stack.push(Frame {
                    ns: ixns,
                    name: ixname,
                    kind,
                });
            }
            0x103 => {
                if c.len() != 24 {
                    return bad("invalid end element");
                }
                let frame = stack.pop().ok_or(ManifestError("unexpected end element"))?;
                if read32(c, head)? != frame.ns || read32(c, head + 4)? != frame.name {
                    return bad("mismatched end element");
                }
                if let Kind::Filter(true, true) = frame.kind
                    && let Some(Kind::Activity(name, launchable)) = stack.last().map(|f| &f.kind)
                {
                    if *launchable {
                        if launcher.as_ref().is_some_and(|v| v != name) {
                            return bad("ambiguous launcher activities");
                        }
                        launcher = Some(name.clone());
                    }
                    if inspect == Inspect::Activities
                        && let Some(entry) = activities.iter_mut().find(|a| &a.class_name == name)
                    {
                        entry.is_launcher = true;
                    }
                }
            }
            _ => return bad("unsupported binary XML chunk"),
        }
    }
    if !stack.is_empty() || !ns.is_empty() {
        return bad("unclosed XML elements or namespaces");
    }
    if alias_targets
        .iter()
        .any(|t| !declared_activities.contains(t))
    {
        return bad("activity-alias targetActivity not found");
    }
    let package = package.ok_or(ManifestError("no manifest root"))?;
    if inspect == Inspect::ApplicationLabel && !application {
        return bad("no direct application element");
    }
    Ok(Document {
        identity: PackageIdentity {
            package,
            split,
            version_code,
        },
        launcher,
        internet,
        manage_storage,
        label_reference,
        application_name,
        private_services,
        activities,
        destinations,
    })
}
#[cfg(test)]
mod tests {
    use super::*;

    // Both owned fixtures deliberately put an uncompressed AndroidManifest.xml first.
    // This locates that test member only; production APK/ZIP validation lives elsewhere.
    fn fixture(apk: &[u8]) -> &[u8] {
        assert_eq!(&apk[..4], b"PK\x03\x04");
        assert_eq!(read16(apk, 8).unwrap(), 0);
        let name_len = read16(apk, 26).unwrap() as usize;
        assert_eq!(&apk[30..30 + name_len], b"AndroidManifest.xml");
        let p = 30 + name_len + read16(apk, 28).unwrap() as usize;
        &apk[p..p + read32(apk, 18).unwrap() as usize]
    }
    fn launcher() -> &'static [u8] {
        fixture(include_bytes!("../fixtures/launcher/launcher.apk"))
    }
    fn parts(xml: &[u8]) -> (Vec<String>, Vec<Vec<u8>>) {
        let mut p = 8;
        let mut chunks = Vec::new();
        let mut names = Vec::new();
        while p < xml.len() {
            let (t, h, c) = chunk(&xml[p..]).unwrap();
            if t == 1 {
                names = strings(c, h).unwrap();
            }
            chunks.push(c.to_vec());
            p += c.len();
        }
        (names, chunks)
    }
    fn doc(chunks: &[Vec<u8>]) -> Vec<u8> {
        let size = 8 + chunks.iter().map(Vec::len).sum::<usize>();
        let mut xml = vec![3, 0, 8, 0];
        xml.extend_from_slice(&(size as u32).to_le_bytes());
        chunks.iter().for_each(|s| xml.extend_from_slice(s));
        xml
    }
    fn find(pool: &[String], chunks: &[Vec<u8>], ty: u16, name: &str) -> usize {
        chunks
            .iter()
            .position(|s| {
                read16(s, 0) == Ok(ty) && lookup(pool, read32(s, 20).unwrap()).unwrap() == name
            })
            .unwrap()
    }
    fn swap_u32(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    #[test]
    fn real_fixture_resolves_and_smoke_has_no_launcher() {
        assert_eq!(
            inspect_manifest(launcher()),
            Ok(ManifestInfo {
                package: "com.example.launch".into(),
                launcher: Some("com.example.launch.MainActivity".into())
            })
        );
        let smoke = fixture(include_bytes!("../fixtures/smoke/smoke.apk"));
        assert_eq!(
            inspect_manifest(smoke),
            Ok(ManifestInfo {
                package: "com.example.smoke".into(),
                launcher: None
            })
        );
    }
    #[test]
    fn category_and_action_must_be_in_same_filter() {
        let (s, mut c) = parts(launcher());
        let start = c[find(&s, &c, 0x102, "intent-filter")].clone();
        let end = c[find(&s, &c, 0x103, "intent-filter")].clone();
        let cat = find(&s, &c, 0x102, "category");
        c.splice(cat..cat, [end, start]);
        assert!(inspect_manifest(&doc(&c)).unwrap().launcher.is_none());
    }
    #[test]
    fn duplicate_launcher_names_dedup_but_two_different_names_are_ambiguous() {
        let (s, mut c) = parts(launcher());
        let i = find(&s, &c, 0x102, "activity");
        let j = find(&s, &c, 0x103, "activity");
        let repeated = c[i..=j].to_vec();
        c.splice(j + 1..j + 1, repeated);
        assert!(inspect_manifest(&doc(&c)).unwrap().launcher.is_some());
        // change the second activity's raw and typed names to another simple class name
        let replacement = s.iter().position(|v| v == "application").unwrap() as u32;
        swap_u32(&mut c[j + 1], 44, replacement);
        swap_u32(&mut c[j + 1], 52, replacement);
        assert_eq!(
            inspect_manifest(&doc(&c)),
            Err(ManifestError("ambiguous launcher activities"))
        );
    }
    #[test]
    fn disabled_export_and_namespace_spoof_do_not_resolve() {
        let (s, mut c) = parts(launcher());
        let i = find(&s, &c, 0x102, "activity");
        swap_u32(&mut c[i], 72, 0); // typed boolean false for exported
        assert!(inspect_manifest(&doc(&c)).unwrap().launcher.is_none());
        let (s, mut c) = parts(launcher());
        let i = find(&s, &c, 0x102, "action");
        swap_u32(&mut c[i], 36, NO);
        assert!(inspect_manifest(&doc(&c)).is_err());
    }
    fn utf16_pool(s: &[String]) -> Vec<u8> {
        let start = 28 + s.len() * 4;
        let mut p = vec![0u8; start];
        p[0] = 1;
        p[2] = 28;
        swap_u32(&mut p, 8, s.len() as u32);
        swap_u32(&mut p, 20, start as u32);
        for (i, v) in s.iter().enumerate() {
            let off = (p.len() - start) as u32;
            swap_u32(&mut p, 28 + i * 4, off);
            let words: Vec<_> = v.encode_utf16().collect();
            p.extend_from_slice(&(words.len() as u16).to_le_bytes());
            for w in words {
                p.extend_from_slice(&w.to_le_bytes());
            }
            p.extend_from_slice(&[0, 0]);
        }
        while !p.len().is_multiple_of(4) {
            p.push(0);
        }
        let n = p.len() as u32;
        swap_u32(&mut p, 4, n);
        p
    }
    #[test]
    fn utf16_pool_resolves_same_document() {
        let (s, mut c) = parts(launcher());
        c[0] = utf16_pool(&s);
        assert_eq!(inspect_manifest(&doc(&c)), inspect_manifest(launcher()));
        assert_eq!(inspect_identity(&doc(&c)), inspect_identity(launcher()));
    }
    fn attr(uri: u32, key: u32, raw: u32, typ: u8, value: u32) -> [u8; 20] {
        let mut a = [0; 20];
        for (offset, v) in [(0, uri), (4, key), (8, raw), (16, value)] {
            swap_u32(&mut a, offset, v);
        }
        a[12] = 8;
        a[15] = typ;
        a
    }
    fn push_attr(ch: &mut Vec<u8>, a: &[u8]) {
        let count = read16(ch, 28).unwrap() + 1;
        ch.extend_from_slice(a);
        ch[28..30].copy_from_slice(&count.to_le_bytes());
        let n = ch.len() as u32;
        swap_u32(ch, 4, n);
    }
    #[test]
    fn portable_forward_navigation_registry_only_lists_enabled_direct_local_activities() {
        let (mut pool, mut chunks) = parts(launcher());
        for value in [
            "activity-alias",
            "targetActivity",
            ".Alias",
            ".MainActivity",
            ".Direct",
            ".Disabled",
            ".Permission",
            ".Process",
            "com.example.launcher.External",
            "com.example.other.External",
            "enabled",
            "permission",
            "process",
            ":isolated",
            "example.DESTINATION_PERMISSION",
        ] {
            if !pool.iter().any(|old| old == value) {
                pool.push(value.into());
            }
        }
        let word = |x: &str| pool.iter().position(|v| v == x).unwrap() as u32;
        let map = chunks
            .iter_mut()
            .find(|v| read16(v, 0) == Ok(0x180))
            .unwrap();
        let size = 8 + 4 * pool.len();
        map.resize(size, 0);
        swap_u32(map, 4, size as u32);
        for (name, id) in [
            ("name", ANDROID_NAME),
            ("enabled", 0x0101000e),
            ("permission", ANDROID_PERMISSION),
            ("process", ANDROID_PROCESS),
        ] {
            swap_u32(map, 8 + 4 * word(name) as usize, id);
        }
        chunks[0] = utf16_pool(&pool);
        let android = word(ANDROID);
        let make_component = |tag: &str, name: &str, extra: Option<[u8; 20]>| {
            let mut start = chunks[find(&pool, &chunks, 0x102, "action")][..36].to_vec();
            start[28..36].fill(0);
            swap_u32(&mut start, 20, word(tag));
            push_attr(&mut start, &attr(android, word("name"), NO, 3, word(name)));
            if let Some(extra) = extra {
                push_attr(&mut start, &extra);
            }
            let mut end = chunks[find(&pool, &chunks, 0x103, "action")].clone();
            swap_u32(&mut end, 20, word(tag));
            [start, end]
        };
        let nested = [
            make_component(
                "activity",
                ".Direct",
                Some(attr(android, word("exported"), NO, 0x12, 0)),
            ),
            make_component(
                "activity",
                ".Disabled",
                Some(attr(android, word("enabled"), NO, 0x12, 0)),
            ),
            make_component(
                "activity",
                ".Permission",
                Some(attr(
                    android,
                    word("permission"),
                    NO,
                    3,
                    word("example.DESTINATION_PERMISSION"),
                )),
            ),
            make_component(
                "activity",
                ".Process",
                Some(attr(android, word("process"), NO, 3, word(":isolated"))),
            ),
            make_component("activity", "com.example.launcher.External", None),
            make_component("activity", "com.example.other.External", None),
            make_component(
                "activity-alias",
                ".Alias",
                Some(attr(
                    android,
                    word("targetActivity"),
                    NO,
                    3,
                    word(".MainActivity"),
                )),
            ),
        ];
        let duplicate = make_component("activity", ".Direct", None);
        let index = find(&pool, &chunks, 0x103, "application");
        chunks.splice(index..index, nested.into_iter().flatten());
        let xml = doc(&chunks);
        assert_eq!(
            direct_activity_destinations(&xml).unwrap(),
            [
                "Lcom/example/launch/MainActivity;",
                "Lcom/example/launch/Direct;"
            ],
        );
        assert!(
            inspect_activities(&xml)
                .unwrap()
                .iter()
                .any(|entry| entry.class_name == "com.example.launch.Alias")
        );

        let mut unmapped = chunks.clone();
        let map = unmapped
            .iter_mut()
            .find(|v| read16(v, 0) == Ok(0x180))
            .unwrap();
        swap_u32(map, 8 + 4 * word("name") as usize, 0);
        assert!(direct_activity_destinations(&doc(&unmapped)).is_err());
        assert_eq!(inspect_manifest(&doc(&unmapped)), inspect_manifest(&xml));

        let mut duplicate_doc = chunks.clone();
        let index = find(&pool, &duplicate_doc, 0x103, "application");
        duplicate_doc.splice(index..index, duplicate);
        assert!(direct_activity_destinations(&doc(&duplicate_doc)).is_err());
        assert_eq!(
            inspect_manifest(&doc(&duplicate_doc)),
            inspect_manifest(&xml)
        );

        let app = find(&pool, &chunks, 0x102, "application");
        let mut app_disabled = chunks.clone();
        push_attr(
            &mut app_disabled[app],
            &attr(android, word("enabled"), NO, 0x12, 0),
        );
        assert!(
            direct_activity_destinations(&doc(&app_disabled))
                .unwrap()
                .is_empty()
        );
        push_attr(
            &mut chunks[app],
            &attr(
                android,
                word("permission"),
                NO,
                3,
                word("example.DESTINATION_PERMISSION"),
            ),
        );
        assert!(
            direct_activity_destinations(&doc(&chunks))
                .unwrap()
                .is_empty()
        );
        assert_eq!(inspect_manifest(&doc(&chunks)), inspect_manifest(&xml));
    }

    fn with_private_service() -> (Vec<String>, Vec<Vec<u8>>, usize) {
        let (mut pool, mut chunks) = parts(launcher());
        let service = pool.len() as u32;
        pool.extend(
            [
                "service",
                ".EchoService",
                "process",
                ":worker",
                "outside.process",
                "",
                ":",
                ":bad-name",
                "false",
                "true",
                "com.example.launch.EchoService",
            ]
            .map(str::to_owned),
        );
        let word = |s: &str| pool.iter().position(|v| v == s).unwrap() as u32;
        let map = chunks
            .iter_mut()
            .find(|v| read16(v, 0) == Ok(0x180))
            .unwrap();
        let n = 8 + 4 * pool.len();
        map.resize(n, 0);
        swap_u32(map, 4, n as u32);
        for (name, id) in [
            ("name", ANDROID_NAME),
            ("exported", ANDROID_EXPORTED),
            ("process", ANDROID_PROCESS),
        ] {
            swap_u32(map, 8 + 4 * word(name) as usize, id);
        }

        let android = word(ANDROID);
        let mut start = chunks[find(&pool, &chunks, 0x102, "action")][..36].to_vec();
        start[28..36].fill(0);
        swap_u32(&mut start, 20, service);
        push_attr(&mut start, &attr(android, word("name"), NO, 3, service + 1));
        push_attr(&mut start, &attr(android, word("exported"), NO, 0x12, 0));
        push_attr(
            &mut start,
            &attr(android, word("process"), NO, 3, service + 3),
        );
        let mut end = chunks[find(&pool, &chunks, 0x103, "action")].clone();
        swap_u32(&mut end, 20, service);
        chunks[0] = utf16_pool(&pool);
        let i = find(&pool, &chunks, 0x103, "application");
        chunks.splice(i..i, [start, end]);
        (pool, chunks, i)
    }

    #[test]
    fn private_service_requires_direct_unnamespaced_manifest_and_application_path() {
        let (pool, c, i) = with_private_service();
        assert_eq!(
            inspect_private_services(&doc(&c)),
            Ok(vec![PrivateService {
                class_name: "com.example.launch.EchoService".into(),
                process_name: "com.example.launch:worker".into(),
            }])
        );
        assert_eq!(inspect_private_services(launcher()), Ok(vec![]));
        assert_eq!(inspect_manifest(&doc(&c)), inspect_manifest(launcher()));
        assert_eq!(inspect_identity(&doc(&c)), inspect_identity(launcher()));

        let mut nested = c.clone();
        let pair = nested.drain(i..i + 2).collect::<Vec<_>>();
        let activity = find(&pool, &nested, 0x102, "activity");
        nested.splice(activity + 1..activity + 1, pair);
        assert_eq!(inspect_private_services(&doc(&nested)), Ok(vec![]));

        let mut outside = c.clone();
        outside.swap(i, i + 2); // move application end before the service
        outside.swap(i + 1, i + 2);
        assert_eq!(inspect_private_services(&doc(&outside)), Ok(vec![]));

        let ns = pool.iter().position(|v| v == ANDROID).unwrap() as u32;
        for (start, end) in [(i, i + 1), (find(&pool, &c, 0x102, "application"), i + 2)] {
            let mut other = c.clone();
            swap_u32(&mut other[start], 16, ns);
            swap_u32(&mut other[end], 16, ns);
            assert_eq!(inspect_private_services(&doc(&other)), Ok(vec![]));
        }

        let mut truncated = c;
        truncated.pop();
        assert!(inspect_private_services(&doc(&truncated)).is_err());
    }

    #[test]
    fn private_service_skips_exported_global_or_missing_explicit_fields() {
        let (pool, c, i) = with_private_service();
        for missing in [56, 76] {
            // exported or process
            let mut other = c.clone();
            other[i].drain(missing..missing + 20);
            swap_u32(&mut other[i], 4, 76);
            other[i][28..30].copy_from_slice(&2u16.to_le_bytes());
            assert_eq!(inspect_private_services(&doc(&other)), Ok(vec![]));
        }
        let mut exported = c.clone();
        swap_u32(&mut exported[i], 72, u32::MAX);
        assert_eq!(inspect_private_services(&doc(&exported)), Ok(vec![]));
        for process in ["outside.process", ""] {
            let mut other = c.clone();
            swap_u32(
                &mut other[i],
                92,
                pool.iter().position(|v| v == process).unwrap() as u32,
            );
            assert_eq!(inspect_private_services(&doc(&other)), Ok(vec![]));
        }
        for invalid in [":", ":bad-name"] {
            let mut other = c.clone();
            swap_u32(
                &mut other[i],
                92,
                pool.iter().position(|v| v == invalid).unwrap() as u32,
            );
            assert!(inspect_private_services(&doc(&other)).is_err());
        }
    }

    #[test]
    fn private_service_rejects_spoofed_ids_namespaces_types_and_raw_lies() {
        let (pool, c, i) = with_private_service();
        let index = |s: &str| pool.iter().position(|v| v == s).unwrap() as u32;
        for (key, spoof) in [
            ("name", 0),
            ("exported", 0),
            ("process", 0),
            ("process", 0x7f010011),
            ("process", ANDROID_EXPORTED),
        ] {
            let mut other = c.clone();
            let map = other
                .iter_mut()
                .find(|v| read16(v, 0) == Ok(0x180))
                .unwrap();
            swap_u32(map, 8 + 4 * index(key) as usize, spoof);
            assert!(inspect_private_services(&doc(&other)).is_err());
        }
        for a in [36, 56, 76] {
            let mut other = c.clone();
            swap_u32(&mut other[i], a, NO);
            assert!(inspect_private_services(&doc(&other)).is_err());
        }
        let mut other = c.clone();
        other[i][71] = 3; // text "false" is not an AAPT2 boolean
        swap_u32(&mut other[i], 72, index("false"));
        assert!(inspect_private_services(&doc(&other)).is_err());
        let mut other = c.clone();
        swap_u32(&mut other[i], 64, index("true")); // raw disagrees with typed false
        assert!(inspect_private_services(&doc(&other)).is_err());
        let mut other = c.clone();
        other[i][91] = 1; // process must be literal, not a reference
        assert!(inspect_private_services(&doc(&other)).is_err());
        let mut other = c;
        swap_u32(&mut other[i], 84, index("outside.process"));
        assert!(inspect_private_services(&doc(&other)).is_err());
    }

    #[test]
    fn private_service_rejects_duplicate_class_even_if_one_declaration_is_exported() {
        let (pool, mut c, i) = with_private_service();
        let mut start = c[i].clone();
        swap_u32(
            &mut start,
            52,
            pool.iter()
                .position(|v| v == "com.example.launch.EchoService")
                .unwrap() as u32,
        );
        swap_u32(&mut start, 72, u32::MAX);
        let end = c[i + 1].clone();
        c.splice(i + 2..i + 2, [start, end]);
        assert_eq!(
            inspect_private_services(&doc(&c)),
            Err(ManifestError("duplicate service class name"))
        );
    }

    fn synthetic_label() -> (Vec<String>, Vec<Vec<u8>>, usize, u32, usize) {
        let (mut s, mut c) = parts(launcher());
        let app = find(&s, &c, 0x102, "application");
        let label = s.len() as u32;
        s.push("label".into());
        c[0] = utf16_pool(&s);
        let map = c.iter_mut().find(|v| read16(v, 0) == Ok(0x180)).unwrap();
        let n = 8 + 4 * s.len();
        map.resize(n, 0);
        swap_u32(map, 4, n as u32);
        swap_u32(map, 8 + 4 * label as usize, ANDROID_LABEL);
        let android = s.iter().position(|v| v == ANDROID).unwrap() as u32;
        let pos = c[app].len();
        push_attr(&mut c[app], &attr(android, label, NO, 1, 0x7f010001));
        (s, c, app, label, pos)
    }

    #[test]
    fn application_label_selects_typed_id_without_changing_existing_inspections() {
        let (s, c, app, _, pos) = synthetic_label();
        assert_eq!(application_label_reference(&doc(&c)), Ok(0x7f010001));
        assert_eq!(inspect_manifest(&doc(&c)), inspect_manifest(launcher()));
        assert_eq!(inspect_identity(&doc(&c)), inspect_identity(launcher()));
        assert_eq!(
            application_label_reference(launcher()),
            Err(ManifestError("application lacks typed android:label")),
        );

        let mut other = c.clone();
        swap_u32(&mut other[app], pos + 16, 0x7f030000);
        assert_eq!(application_label_reference(&doc(&other)), Ok(0x7f030000));

        let mut namespaced = c.clone();
        let android = s.iter().position(|v| v == ANDROID).unwrap() as u32;
        let app_end = find(&s, &c, 0x103, "application");
        for index in [app, app_end] {
            swap_u32(&mut namespaced[index], 16, android);
        }
        assert_eq!(
            application_label_reference(&doc(&namespaced)),
            Err(ManifestError("no direct application element")),
        );

        let mut nested = c.clone();
        let wrapper = find(&s, &c, 0x102, "intent-filter");
        let wrapper_end = find(&s, &c, 0x103, "intent-filter");
        nested.insert(app_end + 1, c[wrapper_end].clone());
        nested.insert(app, c[wrapper].clone());
        assert!(application_label_reference(&doc(&nested)).is_err());

        let malformed_tail = doc(&c[..c.len() - 1]);
        assert!(application_label_reference(&malformed_tail).is_err());
    }

    #[test]
    fn application_label_rejects_wrong_identity_type_and_duplicate() {
        let (s, c, app, label, pos) = synthetic_label();
        let mut bad = c.clone();
        let map = bad.iter_mut().find(|v| read16(v, 0) == Ok(0x180)).unwrap();
        swap_u32(map, 8 + 4 * label as usize, 0x01010002);
        assert!(application_label_reference(&doc(&bad)).is_err());

        for (off, value) in [
            (0, NO),
            (8, label),
            (16, 0),
            (16, 0x00010001),
            (16, 0x7f000001),
        ] {
            let mut bad = c.clone();
            swap_u32(&mut bad[app], pos + off, value);
            assert!(application_label_reference(&doc(&bad)).is_err());
        }
        for ty in [2, 3, 7, 0x10] {
            let mut bad = c.clone();
            bad[app][pos + 15] = ty;
            if ty == 3 {
                swap_u32(&mut bad[app], pos + 16, label);
                assert_eq!(inspect_manifest(&doc(&bad)), inspect_manifest(launcher()));
            }
            assert!(application_label_reference(&doc(&bad)).is_err());
        }

        let mut duplicate = c.clone();
        push_attr(&mut duplicate[app], &c[app][pos..pos + 20]);
        assert_eq!(
            application_label_reference(&doc(&duplicate)),
            Err(ManifestError("duplicate XML attribute")),
        );
        let mut multiple = c;
        let end = find(&s, &multiple, 0x103, "application");
        let repeated = multiple[app..=end].to_vec();
        multiple.splice(end + 1..end + 1, repeated);
        assert_eq!(
            application_label_reference(&doc(&multiple)),
            Err(ManifestError("multiple applications")),
        );
    }

    fn synthetic_split() -> (Vec<String>, Vec<Vec<u8>>, usize, u32, u32) {
        let (mut s, mut c) = parts(launcher());
        let root = find(&s, &c, 0x102, "manifest");
        let android = s.iter().position(|v| v == ANDROID).unwrap() as u32;
        let split = s.len() as u32;
        s.extend(
            [
                "split",
                "config.arm64_v8a",
                "versionCode",
                "0x2a",
                "versionCodeMajor",
            ]
            .map(str::to_owned),
        );
        c[0] = utf16_pool(&s);
        push_attr(&mut c[root], &attr(NO, split, NO, 3, split + 1));
        push_attr(&mut c[root], &attr(android, split + 2, split + 3, 0x11, 42));
        (s, c, root, android, split)
    }
    #[test]
    fn identities_of_owned_base_fixtures_keep_missing_fields_unknown() {
        for (manifest, package) in [
            (launcher(), "com.example.launch"),
            (
                fixture(include_bytes!("../fixtures/smoke/smoke.apk")),
                "com.example.smoke",
            ),
        ] {
            assert_eq!(
                inspect_identity(manifest),
                Ok(PackageIdentity {
                    package: package.into(),
                    split: None,
                    version_code: None,
                })
            );
        }
    }
    #[test]
    fn synthetic_split_literal_and_both_integer_types() {
        let (_, mut c, root, _, _) = synthetic_split();
        let expected = PackageIdentity {
            package: "com.example.launch".into(),
            split: Some("config.arm64_v8a".into()),
            version_code: Some(42),
        };
        assert_eq!(inspect_identity(&doc(&c)), Ok(expected.clone()));
        c[root][76 + 15] = 0x10;
        swap_u32(&mut c[root], 76 + 8, NO);
        assert_eq!(inspect_identity(&doc(&c)), Ok(expected));
    }
    #[test]
    fn root_identity_rejects_duplicates_bad_namespace_and_nonintegers() {
        let (_, original, root, android, split) = synthetic_split();
        for at in [36, 56, 76] {
            let mut c = original.clone();
            let duplicate = c[root][at..at + 20].to_vec();
            push_attr(&mut c[root], &duplicate);
            assert_eq!(
                inspect_identity(&doc(&c)),
                Err(ManifestError("duplicate XML attribute"))
            );
        }
        for (at, value) in [
            (36, android),
            (56, android),
            (76, NO),
            (76 + 16, 43),
            (56 + 16, split + 3),
        ] {
            let mut c = original.clone();
            swap_u32(&mut c[root], at, value);
            assert!(inspect_identity(&doc(&c)).is_err());
        }
        for ty in [0x01, 0x03, 0x12] {
            let mut c = original.clone();
            c[root][76 + 15] = ty;
            swap_u32(&mut c[root], 76 + 16, split + 3);
            assert_eq!(
                inspect_identity(&doc(&c)),
                Err(ManifestError("versionCode must be a typed integer"))
            );
        }
        let mut c = original;
        push_attr(&mut c[root], &attr(android, split + 4, NO, 0x10, 1));
        assert_eq!(
            inspect_identity(&doc(&c)),
            Err(ManifestError("versionCodeMajor unsupported"))
        );
    }
    #[test]
    fn identity_rejects_disagreeing_attribute_resource_ids() {
        let (_, mut c, _, _, split) = synthetic_split();
        let m = c.iter_mut().find(|v| read16(v, 0) == Ok(0x180)).unwrap();
        m.resize(8 + 4 * ((split + 3) as usize), 0);
        let n = m.len() as u32;
        swap_u32(m, 4, n);
        swap_u32(m, 8 + 4 * ((split + 2) as usize), 0x0101021b);
        assert_eq!(inspect_identity(&doc(&c)).unwrap().version_code, Some(42));
        let m = c.iter_mut().find(|v| read16(v, 0) == Ok(0x180)).unwrap();
        swap_u32(m, 8 + 4 * ((split + 2) as usize), 0x01010576);
        assert!(inspect_identity(&doc(&c)).is_err());
    }
    #[test]
    fn identity_ignores_launcher_semantics_and_nested_identity_but_checks_whole_tree() {
        let (s, mut c, root, _, split) = synthetic_split();
        let application = find(&s, &c, 0x102, "application");
        let activity = find(&s, &c, 0x102, "activity");
        // An activity missing android:name cannot be launched but does not invalidate identity.
        c[activity].truncate(36);
        swap_u32(&mut c[activity], 4, 36);
        c[activity][28..30].copy_from_slice(&0u16.to_le_bytes());
        push_attr(&mut c[application], &attr(NO, split, NO, 3, split));
        assert!(inspect_manifest(&doc(&c)).is_err());
        assert_eq!(
            inspect_identity(&doc(&c)).unwrap().split.as_deref(),
            Some("config.arm64_v8a")
        );
        let end = find(&s, &c, 0x103, "manifest");
        assert!(end > root);
        c.remove(end);
        assert!(inspect_identity(&doc(&c)).is_err());
    }

    fn internet_fixture() -> (Vec<String>, Vec<Vec<u8>>, usize) {
        let (mut pool, mut chunks) = parts(launcher());
        let begin = find(&pool, &chunks, 0x102, "action");
        let end = find(&pool, &chunks, 0x103, "action");
        let insert = find(&pool, &chunks, 0x102, "application");
        let mut start = chunks[begin].clone();
        let mut end = chunks[end].clone();
        let tag = pool.len() as u32;
        pool.extend(
            [
                "uses-permission",
                INTERNET,
                "uses-permission-sdk-23",
                "android.permission.CAMERA",
                "maxSdkVersion",
                "28",
            ]
            .map(str::to_owned),
        );
        assert_eq!(read16(&start, 28), Ok(1)); // one literal android:name
        swap_u32(&mut start, 20, tag);
        swap_u32(&mut start, 44, tag + 1);
        swap_u32(&mut start, 52, tag + 1);
        swap_u32(&mut end, 20, tag);
        chunks[0] = utf16_pool(&pool);
        chunks.splice(insert..insert, [start, end]);
        (pool, chunks, insert)
    }

    #[test]
    fn manage_storage_requires_its_own_manifest_permission() {
        let (mut pool, mut chunks, _) = internet_fixture();
        assert_eq!(declares_manage_storage(&doc(&chunks)), Ok(false));
        *pool.iter_mut().find(|s| *s == INTERNET).unwrap() =
            "android.permission.MANAGE_EXTERNAL_STORAGE".into();
        chunks[0] = utf16_pool(&pool);
        assert_eq!(declares_manage_storage(&doc(&chunks)), Ok(true));
        assert_eq!(declares_internet_permission(&doc(&chunks)), Ok(false));
    }

    #[test]
    fn direct_literal_internet_is_distinct_from_nested_namespaced_or_sdk_specific() {
        let (pool, c, i) = internet_fixture();
        assert_eq!(declares_internet_permission(&doc(&c)), Ok(true));
        assert_eq!(declares_internet_permission(launcher()), Ok(false));
        assert_eq!(inspect_manifest(&doc(&c)), inspect_manifest(launcher()));
        assert_eq!(inspect_identity(&doc(&c)), inspect_identity(launcher()));

        let value = |s: &str| pool.iter().position(|v| v == s).unwrap() as u32;
        let mut sdk = c.clone();
        swap_u32(&mut sdk[i], 20, value("uses-permission-sdk-23"));
        swap_u32(&mut sdk[i + 1], 20, value("uses-permission-sdk-23"));
        assert_eq!(declares_internet_permission(&doc(&sdk)), Ok(false));

        let mut unrelated = c.clone();
        swap_u32(&mut unrelated[i], 44, value("android.permission.CAMERA"));
        swap_u32(&mut unrelated[i], 52, value("android.permission.CAMERA"));
        assert_eq!(declares_internet_permission(&doc(&unrelated)), Ok(false));

        let mut namespaced = c.clone();
        for node in &mut namespaced[i..i + 2] {
            swap_u32(node, 16, value(ANDROID));
        }
        assert_eq!(declares_internet_permission(&doc(&namespaced)), Ok(false));

        let mut nested = c;
        let pair: Vec<_> = nested.drain(i..i + 2).collect();
        let app = find(&pool, &nested, 0x102, "application");
        nested.splice(app + 1..app + 1, pair);
        assert_eq!(declares_internet_permission(&doc(&nested)), Ok(false));
    }

    #[test]
    fn rejects_duplicate_internet_and_malformed_declaration_attributes() {
        let (_, c, i) = internet_fixture();
        let mut duplicate = c.clone();
        duplicate.splice(i..i, c[i..i + 2].iter().cloned());
        assert_eq!(
            declares_internet_permission(&doc(&duplicate)),
            Err(ManifestError("duplicate INTERNET permission declaration"))
        );

        let mut bare = c.clone();
        bare[i].truncate(36);
        swap_u32(&mut bare[i], 4, 36);
        bare[i][28..30].copy_from_slice(&0u16.to_le_bytes());
        assert!(declares_internet_permission(&doc(&bare)).is_err());
        assert_eq!(inspect_manifest(&doc(&bare)), inspect_manifest(launcher()));
        assert_eq!(inspect_identity(&doc(&bare)), inspect_identity(launcher()));

        let mut wrong_ns = c.clone();
        swap_u32(&mut wrong_ns[i], 36, NO);
        assert!(declares_internet_permission(&doc(&wrong_ns)).is_err());

        let mut wrong_type = c.clone();
        wrong_type[i][51] = 1; // reference is not literal text
        assert!(declares_internet_permission(&doc(&wrong_type)).is_err());

        let mut disagreement = c.clone();
        swap_u32(&mut disagreement[i], 44, 0); // another pool string
        assert!(declares_internet_permission(&doc(&disagreement)).is_err());

        let mut duplicate_attribute = c.clone();
        push_attr(&mut duplicate_attribute[i], &c[i][36..56]);
        assert!(declares_internet_permission(&doc(&duplicate_attribute)).is_err());

        let mut tail = c;
        tail.pop(); // Never accept early when the rest of the XML is malformed.
        assert!(declares_internet_permission(&doc(&tail)).is_err());
    }

    #[test]
    fn bounded_max_sdk_declaration_is_not_runtime_applicability() {
        let (pool, mut c, i) = internet_fixture();
        let value = |s: &str| pool.iter().position(|v| v == s).unwrap() as u32;
        push_attr(
            &mut c[i],
            &attr(
                value(ANDROID),
                value("maxSdkVersion"),
                value("28"),
                0x10,
                28,
            ),
        );
        assert_eq!(declares_internet_permission(&doc(&c)), Ok(true));
        swap_u32(&mut c[i], 72, 29);
        assert_eq!(
            declares_internet_permission(&doc(&c)),
            Err(ManifestError("maxSdkVersion raw and typed values disagree"))
        );
    }

    #[test]
    fn truncated_documents_mismatched_tags_and_bad_pool_offsets_fail() {
        let xml = launcher();
        for n in 0..xml.len() {
            assert!(inspect_manifest(&xml[..n]).is_err());
        }
        let (s, mut c) = parts(xml);
        let j = find(&s, &c, 0x103, "activity");
        swap_u32(&mut c[j], 20, NO);
        assert!(inspect_manifest(&doc(&c)).is_err());
        let (_, mut c) = parts(xml);
        swap_u32(&mut c[0], 28, u32::MAX);
        assert!(inspect_manifest(&doc(&c)).is_err());
    }

    #[test]
    fn inspect_activities_lists_all_direct_activities_and_rejects_duplicates() {
        let (mut pool, mut c) = parts(launcher());
        let act_start = find(&pool, &c, 0x102, "activity");
        let act_end = find(&pool, &c, 0x103, "activity");
        let app_end = find(&pool, &c, 0x103, "application");
        let android_idx = pool.iter().position(|v| v == ANDROID).unwrap() as u32;
        let second_name = pool.len() as u32;
        pool.push(".SettingsActivity".to_owned());
        let enabled_name = pool.len() as u32;
        pool.push("enabled".to_owned());
        let third_name = pool.len() as u32;
        pool.push("com.example.other.Hidden".to_owned());
        c[0] = utf16_pool(&pool);

        let mut second = c[act_start].clone();
        swap_u32(&mut second, 44, second_name);
        swap_u32(&mut second, 52, second_name);
        swap_u32(&mut second, 72, 0); // existing android:exported = false
        let mut third = c[act_start].clone();
        swap_u32(&mut third, 44, third_name);
        swap_u32(&mut third, 52, third_name);
        push_attr(&mut third, &attr(android_idx, enabled_name, NO, 0x12, 0));
        let end_chunk = c[act_end].clone();

        c.splice(
            app_end..app_end,
            [second.clone(), end_chunk.clone(), third, end_chunk.clone()],
        );
        let acts = inspect_activities(&doc(&c)).unwrap();
        assert_eq!(acts.len(), 3);
        assert!(acts[0].enabled && acts[0].exported && acts[0].is_launcher);
        assert_eq!(
            acts[1].class_name,
            format!(
                "{}.SettingsActivity",
                inspect_manifest(launcher()).unwrap().package
            )
        );
        assert!(acts[1].enabled && !acts[1].exported && !acts[1].is_launcher);
        assert_eq!(acts[2].class_name, "com.example.other.Hidden");
        assert!(!acts[2].enabled && !acts[2].is_launcher);

        // Duplicate activity declaration must fail closed.
        let app_end = find(&pool, &c, 0x103, "application");
        c.splice(app_end..app_end, [second, end_chunk]);
        assert_eq!(
            inspect_activities(&doc(&c)),
            Err(ManifestError("duplicate activity declaration"))
        );
    }
}
