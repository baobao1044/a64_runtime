//! Bounded DEX VM for owned applications, with an optional modeled text framework slice.
use crate::dex::{
    self, DexError, PortableDexUnit, PortableMethod, PortableMethodKind, PortableMethodRef,
    PortableParamKind, PortableReturn,
};
use crate::dex_decode::{
    self, Compare, DecodeError, DecodedMethod, InvokeArgs, InvokeKind, Math, Op, Register,
    ValueKind,
};
use crate::portable_dex_link::{PortableLinkError, link_portable_units};
use crate::portable_resource_int_format::{MAX_RESOURCE_FORMAT_ARGS, format_resource_i32};
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt,
    sync::atomic::{AtomicU64, Ordering},
};

const ROOT: &str = "Ljava/lang/Object;";
const ACTIVITY: &str = "Landroid/app/Activity;";
const BUNDLE: &str = dex::PORTABLE_BUNDLE;
const CONTEXT: &str = "Landroid/content/Context;";
const VIEW: &str = "Landroid/view/View;";
const TEXT_VIEW: &str = "Landroid/widget/TextView;";
const BUTTON: &str = "Landroid/widget/Button;";
const CLICK_LISTENER: &str = "Landroid/view/View$OnClickListener;";
use crate::portable_dex_worker::VerifiedActivityDestinations;
use crate::text_frame::{StaticLayout, StaticRect, static_layout_rects};

const INPUT_FRAME_TITLE: &str = "Portable Activity";
static NEXT_INPUT_SESSION: AtomicU64 = AtomicU64::new(1);
const CHAR_SEQUENCE: &str = "Ljava/lang/CharSequence;";
const STRING: &str = "Ljava/lang/String;";
const MAX_TEXT_BYTES: usize = 4096;
const MAX_TEXT_VALUES: usize = 64;
const MAX_TEXT_RESOURCE_SETS: usize = 64;
const MAX_BUILDER_UTF16: usize = 1024;
const LINEAR_LAYOUT: &str = dex::PORTABLE_LINEAR_LAYOUT;
const STRING_BUILDER: &str = dex::PORTABLE_STRING_BUILDER;
const MAX_FIELDS: usize = 512;
const PUBLIC: u32 = 1;
const PRIVATE: u32 = 2;
const PROTECTED: u32 = 4;
const FINAL: u32 = 16;
const ABSTRACT: u32 = 0x400;
const MAX_TYPES: usize = 512;
const MAX_DEX_UNITS: usize = 8;
const MAX_METHODS: usize = 512;
const MAX_CLASSES: usize = 64;
const MAX_REGS: u16 = 32;
const MAX_CODE: usize = 256;
const INTENT: &str = dex::PORTABLE_INTENT;
const MAX_INTENT_EXTRAS: usize = 16;
const MAX_INTENT_KEY_BYTES: usize = 128;
const MAX_BUNDLE_ENTRIES: usize = 16;
const MAX_BUNDLE_KEY_BYTES: usize = 128;
const MAX_OBJECTS: usize = 64;
const MAX_RESOURCE_LAYOUT_DESCENDANTS: usize = 16;
const MAX_DEPTH: usize = 24;
const MAX_FUEL: u64 = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MethodName {
    pub class: String,
    pub method: String,
    pub params: u8,
    pub returns_int: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DispatchKind {
    Constructor,
    Static,
    Virtual,
    PrivateDirect,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DispatchTrace {
    pub caller: MethodName,
    pub pc: usize,
    pub kind: DispatchKind,
    pub declared: MethodName,
    pub selected: MethodName,
    pub receiver: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PortableRun {
    pub value: i32,
    pub steps: u64,
    pub trace: Vec<DispatchTrace>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PortableTextRun {
    pub text: String,
    pub steps: u64,
    pub trace: Vec<DispatchTrace>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortableTextError {
    MissingResourceTable,
    InvalidResource(u32),
    MissingAttachment,
    MissingText,
    InvalidText,
    TextLimit,
    ViewLimit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortableInputError {
    InvalidHandle,
    Closed,
    NotClickable,
    NoListener,
    InvalidListener,
    FrameRejected,
    SessionLimit,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PortableViewHandle {
    session: u64,
    generation: u64,
    view: usize,
}

impl fmt::Debug for PortableViewHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PortableViewHandle(..)")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnsupportedReason {
    Opcode,
    InvalidBytecode(DecodeError),
    Signature,
    ExternalMethod(Box<MethodName>),
    ExternalType(String),
    DispatchKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsupportedOp {
    pub method: MethodName,
    pub pc: usize,
    pub opcode: u8,
    pub reason: UnsupportedReason,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PortableError {
    Dex(DexError),
    UnsupportedDexType {
        ordinal: u32,
        type_id: usize,
        primitive: Option<&'static str>,
    },
    Link(PortableLinkError),
    InvalidUnit(&'static str),
    Entry(&'static str),
    Unsupported(UnsupportedOp),
    Runtime(&'static str),
    Text(PortableTextError),
    Input(PortableInputError),
    Fuel {
        method: MethodName,
        pc: usize,
    },
}

impl fmt::Display for PortableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "portable DEX: {self:?}")
    }
}
impl Error for PortableError {}

type Result<T> = std::result::Result<T, PortableError>;
use PortableError::{Input, InvalidUnit, Runtime};

#[derive(Debug)]
struct Body {
    method: DecodedMethod,
}

#[derive(Debug, Clone, Copy)]
struct Def {
    class_index: usize,
    member_index: usize,
}

pub struct PortableProgram {
    unit: PortableDexUnit,
    root: Option<u16>,
    activity: Option<u16>,
    field_flags: Vec<Option<u32>>,
    static_initializers: BTreeMap<u16, i32>,
    sdk_string_inputs: bool,
    classes: Vec<Option<usize>>,
    class_units: Vec<Option<u32>>,
    definitions: Vec<Option<Def>>,
    bodies: Vec<Option<std::result::Result<Body, UnsupportedOp>>>,
}

impl PortableProgram {
    fn parse_unit(dex: &[u8], ordinal: u32, cross_unit: bool) -> Result<PortableDexUnit> {
        dex::read_portable_unit_with_type_diagnostic(dex, cross_unit).map_err(|(error, detail)| {
            match detail {
                Some(rejected) => PortableError::UnsupportedDexType {
                    ordinal,
                    type_id: rejected.index,
                    primitive: rejected.primitive,
                },
                None => PortableError::Dex(error),
            }
        })
    }

    pub fn from_dex(dex: &[u8]) -> Result<Self> {
        Self::from_unit(Self::parse_unit(dex, 1, false)?)
    }

    /// Parse and link numeric references only within their original canonical
    /// DEX member before combining symbols for execution. Slice order is the
    /// APK ordinal (1 = classes.dex); the caller authenticates the APK.
    pub fn from_dex_units(dex: &[&[u8]]) -> Result<Self> {
        if dex.is_empty() || dex.len() > MAX_DEX_UNITS {
            return Err(InvalidUnit("portable DEX unit count outside bounds"));
        }
        if let [one] = dex {
            return Self::from_dex(one);
        }
        let parsed = dex
            .iter()
            .enumerate()
            .map(|(i, bytes)| {
                let ordinal = (i + 1) as u32;
                Ok((ordinal, Self::parse_unit(bytes, ordinal, true)?))
            })
            .collect::<Result<Vec<_>>>()?;
        let linked = link_portable_units(&parsed).map_err(PortableError::Link)?;
        Self::from_linked(linked.unit, linked.class_units)
    }

    /// For diagnostics, the original APK member ordinal for a defined class.
    /// Framework imports and unresolved symbols never become class origins.
    pub fn class_unit(&self, descriptor: &str) -> Option<u32> {
        self.unit
            .types
            .iter()
            .position(|s| s == descriptor)
            .and_then(|i| self.class_units[i])
    }

    fn from_unit(unit: PortableDexUnit) -> Result<Self> {
        let mut origins = vec![None; unit.types.len()];
        for class in &unit.classes {
            let origin = origins
                .get_mut(usize::from(class.type_id))
                .ok_or(InvalidUnit("invalid class index"))?;
            *origin = Some(1);
        }
        Self::from_linked(unit, origins)
    }

    fn from_linked(mut unit: PortableDexUnit, mut class_units: Vec<Option<u32>>) -> Result<Self> {
        // A layout can name framework widgets that no DEX type table names.
        // Intern only this fixed modeled set, without changing any DEX IDs.
        let has_layout_call = unit.methods.iter().any(|r| {
            if !dex::portable_activity_layout_attach(&r.name, r.params, r.returns, r.param_kind) {
                return false;
            }
            let mut owner = r.owner;
            for _ in 0..=MAX_DEPTH {
                if unit
                    .types
                    .get(usize::from(owner))
                    .is_some_and(|d| d == ACTIVITY)
                {
                    return true;
                }
                let Some(class) = unit.classes.iter().find(|c| c.type_id == owner) else {
                    break;
                };
                owner = class.super_type;
            }
            false
        });
        if has_layout_call {
            for widget in [LINEAR_LAYOUT, TEXT_VIEW, BUTTON] {
                if !unit.types.iter().any(|ty| ty == widget) {
                    unit.types.push(widget.into());
                    class_units.push(None);
                }
            }
        }
        if unit.types.len() > MAX_TYPES
            || unit.methods.len() > MAX_METHODS
            || unit.fields.len() > MAX_FIELDS
            || unit.classes.is_empty()
            || unit.classes.len() > MAX_CLASSES
        {
            return Err(InvalidUnit("unit exceeds profile bounds"));
        }
        let unique: BTreeSet<_> = unit.types.iter().collect();
        if unique.len() != unit.types.len() {
            return Err(InvalidUnit("duplicate type descriptor"));
        }
        let find_type = |descriptor| {
            unit.types
                .iter()
                .position(|s| s == descriptor)
                .map(|i| i as u16)
        };
        let root = find_type(ROOT);
        let activity = find_type(ACTIVITY);
        let mut static_initializers = BTreeMap::new();
        let mut field_flags = vec![None; unit.fields.len()];
        let mut field_references = BTreeSet::new();
        for f in &unit.fields {
            if usize::from(f.owner) >= unit.types.len()
                || usize::from(f.type_id) >= unit.types.len()
                || !field_references.insert((f.owner, &f.name, f.type_id))
            {
                return Err(InvalidUnit("invalid or duplicate field reference"));
            }
        }
        let mut classes = vec![None; unit.types.len()];
        let mut definitions = vec![None; unit.methods.len()];
        for r in &unit.methods {
            if usize::from(r.owner) >= unit.types.len() || r.params > 3 {
                return Err(InvalidUnit("method reference exceeds profile"));
            }
        }
        for (ci, class) in unit.classes.iter().enumerate() {
            let Some(slot) = classes.get_mut(usize::from(class.type_id)) else {
                return Err(InvalidUnit("invalid class index"));
            };
            if slot.replace(ci).is_some()
                || Some(class.type_id) == root
                || Some(class.type_id) == activity
                || [
                    BUNDLE,
                    CONTEXT,
                    VIEW,
                    TEXT_VIEW,
                    LINEAR_LAYOUT,
                    BUTTON,
                    INTENT,
                    STRING_BUILDER,
                    dex::PORTABLE_INTEGER,
                    dex::PORTABLE_OBJECT_ARRAY,
                    CLICK_LISTENER,
                    CHAR_SEQUENCE,
                    STRING,
                ]
                .contains(&unit.types[usize::from(class.type_id)].as_str())
            {
                return Err(InvalidUnit("duplicate class or framework override"));
            }
            if class.interface.is_some_and(|t| {
                unit.types
                    .get(usize::from(t))
                    .is_none_or(|name| name != CLICK_LISTENER)
            }) {
                return Err(InvalidUnit("unsupported owned interface"));
            }
            for f in &class.fields {
                let index = usize::from(f.id);
                let reference = unit
                    .fields
                    .get(index)
                    .ok_or(InvalidUnit("invalid instance field ID"))?;
                let visibility = f.flags & (PUBLIC | PRIVATE | PROTECTED);
                if reference.owner != class.type_id
                    || if f.initial_int.is_some() {
                        f.flags != (PUBLIC | 0x08)
                            || unit.types[usize::from(reference.type_id)] != "I"
                    } else {
                        visibility.count_ones() > 1
                            || f.flags & !(PUBLIC | PRIVATE | PROTECTED | FINAL) != 0
                    }
                    || field_flags[index].replace(f.flags).is_some()
                {
                    return Err(InvalidUnit("invalid field declaration"));
                }
                if let Some(value) = f.initial_int {
                    static_initializers.insert(f.id, value);
                }
            }
            let mut signatures = BTreeSet::new();
            for (mi, method) in class.members.iter().enumerate() {
                let idx = usize::from(method.id);
                let r = unit
                    .methods
                    .get(idx)
                    .ok_or(InvalidUnit("invalid method index"))?;
                if r.owner != class.type_id
                    || !signatures.insert((r.name.as_str(), r.params, r.param_kind, r.returns))
                    || definitions[idx]
                        .replace(Def {
                            class_index: ci,
                            member_index: mi,
                        })
                        .is_some()
                {
                    return Err(InvalidUnit("duplicate definition or wrong method owner"));
                }
                let typed_static = r.param_kind.is_owned_object_static(r.params, r.returns)
                    && method.kind == PortableMethodKind::Static
                    && dex::portable_owned_object_static_flags(method.flags);
                let click_def = r.param_kind == PortableParamKind::View
                    && r.params == 1
                    && r.name == "onClick"
                    && r.returns == PortableReturn::Void
                    && method.kind == PortableMethodKind::Virtual
                    && method.flags & PUBLIC != 0
                    && class.interface.is_some();
                let launch_override = is_launch_getter(r)
                    && method.kind == PortableMethodKind::Virtual
                    && method.flags & PUBLIC != 0
                    && method.flags & !(PUBLIC | FINAL) == 0;
                let start_override = is_start_activity(r)
                    && method.kind == PortableMethodKind::Virtual
                    && method.flags & PUBLIC != 0
                    && method.flags & !(PUBLIC | FINAL) == 0;
                if (!matches!(
                    r.param_kind,
                    PortableParamKind::Ints | PortableParamKind::Bundle
                ) && !click_def
                    && !start_override
                    && !typed_static)
                    || matches!(
                        r.returns,
                        PortableReturn::String
                            | PortableReturn::StringBuilder
                            | PortableReturn::Integer
                            | PortableReturn::View
                    )
                    || (r.returns == PortableReturn::Intent && !launch_override)
                {
                    return Err(InvalidUnit(
                        "framework-only prototype has a guest definition",
                    ));
                }
                let receiver = u16::from(method.kind != PortableMethodKind::Static);
                if method.body.incoming != u16::from(r.params) + receiver
                    || method.body.registers < method.body.incoming
                    || method.body.registers > MAX_REGS
                    || method.body.code.len() > MAX_CODE
                {
                    return Err(InvalidUnit("unsupported method frame or body size"));
                }
                match (method.kind, r.name.as_str(), r.returns) {
                    (PortableMethodKind::Constructor, "<init>", PortableReturn::Void) => {}
                    (PortableMethodKind::PrivateDirect, _, _)
                        if dex::portable_private_direct_definition(r, method.flags) => {}
                    (PortableMethodKind::Static | PortableMethodKind::Virtual, n, _)
                        if !n.starts_with('<') => {}
                    _ => return Err(InvalidUnit("unsupported initializer or method kind")),
                }
            }
        }
        for (id, reference) in unit.methods.iter().enumerate() {
            if let Some(argument) = reference.param_kind.owned_object_parameter()
                && (!reference
                    .param_kind
                    .is_owned_object_static(reference.params, reference.returns)
                    || reference.bundle_param
                    || reference.name.starts_with('<')
                    || classes
                        .get(usize::from(argument))
                        .is_none_or(Option::is_none)
                    || classes[usize::from(reference.owner)].is_none()
                    || definitions[id].is_none())
            {
                return Err(InvalidUnit(
                    "typed static method and object parameter require exact owned definitions",
                ));
            }
        }
        for f in &unit.fields {
            if !matches!(
                unit.types[usize::from(f.type_id)].as_str(),
                "I" | BUTTON | TEXT_VIEW
            ) && classes[usize::from(f.type_id)].is_none()
            {
                return Err(InvalidUnit("reference field type must be owned"));
            }
        }
        if class_units.len() != unit.types.len()
            || class_units.iter().zip(&classes).any(|(ordinal, class)| {
                if class.is_some() {
                    ordinal.is_none_or(|n| n == 0 || n as usize > MAX_DEX_UNITS)
                } else {
                    ordinal.is_some()
                }
            })
        {
            return Err(InvalidUnit("invalid class provenance map"));
        }
        let sdk_string_inputs = unit.methods.iter().any(|r| {
            let owner = &unit.types[usize::from(r.owner)];
            !r.bundle_param
                && ((r.param_kind == PortableParamKind::StringInt
                    && dex::portable_intent_reference(
                        owner,
                        &r.name,
                        r.params,
                        r.returns,
                        r.param_kind,
                    ))
                    || (r.param_kind == PortableParamKind::String
                        && dex::portable_string_builder_reference(
                            owner,
                            &r.name,
                            r.params,
                            r.returns,
                            r.param_kind,
                        ))
                    || (r.params > 0
                        && dex::portable_bundle_reference(
                            owner,
                            &r.name,
                            r.params,
                            r.returns,
                            r.param_kind,
                        )))
        });
        let mut program = Self {
            unit,
            root,
            activity,
            field_flags,
            static_initializers,
            sdk_string_inputs,
            classes,
            class_units,
            definitions,
            bodies: Vec::new(),
        };
        program.check_hierarchy()?;
        program.bodies = program
            .definitions
            .iter()
            .enumerate()
            .map(|(id, d)| {
                d.map(|d| {
                    let method = &program.unit.classes[d.class_index].members[d.member_index];
                    compile_body(
                        program.name(id as u16),
                        method,
                        program.unit.methods.len(),
                        is_launch_getter(program.reference(id as u16)),
                    )
                })
            })
            .collect();
        Ok(program)
    }

    fn check_hierarchy(&self) -> Result<()> {
        for class in &self.unit.classes {
            let mut node = class.type_id;
            let mut seen = BTreeSet::new();
            while Some(node) != self.root && Some(node) != self.activity {
                if !seen.insert(node) || seen.len() > MAX_DEPTH {
                    return Err(InvalidUnit("cyclic or too deep inheritance"));
                }
                let def = self
                    .class(node)
                    .ok_or(InvalidUnit("external superclass unsupported"))?;
                if let Some(parent) = self.class(def.super_type)
                    && parent.flags & FINAL != 0
                {
                    return Err(InvalidUnit("inherits from final class"));
                }
                node = def.super_type;
            }
            if class
                .members
                .iter()
                .any(|method| is_launch_getter(self.reference(method.id)))
                && !self
                    .activity
                    .is_some_and(|activity| self.is_subtype(class.type_id, activity))
            {
                return Err(InvalidUnit("getIntent override requires Activity ancestry"));
            }
            if class
                .members
                .iter()
                .any(|method| is_start_activity(self.reference(method.id)))
                && !self
                    .activity
                    .is_some_and(|activity| self.is_subtype(class.type_id, activity))
            {
                return Err(InvalidUnit(
                    "startActivity override requires Activity ancestry",
                ));
            }
            for method in class
                .members
                .iter()
                .filter(|m| m.kind == PortableMethodKind::Virtual)
            {
                if let Some(id) =
                    self.find_member(class.super_type, self.reference(method.id), true)
                {
                    let parent = self
                        .member(id)
                        .ok_or(InvalidUnit("hierarchy method index"))?;
                    let owner = self.reference(id).owner;
                    if parent.kind != PortableMethodKind::Virtual {
                        return Err(InvalidUnit(
                            "virtual conflicts with inherited non-virtual method",
                        ));
                    }
                    if self.can_inherit(class.type_id, owner, parent.flags)
                        && (parent.flags & FINAL != 0
                            || visibility(parent.flags) > visibility(method.flags))
                    {
                        return Err(InvalidUnit("invalid final or visibility-reducing override"));
                    }
                }
            }
        }
        Ok(())
    }

    fn class(&self, class: u16) -> Option<&dex::PortableClass> {
        self.classes
            .get(usize::from(class))
            .copied()
            .flatten()
            .map(|i| &self.unit.classes[i])
    }
    fn ty(&self, class: u16) -> &str {
        &self.unit.types[usize::from(class)]
    }
    fn reference(&self, id: u16) -> &PortableMethodRef {
        &self.unit.methods[usize::from(id)]
    }
    fn member(&self, id: u16) -> Option<&PortableMethod> {
        let d = self.definitions.get(usize::from(id)).copied().flatten()?;
        Some(&self.unit.classes[d.class_index].members[d.member_index])
    }
    fn name(&self, id: u16) -> MethodName {
        let r = self.reference(id);
        MethodName {
            class: self.ty(r.owner).into(),
            method: r.name.clone(),
            params: r.params,
            returns_int: r.returns == PortableReturn::Int,
        }
    }

    fn find_member(
        &self,
        start: u16,
        reference: &PortableMethodRef,
        inherited: bool,
    ) -> Option<u16> {
        let mut at = start;
        loop {
            let class = self.class(at)?;
            if let Some(m) = class.members.iter().find(|m| {
                let r = self.reference(m.id);
                (!inherited || m.kind != PortableMethodKind::PrivateDirect)
                    && r.name == reference.name
                    && r.params == reference.params
                    && r.param_kind == reference.param_kind
                    && r.bundle_param == reference.bundle_param
                    && r.returns == reference.returns
            }) {
                return Some(m.id);
            }
            if !inherited {
                return None;
            }
            at = class.super_type;
        }
    }

    fn is_subtype(&self, mut sub: u16, sup: u16) -> bool {
        loop {
            if sub == sup {
                return true;
            }
            let Some(class) = self.class(sub) else {
                return false;
            };
            sub = class.super_type;
        }
    }

    fn same_package(&self, a: u16, b: u16) -> bool {
        fn package(s: &str) -> &str {
            s.rsplit_once('/').map_or("", |(p, _)| p)
        }
        package(self.ty(a)) == package(self.ty(b))
    }

    fn can_inherit(&self, child: u16, parent: u16, flags: u32) -> bool {
        flags & (PUBLIC | PROTECTED) != 0
            || (flags & PRIVATE == 0 && self.same_package(child, parent))
    }

    fn accessor(&self, caller: u16, start: u16, def: u16, receiver: Option<u16>) -> Result<()> {
        let base = self
            .class(start)
            .ok_or(Runtime("framework call not implemented"))?;
        let r = self.reference(def);
        let flags = self
            .member(def)
            .ok_or(Runtime("unresolved access target"))?
            .flags;
        if base.flags & PUBLIC == 0 && !self.same_package(caller, start) {
            return Err(Runtime("declaring class is not accessible"));
        }
        let allowed = flags & PUBLIC != 0
            || caller == r.owner
            || (flags & PRIVATE == 0
                && (self.same_package(caller, r.owner)
                    || (flags & PROTECTED != 0
                        && self.is_subtype(caller, r.owner)
                        && receiver.is_none_or(|t| self.is_subtype(t, caller)))));
        if !allowed {
            return Err(Runtime("method is not accessible"));
        }
        Ok(())
    }

    // The symbolic reference is resolved first. Then select only an inherited
    // override, not a same-named private or inaccessible unrelated method.
    fn virtual_member(&self, mut runtime: u16, declared: u16) -> Result<u16> {
        let base = self.reference(declared);
        let mut ancestry = Vec::new();
        while runtime != base.owner {
            let current = self
                .class(runtime)
                .ok_or(Runtime("unresolved virtual dispatch"))?;
            ancestry.push(runtime);
            runtime = current.super_type;
        }
        // Walk base to receiver so a widened intermediate override can itself
        // be overridden across a package boundary. Private/unrelated methods
        // do not replace the selected virtual.
        let mut actual = declared;
        for child in ancestry.into_iter().rev() {
            if let Some(id) = self.find_member(child, base, false) {
                let m = self.member(id).ok_or(Runtime("bad virtual method index"))?;
                let ancestor = self
                    .member(actual)
                    .ok_or(Runtime("missing ancestor virtual method"))?;
                if m.kind == PortableMethodKind::Virtual
                    && m.flags & PRIVATE == 0
                    && self.can_inherit(child, self.reference(actual).owner, ancestor.flags)
                {
                    actual = id;
                }
            }
        }
        Ok(actual)
    }

    fn identify_activity(&self, class: &str) -> Result<ActivityEntry> {
        let framework = self
            .activity
            .ok_or(PortableError::Entry("Activity type missing"))?;
        let owner = self
            .unit
            .classes
            .iter()
            .find(|c| {
                c.flags & PUBLIC != 0
                    && c.flags & ABSTRACT == 0
                    && self.ty(c.type_id) == class
                    && self.is_subtype(c.type_id, framework)
            })
            .ok_or(PortableError::Entry(
                "public owned Activity subclass not found",
            ))?;
        let ctor = self
            .find_member(
                owner.type_id,
                &activity_signature(owner.type_id, "<init>", 0, false, PortableReturn::Void),
                false,
            )
            .filter(|id| {
                self.member(*id).is_some_and(|m| {
                    m.flags & PUBLIC != 0 && m.kind == PortableMethodKind::Constructor
                })
            })
            .ok_or(PortableError::Entry("public Activity constructor missing"))?;
        let on_create = self
            .find_member(
                owner.type_id,
                &activity_signature(owner.type_id, "onCreate", 1, true, PortableReturn::Void),
                true,
            )
            .filter(|id| {
                self.member(*id).is_some_and(|m| {
                    m.flags & (PUBLIC | PROTECTED) != 0 && m.kind == PortableMethodKind::Virtual
                })
            })
            .ok_or(PortableError::Entry(
                "owned Activity.onCreate(Bundle)V missing",
            ))?;
        Ok(ActivityEntry {
            class: owner.type_id,
            constructor: ctor,
            on_create,
        })
    }

    fn cold_activity(
        &self,
        entry: ActivityEntry,
        launch: Option<Value>,
        run: &mut Execution<'_>,
    ) -> Result<Value> {
        let launch = launch
            .map(|value| run.initialized_intent(value))
            .transpose()?;
        if launch.is_some()
            && run
                .objects
                .iter()
                .any(|object| object.launch_intent == launch)
        {
            return Err(Runtime(
                "launch Intent is already bound to another Activity",
            ));
        }
        if run.lifecycle.is_some() {
            return Err(Runtime("nested cold Activity launch is unsupported"));
        }
        let instance = run.new_object(entry.class)?;
        let object = instance.reference()?;
        run.objects[object].status = Status::Constructing;
        self.execute(entry.constructor, &[instance], run, 1)?;
        run.objects[object].status = Status::Ready;
        run.objects[object].launch_intent = launch;
        run.activity_super_created = false;
        run.lifecycle = Some(object);
        let created = self.execute(entry.on_create, &[instance, Value::Null], run, 1);
        run.lifecycle = None;
        created?;
        if !run.activity_super_created {
            return Err(Runtime(
                "onCreate omitted the real modeled Activity super call",
            ));
        }
        Ok(instance)
    }

    /// Modeled cold launch. The wrapper independently authenticates the APK.
    pub fn run_activity(&self, class: &str, report: &str, fuel: u64) -> Result<PortableRun> {
        self.run_activity_inner(class, report, None, fuel)
    }

    /// Model an explicit host-supplied launch for this parsed Activity. This
    /// does not resolve components, start another Activity, or authenticate APKs.
    pub fn run_activity_with_int_extras(
        &self,
        class: &str,
        report: &str,
        extras: &[(&str, i32)],
        fuel: u64,
    ) -> Result<PortableRun> {
        self.run_activity_inner(class, report, Some(extras), fuel)
    }

    fn run_activity_inner(
        &self,
        class: &str,
        report: &str,
        extras: Option<&[(&str, i32)]>,
        fuel: u64,
    ) -> Result<PortableRun> {
        let entry = self.identify_activity(class)?;
        let report = self
            .find_member(
                entry.class,
                &activity_signature(entry.class, report, 0, false, PortableReturn::Int),
                true,
            )
            .filter(|id| {
                self.member(*id)
                    .is_some_and(|m| m.flags & PUBLIC != 0 && m.kind == PortableMethodKind::Virtual)
            })
            .ok_or(PortableError::Entry("public instance report()I missing"))?;

        let mut run = Execution::new(fuel, &self.static_initializers);
        let launch = extras
            .map(|extras| run.explicit_launch_intent(extras))
            .transpose()?;
        let instance = self.cold_activity(entry, launch, &mut run)?;
        let value = self
            .execute(report, &[instance], &mut run, 1)?
            .ok_or(Runtime("activity report returned void"))?
            .int()?;
        Ok(PortableRun {
            value,
            steps: run.limit - run.left,
            trace: run.trace,
        })
    }

    /// Publish only text written by guest bytecode into the final attached
    /// modeled TextView after complete return from the real onCreate body.
    pub fn run_text_activity(
        &self,
        class: &str,
        resource_table: Option<&[u8]>,
        fuel: u64,
    ) -> Result<PortableTextRun> {
        let entry = self.identify_activity(class)?;
        let mut run = Execution::new(fuel, &self.static_initializers);
        run.text = Some(TextScene::new(resource_table, false));
        let owner = self.cold_activity(entry, None, &mut run)?.reference()?;
        let text = run
            .text
            .take()
            .ok_or(Runtime("missing modeled text scene"))?;
        let view_id = text
            .attached
            .ok_or(PortableError::Text(PortableTextError::MissingAttachment))?;
        let view = text
            .views
            .into_iter()
            .nth(view_id)
            .filter(|v| v.context == Some(owner))
            .ok_or(PortableError::Text(PortableTextError::MissingAttachment))?;
        let text = view
            .text
            .ok_or(PortableError::Text(PortableTextError::MissingText))?;
        Ok(PortableTextRun {
            text,
            steps: run.limit - run.left,
            trace: run.trace,
        })
    }

    /// Start one independent modeled Activity with an attached Button. No
    /// native window, Android Looper, or capability is shared with another launch.
    pub fn start_input_activity<'a>(
        &'a self,
        class: &str,
        resource_table: Option<&'a [u8]>,
        fuel: u64,
    ) -> Result<PortableInputSession<'a>> {
        self.start_input_activity_inner(class, resource_table, fuel, None, None)
    }

    #[cfg(test)]
    pub(crate) fn start_verified_input_activity<'a>(
        &'a self,
        class: &str,
        resource_table: Option<&'a [u8]>,
        fuel: u64,
        destinations: &'a VerifiedActivityDestinations,
    ) -> Result<PortableInputSession<'a>> {
        self.start_input_activity_inner(class, resource_table, fuel, Some(destinations), None)
    }

    /// Only the already-authenticated signed worker may provide the package
    /// archive. Guest code supplies a numeric layout ID, never a file path.
    pub(crate) fn start_verified_layout_input_activity<'a>(
        &'a self,
        class: &str,
        resource_table: Option<&'a [u8]>,
        fuel: u64,
        destinations: &'a VerifiedActivityDestinations,
        archive: &'a [u8],
    ) -> Result<PortableInputSession<'a>> {
        self.start_input_activity_inner(
            class,
            resource_table,
            fuel,
            Some(destinations),
            Some(archive),
        )
    }

    fn start_input_activity_inner<'a>(
        &'a self,
        class: &str,
        resource_table: Option<&'a [u8]>,
        fuel: u64,
        destinations: Option<&'a VerifiedActivityDestinations>,
        archive: Option<&'a [u8]>,
    ) -> Result<PortableInputSession<'a>> {
        let entry = self.identify_activity(class)?;
        let mut run = Execution::new(fuel, &self.static_initializers);
        run.verified_destinations = destinations;
        run.text = Some(TextScene {
            archive,
            ..TextScene::new(resource_table, true)
        });
        let activity = self.cold_activity(entry, None, &mut run)?.reference()?;
        let session = NEXT_INPUT_SESSION
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Input(PortableInputError::SessionLimit))?;
        let layout = self.input_layout(&run, activity, session, 1)?;
        let (handle, frame) = if let Some(layout) = &layout {
            (None, layout.frame_text())
        } else {
            let (view, label) = self.input_view(&run, activity)?;
            (
                Some(PortableViewHandle {
                    session,
                    generation: 1,
                    view,
                }),
                checked_input_frame(label.text.as_deref())?,
            )
        };
        let start_steps = run.limit - run.left;
        let start_trace = std::mem::take(&mut run.trace);
        Ok(PortableInputSession {
            program: self,
            run,
            activity,
            frame,
            start_steps,
            start_trace,
            handle,
            layout,
            session,
            epoch: 1,
            suspended: None,
        })
    }

    fn input_layout(
        &self,
        run: &Execution<'_>,
        activity: usize,
        session: u64,
        generation: u64,
    ) -> Result<Option<AttachedInputLayout>> {
        let scene = run
            .text
            .as_ref()
            .filter(|s| s.allow_input)
            .ok_or(Input(PortableInputError::Closed))?;
        let root = scene
            .attached
            .ok_or(PortableError::Text(PortableTextError::MissingAttachment))?;
        let view = scene
            .views
            .get(root)
            .ok_or(Input(PortableInputError::NotClickable))?;
        let Some(layout) = &view.layout else {
            return Ok(None);
        };
        if view.context != Some(activity)
            || view.parent.is_some()
            || self.ty(view.type_id) != LINEAR_LAYOUT
            || layout.orientation != LayoutOrientation::Vertical
            || layout.children.is_empty()
        {
            return Err(Input(PortableInputError::FrameRejected));
        }

        let mut rows = Vec::new();
        let mut bindings = Vec::new();
        let mut seen = BTreeSet::new();
        for &id in &layout.children {
            let child = scene
                .views
                .get(id)
                .filter(|v| {
                    v.parent == Some(root) && v.context == Some(activity) && v.layout.is_none()
                })
                .ok_or(Input(PortableInputError::FrameRejected))?;
            let ty = self.ty(child.type_id);
            if !matches!(ty, TEXT_VIEW | BUTTON) || !seen.insert(id) {
                return Err(Input(PortableInputError::FrameRejected));
            }
            let callback = if let Some(listener) = child.listener {
                let target = run.object(listener)?;
                if ty != BUTTON || target.status != Status::Ready {
                    return Err(Input(PortableInputError::InvalidListener));
                }
                Some((listener, self.listener_method(target.class)?))
            } else {
                None
            };
            rows.push(PortableInputRow {
                text: child
                    .text
                    .as_ref()
                    .ok_or(PortableError::Text(PortableTextError::MissingText))?
                    .clone(),
                button: ty == BUTTON,
                handle: callback.map(|_| PortableViewHandle {
                    session,
                    generation,
                    view: id,
                }),
            });
            bindings.push((id, child.type_id, callback));
        }
        let rendered_rows: Vec<_> = rows
            .iter()
            .map(|row| crate::text_frame::LayoutRow {
                text: &row.text,
                button: row.button,
                token: None,
            })
            .collect();
        crate::text_frame::render_layout_frame(INPUT_FRAME_TITLE, &rendered_rows)
            .map_err(|_| Input(PortableInputError::FrameRejected))?;
        Ok(Some(AttachedInputLayout {
            root,
            rows,
            bindings,
        }))
    }

    /// Explicit typed host component. The caller is the existing exact-byte
    /// verified package loader, not the legacy portable input worker.
    pub(crate) fn start_verified_nested_input<'a>(
        &'a self,
        class: &str,
        resources: Option<&'a [u8]>,
        fuel: u64,
        archive: &'a [u8],
    ) -> Result<PortableNestedInputSession<'a>> {
        let entry = self.identify_activity(class)?;
        let mut run = Execution::new(fuel, &self.static_initializers);
        // Nested navigation is not modeled. This session starts with no
        // verified destination registry and exposes no Back or input wire.
        run.text = Some(TextScene {
            archive: Some(archive),
            ..TextScene::new(resources, true)
        });
        let activity = self.cold_activity(entry, None, &mut run)?.reference()?;
        let session = NEXT_INPUT_SESSION
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Input(PortableInputError::SessionLimit))?;
        let layout = self.nested_layout(&run, activity, session, 1)?;
        let start_trace = std::mem::take(&mut run.trace);
        Ok(PortableNestedInputSession {
            program: self,
            run: Some(run),
            activity,
            session,
            layout,
            start_trace,
        })
    }

    fn nested_layout(
        &self,
        run: &Execution<'_>,
        activity: usize,
        session: u64,
        generation: u64,
    ) -> Result<NestedInputLayout> {
        let scene = run
            .text
            .as_ref()
            .filter(|s| s.allow_input)
            .ok_or(Input(PortableInputError::Closed))?;
        let attached = scene.attached_order(activity)?;
        let root = attached[0];
        let layout = scene.views[root]
            .layout
            .as_ref()
            .ok_or(Input(PortableInputError::FrameRejected))?;
        if attached.len() > MAX_RESOURCE_LAYOUT_DESCENDANTS + 1
            || layout.orientation != LayoutOrientation::Vertical
            || !layout
                .children
                .iter()
                .any(|&id| scene.views[id].layout.is_some())
        {
            return Err(Input(PortableInputError::FrameRejected));
        }
        let mut bindings = Vec::new();
        let tree = self.nested_geometry_tree(run, scene, root, 0, &mut bindings)?;
        let rects =
            static_layout_rects(&tree).map_err(|_| Input(PortableInputError::FrameRejected))?;
        if bindings.len() != rects.len() {
            return Err(Input(PortableInputError::FrameRejected));
        }
        let mut leaves = Vec::with_capacity(bindings.len());
        for (&(id, kind, callback), rect) in bindings.iter().zip(rects) {
            let view = &scene.views[id];
            let kind = if self.ty(kind) == BUTTON {
                NestedLeafKind::Button
            } else {
                NestedLeafKind::Label
            };
            leaves.push(NestedLeaf {
                resource_id: view.resource_id,
                kind,
                rect,
                text: view
                    .text
                    .as_ref()
                    .ok_or(PortableError::Text(PortableTextError::MissingText))?
                    .clone(),
                action: callback.map(|_| PortableViewHandle {
                    session,
                    generation,
                    view: id,
                }),
            });
        }
        Ok(NestedInputLayout {
            root,
            bindings,
            frame: PortableNestedFrame { generation, leaves },
        })
    }

    fn nested_geometry_tree<'scene>(
        &self,
        run: &Execution<'_>,
        scene: &'scene TextScene<'_>,
        id: usize,
        depth: usize,
        bindings: &mut Vec<LayoutBinding>,
    ) -> Result<StaticLayout<'scene>> {
        let view = &scene.views[id]; // caller validated every reachable edge
        let ty = self.ty(view.type_id);
        if let Some(group) = &view.layout {
            if ty != LINEAR_LAYOUT
                || depth > 1
                || group.children.is_empty()
                || view.listener.is_some()
                || view.text.is_some()
            {
                return Err(Input(PortableInputError::FrameRejected));
            }
            let children = group
                .children
                .iter()
                .map(|&child| self.nested_geometry_tree(run, scene, child, depth + 1, bindings))
                .collect::<Result<Vec<_>>>()?;
            return Ok(match group.orientation {
                LayoutOrientation::Vertical => StaticLayout::Column(children),
                LayoutOrientation::Horizontal => StaticLayout::Row(children),
            });
        }
        if depth > 2 || !matches!(ty, TEXT_VIEW | BUTTON) {
            return Err(Input(PortableInputError::FrameRejected));
        }
        let callback = if let Some(listener) = view.listener {
            let target = run.object(listener)?;
            if ty != BUTTON || target.status != Status::Ready {
                return Err(Input(PortableInputError::InvalidListener));
            }
            Some((listener, self.listener_method(target.class)?))
        } else {
            None
        };
        let text = view
            .text
            .as_deref()
            .ok_or(PortableError::Text(PortableTextError::MissingText))?;
        bindings.push((id, view.type_id, callback));
        Ok(StaticLayout::Caption(text))
    }

    fn input_view<'b>(
        &self,
        run: &'b Execution<'_>,
        activity: usize,
    ) -> Result<(usize, &'b TextView)> {
        let scene = run
            .text
            .as_ref()
            .filter(|s| s.allow_input)
            .ok_or(Input(PortableInputError::Closed))?;
        let id = scene
            .attached
            .ok_or(PortableError::Text(PortableTextError::MissingAttachment))?;
        let v = scene
            .views
            .get(id)
            .ok_or(Input(PortableInputError::NotClickable))?;
        if v.context != Some(activity) || self.ty(v.type_id) != BUTTON {
            return Err(Input(PortableInputError::NotClickable));
        }
        Ok((id, v))
    }

    /// Entry is exactly public static (I)I on the named owned public class.
    pub fn run(&self, class: &str, method: &str, input: i32, fuel: u64) -> Result<PortableRun> {
        let owner = self
            .unit
            .classes
            .iter()
            .find(|c| c.flags & PUBLIC != 0 && self.ty(c.type_id) == class)
            .ok_or(PortableError::Entry("public owned class not found"))?;
        let id = owner
            .members
            .iter()
            .find(|m| {
                let r = self.reference(m.id);
                m.flags & PUBLIC != 0
                    && m.kind == PortableMethodKind::Static
                    && r.name == method
                    && r.params == 1
                    && r.param_kind == PortableParamKind::Ints
                    && !r.bundle_param
                    && r.returns == PortableReturn::Int
            })
            .map(|m| m.id)
            .ok_or(PortableError::Entry("public static (I)I method not found"))?;
        let mut run = Execution::new(fuel, &self.static_initializers);
        let value = self
            .execute(id, &[Value::Int(input)], &mut run, 1)?
            .ok_or(Runtime("entry returned void"))?
            .int()?;
        Ok(PortableRun {
            value,
            steps: run.limit - run.left,
            trace: run.trace,
        })
    }
}

fn visibility(flags: u32) -> u8 {
    if flags & PUBLIC != 0 {
        3
    } else if flags & PROTECTED != 0 {
        2
    } else if flags & PRIVATE != 0 {
        0
    } else {
        1
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PortableDecodeError {
    pub pc: usize,
    pub opcode: u8,
    pub reason: UnsupportedReason,
}

fn compile_body(
    name: MethodName,
    body: &PortableMethod,
    method_count: usize,
    allow_intent_return: bool,
) -> std::result::Result<Body, UnsupportedOp> {
    let code = &body.body.code;
    let pin = |fault: PortableDecodeError| UnsupportedOp {
        method: name.clone(),
        pc: fault.pc,
        opcode: fault.opcode,
        reason: fault.reason,
    };
    let method = decode_portable_body(body.body.registers, code).map_err(&pin)?;
    for ins in method.instructions() {
        if ins.opcode == 0x11 && !allow_intent_return {
            return Err(pin(PortableDecodeError {
                pc: ins.pc,
                opcode: ins.opcode,
                reason: UnsupportedReason::Opcode,
            }));
        }
        if let Op::Invoke { method, args, .. } = ins.op
            && (usize::from(method.0) >= method_count || args.len() > usize::from(body.outgoing))
        {
            return Err(pin(PortableDecodeError {
                pc: ins.pc,
                opcode: code[ins.pc] as u8,
                reason: UnsupportedReason::Signature,
            }));
        }
    }
    Ok(Body { method })
}

/// Only establish valid instruction boundaries and operands. For the local
/// lit-multiply normalization the opcode in the original code is authoritative;
/// linking may replace symbol operand words but must never replace opcodes.
pub(crate) fn decode_portable_body(
    registers: u16,
    code: &[u16],
) -> std::result::Result<DecodedMethod, PortableDecodeError> {
    let mut normalized = code.to_vec();
    let mut pc = 0;
    let op_error = |pc, reason| PortableDecodeError {
        pc,
        opcode: code.get(pc).copied().unwrap_or(0) as u8,
        reason,
    };
    while let Some(&word) = code.get(pc) {
        let op = word as u8;
        let width = match op {
            0x00 | 0x01 | 0x07 | 0x0a | 0x0c | 0x0e | 0x0f | 0x11 | 0x12 | 0x28 | 0xb0..=0xb2 => 1,
            0x02
            | 0x08
            | 0x13
            | 0x15
            | 0x1a
            | 0x1c
            | 0x1f
            | 0x22
            | 0x23
            | 0x29
            | 0x32..=0x3d
            | 0x4d
            | 0x52
            | 0x54
            | 0x59
            | 0x5b
            | 0x60
            | 0x90..=0x92
            | 0xd0
            | 0xd2
            | 0xd8
            | 0xda => 2,
            0x03 | 0x09 | 0x14 | 0x1b | 0x2a | 0x6e..=0x71 | 0x74..=0x77 => 3,
            _ => return Err(op_error(pc, UnsupportedReason::Opcode)),
        };
        if pc + width > code.len() {
            return Err(op_error(
                pc,
                UnsupportedReason::InvalidBytecode(DecodeError::Truncated { pc }),
            ));
        }
        if matches!(op, 0xd2 | 0xda) {
            // Mul and add-literal share the same operand widths; only the
            // actual instruction identity is held separately from this decoder.
            normalized[pc] = (word & 0xff00) | u16::from(op - 2);
        }
        pc += width;
    }
    dex_decode::decode_portable(registers, &normalized).map_err(|error| {
        let pc = match error {
            DecodeError::Unsupported { pc, .. }
            | DecodeError::Truncated { pc }
            | DecodeError::BadRegister { pc, .. }
            | DecodeError::Malformed { pc }
            | DecodeError::MissingInvoke { pc }
            | DecodeError::BadBranch { pc, .. }
            | DecodeError::BranchIntoResult { pc, .. } => pc,
            _ => 0,
        };
        op_error(pc, UnsupportedReason::InvalidBytecode(error))
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Value {
    Empty,
    // DEX literal zero may initialize either a reference or integer.
    Zero,
    Int(i32),
    Null,
    Ref(usize),
    TextView(usize),
    Intent(usize),
    Bundle(usize),
    ActivityClass(u16),
    StringBuilder(usize),
    BoxedInt(usize),
    ObjectArray(usize),
    LiteralString(u32),
    ResolvedString(usize),
}
impl Value {
    fn int(self) -> Result<i32> {
        match self {
            Self::Int(n) => Ok(n),
            Self::Zero => Ok(0),
            _ => Err(Runtime("expected initialized i32")),
        }
    }
    fn object_value(self) -> Result<Self> {
        match self {
            Self::Null | Self::Zero => Ok(Self::Null),
            Self::Ref(_)
            | Self::Intent(_)
            | Self::Bundle(_)
            | Self::ActivityClass(_)
            | Self::StringBuilder(_)
            | Self::BoxedInt(_)
            | Self::ObjectArray(_)
            | Self::TextView(_)
            | Self::LiteralString(_)
            | Self::ResolvedString(_) => Ok(self),
            _ => Err(Runtime("expected initialized reference or null")),
        }
    }
    fn is_zero(self) -> Result<bool> {
        match self {
            Self::Null | Self::Zero => Ok(true),
            Self::Ref(_)
            | Self::Intent(_)
            | Self::Bundle(_)
            | Self::ActivityClass(_)
            | Self::StringBuilder(_)
            | Self::BoxedInt(_)
            | Self::ObjectArray(_)
            | Self::TextView(_)
            | Self::LiteralString(_)
            | Self::ResolvedString(_) => Ok(false),
            _ => Ok(self.int()? == 0),
        }
    }
    fn equals(self, other: Self) -> Result<bool> {
        if matches!(
            self,
            Self::Ref(_)
                | Self::Null
                | Self::TextView(_)
                | Self::Intent(_)
                | Self::Bundle(_)
                | Self::ActivityClass(_)
                | Self::StringBuilder(_)
                | Self::BoxedInt(_)
                | Self::ObjectArray(_)
                | Self::LiteralString(_)
                | Self::ResolvedString(_)
        ) || matches!(
            other,
            Self::Ref(_)
                | Self::Null
                | Self::TextView(_)
                | Self::Intent(_)
                | Self::Bundle(_)
                | Self::ActivityClass(_)
                | Self::StringBuilder(_)
                | Self::BoxedInt(_)
                | Self::ObjectArray(_)
                | Self::LiteralString(_)
                | Self::ResolvedString(_)
        ) {
            Ok(self.object_value()? == other.object_value()?)
        } else {
            Ok(self.int()? == other.int()?)
        }
    }
    fn reference(self) -> Result<usize> {
        if let Self::Ref(id) = self {
            Ok(id)
        } else {
            Err(Runtime("expected owned object reference"))
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Status {
    Fresh,
    Constructing,
    Ready,
}
#[derive(Clone)]
struct Object {
    class: u16,
    status: Status,
    fields: BTreeMap<u16, Value>,
    launch_intent: Option<usize>,
}

#[derive(Clone)]
enum IntentExtra {
    Int(i32),
    #[cfg(test)]
    Other,
}

#[derive(Clone, Default)]
struct GuestIntent {
    initialized: bool,
    // VM-linked class identity, not a package lookup or a navigation request.
    component: Option<u16>,
    extras: BTreeMap<String, IntentExtra>,
}

#[derive(Clone, Copy)]
enum BundleEntry {
    Int(i32),
    #[cfg(test)]
    Other,
}

#[derive(Clone, Default)]
struct GuestBundle {
    initialized: bool,
    entries: BTreeMap<String, BundleEntry>,
}

#[derive(Clone, Default)]
struct GuestStringBuilder {
    initialized: bool,
    text: String,
    utf16_len: usize,
}

impl GuestStringBuilder {
    fn append(&mut self, piece: &str) -> Result<()> {
        let len = self
            .utf16_len
            .checked_add(piece.encode_utf16().count())
            .filter(|&len| len <= MAX_BUILDER_UTF16)
            .ok_or(Runtime("StringBuilder UTF-16 budget exhausted"))?;
        self.text.push_str(piece);
        self.utf16_len = len;
        Ok(())
    }
}

#[derive(Clone)]
struct ForwardRequest {
    component: u16,
    intent: GuestIntent,
}

#[derive(Clone)]
struct Execution<'a> {
    limit: u64,
    left: u64,
    objects: Vec<Object>,
    intents: Vec<GuestIntent>,
    bundles: Vec<GuestBundle>,
    builders: Vec<GuestStringBuilder>,
    boxed_ints: Vec<i32>,
    object_arrays: Vec<Vec<Option<usize>>>,
    strings: Vec<String>,
    resource_text_sets: usize,
    static_ints: BTreeMap<u16, i32>,
    lifecycle: Option<usize>,
    click_activity: Option<usize>,
    activity_super_created: bool,
    text: Option<TextScene<'a>>,
    verified_destinations: Option<&'a VerifiedActivityDestinations>,
    pending_forward: Option<ForwardRequest>,
    trace: Vec<DispatchTrace>,
}
impl Execution<'_> {
    fn new(fuel: u64, static_initializers: &BTreeMap<u16, i32>) -> Self {
        let limit = fuel.min(MAX_FUEL);
        Self {
            limit,
            left: limit,
            objects: Vec::new(),
            intents: Vec::new(),
            bundles: Vec::new(),
            builders: Vec::new(),
            boxed_ints: Vec::new(),
            object_arrays: Vec::new(),
            strings: Vec::new(),
            resource_text_sets: 0,
            static_ints: static_initializers.clone(),
            lifecycle: None,
            click_activity: None,
            activity_super_created: false,
            text: None,
            verified_destinations: None,
            pending_forward: None,
            trace: Vec::new(),
        }
    }
    fn input_candidate(&self, activity: usize, fuel: u64) -> Self {
        let mut candidate = self.clone();
        candidate.limit = fuel.min(MAX_FUEL);
        candidate.left = candidate.limit;
        candidate.trace.clear();
        candidate.click_activity = Some(activity);
        // No guest register survives callbacks, and framework strings cannot
        // enter fields. Retain view text, not old scratch handles.
        candidate.strings.clear();
        candidate.object_arrays.clear();
        candidate.boxed_ints.clear();
        candidate.bundles.clear();
        candidate.resource_text_sets = 0;
        candidate
    }

    fn text_activity(&self) -> Option<usize> {
        self.lifecycle.or(self.click_activity)
    }
    fn object_count(&self) -> usize {
        self.objects.len()
            + self.intents.len()
            + self.bundles.len()
            + self.builders.len()
            + self.boxed_ints.len()
            + self.object_arrays.len()
            + self.text.as_ref().map_or(0, |t| t.views.len())
    }
    fn at_object_limit(&self) -> bool {
        self.object_count() >= MAX_OBJECTS
    }
    fn boxed_int(&mut self, value: i32) -> Result<Value> {
        // Match the required Integer.valueOf identity range within this
        // execution. This slice does not model a wider optional host cache.
        if (-128..=127).contains(&value)
            && let Some(id) = self.boxed_ints.iter().position(|stored| *stored == value)
        {
            return Ok(Value::BoxedInt(id));
        }
        if self.at_object_limit() {
            return Err(Runtime("object budget exhausted"));
        }
        let id = self.boxed_ints.len();
        self.boxed_ints.push(value);
        Ok(Value::BoxedInt(id))
    }
    fn new_object_array(&mut self, len: i32) -> Result<Value> {
        let len = usize::try_from(len)
            .ok()
            .filter(|&len| len <= MAX_RESOURCE_FORMAT_ARGS)
            .ok_or(Runtime("formatted resource array length outside bounds"))?;
        if self.at_object_limit() {
            return Err(Runtime("object budget exhausted"));
        }
        let id = self.object_arrays.len();
        self.object_arrays.push(vec![None; len]);
        Ok(Value::ObjectArray(id))
    }
    fn put_object_array(&mut self, array: Value, index: i32, value: Value) -> Result<()> {
        let Value::ObjectArray(id) = array else {
            return Err(Runtime("expected initialized formatted resource Object[]"));
        };
        let index = usize::try_from(index).map_err(|_| Runtime("negative Object[] index"))?;
        let boxed = match value.object_value()? {
            Value::Null => None,
            Value::BoxedInt(id) if self.boxed_ints.get(id).is_some() => Some(id),
            _ => {
                return Err(Runtime(
                    "formatted resource Object[] expects boxed integers or null",
                ));
            }
        };
        let slot = self
            .object_arrays
            .get_mut(id)
            .and_then(|array| array.get_mut(index))
            .ok_or(Runtime("formatted resource Object[] index outside bounds"))?;
        *slot = boxed;
        Ok(())
    }
    fn initialized_intent(&self, value: Value) -> Result<usize> {
        let Value::Intent(id) = value else {
            return Err(Runtime("expected initialized guest Intent"));
        };
        self.intents
            .get(id)
            .filter(|intent| intent.initialized)
            .map(|_| id)
            .ok_or(Runtime("expected initialized guest Intent"))
    }
    fn explicit_launch_intent(&mut self, extras: &[(&str, i32)]) -> Result<Value> {
        if extras.len() > MAX_INTENT_EXTRAS {
            return Err(Runtime("Intent extra budget exhausted"));
        }
        let mut entries = BTreeMap::new();
        for &(key, value) in extras {
            if key.len() > MAX_INTENT_KEY_BYTES {
                return Err(Runtime("Intent extra key budget exhausted"));
            }
            validate_text(key)?;
            if entries
                .insert(key.to_owned(), IntentExtra::Int(value))
                .is_some()
            {
                return Err(Runtime("duplicate launch Intent extra key"));
            }
        }
        let value = self.new_intent()?;
        let Value::Intent(id) = value else {
            unreachable!()
        };
        self.intents[id] = GuestIntent {
            initialized: true,
            component: None,
            extras: entries,
        };
        Ok(value)
    }
    fn new_bundle(&mut self) -> Result<Value> {
        if self.at_object_limit() {
            return Err(Runtime("object budget exhausted"));
        }
        let id = self.bundles.len();
        self.bundles.push(GuestBundle::default());
        Ok(Value::Bundle(id))
    }

    fn new_builder(&mut self) -> Result<Value> {
        if self.at_object_limit() {
            return Err(Runtime("object budget exhausted"));
        }
        let id = self.builders.len();
        self.builders.push(GuestStringBuilder::default());
        Ok(Value::StringBuilder(id))
    }

    fn new_intent(&mut self) -> Result<Value> {
        if self.at_object_limit() {
            return Err(Runtime("object budget exhausted"));
        }
        let id = self.intents.len();
        self.intents.push(GuestIntent::default());
        Ok(Value::Intent(id))
    }
    fn new_object(&mut self, class: u16) -> Result<Value> {
        if self.at_object_limit() {
            return Err(Runtime("object budget exhausted"));
        }
        let id = Value::Ref(self.objects.len());
        self.objects.push(Object {
            class,
            status: Status::Fresh,
            fields: BTreeMap::new(),
            launch_intent: None,
        });
        Ok(id)
    }
    fn object(&self, id: usize) -> Result<&Object> {
        self.objects.get(id).ok_or(Runtime("missing owned object"))
    }
}

#[derive(Clone, Copy)]
struct Site {
    method: u16,
    pc: usize,
    opcode: u8,
}

struct Constructor {
    object: usize,
    super_done: bool,
}

#[derive(Clone, Default)]
struct TextView {
    type_id: u16,
    resource_id: Option<u32>,
    context: Option<usize>,
    listener: Option<usize>,
    text: Option<String>,
    parent: Option<usize>,
    layout: Option<LinearLayout>,
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
enum LayoutOrientation {
    #[default]
    Horizontal,
    Vertical,
}

#[derive(Clone, Default, Debug, PartialEq, Eq)]
struct LinearLayout {
    orientation: LayoutOrientation,
    children: Vec<usize>,
}

/// Plan the complete authenticated XML graph before touching a TextScene.
struct XmlViewPlan<'p> {
    program: &'p PortableProgram,
    activity: usize,
    start: usize,
    limit: usize,
    ids: BTreeSet<u32>,
    views: Vec<TextView>,
}

impl XmlViewPlan<'_> {
    fn stage(
        &mut self,
        node: &crate::axml_layout::InflatedNode,
        parent: Option<usize>,
        depth: usize,
    ) -> Result<usize> {
        if self.views.len() >= self.limit {
            return Err(PortableError::Text(PortableTextError::ViewLimit));
        }
        let dimensions = (node.layout_width.as_deref(), node.layout_height.as_deref());
        let wrap = dimensions == (Some("wrap_content"), Some("wrap_content"));
        let orientation = match node.tag.as_str() {
            "LinearLayout" => {
                // One bounded nested group level, with no implicit orientation
                // or styling semantics. The caller separately checks the root.
                if depth > 1
                    || (parent.is_some() && !wrap)
                    || node.text.is_some()
                    || node.children.is_empty()
                {
                    return Err(Runtime("unsupported nested portable XML LinearLayout"));
                }
                Some(match node.orientation.as_deref() {
                    Some("vertical") => LayoutOrientation::Vertical,
                    Some("horizontal") => LayoutOrientation::Horizontal,
                    _ => return Err(Runtime("unsupported nested portable XML orientation")),
                })
            }
            "TextView" | "Button"
                if wrap && node.children.is_empty() && node.orientation.is_none() =>
            {
                None
            }
            "TextView" | "Button" => return Err(Runtime("unsupported portable XML layout leaf")),
            _ => return Err(Runtime("unsupported portable XML widget")),
        };
        if let Some(id) = node.id
            && (id == 0 || !self.ids.insert(id))
        {
            return Err(Runtime("invalid or duplicate XML View ID"));
        }
        if let Some(text) = &node.text {
            validate_text(text)?;
        }
        let descriptor = match node.tag.as_str() {
            "LinearLayout" => LINEAR_LAYOUT,
            "TextView" => TEXT_VIEW,
            _ => BUTTON,
        };
        let type_id = self
            .program
            .unit
            .types
            .iter()
            .position(|ty| ty == descriptor)
            .map(|n| n as u16)
            .ok_or(Runtime("missing modeled XML widget type"))?;
        let local_id = self.views.len();
        let id = self
            .start
            .checked_add(local_id)
            .ok_or(PortableError::Text(PortableTextError::ViewLimit))?;
        self.views.push(TextView {
            type_id,
            resource_id: node.id,
            context: Some(self.activity),
            parent,
            text: node.text.clone(),
            ..TextView::default()
        });
        if let Some(orientation) = orientation {
            let mut children = Vec::new();
            for child in &node.children {
                children.push(self.stage(child, Some(id), depth + 1)?);
            }
            self.views[local_id].layout = Some(LinearLayout {
                orientation,
                children,
            });
        }
        Ok(id)
    }
}

#[derive(Clone)]
struct TextScene<'a> {
    resources: Option<&'a [u8]>,
    archive: Option<&'a [u8]>,
    allow_input: bool,
    views: Vec<TextView>,
    attached: Option<usize>,
}

impl<'a> TextScene<'a> {
    fn same_structure(&self, other: &Self) -> bool {
        self.attached == other.attached
            && self.views.len() == other.views.len()
            && self.views.iter().zip(&other.views).all(|(a, b)| {
                (
                    a.type_id,
                    a.resource_id,
                    a.context,
                    a.listener,
                    a.parent,
                    &a.layout,
                ) == (
                    b.type_id,
                    b.resource_id,
                    b.context,
                    b.listener,
                    b.parent,
                    &b.layout,
                )
            })
    }

    fn attached_order(&self, activity: usize) -> Result<Vec<usize>> {
        let root = self
            .attached
            .ok_or(PortableError::Text(PortableTextError::MissingAttachment))?;
        let mut pending = vec![(root, None)];
        let mut seen = BTreeSet::new();
        let mut resource_ids = BTreeSet::new();
        let mut order = Vec::new();
        while let Some((id, parent)) = pending.pop() {
            let view = self
                .views
                .get(id)
                .filter(|v| v.context == Some(activity) && v.parent == parent && seen.insert(id))
                .ok_or(Runtime(if parent.is_none() {
                    "invalid current View root"
                } else {
                    "invalid attached View tree"
                }))?;
            if let Some(resource) = view.resource_id
                && (resource == 0 || !resource_ids.insert(resource))
            {
                return Err(Runtime("invalid or duplicate attached View ID"));
            }
            order.push(id);
            if let Some(layout) = &view.layout {
                if layout.children.len()
                    > self.views.len().saturating_sub(seen.len() + pending.len())
                {
                    return Err(Runtime("invalid attached View tree"));
                }
                pending.extend(layout.children.iter().rev().map(|&child| (child, Some(id))));
            }
        }
        Ok(order)
    }

    fn lookup_view(&self, activity: usize, resource_id: u32) -> Result<Value> {
        Ok(self
            .attached_order(activity)?
            .into_iter()
            .find(|&id| self.views[id].resource_id == Some(resource_id))
            .map_or(Value::Null, Value::TextView))
    }

    fn new(resources: Option<&'a [u8]>, allow_input: bool) -> Self {
        Self {
            resources,
            archive: None,
            allow_input,
            views: Vec::new(),
            attached: None,
        }
    }
}

pub(crate) struct PortableInputRow {
    pub text: String,
    pub button: bool,
    pub handle: Option<PortableViewHandle>,
}

type LayoutBinding = (usize, u16, Option<(usize, u16)>);

struct AttachedInputLayout {
    root: usize,
    rows: Vec<PortableInputRow>,
    bindings: Vec<LayoutBinding>,
}

impl AttachedInputLayout {
    fn frame_text(&self) -> String {
        self.rows
            .iter()
            .map(|row| row.text.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

struct SuspendedInput<'a> {
    run: Execution<'a>,
    activity: usize,
    frame: String,
}

/// A persistent, text-only Activity. Each click has a new bounded guest fuel
/// counter; the Activity's heap is retained but updated only on full success.
pub struct PortableInputSession<'a> {
    program: &'a PortableProgram,
    run: Execution<'a>,
    activity: usize,
    handle: Option<PortableViewHandle>,
    layout: Option<AttachedInputLayout>,
    session: u64,
    epoch: u64,
    suspended: Option<SuspendedInput<'a>>,
    frame: String,
    start_steps: u64,
    start_trace: Vec<DispatchTrace>,
}

impl<'a> PortableInputSession<'a> {
    pub fn handle(&self) -> Option<PortableViewHandle> {
        self.handle
    }
    pub(crate) fn rows(&self) -> Option<&[PortableInputRow]> {
        self.layout.as_ref().map(|layout| layout.rows.as_slice())
    }
    pub(crate) fn scene_epoch(&self) -> u64 {
        self.epoch
    }
    pub fn frame(&self) -> &str {
        &self.frame
    }
    pub fn start_steps(&self) -> u64 {
        self.start_steps
    }
    pub fn start_trace(&self) -> &[DispatchTrace] {
        &self.start_trace
    }

    pub fn click(&mut self, handle: PortableViewHandle, fuel: u64) -> Result<PortableTextRun> {
        let (id, listener, callback) = if let Some(layout) = &self.layout {
            let index = layout
                .rows
                .iter()
                .position(|row| row.handle == Some(handle))
                .ok_or(Input(PortableInputError::InvalidHandle))?;
            let (id, _, binding) = layout.bindings[index];
            let (listener, callback) = binding.ok_or(Input(PortableInputError::NoListener))?;
            (id, listener, callback)
        } else {
            let live = self.handle.ok_or(Input(PortableInputError::Closed))?;
            if live != handle {
                return Err(Input(PortableInputError::InvalidHandle));
            }
            let (id, v) = self.program.input_view(&self.run, self.activity)?;
            if id != handle.view {
                return Err(Input(PortableInputError::InvalidHandle));
            }
            let listener = v.listener.ok_or(Input(PortableInputError::NoListener))?;
            let target = self.run.object(listener)?;
            if target.status != Status::Ready {
                return Err(Input(PortableInputError::InvalidListener));
            }
            (id, listener, self.program.listener_method(target.class)?)
        };
        let mut candidate = self.run.input_candidate(self.activity, fuel);
        self.program.execute(
            callback,
            &[Value::Ref(listener), Value::TextView(id)],
            &mut candidate,
            1,
        )?;
        candidate.click_activity = None;
        if let Some(request) = candidate.pending_forward.take() {
            return self.commit_forward(candidate, request);
        }
        let (layout, text) = if let Some(previous) = &self.layout {
            let updated = self
                .program
                .input_layout(&candidate, self.activity, self.session, self.epoch)?
                .ok_or(Input(PortableInputError::InvalidHandle))?;
            let old_scene = self
                .run
                .text
                .as_ref()
                .ok_or(Input(PortableInputError::Closed))?;
            let new_scene = candidate
                .text
                .as_ref()
                .ok_or(Input(PortableInputError::Closed))?;
            if updated.root != previous.root
                || updated.bindings != previous.bindings
                || !old_scene.same_structure(new_scene)
            {
                return Err(Input(PortableInputError::InvalidHandle));
            }
            let text = updated.frame_text();
            (Some(updated), text)
        } else {
            let (attached, view) = self.program.input_view(&candidate, self.activity)?;
            if attached != id || view.listener != Some(listener) {
                return Err(Input(PortableInputError::InvalidHandle));
            }
            (None, checked_input_frame(view.text.as_deref())?)
        };
        let steps = candidate.limit - candidate.left;
        let trace = std::mem::take(&mut candidate.trace);
        self.run = candidate;
        self.layout = layout;
        self.frame = text.clone();
        Ok(PortableTextRun { text, steps, trace })
    }

    fn commit_forward(
        &mut self,
        mut source: Execution<'a>,
        request: ForwardRequest,
    ) -> Result<PortableTextRun> {
        if self.suspended.is_some() {
            return Err(Runtime("a source Activity is already suspended"));
        }
        let current = self
            .run
            .text
            .as_ref()
            .ok_or(Input(PortableInputError::Closed))?;
        let after = source
            .text
            .as_ref()
            .ok_or(Input(PortableInputError::Closed))?;
        if !current.same_structure(after) {
            return Err(Input(PortableInputError::InvalidHandle));
        }
        let (_, _, source_frame) =
            self.checked_source_snapshot(&source, self.activity, self.epoch)?;
        let epoch = self
            .epoch
            .checked_add(1)
            .ok_or(Input(PortableInputError::SessionLimit))?;
        let target = self
            .program
            .identify_activity(self.program.ty(request.component))?;
        // Only the typed launch snapshot crosses scopes. Destination cannot
        // stage another transition, share a view handle, or mutate source state.
        let mut destination = Execution::new(source.left, &self.program.static_initializers);
        destination.text = Some(TextScene::new(after.resources, false));
        let launch = destination.new_intent()?;
        let Value::Intent(launch_id) = launch else {
            unreachable!()
        };
        destination.intents[launch_id] = request.intent;
        let activity = self
            .program
            .cold_activity(target, Some(launch), &mut destination)?
            .reference()?;
        let scene = destination
            .text
            .as_ref()
            .ok_or(Input(PortableInputError::Closed))?;
        let root = scene
            .attached
            .ok_or(PortableError::Text(PortableTextError::MissingAttachment))?;
        let root_view = scene
            .views
            .get(root)
            .filter(|view| {
                view.context == Some(activity)
                    && view.parent.is_none()
                    && view.layout.is_none()
                    && view.listener.is_none()
                    && self.program.ty(view.type_id) == TEXT_VIEW
            })
            .ok_or(Input(PortableInputError::FrameRejected))?;
        let text = root_view
            .text
            .as_ref()
            .ok_or(PortableError::Text(PortableTextError::MissingText))?
            .clone();
        crate::text_frame::render_layout_frame(
            INPUT_FRAME_TITLE,
            &[crate::text_frame::LayoutRow {
                text: &text,
                button: false,
                token: None,
            }],
        )
        .map_err(|_| Input(PortableInputError::FrameRejected))?;
        let steps = source.limit - destination.left;
        let mut trace = std::mem::take(&mut source.trace);
        trace.append(&mut destination.trace);
        self.suspended = Some(SuspendedInput {
            run: source,
            activity: self.activity,
            frame: source_frame,
        });
        self.run = destination;
        self.activity = activity;
        self.handle = None;
        self.epoch = epoch;
        self.layout = Some(AttachedInputLayout {
            root,
            rows: vec![PortableInputRow {
                text: text.clone(),
                button: false,
                handle: None,
            }],
            bindings: Vec::new(),
        });
        self.frame = text.clone();
        Ok(PortableTextRun { text, steps, trace })
    }

    fn checked_source_snapshot(
        &self,
        run: &Execution<'a>,
        activity: usize,
        epoch: u64,
    ) -> Result<(
        Option<AttachedInputLayout>,
        Option<PortableViewHandle>,
        String,
    )> {
        if let Some(layout) = self
            .program
            .input_layout(run, activity, self.session, epoch)?
        {
            let frame = layout.frame_text();
            return Ok((Some(layout), None, frame));
        }
        let (view, label) = self.program.input_view(run, activity)?;
        if let Some(listener) = label.listener {
            let object = run.object(listener)?;
            if object.status != Status::Ready {
                return Err(Input(PortableInputError::InvalidListener));
            }
            self.program.listener_method(object.class)?;
        }
        let handle = PortableViewHandle {
            session: self.session,
            generation: epoch,
            view,
        };
        Ok((
            None,
            Some(handle),
            checked_input_frame(label.text.as_deref())?,
        ))
    }

    /// Restore the one suspended source without rerunning its guest lifecycle.
    pub(crate) fn back(&mut self) -> Result<PortableTextRun> {
        if self.run.text.is_none() {
            return Err(Input(PortableInputError::Closed));
        }
        let source = self
            .suspended
            .as_ref()
            .ok_or(Runtime("no suspended Activity to restore"))?;
        let epoch = self
            .epoch
            .checked_add(1)
            .ok_or(Input(PortableInputError::SessionLimit))?;
        let (layout, handle, frame) =
            self.checked_source_snapshot(&source.run, source.activity, epoch)?;
        if frame != source.frame {
            return Err(Input(PortableInputError::FrameRejected));
        }
        let source = self
            .suspended
            .take()
            .ok_or(Runtime("no suspended Activity to restore"))?;
        self.run = source.run;
        self.activity = source.activity;
        self.epoch = epoch;
        self.layout = layout;
        self.handle = handle;
        self.frame = frame.clone();
        Ok(PortableTextRun {
            text: frame,
            steps: 0,
            trace: Vec::new(),
        })
    }

    /// Revoke the session handle and discard modeled objects. The last frame
    /// remains only as a previously committed immutable snapshot.
    pub fn close(&mut self) {
        self.handle = None;
        self.layout = None;
        self.suspended = None;
        self.run.objects.clear();
        self.run.intents.clear();
        self.run.bundles.clear();
        self.run.builders.clear();
        self.run.strings.clear();
        self.run.text = None;
        self.run.verified_destinations = None;
        self.run.pending_forward = None;
    }
}

/// Typed leaves for the explicit in-memory host component, never a wire frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NestedLeafKind {
    Label,
    Button,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NestedLeaf {
    pub resource_id: Option<u32>,
    pub kind: NestedLeafKind,
    pub rect: StaticRect,
    pub text: String,
    /// Present only for an exact linked, initialized attached Button listener.
    pub action: Option<PortableViewHandle>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortableNestedFrame {
    pub generation: u64,
    pub leaves: Vec<NestedLeaf>,
}

struct NestedInputLayout {
    root: usize,
    bindings: Vec<LayoutBinding>,
    frame: PortableNestedFrame,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PortableNestedEvent {
    pub steps: u64,
    pub trace: Vec<DispatchTrace>,
}

/// One verified nested scene. No text/SVG action decoding, navigation or wire
/// integration. Every successful click revokes the preceding generation.
pub struct PortableNestedInputSession<'a> {
    program: &'a PortableProgram,
    run: Option<Execution<'a>>,
    activity: usize,
    session: u64,
    layout: NestedInputLayout,
    start_trace: Vec<DispatchTrace>,
}

impl PortableNestedInputSession<'_> {
    pub fn frame(&self) -> Option<&PortableNestedFrame> {
        self.run.as_ref().map(|_| &self.layout.frame)
    }

    pub fn start_trace(&self) -> &[DispatchTrace] {
        &self.start_trace
    }

    pub fn click(&mut self, handle: PortableViewHandle, fuel: u64) -> Result<PortableNestedEvent> {
        self.click_with_publication(handle, fuel, |_| Ok(()))
            .map(|(event, ())| event)
    }

    /// Stage only owned, in-memory publication data. No host I/O belongs
    /// inside this hook. A rejected frame cannot commit the guest candidate.
    pub(crate) fn click_with_publication<T>(
        &mut self,
        handle: PortableViewHandle,
        fuel: u64,
        stage: impl FnOnce(&PortableNestedFrame) -> Result<T>,
    ) -> Result<(PortableNestedEvent, T)> {
        let run = self.run.as_ref().ok_or(Input(PortableInputError::Closed))?;
        if handle.session != self.session || handle.generation != self.layout.frame.generation {
            return Err(Input(PortableInputError::InvalidHandle));
        }
        let index = self
            .layout
            .frame
            .leaves
            .iter()
            .position(|leaf| leaf.action == Some(handle))
            .ok_or(Input(PortableInputError::InvalidHandle))?;
        let (id, ty, binding) = self.layout.bindings[index];
        let (listener, callback) = binding.ok_or(Input(PortableInputError::NoListener))?;
        let old_scene = run.text.as_ref().ok_or(Input(PortableInputError::Closed))?;
        let live = old_scene
            .views
            .get(id)
            .ok_or(Input(PortableInputError::InvalidHandle))?;
        let target = run.object(listener)?;
        if live.type_id != ty
            || self.program.ty(ty) != BUTTON
            || live.context != Some(self.activity)
            || live.listener != Some(listener)
            || target.status != Status::Ready
            || self.program.listener_method(target.class)? != callback
        {
            return Err(Input(PortableInputError::InvalidListener));
        }
        let next = handle
            .generation
            .checked_add(1)
            .ok_or(Input(PortableInputError::SessionLimit))?;
        let mut candidate = run.input_candidate(self.activity, fuel);
        self.program.execute(
            callback,
            &[Value::Ref(listener), Value::TextView(id)],
            &mut candidate,
            1,
        )?;
        candidate.click_activity = None;
        if candidate.pending_forward.is_some() {
            return Err(Input(PortableInputError::FrameRejected));
        }
        let updated = self
            .program
            .nested_layout(&candidate, self.activity, self.session, next)?;
        let new_scene = candidate
            .text
            .as_ref()
            .ok_or(Input(PortableInputError::Closed))?;
        if updated.root != self.layout.root
            || updated.bindings != self.layout.bindings
            || !old_scene.same_structure(new_scene)
        {
            return Err(Input(PortableInputError::InvalidHandle));
        }
        let publication = stage(&updated.frame)?;
        let steps = candidate.limit - candidate.left;
        let trace = std::mem::take(&mut candidate.trace);
        self.run = Some(candidate);
        self.layout = updated;
        Ok((PortableNestedEvent { steps, trace }, publication))
    }

    pub fn close(&mut self) {
        self.run = None;
    }
}

fn checked_input_frame(text: Option<&str>) -> Result<String> {
    let text = text.ok_or(PortableError::Text(PortableTextError::MissingText))?;
    // Same shared validation and exact constant as the streaming wrapper.
    // No callback/field mutation commits if this candidate won't render.
    crate::text_frame::render_text_frame(INPUT_FRAME_TITLE, text)
        .map_err(|_| Input(PortableInputError::FrameRejected))?;
    Ok(text.to_owned())
}

fn validate_text(value: &str) -> Result<()> {
    if value.len() > MAX_TEXT_BYTES {
        return Err(PortableError::Text(PortableTextError::TextLimit));
    }
    if !value.chars().all(|c| {
        matches!(c, '\u{9}' | '\u{a}' | '\u{d}' | '\u{20}'..='\u{d7ff}'
        | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}')
    }) {
        return Err(PortableError::Text(PortableTextError::InvalidText));
    }
    Ok(())
}

fn resolve_text_resource(table: &[u8], id: u32) -> Result<String> {
    let value = crate::arsc_label::resolve_string(table, id)
        .map_err(|_| PortableError::Text(PortableTextError::InvalidResource(id)))?;
    validate_text(&value)?;
    Ok(value)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TextCall {
    Construct,
    SetOrientation,
    AddView,
    SetText,
    SetTextResource,
    Attach,
    AttachResource,
    FindView,
    GetString,
    GetFormattedString,
    SetListener,
}

struct ActivityEntry {
    class: u16,
    constructor: u16,
    on_create: u16,
}

fn is_start_activity(r: &PortableMethodRef) -> bool {
    !r.bundle_param
        && dex::portable_activity_start_activity(&r.name, r.params, r.returns, r.param_kind)
}

fn is_launch_getter(r: &PortableMethodRef) -> bool {
    !r.bundle_param && dex::portable_activity_get_intent(&r.name, r.params, r.returns, r.param_kind)
}

fn activity_signature(
    owner: u16,
    name: &str,
    params: u8,
    bundle_param: bool,
    returns: PortableReturn,
) -> PortableMethodRef {
    PortableMethodRef {
        owner,
        name: name.into(),
        params,
        bundle_param,
        returns,
        param_kind: if bundle_param {
            PortableParamKind::Bundle
        } else {
            PortableParamKind::Ints
        },
    }
}

struct FieldAccess {
    id: u16,
    owner: u16,
    type_id: u16,
    flags: u32,
    object: usize,
}

fn object_initialized(object: &Object, id: usize, ctor: Option<&Constructor>) -> bool {
    object.status == Status::Ready
        || (object.status == Status::Constructing
            && ctor.is_some_and(|c| c.object == id && c.super_done))
}

impl PortableProgram {
    fn validate_sdk_view_field(&self, ty: u16, value: Value, run: &Execution<'_>) -> Result<()> {
        if value == Value::Null {
            return Ok(());
        }
        let Value::TextView(id) = value else {
            return Err(Runtime(
                "SDK view field requires a typed View reference or null",
            ));
        };
        let view = run
            .text
            .as_ref()
            .and_then(|scene| scene.views.get(id))
            .ok_or(Runtime("field value is not a live SDK view"))?;
        if view.context.is_none()
            || view.context != run.text_activity()
            || !self.view_assignable(view.type_id, ty)
        {
            return Err(Runtime("field value is uninitialized or not assignable"));
        }
        Ok(())
    }

    fn field_access(
        &self,
        site: Site,
        field_id: u16,
        kind: ValueKind,
        target: Value,
        ctor: Option<&Constructor>,
        run: &Execution<'_>,
    ) -> Result<FieldAccess> {
        let symbol = self
            .unit
            .fields
            .get(usize::from(field_id))
            .ok_or_else(|| self.unsupported(site, UnsupportedReason::Signature))?;
        let target_id = target.reference()?;
        let object = run.object(target_id)?;
        if !object_initialized(object, target_id, ctor)
            || !self.is_subtype(object.class, symbol.owner)
        {
            return Err(Runtime("field receiver is uninitialized or not assignable"));
        }
        let caller = self.reference(site.method).owner;
        let symbolic_class = self
            .class(symbol.owner)
            .ok_or(Runtime("external field owner unsupported"))?;
        if symbolic_class.flags & PUBLIC == 0 && !self.same_package(caller, symbol.owner) {
            return Err(Runtime("field reference owner is not accessible"));
        }
        if (self.ty(symbol.type_id) == "I") != (kind == ValueKind::Scalar) {
            return Err(Runtime("field opcode does not match its exact descriptor"));
        }
        let mut owner = symbol.owner;
        while let Some(c) = self.class(owner) {
            // The declaring slot is unique even when a subclass shadows it
            // with another field of identical spelling and descriptor.
            if let Some(f) = c.fields.iter().find(|f| {
                let r = &self.unit.fields[usize::from(f.id)];
                symbol.name == r.name && symbol.type_id == r.type_id
            }) {
                let flags = self.field_flags[usize::from(f.id)]
                    .ok_or(Runtime("field has no declaration"))?;
                if f.initial_int.is_some() {
                    return Err(Runtime("instance opcode resolved to static field"));
                }
                let allowed = flags & PUBLIC != 0
                    || caller == owner
                    || (flags & PRIVATE == 0
                        && (self.same_package(caller, owner)
                            || (flags & PROTECTED != 0
                                && self.is_subtype(caller, owner)
                                && self.is_subtype(object.class, caller))));
                if !allowed {
                    return Err(Runtime("instance field is not accessible"));
                }
                return Ok(FieldAccess {
                    id: f.id,
                    owner,
                    type_id: symbol.type_id,
                    flags,
                    object: target_id,
                });
            }
            owner = c.super_type;
        }
        Err(Runtime("unresolved instance field declaration"))
    }

    fn static_int(&self, site: Site, field: u16, run: &Execution<'_>) -> Result<i32> {
        let symbol = self
            .unit
            .fields
            .get(usize::from(field))
            .ok_or_else(|| self.unsupported(site, UnsupportedReason::Signature))?;
        if self.ty(symbol.type_id) != "I" {
            return Err(Runtime("sget requires exact int descriptor"));
        }
        let caller = self.reference(site.method).owner;
        let symbolic_class = self
            .class(symbol.owner)
            .ok_or(Runtime("external static field owner unsupported"))?;
        if symbolic_class.flags & PUBLIC == 0 && !self.same_package(caller, symbol.owner) {
            return Err(Runtime("static field reference owner is not accessible"));
        }
        let mut owner = symbol.owner;
        while let Some(class) = self.class(owner) {
            if let Some(f) = class.fields.iter().find(|f| {
                let r = &self.unit.fields[usize::from(f.id)];
                r.name == symbol.name && r.type_id == symbol.type_id
            }) {
                return run
                    .static_ints
                    .get(&f.id)
                    .copied()
                    .ok_or(Runtime("sget requires initialized public static int"));
            }
            owner = class.super_type;
        }
        Err(Runtime("unresolved static field declaration"))
    }

    fn unsupported(&self, site: Site, reason: UnsupportedReason) -> PortableError {
        PortableError::Unsupported(UnsupportedOp {
            method: self.name(site.method),
            pc: site.pc,
            opcode: site.opcode,
            reason,
        })
    }

    fn execute(
        &self,
        id: u16,
        incoming: &[Value],
        run: &mut Execution<'_>,
        depth: usize,
    ) -> Result<Option<Value>> {
        if depth > MAX_DEPTH {
            return Err(Runtime("call depth exhausted"));
        }
        let def = self
            .member(id)
            .ok_or(Runtime("selected method has no body"))?;
        let body = self.bodies[usize::from(id)]
            .as_ref()
            .ok_or(Runtime("compiled method absent"))?
            .as_ref()
            .map_err(|e| PortableError::Unsupported(e.clone()))?;
        let r = self.reference(id);
        if incoming.len() != usize::from(def.body.incoming) {
            return Err(Runtime("incoming frame does not match method prototype"));
        }
        let mut regs = vec![Value::Empty; usize::from(body.method.registers())];
        let first = regs.len() - incoming.len();
        regs[first..].copy_from_slice(incoming);
        let mut ctor = if def.kind == PortableMethodKind::Constructor {
            let object = incoming[0].reference()?;
            let entry = run.object(object)?;
            if entry.status != Status::Constructing || !self.is_subtype(entry.class, r.owner) {
                return Err(Runtime("constructor has wrong receiver or state"));
            }
            Some(Constructor {
                object,
                super_done: false,
            })
        } else {
            None
        };
        let mut pc = 0;
        let mut pending = None;
        loop {
            let ins = body
                .method
                .instruction_at(pc)
                .ok_or(Runtime("execution left method body"))?;
            run.left = run.left.checked_sub(1).ok_or_else(|| PortableError::Fuel {
                method: self.name(id),
                pc,
            })?;
            let site = Site {
                method: id,
                pc,
                opcode: def.body.code[pc] as u8,
            };
            pc = ins.next_pc;
            let result = pending.take();
            match ins.op {
                Op::Nop => {}
                Op::Const { dst, value } => {
                    regs[idx(dst)] = if value == 0 {
                        Value::Zero
                    } else {
                        Value::Int(value)
                    }
                }
                Op::ConstString { dst, string } => {
                    if !self.sdk_string_inputs
                        && (run.text_activity().is_none() || run.text.is_none())
                    {
                        return Err(Runtime(
                            "const-string only supported in modeled text lifecycle",
                        ));
                    }
                    let val = self
                        .unit
                        .strings
                        .get(string.0 as usize)
                        .ok_or_else(|| self.unsupported(site, UnsupportedReason::Signature))?;
                    validate_text(val)?;
                    regs[idx(dst)] = Value::LiteralString(string.0);
                }
                Op::Move { kind, dst, src } => {
                    let v = regs[idx(src)];
                    regs[idx(dst)] = match kind {
                        ValueKind::Object => v.object_value()?,
                        ValueKind::Scalar => Value::Int(v.int()?),
                    };
                }
                Op::ConstClass { dst, ty } => {
                    let class = self.concrete_activity_component(ty.0)?;
                    if class.flags & PUBLIC == 0 && !self.same_package(r.owner, ty.0) {
                        return Err(Runtime("Activity class literal is inaccessible"));
                    }
                    regs[idx(dst)] = Value::ActivityClass(ty.0);
                }
                Op::CheckCast { value, ty } => {
                    regs[idx(value)] = self.check_cast_view(site, regs[idx(value)], ty.0, run)?;
                }
                Op::NewInstance { dst, ty } => {
                    if self
                        .unit
                        .types
                        .get(usize::from(ty.0))
                        .is_some_and(|t| t == BUNDLE)
                    {
                        regs[idx(dst)] = run.new_bundle()?;
                        continue;
                    }
                    if self
                        .unit
                        .types
                        .get(usize::from(ty.0))
                        .is_some_and(|ty| ty == STRING_BUILDER)
                    {
                        regs[idx(dst)] = run.new_builder()?;
                        continue;
                    }
                    if self
                        .unit
                        .types
                        .get(usize::from(ty.0))
                        .is_some_and(|ty| ty == INTENT)
                    {
                        regs[idx(dst)] = run.new_intent()?;
                        continue;
                    }
                    if let Some(ty_name) = self.unit.types.get(usize::from(ty.0))
                        && matches!(ty_name.as_str(), TEXT_VIEW | BUTTON | LINEAR_LAYOUT)
                    {
                        let at_limit = run.at_object_limit();
                        let scene = run
                            .text
                            .as_mut()
                            .filter(|scene| {
                                run.lifecycle.is_some() && (ty_name != BUTTON || scene.allow_input)
                            })
                            .ok_or(Runtime(
                                "SDK view allocation requires the modeled Activity startup",
                            ))?;
                        if at_limit {
                            return Err(PortableError::Text(PortableTextError::ViewLimit));
                        }
                        regs[idx(dst)] = Value::TextView(scene.views.len());
                        scene.views.push(TextView {
                            type_id: ty.0,
                            ..TextView::default()
                        });
                        continue;
                    }
                    let class = self.class(ty.0).ok_or_else(|| {
                        self.unsupported(
                            site,
                            UnsupportedReason::ExternalType(
                                self.unit
                                    .types
                                    .get(usize::from(ty.0))
                                    .cloned()
                                    .unwrap_or_else(|| "invalid type ID".into()),
                            ),
                        )
                    })?;
                    if class.flags & ABSTRACT != 0
                        || (class.flags & PUBLIC == 0 && !self.same_package(r.owner, ty.0))
                    {
                        return Err(Runtime("allocation class is abstract or inaccessible"));
                    }
                    regs[idx(dst)] = run.new_object(ty.0)?;
                }
                Op::NewObjectArray { dst, len, ty } => {
                    if self
                        .unit
                        .types
                        .get(usize::from(ty.0))
                        .is_none_or(|t| t != dex::PORTABLE_OBJECT_ARRAY)
                    {
                        return Err(self.unsupported(site, UnsupportedReason::Signature));
                    }
                    let count = regs[idx(len)].int()?;
                    regs[idx(dst)] = run.new_object_array(count)?;
                }
                Op::PutObjectArray { src, array, index } => {
                    run.put_object_array(
                        regs[idx(array)],
                        regs[idx(index)].int()?,
                        regs[idx(src)],
                    )?;
                }
                Op::GetStaticInt { dst, field } => {
                    regs[idx(dst)] = Value::Int(self.static_int(site, field.0, run)?);
                }
                Op::GetField {
                    kind,
                    dst,
                    object,
                    field,
                } => {
                    let access = self.field_access(
                        site,
                        field.0,
                        kind,
                        regs[idx(object)],
                        ctor.as_ref(),
                        run,
                    )?;
                    let value = run
                        .object(access.object)?
                        .fields
                        .get(&access.id)
                        .copied()
                        .unwrap_or(if kind == ValueKind::Scalar {
                            Value::Int(0)
                        } else {
                            Value::Null
                        });
                    if matches!(self.ty(access.type_id), BUTTON | TEXT_VIEW) {
                        self.validate_sdk_view_field(access.type_id, value, run)?;
                    }
                    regs[idx(dst)] = value;
                }
                Op::PutField {
                    kind,
                    src,
                    object,
                    field,
                } => {
                    let access = self.field_access(
                        site,
                        field.0,
                        kind,
                        regs[idx(object)],
                        ctor.as_ref(),
                        run,
                    )?;
                    if access.flags & FINAL != 0
                        && !(r.owner == access.owner
                            && ctor
                                .as_ref()
                                .is_some_and(|c| c.object == access.object && c.super_done))
                    {
                        return Err(Runtime(
                            "final field write outside its declaring constructor",
                        ));
                    }
                    let v = regs[idx(src)];
                    let value = if kind == ValueKind::Scalar {
                        Value::Int(v.int()?)
                    } else {
                        let value = v.object_value()?;
                        if matches!(self.ty(access.type_id), BUTTON | TEXT_VIEW) {
                            self.validate_sdk_view_field(access.type_id, value, run)?;
                        } else {
                            match value {
                                Value::Ref(id) => {
                                    let object = run.object(id)?;
                                    if !object_initialized(object, id, ctor.as_ref())
                                        || !self.is_subtype(object.class, access.type_id)
                                    {
                                        return Err(Runtime(
                                            "field value is uninitialized or not assignable",
                                        ));
                                    }
                                }
                                Value::Null => {}
                                _ => {
                                    return Err(Runtime(
                                        "framework references cannot enter owned instance fields",
                                    ));
                                }
                            }
                        }
                        value
                    };
                    run.objects[access.object].fields.insert(access.id, value);
                }
                Op::Math {
                    kind,
                    dst,
                    left,
                    right,
                } => {
                    let a = regs[idx(left)].int()?;
                    let b = regs[idx(right)].int()?;
                    let n = match kind {
                        Math::Add => a.wrapping_add(b),
                        Math::Sub => a.wrapping_sub(b),
                        Math::Mul => a.wrapping_mul(b),
                    };
                    regs[idx(dst)] = Value::Int(n);
                }
                Op::AddLiteral { dst, src, value } => {
                    let n = regs[idx(src)].int()?;
                    regs[idx(dst)] = Value::Int(if matches!(site.opcode, 0xd2 | 0xda) {
                        n.wrapping_mul(value)
                    } else {
                        n.wrapping_add(value)
                    });
                }
                Op::Goto { target } => pc = target,
                Op::IfZero {
                    reg,
                    equals,
                    target,
                } => {
                    if regs[idx(reg)].is_zero()? == equals {
                        pc = target;
                    }
                }
                Op::IfEqual {
                    left,
                    right,
                    equals,
                    target,
                } => {
                    if regs[idx(left)].equals(regs[idx(right)])? == equals {
                        pc = target;
                    }
                }
                Op::IfCompare {
                    kind,
                    left,
                    right,
                    target,
                } => {
                    let a = regs[idx(left)].int()?;
                    let b = right.map_or(Ok(0), |r| regs[idx(r)].int())?;
                    if match kind {
                        Compare::Lt => a < b,
                        Compare::Le => a <= b,
                        Compare::Gt => a > b,
                        Compare::Ge => a >= b,
                    } {
                        pc = target;
                    }
                }
                Op::Invoke { kind, method, args } => {
                    let a = call_args(&regs, args)?;
                    pending = self.invoke(
                        site,
                        kind,
                        method.0,
                        &a[..args.len()],
                        &mut ctor,
                        run,
                        depth,
                    )?;
                }
                Op::MoveResult {
                    kind: ValueKind::Scalar,
                    dst,
                } => {
                    regs[idx(dst)] = Value::Int(
                        result
                            .ok_or(Runtime("missing immediately pending i32 result"))?
                            .int()?,
                    );
                }
                Op::MoveResult {
                    kind: ValueKind::Object,
                    dst,
                } => {
                    let val = result.ok_or(Runtime("missing immediately pending object result"))?;
                    if !matches!(
                        val,
                        Value::ResolvedString(_)
                            | Value::Intent(_)
                            | Value::StringBuilder(_)
                            | Value::BoxedInt(_)
                            | Value::TextView(_)
                            | Value::Null
                    ) {
                        return Err(Runtime("move-result-object received an unsupported value"));
                    }
                    regs[idx(dst)] = val;
                }
                Op::Return {
                    kind: ValueKind::Scalar,
                    src,
                } if r.returns == PortableReturn::Int && ctor.is_none() => {
                    return Ok(Some(Value::Int(regs[idx(src)].int()?)));
                }
                Op::Return {
                    kind: ValueKind::Object,
                    src,
                } if is_launch_getter(r) && ctor.is_none() => {
                    let value = regs[idx(src)];
                    run.initialized_intent(value)?;
                    return Ok(Some(value));
                }
                Op::ReturnVoid if r.returns == PortableReturn::Void => {
                    if ctor.as_ref().is_some_and(|c| !c.super_done) {
                        return Err(Runtime(
                            "constructor returned without its actual parent constructor",
                        ));
                    }
                    return Ok(None);
                }
                _ => return Err(self.unsupported(site, UnsupportedReason::Signature)),
            }
        }
    }

    fn check_cast_view(
        &self,
        site: Site,
        value: Value,
        target: u16,
        run: &Execution<'_>,
    ) -> Result<Value> {
        if !self
            .unit
            .types
            .get(usize::from(target))
            .is_some_and(|name| matches!(name.as_str(), VIEW | TEXT_VIEW | BUTTON | LINEAR_LAYOUT))
        {
            return Err(self.unsupported(site, UnsupportedReason::Signature));
        }
        match value {
            Value::Null | Value::Zero => Ok(Value::Null),
            Value::TextView(id)
                if run
                    .text
                    .as_ref()
                    .and_then(|scene| scene.views.get(id))
                    .is_some_and(|v| {
                        v.context.is_some()
                            && v.context == run.text_activity()
                            && self.view_assignable(v.type_id, target)
                    }) =>
            {
                Ok(value)
            }
            _ => Err(Runtime("check-cast requires a compatible initialized View")),
        }
    }

    fn view_assignable(&self, actual: u16, target: u16) -> bool {
        matches!(
            (self.ty(actual), self.ty(target)),
            (BUTTON, BUTTON | TEXT_VIEW | VIEW)
                | (TEXT_VIEW, TEXT_VIEW | VIEW)
                | (LINEAR_LAYOUT, LINEAR_LAYOUT | VIEW)
        )
    }

    fn listener_method(&self, mut class: u16) -> Result<u16> {
        let owner = class;
        // The declaration must be a true implementation of the exact SDK
        // interface, not a coincidental same-name method on an arbitrary object.
        let mut implements = false;
        while let Some(c) = self.class(class) {
            if c.interface.is_some_and(|t| self.ty(t) == CLICK_LISTENER) {
                implements = true;
                break;
            }
            class = c.super_type;
        }
        if !implements {
            return Err(Input(PortableInputError::InvalidListener));
        }
        let sig = PortableMethodRef {
            owner,
            name: "onClick".into(),
            params: 1,
            returns: PortableReturn::Void,
            param_kind: PortableParamKind::View,
            bundle_param: false,
        };
        self.find_member(owner, &sig, true)
            .filter(|id| {
                self.member(*id)
                    .is_some_and(|m| m.kind == PortableMethodKind::Virtual && m.flags & PUBLIC != 0)
            })
            .ok_or(Input(PortableInputError::InvalidListener))
    }

    fn text_call(&self, r: &PortableMethodRef, kind: InvokeKind) -> Option<TextCall> {
        if r.bundle_param {
            return None;
        }
        let activity_owner = self.activity.is_some_and(|a| self.is_subtype(r.owner, a));
        if kind == InvokeKind::Virtual
            && activity_owner
            && dex::portable_activity_formatted_get_string(
                &r.name,
                r.params,
                r.returns,
                r.param_kind,
            )
        {
            return Some(TextCall::GetFormattedString);
        }
        if kind == InvokeKind::Virtual && activity_owner {
            if dex::portable_activity_layout_attach(&r.name, r.params, r.returns, r.param_kind) {
                return Some(TextCall::AttachResource);
            }
            if dex::portable_activity_layout_lookup(&r.name, r.params, r.returns, r.param_kind) {
                return Some(TextCall::FindView);
            }
        }
        if r.params != 1 {
            return None;
        }
        let ty = self.ty(r.owner);
        if kind == InvokeKind::Virtual
            && dex::portable_set_text_resource(ty, &r.name, r.params, r.returns, r.param_kind)
        {
            return Some(TextCall::SetTextResource);
        }
        if dex::portable_linear_layout_reference(ty, &r.name, r.params, r.returns, r.param_kind) {
            return match (kind, r.name.as_str()) {
                (InvokeKind::Direct, "<init>") => Some(TextCall::Construct),
                (InvokeKind::Virtual, "setOrientation") => Some(TextCall::SetOrientation),
                (InvokeKind::Virtual, "addView") => Some(TextCall::AddView),
                _ => None,
            };
        }
        match (kind, r.name.as_str(), r.param_kind, r.returns) {
            (InvokeKind::Direct, "<init>", PortableParamKind::Context, PortableReturn::Void)
                if matches!(ty, TEXT_VIEW | BUTTON) =>
            {
                Some(TextCall::Construct)
            }
            (
                InvokeKind::Virtual,
                "setText",
                PortableParamKind::CharSequence,
                PortableReturn::Void,
            ) if matches!(ty, TEXT_VIEW | BUTTON) => Some(TextCall::SetText),
            (
                InvokeKind::Virtual,
                "setOnClickListener",
                PortableParamKind::OnClickListener,
                PortableReturn::Void,
            ) if matches!(ty, VIEW | TEXT_VIEW | BUTTON) => Some(TextCall::SetListener),
            (
                InvokeKind::Virtual,
                "setContentView",
                PortableParamKind::View,
                PortableReturn::Void,
            ) if activity_owner => Some(TextCall::Attach),
            (InvokeKind::Virtual, "getString", PortableParamKind::Ints, PortableReturn::String)
                if activity_owner =>
            {
                Some(TextCall::GetString)
            }
            _ => None,
        }
    }

    fn plan_layout_views(
        &self,
        root: &crate::axml_layout::InflatedNode,
        activity: usize,
        start: usize,
        budget: usize,
    ) -> Result<Vec<TextView>> {
        if root.tag != "LinearLayout"
            || root.orientation.as_deref() != Some("vertical")
            || root.text.is_some()
            || root.children.is_empty()
            || (root.layout_width.as_deref(), root.layout_height.as_deref())
                != (Some("match_parent"), Some("match_parent"))
        {
            return Err(Runtime("unsupported portable XML layout root"));
        }
        let mut plan = XmlViewPlan {
            program: self,
            activity,
            start,
            limit: budget.min(MAX_RESOURCE_LAYOUT_DESCENDANTS + 1),
            ids: BTreeSet::new(),
            views: Vec::new(),
        };
        plan.stage(root, None, 0)?;
        Ok(plan.views)
    }

    fn invoke_text(
        &self,
        site: Site,
        call: TextCall,
        id: u16,
        args: &[Value],
        run: &mut Execution<'_>,
    ) -> Result<Option<Value>> {
        let activity = run
            .text_activity()
            .ok_or(Runtime("text API outside modeled Activity event"))?;
        let receiver = run.object(activity)?;
        if receiver.status != Status::Ready
            || !self
                .activity
                .is_some_and(|a| self.is_subtype(receiver.class, a))
        {
            return Err(Runtime("modeled Context is not an initialized Activity"));
        }
        let class = receiver.class;
        let symbol = self.reference(id);
        if matches!(
            call,
            TextCall::Attach
                | TextCall::AttachResource
                | TextCall::FindView
                | TextCall::GetString
                | TextCall::GetFormattedString
        ) && (!self.is_subtype(class, symbol.owner)
            || self.find_member(class, symbol, true).is_some())
        {
            return Err(Runtime("misbound or overridden modeled Activity method"));
        }
        let startup = run.lifecycle.is_some();
        // Resolve the declared callback before any state mutation. A nullable,
        // unowned or uninitialized listener is outside this modeled contract.
        let listener_id = match (call, args) {
            (TextCall::SetListener, [Value::TextView(_), Value::Ref(listener)]) if startup => {
                let target = run.object(*listener)?;
                if target.status != Status::Ready {
                    return Err(Input(PortableInputError::InvalidListener));
                }
                self.listener_method(target.class)?;
                Some(*listener)
            }
            _ => None,
        };

        let view_budget = MAX_OBJECTS.saturating_sub(run.object_count());
        let scene = run
            .text
            .as_mut()
            .ok_or(Runtime("text API outside modeled text mode"))?;
        let mut result = None;
        let (dispatch, receiver_type) = match (call, args) {
            (TextCall::Construct, [Value::TextView(view), Value::Ref(context)])
                if *context == activity && startup =>
            {
                let v = scene
                    .views
                    .get_mut(*view)
                    .ok_or(Runtime("missing SDK view"))?;
                if v.type_id != symbol.owner {
                    return Err(Runtime(
                        "constructor owner does not match allocated SDK view",
                    ));
                }
                if v.context.is_some() {
                    return Err(Runtime("SDK view initialized more than once"));
                }
                v.context = Some(activity);
                if self.ty(v.type_id) == LINEAR_LAYOUT {
                    v.layout = Some(LinearLayout::default());
                }
                (DispatchKind::Constructor, v.type_id)
            }
            (TextCall::SetOrientation, [Value::TextView(view), orientation]) => {
                let orientation = match orientation.int()? {
                    0 => LayoutOrientation::Horizontal,
                    1 => LayoutOrientation::Vertical,
                    _ => return Err(Runtime("LinearLayout orientation must be 0 or 1")),
                };
                let target = scene
                    .views
                    .get_mut(*view)
                    .filter(|v| v.context == Some(activity) && v.type_id == symbol.owner)
                    .ok_or(Runtime(
                        "setOrientation requires an initialized LinearLayout",
                    ))?;
                target
                    .layout
                    .as_mut()
                    .ok_or(Runtime(
                        "setOrientation requires an initialized LinearLayout",
                    ))?
                    .orientation = orientation;
                (DispatchKind::Virtual, target.type_id)
            }
            (TextCall::AddView, [Value::TextView(parent), Value::TextView(child)]) => {
                let container = scene
                    .views
                    .get(*parent)
                    .filter(|v| {
                        v.context == Some(activity)
                            && v.type_id == symbol.owner
                            && v.layout.is_some()
                    })
                    .ok_or(Runtime("addView requires an initialized LinearLayout"))?;
                let receiver = container.type_id;
                let child_view = scene
                    .views
                    .get(*child)
                    .filter(|v| v.context == Some(activity))
                    .ok_or(Runtime(
                        "addView requires an initialized same-Context child View",
                    ))?;
                if child_view.parent.is_some() || scene.attached == Some(*child) {
                    return Err(Runtime(
                        "addView child already has a parent or is the attached root",
                    ));
                }
                let mut ancestor = Some(*parent);
                for _ in 0..scene.views.len() {
                    let Some(id) = ancestor else {
                        break;
                    };
                    if id == *child {
                        return Err(Runtime("addView would create a view cycle"));
                    }
                    ancestor = scene
                        .views
                        .get(id)
                        .ok_or(Runtime("invalid view ancestry"))?
                        .parent;
                }
                if ancestor.is_some() {
                    return Err(Runtime("invalid view ancestry"));
                }
                scene.views[*parent]
                    .layout
                    .as_mut()
                    .ok_or(Runtime("addView requires an initialized LinearLayout"))?
                    .children
                    .push(*child);
                scene.views[*child].parent = Some(*parent);
                (DispatchKind::Virtual, receiver)
            }
            (TextCall::SetText, [Value::TextView(view), string]) => {
                let value = match string {
                    Value::LiteralString(i) => self.unit.strings.get(*i as usize),
                    Value::ResolvedString(i) => run.strings.get(*i),
                    _ => None,
                }
                .ok_or(Runtime("setText requires a real guest CharSequence"))?;
                validate_text(value)?;
                let v = scene
                    .views
                    .get_mut(*view)
                    .ok_or(Runtime("missing SDK view"))?;
                if v.context != Some(activity) || !self.view_assignable(v.type_id, symbol.owner) {
                    return Err(Runtime(
                        "setText requires the initialized, assignable SDK view",
                    ));
                }
                v.text = Some(value.clone());
                (DispatchKind::Virtual, v.type_id)
            }
            (TextCall::SetTextResource, [Value::TextView(view), number]) => {
                let v = scene
                    .views
                    .get_mut(*view)
                    .filter(|v| {
                        v.context == Some(activity) && self.view_assignable(v.type_id, symbol.owner)
                    })
                    .ok_or(Runtime(
                        "setText resource requires the initialized, assignable SDK view",
                    ))?;
                let res_id = number.int()? as u32;
                let table = scene
                    .resources
                    .ok_or(PortableError::Text(PortableTextError::MissingResourceTable))?;
                if run.resource_text_sets >= MAX_TEXT_RESOURCE_SETS {
                    return Err(PortableError::Text(PortableTextError::TextLimit));
                }
                let value = resolve_text_resource(table, res_id)?;
                run.resource_text_sets += 1;
                v.text = Some(value);
                (DispatchKind::Virtual, v.type_id)
            }
            (TextCall::SetListener, [Value::TextView(view), _]) if startup && scene.allow_input => {
                let listener = listener_id.ok_or(Input(PortableInputError::InvalidListener))?;
                let v = scene
                    .views
                    .get_mut(*view)
                    .ok_or(Input(PortableInputError::NotClickable))?;
                if v.context != Some(activity)
                    || self.ty(v.type_id) != BUTTON
                    || !self.view_assignable(v.type_id, symbol.owner)
                    || v.listener.is_some()
                {
                    return Err(Input(PortableInputError::NotClickable));
                }
                v.listener = Some(listener);
                (DispatchKind::Virtual, v.type_id)
            }
            (TextCall::Attach, [Value::Ref(context), Value::TextView(view)])
                if startup && *context == activity =>
            {
                let root = scene
                    .views
                    .get(*view)
                    .filter(|v| v.context == Some(activity))
                    .ok_or(Runtime("setContentView requires the initialized SDK view"))?;
                if root.parent.is_some() {
                    return Err(Runtime("setContentView cannot attach a parented View"));
                }
                if root.layout.is_some() && !scene.allow_input {
                    return Err(Runtime("LinearLayout root rendering is not supported"));
                }
                scene.attached = Some(*view);
                (DispatchKind::Virtual, class)
            }
            (TextCall::AttachResource, [Value::Ref(context), number])
                if startup && scene.allow_input && *context == activity =>
            {
                if scene.attached.is_some() {
                    return Err(Runtime("XML layout requires an unattached Activity"));
                }
                let id = number.int()? as u32;
                let archive = scene
                    .archive
                    .ok_or(Runtime("XML layout requires the authenticated package"))?;
                let table = scene
                    .resources
                    .ok_or(PortableError::Text(PortableTextError::MissingResourceTable))?;
                let bad = |_| PortableError::Text(PortableTextError::InvalidResource(id));
                let path = crate::arsc_label::resolve_layout_path(table, id).map_err(bad)?;
                let xml = crate::apk::read_res_xml(archive, &path)
                    .map_err(|_| PortableError::Text(PortableTextError::InvalidResource(id)))?;
                let tree = crate::axml_layout::inflate_portable_layout(&xml, table)
                    .map_err(|_| PortableError::Text(PortableTextError::InvalidResource(id)))?;
                let root = scene.views.len();
                let staged = self.plan_layout_views(&tree, activity, root, view_budget)?;
                scene.views.extend(staged);
                scene.attached = Some(root);
                (DispatchKind::Virtual, class)
            }
            (TextCall::FindView, [Value::Ref(context), number]) if *context == activity => {
                result = Some(scene.lookup_view(activity, number.int()? as u32)?);
                (DispatchKind::Virtual, class)
            }
            (TextCall::GetString, [Value::Ref(context), number]) if *context == activity => {
                let res_id = number.int()? as u32;
                let table = scene
                    .resources
                    .ok_or(PortableError::Text(PortableTextError::MissingResourceTable))?;
                if run.strings.len() == MAX_TEXT_VALUES {
                    return Err(PortableError::Text(PortableTextError::TextLimit));
                }
                let value = resolve_text_resource(table, res_id)?;
                result = Some(Value::ResolvedString(run.strings.len()));
                run.strings.push(value);
                (DispatchKind::Virtual, class)
            }
            (
                TextCall::GetFormattedString,
                [Value::Ref(context), number, Value::ObjectArray(id)],
            ) if *context == activity => {
                let res_id = number.int()? as u32;
                let table = scene
                    .resources
                    .ok_or(PortableError::Text(PortableTextError::MissingResourceTable))?;
                if run.strings.len() >= MAX_TEXT_VALUES {
                    return Err(PortableError::Text(PortableTextError::TextLimit));
                }
                let array = run
                    .object_arrays
                    .get(*id)
                    .ok_or(Runtime("expected initialized formatted resource Object[]"))?;
                let mut ints = [0; MAX_RESOURCE_FORMAT_ARGS];
                let args = ints
                    .get_mut(..array.len())
                    .ok_or(Runtime("formatted resource array length outside bounds"))?;
                for (slot, boxed) in args.iter_mut().zip(array) {
                    let boxed =
                        boxed.ok_or(Runtime("resource format requires boxed integer arguments"))?;
                    *slot = *run
                        .boxed_ints
                        .get(boxed)
                        .ok_or(Runtime("missing formatted resource boxed integer"))?;
                }
                let format = resolve_text_resource(table, res_id)?;
                let value = format_resource_i32(&format, args)
                    .map_err(|_| Runtime("unsupported or invalid formatted text resource"))?;
                validate_text(&value)?;
                result = Some(Value::ResolvedString(run.strings.len()));
                run.strings.push(value);
                (DispatchKind::Virtual, class)
            }
            _ => return Err(Runtime("wrong modeled text receiver or typed arguments")),
        };
        self.record(run, site, dispatch, id, id, Some(receiver_type));
        Ok(result)
    }

    fn invoke_integer_to_string(
        &self,
        site: Site,
        kind: InvokeKind,
        id: u16,
        args: &[Value],
        run: &mut Execution<'_>,
    ) -> Result<Option<Value>> {
        let symbol = self.reference(id);
        if kind != InvokeKind::Static
            || symbol.bundle_param
            || !dex::portable_integer_to_string_reference(
                self.ty(symbol.owner),
                &symbol.name,
                symbol.params,
                symbol.returns,
                symbol.param_kind,
            )
        {
            return Err(self.unsupported(site, UnsupportedReason::DispatchKind));
        }
        let [argument] = args else {
            return Err(Runtime("Integer.toString expects one int and no receiver"));
        };
        let value = argument.int()?;
        if run.strings.len() >= MAX_TEXT_VALUES {
            return Err(PortableError::Text(PortableTextError::TextLimit));
        }
        let string = value.to_string();
        validate_text(&string)?;
        let result = Value::ResolvedString(run.strings.len());
        run.strings.push(string);
        self.record(run, site, DispatchKind::Static, id, id, None);
        Ok(Some(result))
    }

    fn invoke_builder(
        &self,
        site: Site,
        kind: InvokeKind,
        id: u16,
        args: &[Value],
        run: &mut Execution<'_>,
    ) -> Result<Option<Value>> {
        let symbol = self.reference(id);
        if symbol.bundle_param
            || !dex::portable_string_builder_reference(
                self.ty(symbol.owner),
                &symbol.name,
                symbol.params,
                symbol.returns,
                symbol.param_kind,
            )
        {
            return Err(self.unsupported(site, UnsupportedReason::DispatchKind));
        }
        let result = match (kind, symbol.name.as_str(), args) {
            (InvokeKind::Direct, "<init>", [Value::StringBuilder(obj)]) => {
                let builder = run
                    .builders
                    .get_mut(*obj)
                    .ok_or(Runtime("missing guest StringBuilder"))?;
                if builder.initialized {
                    return Err(Runtime("StringBuilder initialized more than once"));
                }
                builder.initialized = true;
                None
            }
            (InvokeKind::Virtual, "append", [Value::StringBuilder(obj), piece]) => {
                let piece = match symbol.param_kind {
                    PortableParamKind::Ints => piece.int()?.to_string(),
                    PortableParamKind::String => match piece {
                        Value::Null | Value::Zero => "null".to_owned(),
                        Value::LiteralString(i) => self
                            .unit
                            .strings
                            .get(*i as usize)
                            .ok_or(Runtime("missing guest String literal"))?
                            .clone(),
                        Value::ResolvedString(i) => run
                            .strings
                            .get(*i)
                            .ok_or(Runtime("missing guest String snapshot"))?
                            .clone(),
                        _ => return Err(Runtime("StringBuilder append requires a guest String")),
                    },
                    _ => return Err(self.unsupported(site, UnsupportedReason::DispatchKind)),
                };
                validate_text(&piece)?;
                let builder = run
                    .builders
                    .get_mut(*obj)
                    .filter(|b| b.initialized)
                    .ok_or(Runtime("expected initialized guest StringBuilder"))?;
                builder.append(&piece)?;
                Some(Value::StringBuilder(*obj))
            }
            (InvokeKind::Virtual, "toString", [Value::StringBuilder(obj)]) => {
                let builder = run
                    .builders
                    .get(*obj)
                    .filter(|b| b.initialized)
                    .ok_or(Runtime("expected initialized guest StringBuilder"))?;
                if run.strings.len() >= MAX_TEXT_VALUES {
                    return Err(PortableError::Text(PortableTextError::TextLimit));
                }
                let result = Value::ResolvedString(run.strings.len());
                run.strings.push(builder.text.clone());
                Some(result)
            }
            _ => return Err(self.unsupported(site, UnsupportedReason::DispatchKind)),
        };
        let dispatch = if kind == InvokeKind::Direct {
            DispatchKind::Constructor
        } else {
            DispatchKind::Virtual
        };
        self.record(run, site, dispatch, id, id, Some(symbol.owner));
        Ok(result)
    }

    fn concrete_activity_component(&self, ty: u16) -> Result<&dex::PortableClass> {
        let class = self
            .class(ty)
            .ok_or(Runtime("Intent component is not an owned guest class"))?;
        if class.flags & ABSTRACT != 0
            || !self
                .activity
                .is_some_and(|activity| self.is_subtype(ty, activity))
        {
            return Err(Runtime(
                "Intent component must be a concrete guest Activity",
            ));
        }
        Ok(class)
    }

    fn bundle_key<'a>(&'a self, key: Value, run: &'a Execution<'_>) -> Result<&'a str> {
        let value = match key {
            Value::LiteralString(i) => self.unit.strings.get(i as usize),
            Value::ResolvedString(i) => run.strings.get(i),
            _ => None,
        }
        .ok_or(Runtime("Bundle integer key requires a guest string"))?;
        if value.len() > MAX_BUNDLE_KEY_BYTES {
            return Err(Runtime("Bundle integer key budget exhausted"));
        }
        validate_text(value)?;
        Ok(value)
    }

    fn invoke_bundle(
        &self,
        site: Site,
        kind: InvokeKind,
        id: u16,
        args: &[Value],
        run: &mut Execution<'_>,
    ) -> Result<Option<Value>> {
        let symbol = self.reference(id);
        if symbol.bundle_param
            || !dex::portable_bundle_reference(
                self.ty(symbol.owner),
                &symbol.name,
                symbol.params,
                symbol.returns,
                symbol.param_kind,
            )
        {
            return Err(self.unsupported(site, UnsupportedReason::DispatchKind));
        }
        let result = match (kind, symbol.name.as_str(), args) {
            (InvokeKind::Direct, "<init>", [Value::Bundle(obj)]) => {
                let bundle = run
                    .bundles
                    .get_mut(*obj)
                    .ok_or(Runtime("missing guest Bundle"))?;
                if bundle.initialized {
                    return Err(Runtime("Bundle initialized more than once"));
                }
                bundle.initialized = true;
                None
            }
            (InvokeKind::Virtual, "getInt", [Value::Bundle(obj), key]) => {
                let key = self.bundle_key(*key, run)?;
                let bundle = run
                    .bundles
                    .get(*obj)
                    .filter(|b| b.initialized)
                    .ok_or(Runtime("expected initialized guest Bundle"))?;
                let value = match bundle.entries.get(key) {
                    Some(BundleEntry::Int(value)) => *value,
                    _ => 0,
                };
                Some(Value::Int(value))
            }
            (InvokeKind::Virtual, "putInt", [Value::Bundle(obj), key, value]) => {
                let key = self.bundle_key(*key, run)?.to_owned();
                let value = value.int()?;
                let bundle = run
                    .bundles
                    .get_mut(*obj)
                    .filter(|b| b.initialized)
                    .ok_or(Runtime("expected initialized guest Bundle"))?;
                if bundle.entries.len() >= MAX_BUNDLE_ENTRIES && !bundle.entries.contains_key(&key)
                {
                    return Err(Runtime("Bundle integer entry budget exhausted"));
                }
                bundle.entries.insert(key, BundleEntry::Int(value));
                None
            }
            _ => return Err(self.unsupported(site, UnsupportedReason::DispatchKind)),
        };
        let dispatch = if kind == InvokeKind::Direct {
            DispatchKind::Constructor
        } else {
            DispatchKind::Virtual
        };
        self.record(run, site, dispatch, id, id, Some(symbol.owner));
        Ok(result)
    }

    fn invoke_intent(
        &self,
        site: Site,
        kind: InvokeKind,
        id: u16,
        args: &[Value],
        run: &mut Execution<'_>,
    ) -> Result<Option<Value>> {
        let symbol = self.reference(id);
        let explicit = dex::portable_intent_context_class_constructor(
            self.ty(symbol.owner),
            &symbol.name,
            symbol.params,
            symbol.returns,
            symbol.param_kind,
        );
        if explicit && !symbol.bundle_param {
            let (
                InvokeKind::Direct,
                [
                    Value::Intent(id_value),
                    Value::Ref(context),
                    Value::ActivityClass(component),
                ],
            ) = (kind, args)
            else {
                return Err(self.unsupported(site, UnsupportedReason::DispatchKind));
            };
            let context = run.object(*context)?;
            if context.status != Status::Ready
                || !self
                    .activity
                    .is_some_and(|activity| self.is_subtype(context.class, activity))
            {
                return Err(Runtime(
                    "Intent Context must be an initialized guest Activity",
                ));
            }
            self.concrete_activity_component(*component)?;
            let intent = run
                .intents
                .get_mut(*id_value)
                .ok_or(Runtime("missing guest Intent"))?;
            if intent.initialized {
                return Err(Runtime("Intent initialized more than once"));
            }
            intent.component = Some(*component);
            intent.initialized = true;
            self.record(
                run,
                site,
                DispatchKind::Constructor,
                id,
                id,
                Some(symbol.owner),
            );
            return Ok(None);
        }
        if symbol.bundle_param
            || !dex::portable_intent_reference(
                self.ty(symbol.owner),
                &symbol.name,
                symbol.params,
                symbol.returns,
                symbol.param_kind,
            )
        {
            return Err(self.unsupported(site, UnsupportedReason::DispatchKind));
        }
        let result = match (kind, symbol.name.as_str(), args) {
            (InvokeKind::Direct, "<init>", [Value::Intent(obj)]) => {
                let intent = run
                    .intents
                    .get_mut(*obj)
                    .ok_or(Runtime("missing guest Intent"))?;
                if intent.initialized {
                    return Err(Runtime("Intent initialized more than once"));
                }
                intent.initialized = true;
                None
            }
            (InvokeKind::Virtual, "getIntExtra", [Value::Intent(obj), key, fallback]) => {
                let key = self.intent_key(*key, run)?;
                let default = fallback.int()?;
                let intent = run
                    .intents
                    .get(*obj)
                    .filter(|i| i.initialized)
                    .ok_or(Runtime("expected initialized guest Intent"))?;
                let value = match intent.extras.get(key) {
                    Some(IntentExtra::Int(value)) => *value,
                    _ => default,
                };
                Some(Value::Int(value))
            }
            (InvokeKind::Virtual, "putExtra", [Value::Intent(obj), key, value]) => {
                let key = self.intent_key(*key, run)?.to_owned();
                let value = value.int()?;
                let intent = run
                    .intents
                    .get_mut(*obj)
                    .filter(|i| i.initialized)
                    .ok_or(Runtime("expected initialized guest Intent"))?;
                if intent.extras.len() >= MAX_INTENT_EXTRAS && !intent.extras.contains_key(&key) {
                    return Err(Runtime("Intent extra budget exhausted"));
                }
                intent.extras.insert(key, IntentExtra::Int(value));
                Some(Value::Intent(*obj))
            }
            _ => return Err(self.unsupported(site, UnsupportedReason::DispatchKind)),
        };
        let dispatch = if kind == InvokeKind::Direct {
            DispatchKind::Constructor
        } else {
            DispatchKind::Virtual
        };
        self.record(run, site, dispatch, id, id, Some(symbol.owner));
        Ok(result)
    }

    fn intent_key<'a>(&'a self, key: Value, run: &'a Execution<'_>) -> Result<&'a str> {
        let value = match key {
            Value::LiteralString(i) => self.unit.strings.get(i as usize),
            Value::ResolvedString(i) => run.strings.get(i),
            _ => None,
        }
        .ok_or(Runtime("Intent extra key requires a guest string"))?;
        if value.len() > MAX_INTENT_KEY_BYTES {
            return Err(Runtime("Intent extra key budget exhausted"));
        }
        validate_text(value)?;
        Ok(value)
    }

    fn invoke_launch_getter(
        &self,
        site: Site,
        kind: InvokeKind,
        id: u16,
        args: &[Value],
        run: &mut Execution<'_>,
        depth: usize,
    ) -> Result<Option<Value>> {
        let reference = self.reference(id);
        let Some(activity) = self.activity else {
            return Err(self.unsupported(site, UnsupportedReason::DispatchKind));
        };
        if kind != InvokeKind::Virtual || !self.is_subtype(reference.owner, activity) {
            return Err(self.unsupported(site, UnsupportedReason::DispatchKind));
        }
        let [receiver] = args else {
            return Err(Runtime("getIntent expects one receiver"));
        };
        let object = run.object(receiver.reference()?)?;
        let class = object.class;
        if object.status != Status::Ready || !self.is_subtype(class, reference.owner) {
            return Err(Runtime(
                "getIntent receiver is uninitialized or not assignable",
            ));
        }
        let caller = self.reference(site.method).owner;
        if self
            .class(reference.owner)
            .is_some_and(|owner| owner.flags & PUBLIC == 0)
            && !self.same_package(caller, reference.owner)
        {
            return Err(Runtime("getIntent reference owner is not accessible"));
        }
        if let Some(selected) = self.find_member(class, reference, true) {
            let target = self
                .member(selected)
                .ok_or(Runtime("missing getIntent override"))?;
            if target.kind != PortableMethodKind::Virtual || target.flags & PUBLIC == 0 {
                return Err(self.unsupported(site, UnsupportedReason::DispatchKind));
            }
            self.record(run, site, DispatchKind::Virtual, id, selected, Some(class));
            return self.execute(selected, args, run, depth + 1);
        }
        let launch = Value::Intent(
            object
                .launch_intent
                .ok_or(Runtime("Activity has no supplied launch Intent"))?,
        );
        run.initialized_intent(launch)?;
        let mut selected = self.name(id);
        selected.class = ACTIVITY.to_owned();
        run.trace.push(DispatchTrace {
            caller: self.name(site.method),
            pc: site.pc,
            kind: DispatchKind::Virtual,
            declared: self.name(id),
            selected,
            receiver: Some(self.ty(class).into()),
        });
        Ok(Some(launch))
    }

    fn invoke_start_activity(
        &self,
        site: Site,
        kind: InvokeKind,
        id: u16,
        args: &[Value],
        run: &mut Execution<'_>,
        depth: usize,
    ) -> Result<Option<Value>> {
        let reference = self.reference(id);
        if kind != InvokeKind::Virtual
            || !is_start_activity(reference)
            || !self
                .activity
                .is_some_and(|activity| self.is_subtype(reference.owner, activity))
        {
            return Err(self.unsupported(site, UnsupportedReason::DispatchKind));
        }
        let [receiver, intent] = args else {
            return Err(Runtime("startActivity expects a receiver and one Intent"));
        };
        let object = run.object(receiver.reference()?)?;
        let class = object.class;
        if object.status != Status::Ready || !self.is_subtype(class, reference.owner) {
            return Err(Runtime(
                "startActivity receiver is uninitialized or not assignable",
            ));
        }
        let caller = self.reference(site.method).owner;
        if self
            .class(reference.owner)
            .is_some_and(|owner| owner.flags & PUBLIC == 0)
            && !self.same_package(caller, reference.owner)
        {
            return Err(Runtime("startActivity reference owner is not accessible"));
        }
        let intent = run.initialized_intent(*intent)?;
        if let Some(selected) = self.find_member(class, reference, true) {
            let target = self
                .member(selected)
                .ok_or(Runtime("missing startActivity override"))?;
            if target.kind != PortableMethodKind::Virtual || target.flags & PUBLIC == 0 {
                return Err(self.unsupported(site, UnsupportedReason::DispatchKind));
            }
            self.record(run, site, DispatchKind::Virtual, id, selected, Some(class));
            return self.execute(selected, args, run, depth + 1);
        }

        let component = run.intents[intent].component.ok_or(Runtime(
            "inherited startActivity requires an explicit Activity component",
        ))?;
        self.concrete_activity_component(component)?;
        let destinations = run.verified_destinations.ok_or(Runtime(
            "inherited startActivity requires an authenticated manifest destination and retained Activity transition",
        ))?;
        if run.lifecycle.is_some()
            || run.click_activity != Some(receiver.reference()?)
            || !run.text.as_ref().is_some_and(|scene| scene.allow_input)
        {
            return Err(Runtime(
                "inherited startActivity requires the active retained click Activity",
            ));
        }
        if component == class || !destinations.permits(self.ty(component)) {
            return Err(Runtime(
                "inherited startActivity destination is not a permitted forward Activity",
            ));
        }
        if run.pending_forward.is_some() {
            return Err(Runtime(
                "only one forward Activity request per event is supported",
            ));
        }
        self.identify_activity(self.ty(component))?;
        run.pending_forward = Some(ForwardRequest {
            component,
            intent: run.intents[intent].clone(),
        });
        let mut selected = self.name(id);
        selected.class = ACTIVITY.to_owned();
        run.trace.push(DispatchTrace {
            caller: self.name(site.method),
            pc: site.pc,
            kind: DispatchKind::Virtual,
            declared: self.name(id),
            selected,
            receiver: Some(self.ty(class).into()),
        });
        Ok(None)
    }

    #[allow(clippy::too_many_arguments)]
    fn invoke_owned_object_static(
        &self,
        site: Site,
        kind: InvokeKind,
        id: u16,
        args: &[Value],
        run: &mut Execution<'_>,
        depth: usize,
    ) -> Result<Option<Value>> {
        if kind != InvokeKind::Static {
            return Err(self.unsupported(site, UnsupportedReason::DispatchKind));
        }
        let reference = self.reference(id);
        let actual = self
            .find_member(reference.owner, reference, false)
            .ok_or(Runtime("unresolved typed owned static method"))?;
        let method = self
            .member(actual)
            .ok_or(Runtime("missing typed owned static target"))?;
        if method.kind != PortableMethodKind::Static {
            return Err(self.unsupported(site, UnsupportedReason::DispatchKind));
        }
        let caller = self.reference(site.method).owner;
        self.accessor(caller, reference.owner, actual, None)?;
        let (object, parameter, number) = match (reference.param_kind, args) {
            (PortableParamKind::OwnedObjectInt(parameter), [object, number]) => {
                (*object, parameter, Some(number.int()?))
            }
            (PortableParamKind::OwnedObjectVoid(parameter), [object]) => (*object, parameter, None),
            (PortableParamKind::OwnedObjectInt(_), _) => {
                return Err(Runtime(
                    "owned object-plus-int method requires two arguments",
                ));
            }
            _ => return Err(Runtime("owned object-to-void method requires one argument")),
        };
        let obj = run.object(object.reference()?)?;
        if obj.status != Status::Ready || !self.is_subtype(obj.class, parameter) {
            return Err(Runtime(
                "static object argument is uninitialized or not assignable",
            ));
        }
        self.record(run, site, DispatchKind::Static, id, actual, None);
        if let Some(number) = number {
            self.execute(actual, &[object, Value::Int(number)], run, depth + 1)
        } else {
            self.execute(actual, &[object], run, depth + 1)
        }
    }

    fn invoke_private_direct(
        &self,
        site: Site,
        reference: &PortableMethodRef,
        id: u16,
        args: &[Value],
        run: &mut Execution<'_>,
        depth: usize,
    ) -> Result<Option<Value>> {
        let actual = self
            .find_member(reference.owner, reference, false)
            .ok_or(Runtime(
                "unresolved private direct method on its declared owner",
            ))?;
        let method = self
            .member(actual)
            .ok_or(Runtime("missing private direct target"))?;
        if method.kind != PortableMethodKind::PrivateDirect
            || !dex::portable_private_direct_definition(reference, method.flags)
        {
            return Err(self.unsupported(site, UnsupportedReason::DispatchKind));
        }
        let caller = self.reference(site.method).owner;
        if caller != reference.owner {
            return Err(Runtime("private direct caller must be its declaring class"));
        }
        let [receiver] = args else {
            return Err(Runtime("private direct method requires one receiver"));
        };
        let object = run.object(receiver.reference()?)?;
        if object.status != Status::Ready || !self.is_subtype(object.class, reference.owner) {
            return Err(Runtime(
                "private direct receiver is uninitialized or not assignable",
            ));
        }
        let class = object.class;
        self.accessor(caller, reference.owner, actual, Some(class))?;
        self.record(
            run,
            site,
            DispatchKind::PrivateDirect,
            id,
            actual,
            Some(class),
        );
        self.execute(actual, &[*receiver], run, depth + 1)
    }

    fn invoke(
        &self,
        site: Site,
        kind: InvokeKind,
        id: u16,
        args: &[Value],
        caller_ctor: &mut Option<Constructor>,
        run: &mut Execution<'_>,
        depth: usize,
    ) -> Result<Option<Value>> {
        let reference = self
            .unit
            .methods
            .get(usize::from(id))
            .ok_or_else(|| self.unsupported(site, UnsupportedReason::Signature))?;
        if kind != InvokeKind::Direct
            && self
                .member(id)
                .is_some_and(|method| method.kind == PortableMethodKind::PrivateDirect)
        {
            return Err(self.unsupported(site, UnsupportedReason::DispatchKind));
        }
        if reference.param_kind.owned_object_parameter().is_some() {
            return self.invoke_owned_object_static(site, kind, id, args, run, depth);
        }
        if self.ty(reference.owner) == dex::PORTABLE_INTEGER {
            if dex::portable_integer_value_of_reference(
                self.ty(reference.owner),
                &reference.name,
                reference.params,
                reference.returns,
                reference.param_kind,
            ) {
                if kind != InvokeKind::Static || reference.bundle_param {
                    return Err(self.unsupported(site, UnsupportedReason::DispatchKind));
                }
                let [argument] = args else {
                    return Err(Runtime("Integer.valueOf expects one int and no receiver"));
                };
                let value = run.boxed_int(argument.int()?)?;
                self.record(run, site, DispatchKind::Static, id, id, None);
                return Ok(Some(value));
            }
            return self.invoke_integer_to_string(site, kind, id, args, run);
        }
        if self.ty(reference.owner) == STRING_BUILDER {
            return self.invoke_builder(site, kind, id, args, run);
        }
        if self.ty(reference.owner) == BUNDLE {
            return self.invoke_bundle(site, kind, id, args, run);
        }
        if self.ty(reference.owner) == INTENT {
            return self.invoke_intent(site, kind, id, args, run);
        }
        if is_start_activity(reference) {
            return self.invoke_start_activity(site, kind, id, args, run, depth);
        }
        if is_launch_getter(reference) {
            return self.invoke_launch_getter(site, kind, id, args, run, depth);
        }
        if let Some(call) = self.text_call(reference, kind) {
            return self.invoke_text(site, call, id, args, run);
        }
        if matches!(
            reference.returns,
            PortableReturn::String
                | PortableReturn::Intent
                | PortableReturn::StringBuilder
                | PortableReturn::Integer
                | PortableReturn::View
        ) || !matches!(
            reference.param_kind,
            PortableParamKind::Ints | PortableParamKind::Bundle
        ) {
            return Err(self.unsupported(site, UnsupportedReason::DispatchKind));
        }
        let caller = self.reference(site.method).owner;
        let has_receiver = kind != InvokeKind::Static;
        if args.len() != usize::from(reference.params) + usize::from(has_receiver) {
            return Err(Runtime("invoke arity does not match DEX prototype"));
        }
        if reference.bundle_param {
            if args[usize::from(has_receiver)..] != [Value::Null] || kind != InvokeKind::Super {
                return Err(Runtime(
                    "Bundle is only the modeled null lifecycle argument",
                ));
            }
        } else {
            for arg in &args[usize::from(has_receiver)..] {
                arg.int()?;
            }
        }
        if kind == InvokeKind::Super
            && reference.bundle_param
            && reference.name == "onCreate"
            && reference.returns == PortableReturn::Void
        {
            let receiver = args[0].reference()?;
            let object = run.object(receiver)?;
            let parent = self
                .class(caller)
                .ok_or(Runtime("super call outside owned class"))?
                .super_type;
            let caller_ref = self.reference(site.method);
            if run.lifecycle != Some(receiver)
                || run.activity_super_created
                || object.status != Status::Ready
                || !self.is_subtype(object.class, caller)
                || !caller_ref.bundle_param
                || caller_ref.name != "onCreate"
                || !self.is_subtype(parent, reference.owner)
            {
                return Err(Runtime("invalid modeled Activity super call or receiver"));
            }
            if let Some(actual) = self.find_member(parent, reference, true) {
                let def = self
                    .member(actual)
                    .ok_or(Runtime("missing owned superclass method"))?;
                if def.kind != PortableMethodKind::Virtual
                    || def.flags & (PUBLIC | PROTECTED) == 0
                    || Some(reference.owner) == self.activity
                {
                    return Err(Runtime("invalid owned onCreate superclass dispatch"));
                }
                self.accessor(caller, reference.owner, actual, Some(object.class))?;
                self.record(
                    run,
                    site,
                    DispatchKind::Virtual,
                    id,
                    actual,
                    Some(object.class),
                );
                return self.execute(actual, args, run, depth + 1);
            }
            if Some(reference.owner) == self.activity {
                self.record(run, site, DispatchKind::Virtual, id, id, Some(object.class));
                run.activity_super_created = true;
                return Ok(None);
            }
            return Err(Runtime("unresolved owned onCreate superclass call"));
        }
        let owned = self.class(reference.owner).is_some();
        let root_ctor = (Some(reference.owner) == self.root
            || Some(reference.owner) == self.activity)
            && kind == InvokeKind::Direct
            && reference.name == "<init>"
            && reference.params == 0
            && reference.returns == PortableReturn::Void;
        if !owned && !root_ctor {
            return Err(self.unsupported(
                site,
                UnsupportedReason::ExternalMethod(Box::new(self.name(id))),
            ));
        }
        match kind {
            InvokeKind::Static => {
                let actual = self
                    .find_member(reference.owner, reference, true)
                    .ok_or(Runtime("unresolved owned static method"))?;
                if self
                    .member(actual)
                    .ok_or(Runtime("missing static target"))?
                    .kind
                    != PortableMethodKind::Static
                {
                    return Err(self.unsupported(site, UnsupportedReason::DispatchKind));
                }
                self.accessor(caller, reference.owner, actual, None)?;
                self.record(run, site, DispatchKind::Static, id, actual, None);
                self.execute(actual, args, run, depth + 1)
            }
            InvokeKind::Virtual => {
                let object = run.object(args[0].reference()?)?;
                if object.status != Status::Ready || !self.is_subtype(object.class, reference.owner)
                {
                    return Err(Runtime(
                        "virtual receiver is uninitialized or not assignable",
                    ));
                }
                let class = object.class;
                let base = self
                    .find_member(reference.owner, reference, true)
                    .ok_or(Runtime("unresolved virtual declaration"))?;
                let base_method = self
                    .member(base)
                    .ok_or(Runtime("missing virtual declaration"))?;
                if base_method.kind != PortableMethodKind::Virtual
                    || base_method.flags & PRIVATE != 0
                {
                    return Err(self.unsupported(site, UnsupportedReason::DispatchKind));
                }
                self.accessor(caller, reference.owner, base, Some(class))?;
                let actual = self.virtual_member(class, base)?;
                self.record(run, site, DispatchKind::Virtual, id, actual, Some(class));
                self.execute(actual, args, run, depth + 1)
            }
            InvokeKind::Direct
                if reference.name == "<init>" && reference.returns == PortableReturn::Void =>
            {
                let obj = args[0].reference()?;
                let object = run.object(obj)?;
                let object_class = object.class;
                let first = object.status == Status::Fresh && object_class == reference.owner;
                let super_call = object.status == Status::Constructing
                    && caller_ctor
                        .as_ref()
                        .is_some_and(|c| c.object == obj && !c.super_done)
                    && self
                        .class(caller)
                        .is_some_and(|c| c.super_type == reference.owner);
                if !first && !super_call {
                    return Err(Runtime(
                        "constructor receiver is not fresh or the actual superclass chain",
                    ));
                }
                let actual = if root_ctor {
                    id
                } else {
                    let m = self
                        .find_member(reference.owner, reference, false)
                        .ok_or(Runtime("unresolved owned constructor"))?;
                    if self.member(m).ok_or(Runtime("missing constructor"))?.kind
                        != PortableMethodKind::Constructor
                    {
                        return Err(self.unsupported(site, UnsupportedReason::DispatchKind));
                    }
                    self.accessor(caller, reference.owner, m, Some(object_class))?;
                    m
                };
                self.record(
                    run,
                    site,
                    DispatchKind::Constructor,
                    id,
                    actual,
                    Some(object_class),
                );
                if first {
                    run.objects[obj].status = Status::Constructing;
                }
                if !root_ctor {
                    self.execute(actual, args, run, depth + 1)?;
                }
                if first {
                    run.objects[obj].status = Status::Ready;
                }
                if super_call {
                    let current = caller_ctor
                        .as_mut()
                        .ok_or(Runtime("super receiver outside constructor"))?;
                    current.super_done = true;
                }
                Ok(None)
            }
            InvokeKind::Direct => self.invoke_private_direct(site, reference, id, args, run, depth),
            _ => Err(self.unsupported(site, UnsupportedReason::DispatchKind)),
        }
    }

    fn record(
        &self,
        run: &mut Execution<'_>,
        site: Site,
        kind: DispatchKind,
        declared: u16,
        selected: u16,
        receiver: Option<u16>,
    ) {
        run.trace.push(DispatchTrace {
            caller: self.name(site.method),
            pc: site.pc,
            kind,
            declared: self.name(declared),
            selected: self.name(selected),
            receiver: receiver.map(|id| self.ty(id).into()),
        });
    }
}

fn idx(r: Register) -> usize {
    usize::from(r.index())
}
fn call_args(regs: &[Value], args: InvokeArgs) -> Result<[Value; 5]> {
    let mut out = [Value::Empty; 5];
    for (i, dst) in out.iter_mut().enumerate().take(args.len()) {
        let r = args
            .register(i)
            .ok_or(Runtime("missing argument register"))?;
        *dst = regs[idx(r)];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALPHA: &str = "Lcom/example/portablealpha/Entry;";
    const BETA: &str = "Lcom/example/portablebeta/Launch;";

    fn alpha() -> std::borrow::Cow<'static, [u8]> {
        crate::apk::read_classes_dex(include_bytes!(
            "../fixtures/portable_dex/portable-alpha-v2.apk"
        ))
        .unwrap()
    }
    fn beta() -> std::borrow::Cow<'static, [u8]> {
        crate::apk::read_classes_dex(include_bytes!(
            "../fixtures/portable_dex/portable-beta-v2.apk"
        ))
        .unwrap()
    }
    fn patch(unit: &mut PortableDexUnit, id: u16) -> &mut PortableMethod {
        unit.classes
            .iter_mut()
            .flat_map(|c| c.members.iter_mut())
            .find(|m| m.id == id)
            .unwrap()
    }

    fn portable_linear_layout_program(attach: Option<u16>) -> (PortableProgram, [u16; 4]) {
        let dex = crate::apk::read_classes_dex(LITERAL_APK).unwrap();
        let mut unit = dex::read_portable_unit(&dex).unwrap();
        let layout = unit.types.len() as u16;
        unit.types.push(LINEAR_LAYOUT.into());
        let leaf = unit.types.iter().position(|ty| ty == TEXT_VIEW).unwrap() as u16;
        let method_id = |owner, name| {
            unit.methods
                .iter()
                .position(|r| r.name == name && unit.types[usize::from(r.owner)] == owner)
                .unwrap() as u16
        };
        let parent_ctor = method_id(ACTIVITY, "onCreate");
        let leaf_ctor = method_id(TEXT_VIEW, "<init>");
        let attach_id = unit
            .methods
            .iter()
            .position(|r| r.name == "setContentView")
            .unwrap() as u16;
        let on_create = method_id(TEXT_LITERAL, "onCreate");
        let ctor = unit.methods.len() as u16;
        let orient = ctor + 1;
        let add = ctor + 2;
        for (name, param_kind) in [
            ("<init>", PortableParamKind::Context),
            ("setOrientation", PortableParamKind::Ints),
            ("addView", PortableParamKind::View),
        ] {
            unit.methods.push(dex::PortableMethodRef {
                owner: layout,
                name: name.into(),
                params: 1,
                param_kind,
                returns: PortableReturn::Void,
                bundle_param: false,
            });
        }

        // v4 is the real Activity Context, v5 its incoming null Bundle.
        // v0 is the vertical root, v2 a default-horizontal nested layout.
        let mut code = vec![
            0x206f,
            parent_ctor,
            0x0054,
            0x0022,
            layout,
            0x2070,
            ctor,
            0x0040,
            0x1312,
            0x206e,
            orient,
            0x0030,
            0x0122,
            leaf,
            0x2070,
            leaf_ctor,
            0x0041,
            0x206e,
            add,
            0x0010,
            0x0222,
            layout,
            0x2070,
            ctor,
            0x0042,
            0x206e,
            add,
            0x0020,
            0x0322,
            leaf,
            0x2070,
            leaf_ctor,
            0x0043,
            0x206e,
            add,
            0x0032,
            0x0322,
            leaf,
            0x2070,
            leaf_ctor,
            0x0043, // independent leaf
        ];
        if let Some(view_reg) = attach {
            code.extend([0x206e, attach_id, (view_reg << 4) | 4]);
        }
        code.push(0x000e);
        let on_create = patch(&mut unit, on_create);
        on_create.outgoing = 2;
        on_create.body.registers = 6;
        on_create.body.code = code;
        (
            PortableProgram::from_unit(unit).unwrap(),
            [ctor, orient, add, attach_id],
        )
    }

    #[test]
    fn portable_linear_layout_bytecode_builds_ordered_nested_view_tree_without_rendering() {
        let (vm, _) = portable_linear_layout_program(None);
        let mut run = Execution::new(128, &vm.static_initializers);
        run.text = Some(TextScene::new(None, false));
        vm.cold_activity(vm.identify_activity(TEXT_LITERAL).unwrap(), None, &mut run)
            .unwrap();
        let scene = run.text.as_ref().unwrap();
        assert_eq!(scene.views.len(), 5);
        assert_eq!(
            scene.views[0].layout,
            Some(LinearLayout {
                orientation: LayoutOrientation::Vertical,
                children: vec![1, 2],
            })
        );
        assert_eq!(
            scene.views[2].layout,
            Some(LinearLayout {
                orientation: LayoutOrientation::Horizontal,
                children: vec![3],
            })
        );
        assert_eq!(
            scene.views.iter().map(|v| v.parent).collect::<Vec<_>>(),
            [None, Some(0), Some(0), Some(2), None]
        );
        assert_eq!(scene.attached, None);
        for (view_reg, error) in [
            (0, "LinearLayout root rendering is not supported"),
            (1, "setContentView cannot attach a parented View"),
        ] {
            let (vm, _) = portable_linear_layout_program(Some(view_reg));
            assert_eq!(
                vm.run_text_activity(TEXT_LITERAL, None, 128),
                Err(Runtime(error))
            );
        }
    }

    #[test]
    fn portable_linear_layout_allocation_obeys_shared_object_limit() {
        let (vm, _) = portable_linear_layout_program(None);
        let mut run = Execution::new(128, &vm.static_initializers);
        run.text = Some(TextScene::new(None, false));
        for _ in 1..MAX_OBJECTS {
            run.new_intent().unwrap();
        }
        assert_eq!(
            vm.cold_activity(vm.identify_activity(TEXT_LITERAL).unwrap(), None, &mut run),
            Err(PortableError::Text(PortableTextError::ViewLimit))
        );
        assert_eq!(run.objects.len() + run.intents.len(), MAX_OBJECTS);
        assert!(run.text.as_ref().unwrap().views.is_empty());
    }

    #[test]
    fn portable_linear_layout_rejected_operations_leave_tree_and_attachment_unchanged() {
        let (vm, [ctor, orient, add, attach]) = portable_linear_layout_program(None);
        let entry = vm.identify_activity(TEXT_LITERAL).unwrap();
        let site = Site {
            method: entry.on_create,
            pc: 0,
            opcode: 0x6e,
        };
        let mut run = Execution::new(128, &vm.static_initializers);
        run.text = Some(TextScene::new(None, false));
        let activity = vm.cold_activity(entry, None, &mut run).unwrap();
        run.lifecycle = Some(activity.reference().unwrap());
        let view = Value::TextView;
        vm.invoke_text(
            site,
            TextCall::Attach,
            attach,
            &[activity, view(4)],
            &mut run,
        )
        .unwrap();
        let scene_snapshot = |run: &Execution<'_>| {
            let scene = run.text.as_ref().unwrap();
            (
                scene
                    .views
                    .iter()
                    .map(|v| (v.context, v.parent, v.layout.clone()))
                    .collect::<Vec<_>>(),
                scene.attached,
                run.trace.len(),
            )
        };
        let before = scene_snapshot(&run);
        for (call, method, args) in [
            (TextCall::AddView, add, [view(0), view(0)]), // self
            (TextCall::AddView, add, [view(2), view(0)]), // ancestor
            (TextCall::AddView, add, [view(0), view(1)]), // duplicate
            (TextCall::AddView, add, [view(2), view(1)]), // reparent
            (TextCall::AddView, add, [view(0), view(4)]), // scene root
            (TextCall::AddView, add, [view(1), view(4)]), // wrong receiver
            (TextCall::AddView, add, [view(0), Value::Null]),
            (TextCall::SetOrientation, orient, [view(0), Value::Int(2)]),
            (TextCall::Construct, ctor, [view(0), activity]),
            (TextCall::Construct, ctor, [view(0), Value::Null]),
        ] {
            assert!(vm.invoke_text(site, call, method, &args, &mut run).is_err());
            assert_eq!(scene_snapshot(&run), before);
        }
        let mut uninitialized = TextView {
            type_id: vm.reference(ctor).owner,
            ..TextView::default()
        };
        let scene = run.text.as_mut().unwrap();
        scene.views.push(uninitialized.clone());
        // A non-local Context has no attach/adoption authority in this scene.
        uninitialized.context = Some(usize::MAX);
        scene.views.push(uninitialized);
        let before = scene_snapshot(&run);
        for invalid_child in [5, 6] {
            assert!(
                vm.invoke_text(
                    site,
                    TextCall::AddView,
                    add,
                    &[view(0), view(invalid_child)],
                    &mut run
                )
                .is_err()
            );
        }
        assert!(
            vm.invoke_text(
                site,
                TextCall::SetOrientation,
                orient,
                &[view(5), Value::Int(1)],
                &mut run
            )
            .is_err()
        );
        assert_eq!(scene_snapshot(&run), before);
    }

    fn portable_start_activity_program(guest_override: bool) -> (PortableProgram, u16, u16, u16) {
        let (program, [owner, target, _, ctor, _]) = portable_explicit_intent_program();
        let mut unit = program.unit;
        let activity = unit.types.iter().position(|ty| ty == ACTIVITY).unwrap() as u16;
        let sdk = unit.methods.len() as u16;
        let authored = sdk + 1;
        let put = ctor + 1;
        // The inherited case uses a guest-owned method reference like the
        // original APK. The override case starts from the SDK declaration.
        let code = &mut patch(&mut unit, 9).body.code;
        let last = code.len() - 1;
        code.splice(
            last..last,
            [0x206e, if guest_override { sdk } else { authored }, 0x0034],
        );
        for owner in [activity, owner] {
            unit.methods.push(dex::PortableMethodRef {
                owner,
                name: "startActivity".into(),
                params: 1,
                param_kind: PortableParamKind::Intent,
                returns: PortableReturn::Void,
                bundle_param: false,
            });
        }
        if guest_override {
            let key = unit.strings.len() as u16;
            unit.strings.push("override".into());
            let class = unit
                .classes
                .iter_mut()
                .find(|class| class.type_id == owner)
                .unwrap();
            class.members.push(dex::PortableMethod {
                id: authored,
                flags: PUBLIC,
                kind: PortableMethodKind::Virtual,
                outgoing: 3,
                body: dex::LifecycleMethod {
                    registers: 4,
                    incoming: 2,
                    code: vec![0x001a, key, 0x0113, 73, 0x306e, put, 0x0103, 0x000e],
                },
            });
        }
        (
            PortableProgram::from_unit(unit).unwrap(),
            owner,
            target,
            sdk,
        )
    }

    #[test]
    fn portable_start_activity_inherited_fails_closed_without_manifest_authority() {
        let (vm, owner, target, sdk) = portable_start_activity_program(false);
        let mut run = Execution::new(256, &vm.static_initializers);
        let source = vm
            .cold_activity(vm.identify_activity(vm.ty(owner)).unwrap(), None, &mut run)
            .unwrap();
        let blocked = Runtime(
            "inherited startActivity requires an authenticated manifest destination and retained Activity transition",
        );
        assert_eq!(vm.execute(9, &[source], &mut run, 1), Err(blocked));
        assert_eq!(run.intents.len(), 2);
        assert_eq!(run.intents[1].component, Some(target));
        assert!(
            !run.trace
                .iter()
                .any(|edge| edge.selected.method == "startActivity")
        );
        let site = Site {
            method: 9,
            pc: 0,
            opcode: 0x6e,
        };
        let before = (
            run.objects.len(),
            run.intents.len(),
            run.trace.len(),
            run.left,
            run.lifecycle,
        );
        assert!(matches!(
            vm.invoke_start_activity(
                site,
                InvokeKind::Virtual,
                sdk,
                &[source, Value::Intent(1)],
                &mut run,
                1
            ),
            Err(Runtime(
                "inherited startActivity requires an authenticated manifest destination and retained Activity transition"
            ))
        ));
        assert_eq!(
            (
                run.objects.len(),
                run.intents.len(),
                run.trace.len(),
                run.left,
                run.lifecycle
            ),
            before
        );
        assert_eq!(run.intents[1].component, Some(target));
        assert!(matches!(
            run.intents[1].extras.get("count"),
            Some(IntentExtra::Int(-13))
        ));

        let implicit = run.explicit_launch_intent(&[]).unwrap();
        assert!(matches!(
            vm.invoke_start_activity(
                site,
                InvokeKind::Virtual,
                sdk,
                &[source, implicit],
                &mut run,
                1
            ),
            Err(Runtime(
                "inherited startActivity requires an explicit Activity component"
            ))
        ));
    }

    #[test]
    fn portable_start_activity_guest_override_executes_with_same_live_intent() {
        let (vm, owner, target, sdk) = portable_start_activity_program(true);
        let mut run = Execution::new(256, &vm.static_initializers);
        let source = vm
            .cold_activity(vm.identify_activity(vm.ty(owner)).unwrap(), None, &mut run)
            .unwrap();
        let objects = run.objects.len();
        assert_eq!(
            vm.execute(9, &[source], &mut run, 1).unwrap(),
            Some(Value::Int(-13))
        );
        assert_eq!(run.objects.len(), objects); // No launched destination.
        assert_eq!(run.intents.len(), 2);
        assert_eq!(run.intents[1].component, Some(target));
        assert!(matches!(
            run.intents[1].extras.get("override"),
            Some(IntentExtra::Int(73))
        ));
        assert!(!run.intents[0].extras.contains_key("override"));
        assert!(run.trace.iter().any(|edge| edge.declared.class == ACTIVITY
            && edge.declared.method == "startActivity"
            && edge.selected.class == vm.ty(owner)));

        let fresh = run.new_intent().unwrap();
        let site = Site {
            method: 9,
            pc: 0,
            opcode: 0x6e,
        };
        let trace_len = run.trace.len();
        for (kind, receiver, arg) in [
            (InvokeKind::Virtual, source, fresh),
            (InvokeKind::Virtual, source, Value::Null),
            (InvokeKind::Virtual, Value::Null, Value::Intent(1)),
            (InvokeKind::Direct, source, Value::Intent(1)),
            (InvokeKind::Super, source, Value::Intent(1)),
        ] {
            assert!(
                vm.invoke_start_activity(site, kind, sdk, &[receiver, arg], &mut run, 1)
                    .is_err()
            );
        }
        assert_eq!(run.trace.len(), trace_len);
    }

    fn portable_explicit_intent_program() -> (PortableProgram, [u16; 5]) {
        let mut unit = dex::read_portable_unit(&field_activity()).unwrap();
        let activity = unit.types.iter().position(|ty| ty == ACTIVITY).unwrap() as u16;
        let owner = unit.methods[9].owner;
        let target = unit.types.len() as u16;
        let intent = target + 1;
        let abstract_target = intent + 1;
        unit.types.extend([
            "Lcom/example/fieldlifecycle/SecondActivity;".into(),
            INTENT.into(),
            "Lcom/example/fieldlifecycle/AbstractActivity;".into(),
        ]);
        for (id, flags) in [(target, PUBLIC), (abstract_target, PUBLIC | ABSTRACT)] {
            unit.classes.push(dex::PortableClass {
                type_id: id,
                super_type: activity,
                flags,
                interface: None,
                fields: Vec::new(),
                members: Vec::new(),
            });
        }
        let key = unit.strings.len() as u16;
        unit.strings.push("count".into());
        let ctor = unit.methods.len() as u16;
        let put = ctor + 1;
        let empty = put + 1;
        for (name, params, param_kind, returns) in [
            (
                "<init>",
                2,
                PortableParamKind::ContextClass,
                PortableReturn::Void,
            ),
            (
                "putExtra",
                2,
                PortableParamKind::StringInt,
                PortableReturn::Intent,
            ),
            ("<init>", 0, PortableParamKind::Ints, PortableReturn::Void),
        ] {
            unit.methods.push(dex::PortableMethodRef {
                owner: intent,
                name: name.into(),
                params,
                param_kind,
                returns,
                bundle_param: false,
            });
        }
        let report = patch(&mut unit, 9);
        report.outgoing = 3;
        report.body.registers = 5;
        report.body.code = vec![
            0x0022,
            intent,
            0x011c,
            owner,
            0x1307,
            0x3070,
            ctor,
            0x0340,
            0x011a,
            key,
            0x0213,
            19,
            0x306e,
            put,
            0x0210,
            0x030c,
            0x3032,
            3,
            0x000f, // Fluently returned the first actual Intent.
            0x0322,
            intent,
            0x011c,
            target,
            0x3070,
            ctor,
            0x0143,
            0x0213,
            (-13i16) as u16,
            0x011a,
            key,
            0x306e,
            put,
            0x0213,
            0x020f,
        ];
        (
            PortableProgram::from_unit(unit).unwrap(),
            [owner, target, abstract_target, ctor, empty],
        )
    }

    #[test]
    fn portable_explicit_intent_bytecode_keeps_components_and_extras_per_object() {
        let (vm, [owner, target, _, _, empty]) = portable_explicit_intent_program();
        let class = vm.ty(owner);
        let mut run = Execution::new(256, &vm.static_initializers);
        let context = vm
            .cold_activity(vm.identify_activity(class).unwrap(), None, &mut run)
            .unwrap();
        assert_eq!(
            vm.execute(9, &[context], &mut run, 1).unwrap(),
            Some(Value::Int(-13))
        );
        assert_eq!(run.intents.len(), 2);
        for (object, component, count) in [(0, owner, 19), (1, target, -13)] {
            let intent = &run.intents[object];
            assert!(intent.initialized);
            assert_eq!(intent.component, Some(component));
            assert!(matches!(intent.extras.get("count"), Some(IntentExtra::Int(n)) if *n == count));
        }
        let intent = run.new_intent().unwrap();
        let site = Site {
            method: 9,
            pc: 0,
            opcode: 0x70,
        };
        vm.invoke_intent(site, InvokeKind::Direct, empty, &[intent], &mut run)
            .unwrap();
        assert!(run.intents[2].initialized);
        assert_eq!(run.intents[2].component, None);
        assert!(run.intents[2].extras.is_empty());
        run.explicit_launch_intent(&[("count", 0)]).unwrap();
        assert_eq!(run.intents[3].component, None);
    }

    #[test]
    fn portable_explicit_intent_rejects_forged_target_or_invalid_context_without_mutation() {
        let (vm, [owner, target, abstract_target, ctor, _]) = portable_explicit_intent_program();
        let mut run = Execution::new(256, &vm.static_initializers);
        let context = vm
            .cold_activity(vm.identify_activity(vm.ty(owner)).unwrap(), None, &mut run)
            .unwrap();
        let fresh = run.new_object(owner).unwrap();
        let non_activity = vm
            .unit
            .classes
            .iter()
            .find(|c| {
                vm.concrete_activity_component(c.type_id).is_err() && c.type_id != abstract_target
            })
            .unwrap()
            .type_id;
        let non_activity_ref = run.new_object(non_activity).unwrap();
        let Value::Ref(id) = non_activity_ref else {
            panic!("expected guest reference")
        };
        run.objects[id].status = Status::Ready;
        let intent = run.new_intent().unwrap();
        let site = Site {
            method: 9,
            pc: 0,
            opcode: 0x70,
        };
        for (kind, ctx, component) in [
            (
                InvokeKind::Direct,
                Value::Null,
                Value::ActivityClass(target),
            ),
            (InvokeKind::Direct, fresh, Value::ActivityClass(target)),
            (
                InvokeKind::Direct,
                non_activity_ref,
                Value::ActivityClass(target),
            ),
            (InvokeKind::Direct, context, Value::Int(i32::from(target))),
            (
                InvokeKind::Direct,
                context,
                Value::ActivityClass(non_activity),
            ),
            (
                InvokeKind::Direct,
                context,
                Value::ActivityClass(abstract_target),
            ),
            (InvokeKind::Direct, context, Value::ActivityClass(u16::MAX)),
            (InvokeKind::Virtual, context, Value::ActivityClass(target)),
        ] {
            assert!(
                vm.invoke_intent(site, kind, ctor, &[intent, ctx, component], &mut run)
                    .is_err()
            );
            assert!(!run.intents[0].initialized);
            assert_eq!(run.intents[0].component, None);
        }
        vm.invoke_intent(
            site,
            InvokeKind::Direct,
            ctor,
            &[intent, context, Value::ActivityClass(target)],
            &mut run,
        )
        .unwrap();
        assert!(
            vm.invoke_intent(
                site,
                InvokeKind::Direct,
                ctor,
                &[intent, context, Value::ActivityClass(owner)],
                &mut run
            )
            .is_err()
        );
        assert_eq!(run.intents[0].component, Some(target));
    }

    fn portable_string_builder_program() -> (PortableProgram, u16) {
        let mut unit = dex::read_portable_unit(&alpha()).unwrap();
        let owner = unit.types.iter().position(|ty| ty == ALPHA).unwrap() as u16;
        let builder = unit.types.len() as u16;
        unit.types.push(STRING_BUILDER.into());
        let prefix = unit.strings.len() as u16;
        unit.strings.push("Summary: ".into());
        let ctor = unit.methods.len() as u16;
        let append_string = ctor + 1;
        let append_int = ctor + 2;
        let snapshot = ctor + 3;
        let entry = ctor + 4;
        for (owner, name, params, param_kind, returns) in [
            (
                builder,
                "<init>",
                0,
                PortableParamKind::Ints,
                PortableReturn::Void,
            ),
            (
                builder,
                "append",
                1,
                PortableParamKind::String,
                PortableReturn::StringBuilder,
            ),
            (
                builder,
                "append",
                1,
                PortableParamKind::Ints,
                PortableReturn::StringBuilder,
            ),
            (
                builder,
                "toString",
                0,
                PortableParamKind::Ints,
                PortableReturn::String,
            ),
            (
                owner,
                "builderProbe",
                1,
                PortableParamKind::Ints,
                PortableReturn::Int,
            ),
        ] {
            unit.methods.push(dex::PortableMethodRef {
                owner,
                name: name.into(),
                params,
                param_kind,
                returns,
                bundle_param: false,
            });
        }
        unit.classes
            .iter_mut()
            .find(|c| c.type_id == owner)
            .unwrap()
            .members
            .push(dex::PortableMethod {
                id: entry,
                flags: 0x09,
                kind: PortableMethodKind::Static,
                outgoing: 2,
                body: dex::LifecycleMethod {
                    registers: 4,
                    incoming: 1,
                    code: vec![
                        0x011a,
                        prefix, // v1 literal before construction
                        0x0022,
                        builder,
                        0x1070,
                        ctor,
                        0,
                        0x206e,
                        append_string,
                        0x0010,
                        0x020c,
                        0x2032,
                        3,
                        0x000f, // Fluent result must equal v0; mismatches error.
                        0x206e,
                        append_int,
                        0x0032,
                        0x020c,
                        0x2032,
                        3,
                        0x000f,
                        0x106e,
                        snapshot,
                        0,
                        0x020c, // v2 = immutable first snapshot
                        0x0112,
                        0x206e,
                        append_string,
                        0x0010, // Append null to first builder.
                        0x106e,
                        snapshot,
                        0,
                        0x000c,
                        0x0122,
                        builder, // independent builder v1
                        0x1070,
                        ctor,
                        1,
                        0x206e,
                        append_string,
                        0x0021, // append original snapshot
                        0x106e,
                        snapshot,
                        1,
                        0x010c,
                        0x030f,
                    ],
                },
            });
        (PortableProgram::from_unit(unit).unwrap(), entry)
    }

    #[test]
    fn portable_string_builder_guest_bytecode_produces_immutable_summary_snapshots() {
        let (vm, entry) = portable_string_builder_program();
        for (input, expected) in [
            (2, "Summary: 2"),
            (0, "Summary: 0"),
            (i32::MIN, "Summary: -2147483648"),
        ] {
            let mut run = Execution::new(64, &vm.static_initializers);
            assert_eq!(
                vm.execute(entry, &[Value::Int(input)], &mut run, 1)
                    .unwrap(),
                Some(Value::Int(input))
            );
            assert_eq!(
                run.strings,
                [
                    expected.to_owned(),
                    format!("{expected}null"),
                    expected.to_owned()
                ]
            );
            assert_eq!(run.builders[0].text, format!("{expected}null"));
            assert_eq!(run.builders[1].text, expected);
        }
    }

    #[test]
    fn portable_string_builder_checks_receivers_calls_and_budgets() {
        let (vm, entry) = portable_string_builder_program();
        let ctor = entry - 4;
        let append = entry - 3;
        let snapshot = entry - 1;
        let mut run = Execution::new(64, &vm.static_initializers);
        let site = Site {
            method: entry,
            pc: 0,
            opcode: 0x6e,
        };
        let builder = run.new_builder().unwrap();
        assert!(
            vm.invoke_builder(site, InvokeKind::Virtual, snapshot, &[builder], &mut run)
                .is_err()
        );
        assert!(
            vm.invoke_builder(
                site,
                InvokeKind::Virtual,
                snapshot,
                &[Value::Null],
                &mut run
            )
            .is_err()
        );
        vm.invoke_builder(site, InvokeKind::Direct, ctor, &[builder], &mut run)
            .unwrap();
        assert!(
            vm.invoke_builder(site, InvokeKind::Direct, ctor, &[builder], &mut run)
                .is_err()
        );
        assert!(
            vm.invoke_builder(site, InvokeKind::Direct, snapshot, &[builder], &mut run)
                .is_err()
        );
        assert!(
            vm.invoke_builder(
                site,
                InvokeKind::Virtual,
                append,
                &[builder, Value::Int(0)],
                &mut run
            )
            .is_err()
        );
        let limit = "😀".repeat(MAX_BUILDER_UTF16 / 2);
        run.strings.push(limit.clone());
        vm.invoke_builder(
            site,
            InvokeKind::Virtual,
            append,
            &[builder, Value::ResolvedString(0)],
            &mut run,
        )
        .unwrap();
        assert!(
            vm.invoke_builder(
                site,
                InvokeKind::Virtual,
                append,
                &[builder, Value::Null],
                &mut run
            )
            .is_err()
        );
        assert_eq!(run.builders[0].text, limit);
        for _ in 1..MAX_TEXT_VALUES {
            vm.invoke_builder(site, InvokeKind::Virtual, snapshot, &[builder], &mut run)
                .unwrap();
        }
        assert!(
            vm.invoke_builder(site, InvokeKind::Virtual, snapshot, &[builder], &mut run)
                .is_err()
        );
        for _ in 1..MAX_OBJECTS {
            run.new_intent().unwrap();
        }
        assert!(run.new_builder().is_err());
        assert!(run.new_object(0).is_err());
    }

    fn portable_launch_intent_vm(override_getter: bool) -> (PortableProgram, u16, u16) {
        let mut unit = dex::read_portable_unit(&field_activity()).unwrap();
        let activity = unit.types.iter().position(|ty| ty == ACTIVITY).unwrap() as u16;
        let owner = unit.methods[9].owner;
        let intent = unit.types.len() as u16;
        unit.types.push(INTENT.into());
        let key = unit.strings.len() as u16;
        unit.strings.push("count".into());
        let inherited = unit.methods.len() as u16;
        let sdk = inherited + 1;
        let get = sdk + 1;
        let ctor = get + 1;
        let unrelated = ctor + 1;
        let other = unit.types.iter().position(|ty| ty == ROOT).unwrap() as u16;
        for (owner, name, params, param_kind, returns) in [
            (
                owner,
                "getIntent",
                0,
                PortableParamKind::Ints,
                PortableReturn::Intent,
            ),
            (
                activity,
                "getIntent",
                0,
                PortableParamKind::Ints,
                PortableReturn::Intent,
            ),
            (
                intent,
                "getIntExtra",
                2,
                PortableParamKind::StringInt,
                PortableReturn::Int,
            ),
            (
                intent,
                "<init>",
                0,
                PortableParamKind::Ints,
                PortableReturn::Void,
            ),
            (
                other,
                "getIntent",
                0,
                PortableParamKind::Ints,
                PortableReturn::Intent,
            ),
        ] {
            unit.methods.push(dex::PortableMethodRef {
                owner,
                name: name.into(),
                params,
                param_kind,
                returns,
                bundle_param: false,
            });
        }
        let report = patch(&mut unit, 9);
        report.outgoing = 3;
        report.body.registers = 4;
        report.body.code = vec![
            0x106e, inherited, 3, 0x000c, // v0 = inherited getter
            0x011a, key, 0x0213, 999, // key and fallback
            0x306e, get, 0x0210, 0x000a, 0x000f,
        ];
        if override_getter {
            unit.classes
                .iter_mut()
                .find(|class| class.type_id == owner)
                .unwrap()
                .members
                .push(dex::PortableMethod {
                    id: inherited,
                    flags: 1,
                    kind: PortableMethodKind::Virtual,
                    outgoing: 1,
                    body: dex::LifecycleMethod {
                        registers: 2,
                        incoming: 1,
                        code: vec![0x0022, intent, 0x1070, ctor, 0, 0x0011],
                    },
                });
        }
        (PortableProgram::from_unit(unit).unwrap(), sdk, unrelated)
    }

    #[test]
    fn portable_launch_intent_binds_two_activities_and_preserves_identity() {
        let (vm, sdk, unrelated) = portable_launch_intent_vm(false);
        let class = vm.ty(vm.reference(9).owner);
        assert!(matches!(
            vm.run_activity(class, "report", 128),
            Err(Runtime("Activity has no supplied launch Intent"))
        ));
        assert_eq!(
            vm.run_activity_with_int_extras(class, "report", &[("count", -13)], 128)
                .unwrap()
                .value,
            -13
        );
        assert!(
            vm.run_activity_with_int_extras(class, "report", &[("count", 1), ("count", 2)], 128)
                .is_err()
        );

        let mut run = Execution::new(256, &vm.static_initializers);
        let first = run.explicit_launch_intent(&[("count", -61)]).unwrap();
        let first_activity = vm
            .cold_activity(vm.identify_activity(class).unwrap(), Some(first), &mut run)
            .unwrap();
        assert!(matches!(
            vm.cold_activity(vm.identify_activity(class).unwrap(), Some(first), &mut run),
            Err(Runtime(
                "launch Intent is already bound to another Activity"
            ))
        ));
        let second = run.explicit_launch_intent(&[("count", 0)]).unwrap();
        let second_activity = vm
            .cold_activity(vm.identify_activity(class).unwrap(), Some(second), &mut run)
            .unwrap();
        let site = Site {
            method: 9,
            pc: 0,
            opcode: 0x6e,
        };
        for (receiver, intent, count) in
            [(first_activity, first, -61), (second_activity, second, 0)]
        {
            for _ in 0..2 {
                assert_eq!(
                    vm.invoke_launch_getter(
                        site,
                        InvokeKind::Virtual,
                        sdk,
                        &[receiver],
                        &mut run,
                        1
                    )
                    .unwrap(),
                    Some(intent)
                );
            }
            assert_eq!(
                vm.execute(9, &[receiver], &mut run, 1).unwrap(),
                Some(Value::Int(count))
            );
        }
        assert_ne!(first_activity, second_activity);
        assert_ne!(first, second);
        assert!(
            vm.invoke_launch_getter(
                site,
                InvokeKind::Direct,
                sdk,
                &[first_activity],
                &mut run,
                1
            )
            .is_err()
        );
        assert!(
            vm.invoke_launch_getter(
                site,
                InvokeKind::Virtual,
                unrelated,
                &[first_activity],
                &mut run,
                1
            )
            .is_err()
        );
        assert!(
            vm.invoke_launch_getter(site, InvokeKind::Virtual, sdk, &[Value::Null], &mut run, 1)
                .is_err()
        );
        let fresh = run.new_object(vm.reference(9).owner).unwrap();
        assert!(
            vm.invoke_launch_getter(site, InvokeKind::Virtual, sdk, &[fresh], &mut run, 1)
                .is_err()
        );
    }

    #[test]
    fn portable_launch_intent_prefers_authored_override_to_sdk_binding() {
        let (vm, sdk, _) = portable_launch_intent_vm(true);
        let class = vm.ty(vm.reference(9).owner);
        let result = vm
            .run_activity_with_int_extras(class, "report", &[("count", 17)], 128)
            .unwrap();
        assert_eq!(result.value, 999);
        assert!(
            result
                .trace
                .iter()
                .any(|edge| edge.selected.class == class && edge.selected.method == "getIntent")
        );
        let mut run = Execution::new(128, &vm.static_initializers);
        let launch = run.explicit_launch_intent(&[("count", 17)]).unwrap();
        let receiver = vm
            .cold_activity(vm.identify_activity(class).unwrap(), Some(launch), &mut run)
            .unwrap();
        let site = Site {
            method: 9,
            pc: 0,
            opcode: 0x6e,
        };
        let selected = vm
            .invoke_launch_getter(site, InvokeKind::Virtual, sdk, &[receiver], &mut run, 1)
            .unwrap()
            .unwrap();
        assert_ne!(selected, launch);
        assert!(run.initialized_intent(selected).is_ok());
    }

    fn portable_intent_program(mode: u8) -> PortableProgram {
        let mut unit = dex::read_portable_unit(&alpha()).unwrap();
        let owner = unit.types.iter().position(|ty| ty == ALPHA).unwrap() as u16;
        let intent = unit.types.len() as u16;
        unit.types.push(INTENT.into());
        let key = unit.strings.len() as u16;
        unit.strings.extend(["Key".into(), "key".into()]);
        let ctor = unit.methods.len() as u16;
        let put = ctor + 1;
        let get = ctor + 2;
        let entry = ctor + 3;
        for (owner, name, params, param_kind, returns) in [
            (
                intent,
                "<init>",
                0,
                PortableParamKind::Ints,
                PortableReturn::Void,
            ),
            (
                intent,
                "putExtra",
                2,
                PortableParamKind::StringInt,
                PortableReturn::Intent,
            ),
            (
                intent,
                "getIntExtra",
                2,
                PortableParamKind::StringInt,
                PortableReturn::Int,
            ),
            (
                owner,
                "intentProbe",
                1,
                PortableParamKind::Ints,
                PortableReturn::Int,
            ),
        ] {
            unit.methods.push(dex::PortableMethodRef {
                owner,
                name: name.into(),
                params,
                param_kind,
                returns,
                bundle_param: false,
            });
        }
        // v0 receiver, v1 key, v2 argument/default, v3 fluent result, v4 input.
        let mut code = if mode == 2 {
            vec![0x0012]
        } else {
            vec![0x0022, intent]
        };
        if mode != 1 && mode != 2 {
            code.extend([0x1070, ctor, 0]);
        }
        code.extend([0x011a, key, 0x4201]);
        if mode != 3 {
            code.extend([0x306e, put, 0x0210, 0x030c]);
            // Reject any implementation returning a distinct handle.
            code.extend([0x3032, 3, 0x000f]);
        }
        code.extend([0x0213, 999]);
        if mode == 4 {
            code.extend([0x011a, key + 1]);
        }
        code.extend([
            if mode == 5 { 0x3070 } else { 0x306e },
            get,
            0x0210,
            0x000a,
            0x000f,
        ]);
        unit.classes
            .iter_mut()
            .find(|class| class.type_id == owner)
            .unwrap()
            .members
            .push(dex::PortableMethod {
                id: entry,
                flags: 0x09,
                kind: PortableMethodKind::Static,
                outgoing: 3,
                body: dex::LifecycleMethod {
                    registers: 5,
                    incoming: 1,
                    code,
                },
            });
        PortableProgram::from_unit(unit).unwrap()
    }

    #[test]
    fn portable_intent_guest_bytecode_preserves_values_and_fluent_receiver() {
        let vm = portable_intent_program(0);
        for value in [0, -15, 91, i32::MIN] {
            let out = vm.run(ALPHA, "intentProbe", value, 32).unwrap();
            assert_eq!(out.value, value);
            assert_eq!(out.trace.len(), 3);
            assert!(
                out.trace
                    .iter()
                    .all(|edge| edge.receiver.as_deref() == Some(INTENT))
            );
        }
        for mode in [3, 4] {
            assert_eq!(
                portable_intent_program(mode)
                    .run(ALPHA, "intentProbe", 41, 32)
                    .unwrap()
                    .value,
                999
            );
        }
        for mode in [1, 2, 5] {
            assert!(
                portable_intent_program(mode)
                    .run(ALPHA, "intentProbe", 41, 32)
                    .is_err()
            );
        }
    }

    #[test]
    fn portable_intent_typed_missing_fallback_and_shared_object_limit() {
        let vm = portable_intent_program(3);
        let get = (vm.unit.methods.len() - 2) as u16;
        let key = (vm.unit.strings.len() - 2) as u32;
        let site = Site {
            method: get + 1,
            pc: 0,
            opcode: 0x6e,
        };
        let mut run = Execution::new(32, &vm.static_initializers);
        let intent = run.new_intent().unwrap();
        run.intents[0].initialized = true;
        run.intents[0]
            .extras
            .insert("Key".into(), IntentExtra::Other);
        assert_eq!(
            vm.invoke_intent(
                site,
                InvokeKind::Virtual,
                get,
                &[intent, Value::LiteralString(key), Value::Int(-17)],
                &mut run
            )
            .unwrap(),
            Some(Value::Int(-17))
        );
        for _ in 1..MAX_OBJECTS {
            run.new_object(0).unwrap();
        }
        assert!(run.new_intent().is_err());
        assert!(run.new_object(0).is_err());
    }

    #[test]
    fn signed_alpha_uses_real_receiver_and_cross_owner_calls() {
        let vm = PortableProgram::from_dex(&alpha()).unwrap();
        for (value, expected, selected) in [
            (-4, -12, "Times"),
            (4, 11, "Plus"),
            (i32::MAX, i32::MIN + 6, "Plus"),
            (i32::MIN, i32::MIN, "Times"),
        ] {
            let run = vm.run(ALPHA, "run", value, 128).unwrap();
            assert_eq!(run.value, expected);
            assert_eq!(run.steps, if value < 0 { 16 } else { 12 });
            let virtual_call = run
                .trace
                .iter()
                .find(|t| t.kind == DispatchKind::Virtual)
                .unwrap();
            assert_eq!(virtual_call.pc, 13);
            assert_eq!(
                virtual_call.declared.class,
                "Lcom/example/portablealpha/Transform;"
            );
            assert_eq!(
                virtual_call.selected.class,
                format!("Lcom/example/portablealpha/{selected};")
            );
            assert_eq!(
                virtual_call.receiver.as_deref(),
                Some(virtual_call.selected.class.as_str())
            );
            assert_eq!(
                run.trace
                    .iter()
                    .filter(|t| t.kind == DispatchKind::Constructor)
                    .count(),
                3
            );
            assert_eq!(
                run.trace.iter().any(|t| t.kind == DispatchKind::Static),
                value < 0
            );
        }
        assert!(matches!(
            vm.run(ALPHA, "run", 4, 0),
            Err(PortableError::Fuel { pc: 0, .. })
        ));
        assert!(matches!(
            vm.run(ALPHA, "run", 4, 4),
            Err(PortableError::Fuel { .. })
        ));
    }

    #[test]
    fn signed_beta_uses_inherited_override_then_two_parameter_static_call() {
        let vm = PortableProgram::from_dex(&beta()).unwrap();
        for (n, r) in [(4, 19), (2, 7), (-4, 19), (i32::MAX, 9), (i32::MIN, 11)] {
            let run = vm.run(BETA, "evaluate", n, 128).unwrap();
            assert_eq!(run.value, r);
            let virt = run
                .trace
                .iter()
                .find(|t| t.kind == DispatchKind::Virtual)
                .unwrap();
            assert_eq!(virt.declared.class, "Lcom/example/portablebeta/Root;");
            assert_eq!(virt.selected.class, "Lcom/example/portablebeta/Middle;");
            assert_eq!(
                virt.receiver.as_deref(),
                Some("Lcom/example/portablebeta/Tip;")
            );
            let stat = run.trace.last().unwrap();
            assert_eq!(stat.kind, DispatchKind::Static);
            assert_eq!(
                stat.selected,
                MethodName {
                    class: "Lcom/example/portablebeta/Arithmetic;".into(),
                    method: "combine".into(),
                    params: 2,
                    returns_int: true
                }
            );
            assert_eq!(run.steps, if n < 3 { 21 } else { 20 });
        }
    }

    #[test]
    fn unsupported_external_method_localizes_and_valid_sibling_remains_usable() {
        let vm = PortableProgram::from_dex(&alpha()).unwrap();
        assert_eq!(vm.run(ALPHA, "run", 6, 128).unwrap().value, 13);
        let err = vm.run(ALPHA, "unsupported", -6, 128).unwrap_err();
        assert_eq!(
            err,
            PortableError::Unsupported(UnsupportedOp {
                method: MethodName {
                    class: ALPHA.into(),
                    method: "unsupported".into(),
                    params: 1,
                    returns_int: true
                },
                pc: 0,
                opcode: 0x71,
                reason: UnsupportedReason::ExternalMethod(Box::new(MethodName {
                    class: "Ljava/lang/Math;".into(),
                    method: "abs".into(),
                    params: 1,
                    returns_int: true
                }))
            })
        );
    }

    #[test]
    fn wrong_typed_receiver_arguments_and_constructor_chain_fail_closed() {
        let unit = dex::read_portable_unit(&alpha()).unwrap();
        for (id, pc, word) in [(1, 15, 0x0011), (1, 15, 0x0000), (3, 1, 11)] {
            let mut changed = unit.clone();
            patch(&mut changed, id).body.code[pc] = word;
            let vm = PortableProgram::from_unit(changed).unwrap();
            assert!(matches!(
                vm.run(ALPHA, "run", 6, 128),
                Err(PortableError::Runtime(_))
            ));
        }
        let mut changed = unit.clone();
        patch(&mut changed, 3).body.code = vec![0x000e];
        let vm = PortableProgram::from_unit(changed).unwrap();
        assert!(matches!(
            vm.run(ALPHA, "run", 6, 128),
            Err(PortableError::Runtime(_))
        ));
        let mut changed = unit;
        patch(&mut changed, 1).body.code[10..13].copy_from_slice(&[0x0029, 0x0003, 0x0000]);
        let vm = PortableProgram::from_unit(changed).unwrap();
        assert!(matches!(
            vm.run(ALPHA, "run", 6, 128),
            Err(PortableError::Runtime(_))
        ));
    }

    #[test]
    fn object_move_alias_observes_initialized_state_from_actual_constructor() {
        let mut unit = dex::read_portable_unit(&alpha()).unwrap();
        let body = &mut patch(&mut unit, 1).body;
        body.registers = 3;
        body.code = vec![
            0x0022, 2, 0x0107, 0x1070, 3, 1, 0x206e, 9, 0x0020, 0x020a, 0x020f,
        ];
        let vm = PortableProgram::from_unit(unit).unwrap();
        assert_eq!(vm.run(ALPHA, "run", 9, 128).unwrap().value, 16);
    }

    #[test]
    fn backward_loop_and_recursive_call_have_independent_limits() {
        let unit = dex::read_portable_unit(&alpha()).unwrap();
        let mut looping = unit.clone();
        patch(&mut looping, 1).body.code = vec![0x0128, 0xff28];
        let vm = PortableProgram::from_unit(looping).unwrap();
        assert!(matches!(
            vm.run(ALPHA, "run", 1, 50),
            Err(PortableError::Fuel { .. })
        ));
        let mut recursive = unit;
        patch(&mut recursive, 2).body.code[1] = 2;
        let vm = PortableProgram::from_unit(recursive).unwrap();
        assert!(matches!(
            vm.run(ALPHA, "unsupported", 1, 4096),
            Err(PortableError::Runtime("call depth exhausted"))
        ));
    }

    #[test]
    fn widened_virtual_override_can_be_inherited_across_packages() {
        let mut unit = dex::read_portable_unit(&beta()).unwrap();
        unit.types[5] = "Lother/Tip;".into();
        patch(&mut unit, 7).flags = 0; // package-private Root.score
        let id = unit.methods.len() as u16;
        unit.methods.push(PortableMethodRef {
            owner: 5,
            name: "score".into(),
            params: 1,
            bundle_param: false,
            param_kind: PortableParamKind::Ints,
            returns: PortableReturn::Int,
        });
        unit.classes
            .iter_mut()
            .find(|c| c.type_id == 5)
            .unwrap()
            .members
            .push(PortableMethod {
                id,
                flags: PUBLIC,
                kind: PortableMethodKind::Virtual,
                outgoing: 0,
                body: dex::LifecycleMethod {
                    registers: 2,
                    incoming: 2,
                    code: vec![0x010f],
                },
            });
        let vm = PortableProgram::from_unit(unit).unwrap();
        assert_eq!(vm.virtual_member(5, 7).unwrap(), id);
    }

    #[test]
    fn malformed_or_unimplemented_bodies_are_reported_only_when_entered() {
        let mut unit = dex::read_portable_unit(&alpha()).unwrap();
        patch(&mut unit, 2).body.code = vec![0x001d]; // monitor-enter
        let vm = PortableProgram::from_unit(unit).unwrap();
        assert_eq!(vm.run(ALPHA, "run", 0, 128).unwrap().value, 7);
        let err = vm.run(ALPHA, "unsupported", 0, 128).unwrap_err();
        let PortableError::Unsupported(s) = err else {
            panic!("wrong error: {err}")
        };
        assert_eq!(
            (s.method.method.as_str(), s.pc, s.opcode, s.reason),
            ("unsupported", 0, 0x1d, UnsupportedReason::Opcode)
        );

        let mut unit = dex::read_portable_unit(&alpha()).unwrap();
        patch(&mut unit, 1).outgoing = 1; // invokes virtual with two words
        let vm = PortableProgram::from_unit(unit).unwrap();
        let err = vm.run(ALPHA, "run", 0, 128).unwrap_err();
        let PortableError::Unsupported(s) = err else {
            panic!("wrong error: {err}")
        };
        assert_eq!(
            (s.pc, s.opcode, s.reason),
            (13, 0x6e, UnsupportedReason::Signature)
        );
    }

    const FIELD_ENTRY: &str = "Lcom/example/fieldalpha/Entry;";
    const LEDGER: &str = "Lcom/example/fieldlifecycle/LedgerScreen;";

    fn field_alpha() -> std::borrow::Cow<'static, [u8]> {
        crate::apk::read_classes_dex(include_bytes!(
            "../fixtures/portable_fields/portable-fields-alpha-v2.apk"
        ))
        .unwrap()
    }
    fn field_activity() -> std::borrow::Cow<'static, [u8]> {
        crate::apk::read_classes_dex(include_bytes!(
            "../fixtures/portable_fields/portable-fields-activity-v2.apk"
        ))
        .unwrap()
    }

    #[test]
    fn two_owned_objects_keep_shadowed_slots_and_default_integers_independent() {
        let vm = PortableProgram::from_dex(&field_alpha()).unwrap();
        for n in [-19_i32, 0, 4, i32::MIN, i32::MAX] {
            let run = vm.run(FIELD_ENTRY, "run", n, 4096).unwrap();
            assert_eq!(run.value, n.wrapping_mul(25).wrapping_add(6));
        }
    }

    #[test]
    fn activity_uses_same_owned_object_and_fuel_through_guest_entry() {
        let vm = PortableProgram::from_dex(&field_activity()).unwrap();
        let result = vm.run_activity(LEDGER, "report", 4096).unwrap();
        assert_eq!(result.value, 21);
        assert!(matches!(
            vm.run_activity(LEDGER, "report", result.steps - 1),
            Err(PortableError::Fuel { .. })
        ));
        assert_eq!(
            vm.run_activity(LEDGER, "report", result.steps)
                .unwrap()
                .value,
            21
        );
        assert!(
            result
                .trace
                .iter()
                .any(|e| e.selected.class == ACTIVITY && e.selected.method == "<init>")
        );
        assert!(
            result
                .trace
                .iter()
                .any(|e| e.selected.class == ACTIVITY && e.selected.method == "onCreate")
        );
        assert!(
            result
                .trace
                .iter()
                .any(|e| e.selected.class == "Lcom/example/fieldlifecycle/Boost;"
                    && e.selected.method == "calculate")
        );

        // The same report body on the actually constructed object before
        // onCreate sees the default 0, not a prefilled host result.
        let ty = vm.reference(7).owner;
        let mut run = Execution::new(128, &vm.static_initializers);
        let receiver = run.new_object(ty).unwrap();
        let i = receiver.reference().unwrap();
        run.objects[i].status = Status::Constructing;
        vm.execute(7, &[receiver], &mut run, 1).unwrap();
        run.objects[i].status = Status::Ready;
        assert_eq!(
            vm.execute(9, &[receiver], &mut run, 1).unwrap(),
            Some(Value::Int(0))
        );
    }

    #[test]
    fn actual_activity_guest_code_controls_alternate_result_and_null_default() {
        let unit = dex::read_portable_unit(&field_activity()).unwrap();
        let mut changed = unit.clone();
        patch(&mut changed, 8).body.code[0x14] = (-17_i16) as u16;
        let vm = PortableProgram::from_unit(changed).unwrap();
        assert_eq!(vm.run_activity(LEDGER, "report", 128).unwrap().value, -31);

        let mut changed = unit;
        // Retain compiled super + Book ctor, then branch on Book.operation
        // before storing anything into that reference field. Only null reaches
        // the assignment; a fabricated nonnull default would report 0.
        let body = &mut patch(&mut changed, 8).body.code;
        body.truncate(8);
        body.extend([0x2054, 0, 0x0038, 3, 0x000e, 0x0013, 77, 0x1059, 2, 0x000e]);
        let vm = PortableProgram::from_unit(changed).unwrap();
        assert_eq!(vm.run_activity(LEDGER, "report", 128).unwrap().value, 77);
    }

    #[test]
    fn field_kind_owner_type_and_visibility_are_not_interchangeable() {
        let unit = dex::read_portable_unit(&field_activity()).unwrap();
        for (pc, word) in [
            (13, 0x005b),
            (13, 0x225b),
            (13, 0x2059),
            (14, 511),
            (2, 0x0011),
        ] {
            let mut bad = unit.clone();
            patch(&mut bad, 8).body.code[pc] = word;
            let vm = PortableProgram::from_unit(bad).unwrap();
            assert!(
                vm.run_activity(LEDGER, "report", 128).is_err(),
                "accepted mutation at {pc}"
            );
        }
        let mut bad = unit.clone();
        bad.classes
            .iter_mut()
            .flat_map(|c| c.fields.iter_mut())
            .find(|f| f.id == 0)
            .unwrap()
            .flags = PRIVATE;
        let vm = PortableProgram::from_unit(bad).unwrap();
        assert_eq!(
            vm.run_activity(LEDGER, "report", 128),
            Err(Runtime("instance field is not accessible"))
        );

        let mut bad = unit;
        patch(&mut bad, 8).body.code[0..3].copy_from_slice(&[0, 0, 0]);
        let vm = PortableProgram::from_unit(bad).unwrap();
        assert_eq!(
            vm.run_activity(LEDGER, "report", 128),
            Err(Runtime(
                "onCreate omitted the real modeled Activity super call"
            ))
        );
    }

    #[test]
    fn constructor_field_writes_require_super_and_final_fields_cannot_be_rewritten() {
        let unit = dex::read_portable_unit(&field_activity()).unwrap();
        let change = |mut unit: PortableDexUnit, words| {
            let body = &mut patch(&mut unit, 2).body;
            body.registers = 2;
            body.code = words;
            unit
        };
        let late = vec![0x1070, 10, 1, 0x4012, 0x1059, 1, 0x000e];
        let early = vec![0x4012, 0x1059, 1, 0x1070, 10, 1, 0x000e];
        let vm = PortableProgram::from_unit(change(unit.clone(), late.clone())).unwrap();
        assert_eq!(vm.run_activity(LEDGER, "report", 128).unwrap().value, -1);
        let vm = PortableProgram::from_unit(change(unit.clone(), early)).unwrap();
        assert_eq!(
            vm.run_activity(LEDGER, "report", 128),
            Err(Runtime("field receiver is uninitialized or not assignable"))
        );
        let mut final_field = change(unit, late);
        final_field
            .classes
            .iter_mut()
            .flat_map(|c| c.fields.iter_mut())
            .find(|f| f.id == 1)
            .unwrap()
            .flags = FINAL;
        let vm = PortableProgram::from_unit(final_field).unwrap();
        assert_eq!(
            vm.run_activity(LEDGER, "report", 128),
            Err(Runtime(
                "final field write outside its declaring constructor"
            ))
        );
    }

    #[test]
    fn portable_static_reads_exact_cross_dex_int_and_rejects_other_access() {
        let apk = include_bytes!("../fixtures/portable_multidex/portable-multidex-primary-v2.apk");
        let mut units: Vec<_> = (1..=2)
            .map(|i| {
                let bytes = crate::apk::read_dex_member(apk, i).unwrap();
                (i, dex::read_portable_unit_for_link(&bytes).unwrap())
            })
            .collect();
        let local_field = |unit: &PortableDexUnit| {
            unit.fields
                .iter()
                .position(|field| {
                    unit.types[usize::from(field.owner)] == MULTI_BOOK && field.name == "count"
                })
                .unwrap() as u16
        };
        let source = &mut units[0].1;
        let mut static_ref = source.fields[usize::from(local_field(source))].clone();
        static_ref.name = "staticValue".into();
        let read_field = source.fields.len() as u16;
        source.fields.push(static_ref);
        let owner = source
            .types
            .iter()
            .position(|ty| ty == MULTI_REPORT)
            .unwrap() as u16;
        let id = source.methods.len() as u16;
        source.methods.push(dex::PortableMethodRef {
            owner,
            name: "readStatic".into(),
            params: 1,
            returns: PortableReturn::Int,
            param_kind: PortableParamKind::Ints,
            bundle_param: false,
        });
        source
            .classes
            .iter_mut()
            .find(|c| c.type_id == owner)
            .unwrap()
            .members
            .push(dex::PortableMethod {
                id,
                flags: 0x09,
                kind: PortableMethodKind::Static,
                outgoing: 0,
                body: dex::LifecycleMethod {
                    registers: 1,
                    incoming: 1,
                    code: vec![0x0060, read_field, 0x000f],
                },
            });
        let provider = &mut units[1].1;
        let old_count = local_field(provider);
        let mut static_ref = provider.fields[usize::from(old_count)].clone();
        static_ref.name = "staticValue".into();
        let owner = static_ref.owner;
        // Append an owned definition at a different numeric ID than the use.
        if provider.fields.len() == usize::from(read_field) {
            let mut padding = static_ref.clone();
            padding.name = "paddingField".into();
            let id = provider.fields.len() as u16;
            provider.fields.push(padding);
            provider
                .classes
                .iter_mut()
                .find(|c| c.type_id == owner)
                .unwrap()
                .fields
                .push(dex::PortableField {
                    id,
                    flags: 1,
                    initial_int: None,
                });
        }
        let declaration_id = provider.fields.len() as u16;
        provider.fields.push(static_ref);
        provider
            .classes
            .iter_mut()
            .find(|c| c.type_id == owner)
            .unwrap()
            .fields
            .push(dex::PortableField {
                id: declaration_id,
                flags: 0x09,
                initial_int: Some(-321),
            });
        let definition = provider
            .classes
            .iter_mut()
            .flat_map(|c| &mut c.fields)
            .find(|f| f.id == old_count)
            .unwrap();
        definition.flags = 0x09;
        definition.initial_int = Some(-321);

        let link_program = |units: &[_]| {
            let linked = link_portable_units(units).unwrap();
            PortableProgram::from_linked(linked.unit, linked.class_units).unwrap()
        };
        let program = link_program(&units);
        assert_ne!(read_field, declaration_id);
        for input in [0, 1, i32::MAX] {
            let result = program.run(MULTI_REPORT, "readStatic", input, 2).unwrap();
            assert_eq!((result.value, result.steps), (-321, 2));
        }
        assert!(matches!(
            program.run_activity(MULTI_REPORT, "report", 128),
            Err(Runtime("instance opcode resolved to static field"))
        ));
        let provider = &mut units[1].1;
        let definition = provider
            .classes
            .iter_mut()
            .flat_map(|c| &mut c.fields)
            .find(|f| f.id == declaration_id)
            .unwrap();
        definition.flags = 1;
        definition.initial_int = None;
        let program = link_program(&units);
        assert!(matches!(
            program.run(MULTI_REPORT, "readStatic", 0, 2),
            Err(Runtime("sget requires initialized public static int"))
        ));
    }

    #[test]
    fn portable_static_opcode_admission_is_exact() {
        let read = [0x0060, 0, 0x000f];
        assert!(dex_decode::decode(1, &read).is_err());
        assert!(decode_portable_body(1, &read).is_ok());
        for opcode in 0x61..=0x6d {
            assert!(decode_portable_body(1, &[opcode, 0, 0x000f]).is_err());
        }
        assert!(decode_portable_body(1, &[0x0160, 0, 0x000f]).is_err());
    }

    const MULTI_REPORT: &str = "Lcom/example/fieldmultidex/ReportScreen;";
    const MULTI_BOOK: &str = "Lcom/example/fieldmultidex/CounterBook;";
    const MULTI_BRANCH: &str = "Lcom/example/fieldmultidex/Branch;";
    const MULTI_TRIPLE: &str = "Lcom/example/fieldmultidex/TripleBranch;";
    const MULTI_MATH: &str = "Lcom/example/fieldmultidex/RoutingMath;";

    fn split(apk: &[u8]) -> (std::borrow::Cow<'_, [u8]>, std::borrow::Cow<'_, [u8]>) {
        (
            crate::apk::read_dex_member(apk, 1).unwrap(),
            crate::apk::read_dex_member(apk, 2).unwrap(),
        )
    }

    #[test]
    fn signed_multidex_orders_execute_real_cross_unit_activity_and_calls() {
        let primary =
            include_bytes!("../fixtures/portable_multidex/portable-multidex-primary-v2.apk");
        let secondary =
            include_bytes!("../fixtures/portable_multidex/portable-multidex-secondary-v2.apk");
        for (apk, launch, model) in [(&primary[..], 1, 2), (&secondary[..], 2, 1)] {
            let (first, second) = split(apk);
            let vm = PortableProgram::from_dex_units(&[&first, &second]).unwrap();
            assert_eq!(vm.class_unit(MULTI_REPORT), Some(launch));
            assert_eq!(vm.class_unit(MULTI_TRIPLE), Some(launch));
            for class in [MULTI_BOOK, MULTI_BRANCH, MULTI_MATH] {
                assert_eq!(vm.class_unit(class), Some(model));
            }
            assert_eq!(vm.class_unit(ACTIVITY), None);

            let out = vm.run_activity(MULTI_REPORT, "report", 128).unwrap();
            assert_eq!(out.value, 59);
            assert!(out.trace.iter().any(|edge| edge.pc == 25
                && edge.caller.class == MULTI_REPORT
                && edge.declared.class == MULTI_BRANCH
                && edge.selected.class == MULTI_TRIPLE
                && edge.receiver.as_deref() == Some(MULTI_TRIPLE)));
            assert!(out.trace.iter().any(|edge| edge.pc == 2
                && edge.caller.class == MULTI_TRIPLE
                && edge.selected.class == MULTI_MATH));
            assert!(matches!(
                vm.run_activity(MULTI_REPORT, "report", out.steps - 1),
                Err(PortableError::Fuel { .. })
            ));
        }
    }

    #[test]
    fn multidex_never_uses_a_missing_or_duplicate_definition() {
        let bad =
            include_bytes!("../fixtures/portable_multidex/portable-multidex-duplicate-v2.apk");
        let (first, second) = split(bad);
        assert!(matches!(
            PortableProgram::from_dex_units(&[&first, &second]),
            Err(PortableError::Link(_))
        ));
        let primary =
            include_bytes!("../fixtures/portable_multidex/portable-multidex-primary-v2.apk");
        let (first, _) = split(primary);
        assert!(PortableProgram::from_dex_units(&[&first]).is_err());
        assert!(PortableProgram::from_dex_units(&[]).is_err());

        let legacy = alpha();
        let vm = PortableProgram::from_dex_units(&[&legacy]).unwrap();
        assert_eq!(vm.class_unit(ALPHA), Some(1));
        assert_eq!(vm.run(ALPHA, "run", -4, 128).unwrap().value, -12);
    }

    const TEXT_LITERAL: &str = "Lcom/example/portableviewliteral/UnicodeScreen;";
    const TEXT_RESOURCE: &str = "Lcom/example/portableviewresource/ResourceScreen;";
    const LITERAL_APK: &[u8] =
        include_bytes!("../fixtures/portable_android_view/portable-view-literal-v2.apk");
    const NONATTACHED_APK: &[u8] =
        include_bytes!("../fixtures/portable_android_view/portable-view-nonattached-v2.apk");
    const RESOURCE_A: &[u8] =
        include_bytes!("../fixtures/portable_android_view/portable-view-resource-a-v2.apk");
    const RESOURCE_B: &[u8] =
        include_bytes!("../fixtures/portable_android_view/portable-view-resource-b-v2.apk");
    const WRONG_RESOURCE: &[u8] =
        include_bytes!("../fixtures/portable_android_view/portable-view-wrong-resource-v2.apk");

    const FORWARD_TARGET: &str = "Lcom/example/portablebutton/ForwardSummary;";

    fn portable_back_navigation_program() -> PortableProgram {
        let forward = portable_forward_navigation_program(true, false);
        let mut unit = forward.unit;
        let key = (unit.strings.len() - 1) as u16;
        assert_eq!(unit.strings[usize::from(key)], "count");
        let code = &mut patch(&mut unit, 6).body.code;
        let count_constant = code
            .windows(4)
            .position(|words| words == [0x011a, key, 0x2212, 0x306e])
            .unwrap()
            + 2;
        code.splice(count_constant..count_constant + 1, [0x3252, 1]); // extra = real Activity count
        assert_eq!(code[12], 0x0022);
        code.splice(
            12..12,
            [
                0x0433, 9, // summary button branches straight to forward code
                0x3152, 1, // increment button reads the actual instance field
                0x01d8, 0x0101, 0x3159, 1, 0x000e, // no navigation when incrementing
            ],
        );
        PortableProgram::from_unit(unit).unwrap()
    }

    #[test]
    fn portable_back_navigation_restores_actual_source_and_refreshes_every_handle() {
        let vm = portable_back_navigation_program();
        let registry = VerifiedActivityDestinations::for_test(&[FORWARD_TARGET]);
        let mut session = vm
            .start_verified_input_activity(TAP_SCREEN, None, 128, &registry)
            .unwrap();
        assert!(matches!(
            session.back(),
            Err(Runtime("no suspended Activity to restore"))
        ));
        let increment = session.rows().unwrap()[1].handle.unwrap();
        let summary = session.rows().unwrap()[2].handle.unwrap();
        session.click(increment, 128).unwrap();
        session.click(increment, 128).unwrap();
        assert_eq!(session.click(summary, 128).unwrap().text, "2");
        let suspended = session.suspended.as_ref().unwrap();
        let source_frame = suspended.frame.clone();
        let activity = suspended.activity;
        let source_fields = suspended.run.objects[activity].fields.clone();
        assert_eq!(source_fields[&1], Value::Int(2));
        assert_eq!(session.scene_epoch(), 2);

        let back = session.back().unwrap();
        assert_eq!((back.text, back.steps), (source_frame, 0));
        assert!(back.trace.is_empty());
        assert_eq!(session.scene_epoch(), 3);
        assert_eq!(session.activity, activity);
        assert_eq!(session.run.objects[activity].fields, source_fields);
        assert_eq!(session.rows().unwrap()[1].text, FIRST);
        assert_eq!(session.rows().unwrap()[2].text, SECOND);
        assert!(matches!(
            session.back(),
            Err(Runtime("no suspended Activity to restore"))
        ));
        for stale in [increment, summary] {
            assert_eq!(
                session.click(stale, 128),
                Err(Input(PortableInputError::InvalidHandle))
            );
        }
        let new_increment = session.rows().unwrap()[1].handle.unwrap();
        let new_summary = session.rows().unwrap()[2].handle.unwrap();
        assert_eq!(
            (new_increment.view, new_summary.view),
            (increment.view, summary.view)
        );
        assert_eq!((new_increment.generation, new_summary.generation), (3, 3));
        session.click(new_increment, 128).unwrap();
        assert_eq!(session.rows().unwrap()[2].handle, Some(new_summary));
        assert_eq!(session.click(new_summary, 128).unwrap().text, "3");
        session.close();
        assert!(session.suspended.is_none());
        assert_eq!(session.back(), Err(Input(PortableInputError::Closed)));
    }

    #[test]
    fn portable_back_navigation_revalidation_error_keeps_current_and_suspended_scenes() {
        let vm = portable_back_navigation_program();
        let registry = VerifiedActivityDestinations::for_test(&[FORWARD_TARGET]);
        let mut session = vm
            .start_verified_input_activity(TAP_SCREEN, None, 128, &registry)
            .unwrap();
        let summary = session.rows().unwrap()[2].handle.unwrap();
        session.click(summary, 128).unwrap();
        let source = session.suspended.as_mut().unwrap();
        let view = &mut source.run.text.as_mut().unwrap().views[summary.view];
        let old_text = view.text.replace("x".repeat(MAX_TEXT_BYTES + 1));
        let current = session.frame().to_owned();
        assert_eq!(
            session.back(),
            Err(Input(PortableInputError::FrameRejected))
        );
        assert_eq!(session.scene_epoch(), 2);
        assert_eq!(session.frame(), current);
        assert_eq!(session.rows().unwrap()[0].handle, None);
        session
            .suspended
            .as_mut()
            .unwrap()
            .run
            .text
            .as_mut()
            .unwrap()
            .views[summary.view]
            .text = old_text;
        assert!(session.back().is_ok());
        assert_eq!(session.scene_epoch(), 3);
    }

    fn portable_forward_navigation_program(
        attach_target: bool,
        double_start: bool,
    ) -> PortableProgram {
        let source = portable_linear_scene_program(true, false);
        let mut unit = source.unit;
        let ty = |name| unit.types.iter().position(|t| t == name).unwrap() as u16;
        let text = ty(TEXT_VIEW);
        let activity = ty(ACTIVITY);
        let method = |owner, name| {
            unit.methods
                .iter()
                .position(|r| r.owner == owner && r.name == name)
                .unwrap() as u16
        };
        let text_ctor = method(text, "<init>");
        let text_set = method(text, "setText");
        let activity_ctor = method(activity, "<init>");
        let activity_create = method(activity, "onCreate");
        let target = unit.types.len() as u16;
        let intent = target + 1;
        let integer = intent + 1;
        unit.types.extend([
            FORWARD_TARGET.into(),
            INTENT.into(),
            dex::PORTABLE_INTEGER.into(),
        ]);
        let intent_ctor = unit.methods.len() as u16;
        let put = intent_ctor + 1;
        let start = put + 1;
        let ctor = start + 1;
        let on_create = ctor + 1;
        let get_intent = on_create + 1;
        let get_extra = get_intent + 1;
        let to_string = get_extra + 1;
        let attach = to_string + 1;
        for (owner, name, params, kind, returns) in [
            (
                intent,
                "<init>",
                2,
                PortableParamKind::ContextClass,
                PortableReturn::Void,
            ),
            (
                intent,
                "putExtra",
                2,
                PortableParamKind::StringInt,
                PortableReturn::Intent,
            ),
            (
                activity,
                "startActivity",
                1,
                PortableParamKind::Intent,
                PortableReturn::Void,
            ),
            (
                target,
                "<init>",
                0,
                PortableParamKind::Ints,
                PortableReturn::Void,
            ),
            (
                target,
                "onCreate",
                1,
                PortableParamKind::Bundle,
                PortableReturn::Void,
            ),
            (
                activity,
                "getIntent",
                0,
                PortableParamKind::Ints,
                PortableReturn::Intent,
            ),
            (
                intent,
                "getIntExtra",
                2,
                PortableParamKind::StringInt,
                PortableReturn::Int,
            ),
            (
                integer,
                "toString",
                1,
                PortableParamKind::Ints,
                PortableReturn::String,
            ),
            (
                activity,
                "setContentView",
                1,
                PortableParamKind::View,
                PortableReturn::Void,
            ),
        ] {
            unit.methods.push(dex::PortableMethodRef {
                owner,
                name: name.into(),
                params,
                param_kind: kind,
                returns,
                bundle_param: kind == PortableParamKind::Bundle,
            });
        }
        let key = unit.strings.len() as u16;
        unit.strings.push("count".into());
        let callback = patch(&mut unit, 6);
        callback.outgoing = 3;
        let end = callback.body.code.len() - 1;
        let mut calls = vec![
            0x0022,
            intent,
            0x011c,
            target,
            0x3070,
            intent_ctor,
            0x0130,
            0x011a,
            key,
            0x2212,
            0x306e,
            put,
            0x0210,
            0x206e,
            start,
            0x0003,
            0x0213,
            9,
            0x306e,
            put,
            0x0210, // later source write must not change staged copy
        ];
        if double_start {
            calls.extend([0x206e, start, 0x0003]);
        }
        callback.body.code.splice(end..end, calls);

        let mut summary = vec![
            0x206f,
            activity_create,
            0x0054,
            0x0022,
            text,
            0x2070,
            text_ctor,
            0x0040,
            0x106e,
            get_intent,
            4,
            0x010c,
            0x021a,
            key,
            0xf312,
            0x306e,
            get_extra,
            0x0321,
            0x010a,
            0x1071,
            to_string,
            1,
            0x010c,
            0x206e,
            text_set,
            0x0010,
        ];
        if attach_target {
            summary.extend([0x206e, attach, 0x0004]);
        }
        summary.push(0x000e);
        unit.classes.push(dex::PortableClass {
            type_id: target,
            super_type: activity,
            interface: None,
            flags: PUBLIC,
            fields: Vec::new(),
            members: vec![
                dex::PortableMethod {
                    id: ctor,
                    flags: 0x10001,
                    kind: PortableMethodKind::Constructor,
                    outgoing: 1,
                    body: dex::LifecycleMethod {
                        registers: 1,
                        incoming: 1,
                        code: vec![0x1070, activity_ctor, 0, 0x000e],
                    },
                },
                dex::PortableMethod {
                    id: on_create,
                    flags: PUBLIC,
                    kind: PortableMethodKind::Virtual,
                    outgoing: 3,
                    body: dex::LifecycleMethod {
                        registers: 6,
                        incoming: 2,
                        code: summary,
                    },
                },
            ],
        });
        PortableProgram::from_unit(unit).unwrap()
    }

    #[test]
    fn portable_forward_navigation_commits_only_actual_bound_destination_and_revokes_source() {
        let vm = portable_forward_navigation_program(true, false);
        let registry = VerifiedActivityDestinations::for_test(&[FORWARD_TARGET]);
        let mut session = vm
            .start_verified_input_activity(TAP_SCREEN, None, 128, &registry)
            .unwrap();
        let view = session.rows().unwrap()[1].handle.unwrap();
        let other = session.rows().unwrap()[2].handle.unwrap();
        let out = session.click(view, 128).unwrap();
        assert_eq!(out.text, "2");
        assert_eq!(session.scene_epoch(), 2);
        assert_eq!(session.rows().unwrap().len(), 1);
        assert_eq!(session.rows().unwrap()[0].text, "2");
        assert_eq!(session.rows().unwrap()[0].handle, None);
        assert!(session.handle().is_none());
        assert_eq!(session.run.objects.len(), 1);
        assert_eq!(session.run.intents.len(), 1);
        assert!(
            out.trace
                .iter()
                .any(|edge| edge.caller.class == FORWARD_TARGET
                    && edge.selected.method == "getIntent")
        );
        for handle in [view, other] {
            assert!(matches!(
                session.click(handle, 128),
                Err(Input(PortableInputError::InvalidHandle))
            ));
        }

        let mut retry = vm
            .start_verified_input_activity(TAP_SCREEN, None, 128, &registry)
            .unwrap();
        let original = retry.frame().to_owned();
        let handle = retry.rows().unwrap()[1].handle.unwrap();
        assert!(matches!(
            retry.click(handle, out.steps - 1),
            Err(PortableError::Fuel { .. })
        ));
        assert_eq!(retry.scene_epoch(), 1);
        assert_eq!(retry.frame(), original);
        assert_eq!(retry.rows().unwrap()[1].handle, Some(handle));
        assert_eq!(retry.click(handle, out.steps).unwrap().text, "2");
    }

    #[test]
    fn portable_forward_navigation_untrusted_unlisted_second_or_invalid_launch_leaves_source() {
        let vm = portable_forward_navigation_program(true, false);
        let unnamed = VerifiedActivityDestinations::for_test(&[]);
        let approved = VerifiedActivityDestinations::for_test(&[FORWARD_TARGET]);
        let mut public = vm.start_input_activity(TAP_SCREEN, None, 128).unwrap();
        let mut unlisted = vm
            .start_verified_input_activity(TAP_SCREEN, None, 128, &unnamed)
            .unwrap();
        let missing_attach = portable_forward_navigation_program(false, false);
        let mut invalid = missing_attach
            .start_verified_input_activity(TAP_SCREEN, None, 128, &approved)
            .unwrap();
        let double_start = portable_forward_navigation_program(true, true);
        let mut duplicate = double_start
            .start_verified_input_activity(TAP_SCREEN, None, 128, &approved)
            .unwrap();
        for session in [&mut public, &mut unlisted, &mut invalid, &mut duplicate] {
            let old = session.frame().to_owned();
            let view = session.rows().unwrap()[1].handle.unwrap();
            let other = session.rows().unwrap()[2].handle.unwrap();
            for _ in 0..2 {
                assert!(session.click(view, 128).is_err());
                assert_eq!(session.scene_epoch(), 1);
                assert_eq!(session.frame(), old);
                assert_eq!(session.rows().unwrap()[1].handle, Some(view));
                assert_eq!(session.rows().unwrap()[2].handle, Some(other));
                assert!(session.run.intents.is_empty());
            }
        }
    }

    fn portable_linear_scene_program(vertical: bool, oversized_second: bool) -> PortableProgram {
        let dex = crate::apk::read_classes_dex(TAP_APK).unwrap();
        let mut unit = dex::read_portable_unit(&dex).unwrap();
        let button = unit.types.iter().position(|ty| ty == BUTTON).unwrap() as u16;
        let caption = unit.types.len() as u16;
        let layout = caption + 1;
        unit.types.extend([TEXT_VIEW.into(), LINEAR_LAYOUT.into()]);
        let caption_ctor = unit.methods.len() as u16;
        let caption_text = caption_ctor + 1;
        let layout_ctor = caption_text + 1;
        let orient = layout_ctor + 1;
        let add = orient + 1;
        for (owner, name, param_kind) in [
            (caption, "<init>", PortableParamKind::Context),
            (caption, "setText", PortableParamKind::CharSequence),
            (layout, "<init>", PortableParamKind::Context),
            (layout, "setOrientation", PortableParamKind::Ints),
            (layout, "addView", PortableParamKind::View),
        ] {
            unit.methods.push(dex::PortableMethodRef {
                owner,
                name: name.into(),
                params: 1,
                param_kind,
                returns: PortableReturn::Void,
                bundle_param: false,
            });
        }
        let title = unit.strings.len() as u16;
        unit.strings
            .extend(["Settings".into(), "Same label".into()]);
        if oversized_second {
            unit.strings[2] =
                "x".repeat(crate::text_frame::MAX_LINE_CHARS * (crate::text_frame::MAX_LINES + 2));
        }
        let create = patch(&mut unit, 7);
        create.body.registers = 6;
        create.body.code = vec![
            0x206f,
            1,
            0x0054, // real Activity super call
            0x0022,
            layout,
            0x2070,
            layout_ctor,
            0x0040,
            if vertical { 0x1312 } else { 0x0312 },
            0x206e,
            orient,
            0x0030,
            0x0122,
            caption,
            0x2070,
            caption_ctor,
            0x0041,
            0x031a,
            title,
            0x206e,
            caption_text,
            0x0031,
            0x206e,
            add,
            0x0010,
            0x0222,
            button,
            0x2070,
            2,
            0x0042,
            0x425b,
            0, // original first-button field
            0x031a,
            title + 1,
            0x206e,
            4,
            0x0032,
            0x206e,
            3,
            0x0042,
            0x206e,
            add,
            0x0020,
            0x0322,
            button,
            0x2070,
            2,
            0x0043,
            0x011a,
            title + 1,
            0x206e,
            4,
            0x0013,
            0x206e,
            3,
            0x0043,
            0x206e,
            add,
            0x0030,
            0x206e,
            8,
            0x0004, // actual guest setContentView(layout)
            0x000e,
        ];
        patch(&mut unit, 6).body.code = vec![
            0x3054, 0, // v0 = retained first Button
            0x0432, 5, // if v4 (clicked Button) equals v0 -> first label
            0x011a, 2,      // second label
            0x0328, // skip first label
            0x011a, 1, // first label
            0x206e, 4, 0x0014, // only the actual clicked Button receives text
            0x000e,
        ];
        PortableProgram::from_unit(unit).unwrap()
    }

    #[test]
    fn portable_linear_scene_bytecode_renders_rows_and_routes_same_label_buttons_by_identity() {
        let vm = portable_linear_scene_program(true, false);
        let mut session = vm.start_input_activity(TAP_SCREEN, None, 128).unwrap();
        let other = vm.start_input_activity(TAP_SCREEN, None, 128).unwrap();
        assert_eq!(session.handle(), None);
        let rows = session.rows().unwrap();
        assert_eq!(
            rows.iter()
                .map(|row| (row.text.as_str(), row.button))
                .collect::<Vec<_>>(),
            [
                ("Settings", false),
                ("Same label", true),
                ("Same label", true)
            ]
        );
        assert_eq!(rows[0].handle, None);
        let first = rows[1].handle.unwrap();
        let second = rows[2].handle.unwrap();
        assert_ne!(first, second);
        assert!(matches!(
            session.click(other.rows().unwrap()[1].handle.unwrap(), 128),
            Err(Input(PortableInputError::InvalidHandle))
        ));
        assert!(matches!(
            session.click(
                PortableViewHandle {
                    generation: first.generation + 1,
                    ..first
                },
                128
            ),
            Err(Input(PortableInputError::InvalidHandle))
        ));
        assert!(matches!(
            session.click(first, 4),
            Err(PortableError::Fuel { .. })
        ));
        assert_eq!(session.rows().unwrap()[1].text, "Same label");
        session.click(second, 128).unwrap();
        assert_eq!(session.rows().unwrap()[1].text, "Same label");
        assert_eq!(session.rows().unwrap()[2].text, SECOND);
        session.click(first, 128).unwrap();
        assert_eq!(session.rows().unwrap()[1].text, FIRST);
        assert_eq!(session.rows().unwrap()[2].text, SECOND);
        assert_eq!(session.rows().unwrap()[1].handle, Some(first));
        assert_eq!(session.rows().unwrap()[2].handle, Some(second));
        session.close();
        assert!(session.rows().is_none());
        assert!(matches!(
            session.click(second, 128),
            Err(Input(PortableInputError::Closed))
        ));
    }

    #[test]
    fn portable_linear_scene_rejects_unsupported_roots_and_invalid_callback_transactionally() {
        let horizontal = portable_linear_scene_program(false, false);
        assert!(matches!(
            horizontal.start_input_activity(TAP_SCREEN, None, 128),
            Err(Input(PortableInputError::FrameRejected))
        ));
        let (nested, _) = portable_linear_layout_program(Some(0));
        assert!(matches!(
            nested.start_input_activity(TEXT_LITERAL, None, 128),
            Err(Input(
                PortableInputError::FrameRejected | PortableInputError::NotClickable
            )) | Err(PortableError::Text(PortableTextError::MissingText))
        ));

        let vm = portable_linear_scene_program(true, true);
        let mut session = vm.start_input_activity(TAP_SCREEN, None, 128).unwrap();
        let first = session.rows().unwrap()[1].handle.unwrap();
        let second = session.rows().unwrap()[2].handle.unwrap();
        assert!(matches!(
            session.click(second, 128),
            Err(Input(PortableInputError::FrameRejected))
        ));
        assert_eq!(session.rows().unwrap()[2].text, "Same label");
        session.click(first, 128).unwrap();
        assert_eq!(session.rows().unwrap()[1].text, FIRST);
        assert_eq!(session.rows().unwrap()[2].handle, Some(second));
    }

    fn portable_text_view_field_program(button_only: bool) -> (PortableProgram, [u16; 4]) {
        let dex = crate::apk::read_classes_dex(LITERAL_APK).unwrap();
        let mut unit = dex::read_portable_unit(&dex).unwrap();
        let owner = unit.methods[5].owner;
        let text = unit.types.iter().position(|ty| ty == TEXT_VIEW).unwrap() as u16;
        let button = unit.types.len() as u16;
        let layout = button + 1;
        unit.types.extend([BUTTON.into(), LINEAR_LAYOUT.into()]);
        let field = unit.fields.len() as u16;
        unit.fields.push(dex::PortableFieldRef {
            owner,
            name: "caption".into(),
            type_id: if button_only { button } else { text },
        });
        unit.classes
            .iter_mut()
            .find(|class| class.type_id == owner)
            .unwrap()
            .fields
            .push(dex::PortableField {
                id: field,
                flags: PRIVATE,
                initial_int: None,
            });
        // v2 is a constructed TextView, v1 the real Activity Context. Branch
        // away from successful attachment if default or explicit null is lost.
        patch(&mut unit, 5).body.code.splice(
            8..8,
            [
                0x1054, field, 0x0038, 3, 0x000e, 0x125b, field, 0x0012, 0x105b, field, 0x1054,
                field, 0x0038, 3, 0x000e, 0x125b, field, 0x1254, field,
            ],
        );
        (
            PortableProgram::from_unit(unit).unwrap(),
            [field, text, button, layout],
        )
    }

    #[test]
    fn portable_text_view_field_bytecode_round_trips_live_handle_and_null_per_instance() {
        let (vm, [field, text, button, layout]) = portable_text_view_field_program(false);
        assert!(
            vm.run_text_activity(TEXT_LITERAL, None, 128)
                .unwrap()
                .text
                .contains("Chào")
        );
        let mut run = Execution::new(256, &vm.static_initializers);
        run.text = Some(TextScene::new(None, false));
        let one = vm
            .cold_activity(vm.identify_activity(TEXT_LITERAL).unwrap(), None, &mut run)
            .unwrap();
        let two = vm
            .cold_activity(vm.identify_activity(TEXT_LITERAL).unwrap(), None, &mut run)
            .unwrap();
        let one_id = one.reference().unwrap();
        let two_id = two.reference().unwrap();
        let one_view = run.objects[one_id].fields[&field];
        let two_view = run.objects[two_id].fields[&field];
        assert_ne!(one, two);
        assert_ne!(one_view, two_view);
        run.lifecycle = Some(one_id);
        assert!(vm.validate_sdk_view_field(text, one_view, &run).is_ok());
        assert!(vm.validate_sdk_view_field(text, Value::Null, &run).is_ok());
        let scene = run.text.as_mut().unwrap();
        let uninitialized = scene.views.len();
        scene.views.push(TextView {
            type_id: text,
            ..TextView::default()
        });
        let wrong = scene.views.len();
        scene.views.push(TextView {
            type_id: layout,
            context: Some(one_id),
            ..TextView::default()
        });
        for bad in [
            two_view,
            one,
            Value::Int(3),
            Value::TextView(uninitialized),
            Value::TextView(wrong),
            Value::TextView(usize::MAX),
        ] {
            assert!(vm.validate_sdk_view_field(text, bad, &run).is_err());
        }
        assert!(vm.validate_sdk_view_field(button, one_view, &run).is_err());
        assert_eq!(run.objects[one_id].fields[&field], one_view);
        assert_eq!(run.objects[two_id].fields[&field], two_view);

        let (button_only, _) = portable_text_view_field_program(true);
        assert_eq!(
            button_only.run_text_activity(TEXT_LITERAL, None, 128),
            Err(Runtime("field value is uninitialized or not assignable"))
        );
    }

    #[test]
    fn portable_text_view_field_button_subtype_and_failed_clear_roll_back() {
        let dex = crate::apk::read_classes_dex(TAP_APK).unwrap();
        let mut unit = dex::read_portable_unit(&dex).unwrap();
        let text = unit.types.len() as u16;
        unit.types.push(TEXT_VIEW.into());
        unit.fields[0].name = "caption".into();
        unit.fields[0].type_id = text;
        let callback = &mut patch(&mut unit, 6).body.code;
        let end = callback.len() - 1;
        callback.splice(end..end, [0x0412, 0x345b, 0]); // Clear field before final return.
        let vm = PortableProgram::from_unit(unit).unwrap();
        let mut session = vm.start_input_activity(TAP_SCREEN, None, 128).unwrap();
        let h = session.handle().unwrap();
        let original = session.run.objects[session.activity].fields.clone();
        assert!(matches!(original.get(&0), Some(Value::TextView(_))));
        assert!(matches!(
            session.click(h, 14),
            Err(PortableError::Fuel { .. })
        ));
        assert_eq!(session.run.objects[session.activity].fields, original);
        assert_eq!(session.frame(), BEFORE);
        assert_eq!(session.click(h, 15).unwrap().text, FIRST);
        assert_eq!(
            session.run.objects[session.activity].fields[&0],
            Value::Null
        );
    }

    fn portable_integer_to_string_program(value: i32, opcode: u16) -> (PortableProgram, u16) {
        let dex = crate::apk::read_classes_dex(LITERAL_APK).unwrap();
        let mut unit = dex::read_portable_unit(&dex).unwrap();
        let owner = unit.types.len() as u16;
        unit.types.push(dex::PORTABLE_INTEGER.into());
        let id = unit.methods.len() as u16;
        unit.methods.push(dex::PortableMethodRef {
            owner,
            name: "toString".into(),
            params: 1,
            returns: PortableReturn::String,
            param_kind: PortableParamKind::Ints,
            bundle_param: false,
        });
        let code = &mut patch(&mut unit, 5).body.code;
        let last = code.len() - 1;
        // A second conversion after setText cannot mutate the retained string.
        code.splice(last..last, [0x0013, 17, 0x1071, id, 0, 0x000c]);
        let bits = value as u32;
        code.splice(
            8..10,
            [
                0x0014,
                bits as u16,
                (bits >> 16) as u16,
                opcode,
                id,
                0,
                0x000c,
            ],
        );
        (PortableProgram::from_unit(unit).unwrap(), id)
    }

    #[test]
    fn portable_integer_to_string_bytecode_publishes_signed_decimal_snapshot() {
        for (value, expected) in [
            (0, "0"),
            (-42, "-42"),
            (i32::MIN, "-2147483648"),
            (i32::MAX, "2147483647"),
        ] {
            let (vm, _) = portable_integer_to_string_program(value, 0x1071);
            let out = vm.run_text_activity(TEXT_LITERAL, None, 128).unwrap();
            assert_eq!(out.text, expected);
            let conversions: Vec<_> = out
                .trace
                .iter()
                .filter(|edge| edge.selected.class == dex::PORTABLE_INTEGER)
                .collect();
            assert_eq!(conversions.len(), 2);
            assert!(
                conversions
                    .iter()
                    .all(|call| call.kind == DispatchKind::Static
                        && call.receiver.is_none()
                        && call.selected.method == "toString")
            );
        }

        let (virtual_call, _) = portable_integer_to_string_program(2, 0x106e);
        assert!(matches!(
            virtual_call.run_text_activity(TEXT_LITERAL, None, 128),
            Err(PortableError::Unsupported(UnsupportedOp {
                opcode: 0x6e,
                reason: UnsupportedReason::DispatchKind,
                ..
            }))
        ));
    }

    #[test]
    fn portable_integer_to_string_rejects_non_int_arity_and_full_string_arena() {
        let (vm, id) = portable_integer_to_string_program(2, 0x1071);
        let mut run = Execution::new(128, &vm.static_initializers);
        let site = Site {
            method: 5,
            pc: 11,
            opcode: 0x71,
        };
        for args in [
            vec![],
            vec![Value::Null],
            vec![Value::Int(2), Value::Int(3)],
        ] {
            assert!(
                vm.invoke_integer_to_string(site, InvokeKind::Static, id, &args, &mut run)
                    .is_err()
            );
            assert!(run.strings.is_empty());
            assert!(run.trace.is_empty());
        }
        for i in 0..MAX_TEXT_VALUES {
            let result = vm
                .invoke_integer_to_string(
                    site,
                    InvokeKind::Static,
                    id,
                    &[Value::Int(i as i32)],
                    &mut run,
                )
                .unwrap();
            assert_eq!(result, Some(Value::ResolvedString(i)));
        }
        let before = run.strings.clone();
        assert_eq!(
            vm.invoke_integer_to_string(site, InvokeKind::Static, id, &[Value::Int(-1)], &mut run),
            Err(PortableError::Text(PortableTextError::TextLimit))
        );
        assert_eq!(run.strings, before);
        assert_eq!(run.trace.len(), MAX_TEXT_VALUES);
    }

    fn portable_text_resource_method(unit: &mut PortableDexUnit) -> u16 {
        let owner = unit
            .types
            .iter()
            .position(|ty| ty == TEXT_VIEW)
            .unwrap_or_else(|| {
                unit.types.push(TEXT_VIEW.into());
                unit.types.len() - 1
            }) as u16;
        let id = unit.methods.len() as u16;
        unit.methods.push(dex::PortableMethodRef {
            owner,
            name: "setText".into(),
            params: 1,
            returns: PortableReturn::Void,
            param_kind: PortableParamKind::Ints,
            bundle_param: false,
        });
        id
    }

    #[test]
    fn portable_text_resource_bytecode_uses_same_id_in_real_owned_tables() {
        let dex = crate::apk::read_classes_dex(LITERAL_APK).unwrap();
        let mut unit = dex::read_portable_unit(&dex).unwrap();
        let method = portable_text_resource_method(&mut unit);
        let body = &mut patch(&mut unit, 5).body.code;
        body[11] = method;
        body.splice(8..10, [0x0014, 0x0001, 0x7f01]); // const v0, 0x7f010001
        let vm = PortableProgram::from_unit(unit).unwrap();
        for (apk, expected) in [
            (RESOURCE_A, "Café 58 ☀ <a>& A"),
            (RESOURCE_B, "Chào 73 ☂ <b>& B"),
        ] {
            let table = crate::apk::read_resource_table(apk).unwrap();
            let out = vm
                .run_text_activity(TEXT_LITERAL, Some(table), 128)
                .unwrap();
            assert_eq!(out.text, expected);
            assert!(
                out.trace
                    .iter()
                    .any(|edge| edge.selected.method == "setText"
                        && edge.selected.class == TEXT_VIEW)
            );
            assert!(
                !out.trace
                    .iter()
                    .any(|edge| edge.selected.method == "getString")
            );
        }
        // Original CharSequence-only bytecode still works without any table.
        let original = PortableProgram::from_dex(&dex).unwrap();
        assert!(original.run_text_activity(TEXT_LITERAL, None, 128).is_ok());
    }

    fn portable_xml_activity_unit(layout: u32, tally: u32) -> (PortableDexUnit, [u16; 3]) {
        let dex = crate::apk::read_classes_dex(TAP_APK).unwrap();
        let mut unit = dex::read_portable_unit(&dex).unwrap();
        let activity = unit.types.iter().position(|t| t == TAP_SCREEN).unwrap() as u16;
        let text = unit
            .types
            .iter()
            .position(|t| t == TEXT_VIEW)
            .unwrap_or_else(|| {
                unit.types.push(TEXT_VIEW.into());
                unit.types.len() - 1
            }) as u16;
        let inflate = unit.methods.len() as u16;
        let (lookup, set_text) = (inflate + 1, inflate + 2);
        for (owner, name, returns, param_kind) in [
            (
                activity,
                "setContentView",
                PortableReturn::Void,
                PortableParamKind::Ints,
            ),
            (
                activity,
                "findViewById",
                PortableReturn::View,
                PortableParamKind::Ints,
            ),
            (
                text,
                "setText",
                PortableReturn::Void,
                PortableParamKind::CharSequence,
            ),
        ] {
            unit.methods.push(dex::PortableMethodRef {
                owner,
                name: name.into(),
                params: 1,
                returns,
                param_kind,
                bundle_param: false,
            });
        }
        let assigned = unit.strings.len() as u16;
        unit.strings.push("0".into()); // explicitly assigned guest text, absent from XML
        let on_create = patch(&mut unit, 7);
        on_create.body.registers = 5;
        on_create.body.code = vec![
            0x206f,
            1,
            0x0043, // real Activity super (v3, v4)
            0x0014,
            layout as u16,
            (layout >> 16) as u16,
            0x206e,
            inflate,
            0x0003, // v3.setContentView(v0)
            0x0014,
            tally as u16,
            (tally >> 16) as u16,
            0x206e,
            lookup,
            0x0003,
            0x010c, // v1 = v3.findViewById(v0)
            0x206e,
            lookup,
            0x0003,
            0x020c, // v2 = same call
            0x2132,
            3,
            0x000e, // same identity or leave no text to render
            0x011f,
            text, // checked cast exact SDK TextView
            0x021a,
            assigned,
            0x206e,
            set_text,
            0x0021,
            0x000e,
        ];
        (unit, [inflate, lookup, set_text])
    }

    #[test]
    fn portable_xml_layout_shape_and_staging_fail_closed_without_archive() {
        let (unit, [_, lookup, _]) = portable_xml_activity_unit(1, 2);
        let mut wrong_owner = unit.clone();
        wrong_owner.methods[usize::from(lookup)].owner =
            wrong_owner.types.iter().position(|t| t == BUTTON).unwrap() as u16;
        assert!(matches!(
            link_owned_callback_with_literal_sibling(wrong_owner),
            Err(PortableError::Link(_))
        ));

        // The two roles of an Activity for this slice are not inferred from
        // a member name, and a resource table alone never supplies an archive.
        let vm = link_owned_callback_with_literal_sibling(unit).unwrap();
        assert!(matches!(
            vm.start_input_activity(TAP_SCREEN, None, 128),
            Err(Runtime("XML layout requires the authenticated package"))
        ));
        let scene = TextScene::new(None, true);
        assert_eq!(
            scene.lookup_view(0, 1),
            Err(PortableError::Text(PortableTextError::MissingAttachment))
        );
        let node = |tag: &str, id| crate::axml_layout::InflatedNode {
            tag: tag.into(),
            id,
            view_obj: None,
            text: None,
            hint: None,
            orientation: None,
            layout_width: Some("wrap_content".into()),
            layout_height: Some("wrap_content".into()),
            visibility: 0,
            bg_color: None,
            bg_drawable: None,
            text_color: None,
            hint_color: None,
            src_drawable: None,
            tint_color: None,
            content_desc: None,
            children: Vec::new(),
        };
        let mut root = node("LinearLayout", None);
        root.orientation = Some("vertical".into());
        root.layout_width = Some("match_parent".into());
        root.layout_height = Some("match_parent".into());
        root.children = vec![node("TextView", Some(17)), node("Button", Some(17))];
        assert!(matches!(
            vm.plan_layout_views(&root, 0, 0, 9),
            Err(Runtime("invalid or duplicate XML View ID"))
        ));
        root.children[1].id = Some(19);
        assert!(matches!(
            vm.plan_layout_views(&root, 0, 0, 2),
            Err(PortableError::Text(PortableTextError::ViewLimit))
        ));
        root.children[1].children.push(node("TextView", None));
        assert!(matches!(
            vm.plan_layout_views(&root, 0, 0, 9),
            Err(Runtime("unsupported portable XML layout leaf"))
        ));
        assert!(scene.views.is_empty() && scene.attached.is_none());
    }

    #[test]
    #[ignore = "supply the immutable SHA-256 verified original Pocket Rally APK"]
    fn portable_xml_layout_inflates_pinned_pocket_rally_archive_for_controlled_guest() {
        let bytes = std::fs::read(std::env::var_os("A64_WAVE36_POCKET_APK").unwrap()).unwrap();
        assert_eq!(bytes.len(), 11880);
        #[cfg(windows)]
        {
            crate::verified_splits::inspect_verified_set(&[&bytes]).unwrap();
            const PIN: &str = "f1e6dd65956df19ff5ed930ff3a861e5b3be23d25dbe2b09de7450e353d1e836";
            let expected: [u8; 32] =
                std::array::from_fn(|i| u8::from_str_radix(&PIN[2 * i..2 * i + 2], 16).unwrap());
            assert_eq!(crate::apk_v2_digest::sha256(&bytes).unwrap(), expected);
        }
        const LAYOUT: u32 = 0x7f020000;
        const TALLY: u32 = 0x7f010002;
        const PAIR: u32 = 0x7f010001;
        const BONUS: u32 = 0x7f010000;
        let table = crate::apk::read_resource_table(&bytes).unwrap();
        let path = crate::arsc_label::resolve_layout_path(table, LAYOUT).unwrap();
        let xml = crate::apk::read_res_xml(&bytes, &path).unwrap();
        let parsed = crate::axml_layout::inflate_portable_layout(&xml, table).unwrap();
        assert_eq!(
            parsed
                .children
                .iter()
                .map(|n| (n.id, n.text.as_deref()))
                .collect::<Vec<_>>(),
            [
                (None, Some("Pocket Rally")),
                (Some(TALLY), None),
                (Some(PAIR), Some("Pair (+2)")),
                (Some(BONUS), Some("Bonus (+5)"))
            ]
        );
        for id in [TALLY, PAIR, BONUS] {
            crate::arsc_label::require_declared_view_id(table, id).unwrap();
        }
        assert!(crate::arsc_label::require_declared_view_id(table, LAYOUT).is_err());
        assert!(crate::arsc_label::require_declared_view_id(table, 0x7f010003).is_err());

        let (unit, _) = portable_xml_activity_unit(LAYOUT, TALLY);
        let vm = link_owned_callback_with_literal_sibling(unit).unwrap();
        let allowed = VerifiedActivityDestinations::for_test(&[]);
        let mut session = vm
            .start_verified_layout_input_activity(TAP_SCREEN, Some(table), 128, &allowed, &bytes)
            .unwrap();
        let rows = session.rows().unwrap();
        assert_eq!(
            rows.iter()
                .map(|r| (r.text.as_str(), r.button, r.handle.is_some()))
                .collect::<Vec<_>>(),
            [
                ("Pocket Rally", false, false),
                ("0", false, false),
                ("Pair (+2)", true, false),
                ("Bonus (+5)", true, false)
            ]
        );
        assert_eq!(
            session
                .start_trace()
                .iter()
                .filter(|edge| edge.selected.method == "findViewById")
                .count(),
            2
        );
        assert_eq!(
            session
                .start_trace()
                .iter()
                .filter(|edge| edge.selected.method == "setContentView")
                .count(),
            1
        );
        let activity = session.activity;
        let scene = session.run.text.as_ref().unwrap();
        let tally = scene.lookup_view(activity, TALLY).unwrap();
        let pair = scene.lookup_view(activity, PAIR).unwrap();
        let bonus = scene.lookup_view(activity, BONUS).unwrap();
        assert_eq!(scene.lookup_view(activity, TALLY), Ok(tally));
        assert_ne!(tally, pair);
        assert_ne!(pair, bonus);
        assert_eq!(scene.lookup_view(activity, LAYOUT), Ok(Value::Null));
        let detached = TextView {
            resource_id: Some(77),
            context: Some(activity),
            ..TextView::default()
        };
        session.run.text.as_mut().unwrap().views.push(detached);
        assert_eq!(
            session.run.text.as_ref().unwrap().lookup_view(activity, 77),
            Ok(Value::Null)
        );
        assert!(
            session
                .run
                .text
                .as_ref()
                .unwrap()
                .lookup_view(activity + 1, TALLY)
                .is_err()
        );
        let site = Site {
            method: 7,
            pc: 0,
            opcode: 0x1f,
        };
        let text = vm.unit.types.iter().position(|t| t == TEXT_VIEW).unwrap() as u16;
        let button = vm.unit.types.iter().position(|t| t == BUTTON).unwrap() as u16;
        session.run.click_activity = Some(activity);
        assert_eq!(
            vm.check_cast_view(site, Value::Null, text, &session.run),
            Ok(Value::Null)
        );
        assert_eq!(vm.check_cast_view(site, pair, text, &session.run), Ok(pair));
        assert_eq!(
            vm.check_cast_view(site, tally, button, &session.run),
            Err(Runtime("check-cast requires a compatible initialized View"))
        );
        assert!(
            vm.check_cast_view(site, Value::Int(42), text, &session.run)
                .is_err()
        );

        let entry = vm.identify_activity(TAP_SCREEN).unwrap();
        let mut failed = Execution::new(128, &vm.static_initializers);
        let instance = failed.new_object(entry.class).unwrap();
        let index = instance.reference().unwrap();
        failed.objects[index].status = Status::Ready;
        failed.lifecycle = Some(index);
        failed.text = Some(TextScene {
            archive: Some(&bytes),
            ..TextScene::new(Some(table), true)
        });
        let method = vm
            .unit
            .methods
            .iter()
            .position(|r| r.name == "setContentView" && r.param_kind == PortableParamKind::Ints)
            .unwrap() as u16;
        assert_eq!(
            vm.invoke_text(
                Site {
                    method: vm.identify_activity(TAP_SCREEN).unwrap().on_create,
                    pc: 8,
                    opcode: 0x6e
                },
                TextCall::AttachResource,
                method,
                &[instance, Value::Int(TALLY as i32)],
                &mut failed
            ),
            Err(PortableError::Text(PortableTextError::InvalidResource(
                TALLY
            )))
        );
        assert!(failed.trace.is_empty());
        assert!(failed.text.as_ref().unwrap().views.is_empty());
        assert!(failed.text.as_ref().unwrap().attached.is_none());
        println!(
            "controlled guest: original Pocket Rally XML produced Pocket Rally | 0 | Pair (+2) | Bonus (+5); exact attached View IDs, null miss and typed cast verified"
        );
    }

    #[test]
    #[ignore = "requires the exact official-build frozen owned Daymark artifact (Python pin preflight)"]
    fn original_daymark_nested_layout_atomic_attach_and_static_preview() {
        let bytes = std::fs::read(std::env::var_os("A64_WAVE59_APK").unwrap()).unwrap();
        #[cfg(windows)]
        {
            let pin = std::env::var("A64_WAVE59_PIN").unwrap();
            assert_eq!(pin.len(), 64);
            let fingerprint: [u8; 32] =
                std::array::from_fn(|i| u8::from_str_radix(&pin[2 * i..2 * i + 2], 16).unwrap());
            crate::verified_splits::inspect_verified_set(&[&bytes]).unwrap();
            assert_eq!(crate::apk_v2_digest::sha256(&bytes).unwrap(), fingerprint);
            println!(
                "DAYMARK_WINDOWS_SIGNED_COMPONENT: original signed APK verified with the existing admission code"
            );
        }
        let compiled_id = |name: &str| {
            let path = format!("A64_WAVE59_{name}");
            u32::from_str_radix(&std::env::var(path).unwrap(), 16).unwrap()
        };
        let layout = compiled_id("LAYOUT_DAYMARK");
        let table = crate::apk::read_resource_table(&bytes).unwrap();
        let path = crate::arsc_label::resolve_layout_path(table, layout).unwrap();
        assert_eq!(path, "res/layout/daymark.xml");
        let xml = crate::apk::read_res_xml(&bytes, &path).unwrap();
        let tree = crate::axml_layout::inflate_portable_layout(&xml, table).unwrap();

        let check_node = |n: &crate::axml_layout::InflatedNode,
                          name: &str,
                          ty: &str,
                          caption: Option<&str>,
                          orientation: Option<&str>| {
            let id = compiled_id(name);
            assert_eq!(n.id, Some(id));
            crate::arsc_label::require_declared_view_id(table, id).unwrap();
            assert_eq!(n.tag, ty);
            assert_eq!(n.text.as_deref(), caption);
            assert_eq!(n.orientation.as_deref(), orientation);
        };
        check_node(
            &tree,
            "ID_MAIN_COLUMN",
            "LinearLayout",
            None,
            Some("vertical"),
        );
        assert_eq!(tree.children.len(), 4);
        let [heading, row, status, clear] = tree.children.as_slice() else {
            unreachable!()
        };
        check_node(heading, "ID_HEADING", "TextView", Some("Daymark"), None);
        check_node(row, "ID_SLOT_ROW", "LinearLayout", None, Some("horizontal"));
        check_node(
            status,
            "ID_STATUS",
            "TextView",
            Some("No time picked"),
            None,
        );
        check_node(
            clear,
            "ID_CLEAR_CHOICE",
            "Button",
            Some("Clear choice"),
            None,
        );
        let [early, late] = row.children.as_slice() else {
            panic!("expected two horizontal siblings")
        };
        check_node(early, "ID_EARLY_SLOT", "Button", Some("Early"), None);
        check_node(late, "ID_LATE_SLOT", "Button", Some("Late"), None);
        let nodes = [heading, early, late, status, clear];
        assert!(nodes.iter().all(|node| node.children.is_empty()));
        assert_eq!(
            nodes
                .iter()
                .copied()
                .chain([row, &tree])
                .map(|n| n.id.unwrap())
                .collect::<BTreeSet<_>>()
                .len(),
            7
        );
        println!(
            "DAYMARK_STRICT_AXML: vertical[Daymark, horizontal[Early, Late], No time picked, Clear choice]; seven generated ARSC identities"
        );

        let status_id = compiled_id("ID_STATUS");
        let early_id = compiled_id("ID_EARLY_SLOT");
        let late_id = compiled_id("ID_LATE_SLOT");
        let (unit, _) = portable_xml_activity_unit(layout, status_id);
        let vm = link_owned_callback_with_literal_sibling(unit).unwrap();
        let planned = vm.plan_layout_views(&tree, 0, 0, MAX_OBJECTS).unwrap();
        let top = planned[0].layout.as_ref().unwrap();
        assert_eq!(top.orientation, LayoutOrientation::Vertical);
        assert_eq!(top.children.len(), 4);
        let group = top.children[1];
        let row = planned[group].layout.as_ref().unwrap();
        assert_eq!(row.orientation, LayoutOrientation::Horizontal);
        assert_eq!(row.children.len(), 2);
        assert_eq!(planned[row.children[0]].resource_id, Some(early_id));
        assert_eq!(planned[row.children[1]].resource_id, Some(late_id));
        assert!(
            row.children
                .iter()
                .all(|&id| planned[id].parent == Some(group))
        );
        assert_eq!(planned.len(), 7);

        let mut duplicate = tree.clone();
        duplicate.children[1].children[1].id = Some(early_id);
        assert!(matches!(
            vm.plan_layout_views(&duplicate, 0, 0, MAX_OBJECTS),
            Err(Runtime("invalid or duplicate XML View ID"))
        ));
        assert!(matches!(
            vm.plan_layout_views(&tree, 0, 0, 6),
            Err(PortableError::Text(PortableTextError::ViewLimit))
        ));
        let mut depth = tree.clone();
        depth.children[1].children.push(tree.children[1].clone());
        assert!(matches!(
            vm.plan_layout_views(&depth, 0, 0, MAX_OBJECTS),
            Err(Runtime("unsupported nested portable XML LinearLayout"))
        ));
        println!(
            "DAYMARK_PLAN: ordered vertical/horizontal model, actual sibling IDs, depth and object budget controls"
        );

        #[cfg(windows)]
        {
            use crate::text_frame::{StaticLayout, render_static_layout};
            fn preview_node<'scene>(
                scene: &'scene TextScene<'_>,
                id: usize,
            ) -> StaticLayout<'scene> {
                let view = &scene.views[id];
                let Some(layout) = &view.layout else {
                    return StaticLayout::Caption(view.text.as_deref().unwrap());
                };
                let children = layout
                    .children
                    .iter()
                    .map(|&child| preview_node(scene, child))
                    .collect();
                match layout.orientation {
                    LayoutOrientation::Vertical => StaticLayout::Column(children),
                    LayoutOrientation::Horizontal => StaticLayout::Row(children),
                }
            }

            // Use the extant owned controlled Activity to actually attach the
            // original authenticated XML; this is not Daymark's DEX executing.
            let entry = vm.identify_activity(TAP_SCREEN).unwrap();
            let method = |name: &str| {
                vm.unit
                    .methods
                    .iter()
                    .position(|m| m.name == name && m.param_kind == PortableParamKind::Ints)
                    .unwrap() as u16
            };
            let attach = method("setContentView");
            let lookup = method("findViewById");
            let site = Site {
                method: entry.on_create,
                pc: 8,
                opcode: 0x6e,
            };
            let fresh_run = || {
                let mut run = Execution::new(128, &vm.static_initializers);
                let receiver = run.new_object(entry.class).unwrap();
                let activity = receiver.reference().unwrap();
                run.objects[activity].status = Status::Ready;
                run.lifecycle = Some(activity);
                run.text = Some(TextScene {
                    archive: Some(&bytes),
                    ..TextScene::new(Some(table), true)
                });
                (run, receiver, activity)
            };
            let permitted = VerifiedActivityDestinations::for_test(&[]);
            assert!(matches!(
                vm.start_verified_layout_input_activity(
                    TAP_SCREEN,
                    Some(table),
                    128,
                    &permitted,
                    &bytes
                ),
                Err(Input(PortableInputError::FrameRejected))
            ));

            let mut first_svg = None;
            for _ in 0..2 {
                let (mut run, receiver, activity) = fresh_run();
                let detached = TextView {
                    resource_id: Some(layout),
                    context: Some(activity),
                    ..TextView::default()
                };
                run.text.as_mut().unwrap().views.push(detached);
                assert_eq!(
                    vm.invoke_text(
                        site,
                        TextCall::AttachResource,
                        attach,
                        &[receiver, Value::Int(layout as i32)],
                        &mut run
                    ),
                    Ok(None)
                );
                let mut bound = BTreeSet::new();
                for name in [
                    "ID_MAIN_COLUMN",
                    "ID_HEADING",
                    "ID_SLOT_ROW",
                    "ID_EARLY_SLOT",
                    "ID_LATE_SLOT",
                    "ID_STATUS",
                    "ID_CLEAR_CHOICE",
                ] {
                    let args = [receiver, Value::Int(compiled_id(name) as i32)];
                    let got = vm
                        .invoke_text(site, TextCall::FindView, lookup, &args, &mut run)
                        .unwrap();
                    let Some(Value::TextView(index)) = got else {
                        panic!("missing compiled ID")
                    };
                    assert!(index > 0 && bound.insert(index));
                    assert_eq!(
                        vm.invoke_text(site, TextCall::FindView, lookup, &args, &mut run),
                        Ok(got)
                    );
                }
                let scene = run.text.as_ref().unwrap();
                assert_eq!(scene.attached, Some(1));
                assert_eq!(scene.views.len(), 8);
                assert_eq!(scene.lookup_view(activity, layout), Ok(Value::Null));
                assert!(scene.lookup_view(activity + 1, early_id).is_err());
                assert!(matches!(
                    vm.input_layout(&run, activity, 1, 1),
                    Err(Input(PortableInputError::FrameRejected))
                ));
                let svg =
                    render_static_layout(&preview_node(scene, scene.attached.unwrap())).unwrap();
                if let Some(before) = &first_svg {
                    assert_eq!(before, &svg);
                } else {
                    first_svg = Some(svg);
                }
                assert_eq!(
                    vm.invoke_text(
                        site,
                        TextCall::AttachResource,
                        attach,
                        &[receiver, Value::Int(layout as i32)],
                        &mut run
                    ),
                    Err(Runtime("XML layout requires an unattached Activity"))
                );
                assert_eq!(run.text.as_ref().unwrap().views.len(), 8);
            }

            let (mut limited, receiver, _) = fresh_run();
            limited
                .text
                .as_mut()
                .unwrap()
                .views
                .resize_with(MAX_OBJECTS - 6, TextView::default);
            let before = limited.text.as_ref().unwrap().clone();
            assert_eq!(
                vm.invoke_text(
                    site,
                    TextCall::AttachResource,
                    attach,
                    &[receiver, Value::Int(layout as i32)],
                    &mut limited
                ),
                Err(PortableError::Text(PortableTextError::ViewLimit))
            );
            assert!(limited.text.as_ref().unwrap().same_structure(&before));
            assert!(limited.trace.is_empty());
            let output = std::env::var_os("A64_WAVE60_SVG").unwrap();
            std::fs::write(output, first_svg.unwrap()).unwrap();
            println!(
                "DAYMARK_WINDOWS_ATTACH: seven stable distinct View references in each controlled scene; rollback left the old scene unchanged"
            );
            println!(
                "DAYMARK_WINDOWS_INTERACTIVE_CLOSED: no frame or input handle for nested layout; separate inert host SVG emitted"
            );
        }
    }

    fn controlled_nested_listener_unit(
        layout: u32,
        status: u32,
        buttons: [u32; 3],
        results: [u32; 3],
    ) -> PortableDexUnit {
        let (mut unit, [attach, lookup, _]) = portable_xml_activity_unit(layout, status);
        let set_resource = portable_text_resource_method(&mut unit);
        let ty = |name: &str| unit.types.iter().position(|t| t == name).unwrap() as u16;
        let (activity, text, button, int, activity_base) = (
            ty(TAP_SCREEN),
            ty(TEXT_VIEW),
            ty(BUTTON),
            ty("I"),
            ty(ACTIVITY),
        );
        let iface = unit
            .classes
            .iter()
            .find(|c| c.type_id == activity)
            .unwrap()
            .interface
            .unwrap();
        let root = unit
            .types
            .iter()
            .position(|ty| ty == ROOT)
            .unwrap_or_else(|| {
                unit.types.push(ROOT.into());
                unit.types.len() - 1
            }) as u16;
        let root_ctor = unit
            .methods
            .iter()
            .position(|m| m.owner == root && m.name == "<init>")
            .unwrap_or_else(|| {
                unit.methods.push(dex::PortableMethodRef {
                    owner: root,
                    name: "<init>".into(),
                    params: 0,
                    returns: PortableReturn::Void,
                    param_kind: PortableParamKind::Ints,
                    bundle_param: false,
                });
                unit.methods.len() - 1
            }) as u16;
        let super_on_create = unit
            .methods
            .iter()
            .position(|m| m.owner == activity_base && m.name == "onCreate")
            .unwrap() as u16;
        let listen = unit
            .methods
            .iter()
            .position(|m| m.name == "setOnClickListener")
            .unwrap() as u16;
        let mut add_field = |owner, name: &str, type_id| {
            let id = unit.fields.len() as u16;
            unit.fields.push(dex::PortableFieldRef {
                owner,
                name: name.into(),
                type_id,
            });
            dex::PortableField {
                id,
                flags: 0,
                initial_int: None,
            }
        };
        let choice_field = add_field(activity, "nestedChoice", int);
        let status_field = add_field(activity, "nestedStatus", text);
        let screen = unit
            .classes
            .iter_mut()
            .find(|c| c.type_id == activity)
            .unwrap();
        screen
            .fields
            .extend([choice_field.clone(), status_field.clone()]);
        let mut on_create = vec![
            0x206f,
            super_on_create,
            0x0043, // actual Activity.onCreate(Bundle)
            0x0014,
            layout as u16,
            (layout >> 16) as u16,
            0x206e,
            attach,
            0x0003,
            0x0014,
            status as u16,
            (status >> 16) as u16,
            0x206e,
            lookup,
            0x0003,
            0x000c,
            0x001f,
            text,
            0x305b,
            status_field.id, // own status field gets live TextView
        ];
        for ((name, decision), (view, resource)) in [
            ("Lcom/example/portablebutton/TapScreen$EarlyChoice;", 1u16),
            ("Lcom/example/portablebutton/TapScreen$LateChoice;", 2),
            ("Lcom/example/portablebutton/TapScreen$ClearChoice;", 0),
        ]
        .into_iter()
        .zip(buttons.into_iter().zip(results))
        {
            let owner = unit.types.len() as u16;
            unit.types.push(name.into());
            let captured = add_field(owner, "screen", activity);
            let source = add_field(owner, "sourceButton", button);
            let ctor = unit.methods.len() as u16;
            let callback = ctor + 1;
            unit.methods.extend([
                dex::PortableMethodRef {
                    owner,
                    name: "<init>".into(),
                    params: 0,
                    returns: PortableReturn::Void,
                    param_kind: PortableParamKind::Ints,
                    bundle_param: false,
                },
                dex::PortableMethodRef {
                    owner,
                    name: "onClick".into(),
                    params: 1,
                    returns: PortableReturn::Void,
                    param_kind: PortableParamKind::View,
                    bundle_param: false,
                },
            ]);
            unit.classes.push(dex::PortableClass {
                type_id: owner,
                super_type: root,
                interface: Some(iface),
                flags: FINAL,
                fields: vec![captured.clone(), source.clone()],
                members: vec![
                    PortableMethod {
                        id: ctor,
                        flags: 0x10000,
                        kind: PortableMethodKind::Constructor,
                        outgoing: 1,
                        body: dex::LifecycleMethod {
                            registers: 1,
                            incoming: 1,
                            code: vec![0x1070, root_ctor, 0, 0x000e],
                        },
                    },
                    PortableMethod {
                        id: callback,
                        flags: PUBLIC,
                        kind: PortableMethodKind::Virtual,
                        outgoing: 2,
                        body: dex::LifecycleMethod {
                            registers: 6,
                            incoming: 2,
                            code: vec![
                                0x4054,
                                source.id,
                                0x5033,
                                15, // wrong real clicked View: return without a write
                                0x4154,
                                captured.id,
                                0x0212 | (decision << 12),
                                0x1259,
                                choice_field.id, // set guest Activity decision
                                0x1054,
                                status_field.id,
                                0x0214,
                                resource as u16,
                                (resource >> 16) as u16,
                                0x206e,
                                set_resource,
                                0x0020, // update the actual status TextView through ARSC
                                0x000e, // late fuel cutoff checks writes already staged before this return
                            ],
                        },
                    },
                ],
            });
            on_create.extend([
                0x0014,
                view as u16,
                (view >> 16) as u16,
                0x206e,
                lookup,
                0x0003,
                0x000c,
                0x001f,
                button,
                0x0122,
                owner,
                0x1070,
                ctor,
                1, // construct exact owned listener object
                0x135b,
                captured.id,
                0x105b,
                source.id,
                0x206e,
                listen,
                0x0010, // guest itself registers the listener on the found Button
            ]);
        }
        on_create.push(0x000e);
        let method = patch(&mut unit, 7);
        method.body.registers = 5;
        method.body.code = on_create;
        method.outgoing = 2;
        unit
    }

    #[test]
    fn controlled_nested_guest_links_three_distinct_listener_definitions() {
        // Link the authored code and types only. No resource lookup, signature
        // admission or callback execution is inferred from this portable test.
        let unit = controlled_nested_listener_unit(1, 2, [3, 4, 5], [6, 7, 8]);
        let program = link_owned_callback_with_literal_sibling(unit).unwrap();
        let callbacks: BTreeSet<_> = program
            .unit
            .classes
            .iter()
            .filter(|c| {
                ["$EarlyChoice;", "$LateChoice;", "$ClearChoice;"]
                    .iter()
                    .any(|name| program.ty(c.type_id).ends_with(name))
            })
            .map(|c| program.listener_method(c.type_id).unwrap())
            .collect();
        assert_eq!(callbacks.len(), 3);
        assert!(callbacks.iter().all(|&id| program.member(id).is_some()));
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "supply the original frozen signed Daymark data and verified AAPT2-generated resource IDs"]
    fn original_signed_daymark_data_drives_real_nested_owned_guest_callbacks() {
        const PIN: &str = "a704dcbb8d060a23ff6eb26ff6f61ff74ada8c1ae22595a28ad252228f82f8fc";
        let expected: [u8; 32] =
            std::array::from_fn(|i| u8::from_str_radix(&PIN[2 * i..2 * i + 2], 16).unwrap());
        let bytes = std::fs::read(std::env::var_os("A64_WAVE62_APK").unwrap()).unwrap();
        assert_eq!(bytes.len(), 12317);
        crate::verified_splits::inspect_verified_set(&[&bytes]).unwrap();
        assert_eq!(crate::apk_v2_digest::sha256(&bytes).unwrap(), expected);
        // The public entry must not let the independently verified resource
        // archive stand in for a successfully linked Daymark program.
        let err = crate::portable_dex_worker::VerifiedNestedActivity::prepare(&bytes, &expected)
            .err()
            .unwrap();
        assert_eq!(
            err,
            r#"portable text link: Dex(DexError("unsupported portable class flags"))"#
        );
        let table = crate::apk::read_resource_table(&bytes).unwrap();
        let id = |name: &str| {
            u32::from_str_radix(&std::env::var(format!("A64_WAVE62_{name}")).unwrap(), 16).unwrap()
        };
        let buttons = [
            id("ID_EARLY_SLOT"),
            id("ID_LATE_SLOT"),
            id("ID_CLEAR_CHOICE"),
        ];
        let results = [
            id("STRING_EARLY_RESULT"),
            id("STRING_LATE_RESULT"),
            id("STRING_UNPICKED"),
        ];
        let status = id("ID_STATUS");
        let heading = id("ID_HEADING");
        let layout = id("LAYOUT_DAYMARK");
        let unit = controlled_nested_listener_unit(layout, status, buttons, results);
        let program = link_owned_callback_with_literal_sibling(unit).unwrap();
        let allowed = VerifiedActivityDestinations::for_test(&[]);
        assert!(matches!(
            program.start_verified_layout_input_activity(
                TAP_SCREEN,
                Some(table),
                256,
                &allowed,
                &bytes
            ),
            Err(Input(PortableInputError::FrameRejected))
        ));

        let start = || {
            program
                .start_verified_nested_input(TAP_SCREEN, Some(table), 256, &bytes)
                .unwrap()
        };
        let mut a = start();
        let mut b = start();
        assert_eq!(
            a.start_trace()
                .iter()
                .filter(|t| t.selected.method == "setOnClickListener")
                .count(),
            3
        );
        let generation = |s: &PortableNestedInputSession<'_>| s.frame().unwrap().generation;
        let leaf = |s: &PortableNestedInputSession<'_>, target: u32| {
            s.frame()
                .unwrap()
                .leaves
                .iter()
                .find(|v| v.resource_id == Some(target))
                .unwrap()
                .clone()
        };
        let action = |s: &PortableNestedInputSession<'_>, target| leaf(s, target).action.unwrap();
        let decision_id = program
            .unit
            .fields
            .iter()
            .position(|f| f.name == "nestedChoice")
            .unwrap() as u16;
        let decision = |s: &PortableNestedInputSession<'_>| {
            s.run.as_ref().unwrap().objects[s.activity]
                .fields
                .get(&decision_id)
                .copied()
                .unwrap_or(Value::Zero)
                .int()
                .unwrap()
        };
        let status_and_choice =
            |s: &PortableNestedInputSession<'_>| (leaf(s, status).text, decision(s));
        assert_eq!(status_and_choice(&a), ("No time picked".into(), 0));
        assert_eq!(status_and_choice(&b), status_and_choice(&a));
        assert_eq!(a.frame().unwrap().leaves.len(), 5);
        assert_eq!(
            a.frame()
                .unwrap()
                .leaves
                .iter()
                .filter(|v| v.action.is_some())
                .count(),
            3
        );
        let early = leaf(&a, buttons[0]);
        let late = leaf(&a, buttons[1]);
        assert_eq!(
            (early.rect.x, early.rect.y, late.rect.x, late.rect.y),
            (20, 60, 87, 60)
        );
        assert!(early.rect.x + early.rect.width < late.rect.x);
        assert_eq!(leaf(&a, heading).kind, NestedLeafKind::Label);
        assert!(leaf(&a, heading).action.is_none() && leaf(&a, status).action.is_none());
        assert_eq!(early.kind, NestedLeafKind::Button);
        let real_early = early.action.unwrap();
        assert_ne!(real_early, late.action.unwrap());
        assert_ne!(real_early, action(&a, buttons[2]));
        assert_ne!(late.action.unwrap(), action(&a, buttons[2]));
        let binding_targets: BTreeSet<_> = a
            .layout
            .bindings
            .iter()
            .filter_map(|(_, _, binding)| *binding)
            .collect();
        assert_eq!(binding_targets.len(), 3);
        assert_eq!(
            binding_targets
                .iter()
                .map(|p| p.0)
                .collect::<BTreeSet<_>>()
                .len(),
            3
        );
        assert_eq!(
            binding_targets
                .iter()
                .map(|p| p.1)
                .collect::<BTreeSet<_>>()
                .len(),
            3
        );

        let unchanged = a.frame().unwrap().clone();
        let not_a_button = a
            .run
            .as_ref()
            .unwrap()
            .text
            .as_ref()
            .unwrap()
            .lookup_view(a.activity, heading)
            .unwrap();
        let Value::TextView(label_view) = not_a_button else {
            panic!("missing live label");
        };
        assert_eq!(
            a.click(
                PortableViewHandle {
                    view: label_view,
                    ..real_early
                },
                128
            ),
            Err(Input(PortableInputError::InvalidHandle))
        );
        assert_eq!(
            a.click(action(&b, buttons[0]), 128),
            Err(Input(PortableInputError::InvalidHandle))
        );
        assert_eq!(a.frame(), Some(&unchanged));

        let mut results_seen = Vec::new();
        let mut on_click_callers = Vec::new();
        let mut invoke =
            |s: &mut PortableNestedInputSession<'_>, index: usize, caption: &str, expected: i32| {
                let handle = action(s, buttons[index]);
                let before_generation = generation(s);
                let event = s.click(handle, 128).unwrap();
                let caller = event
                    .trace
                    .iter()
                    .find(|trace| trace.selected.method == "setText")
                    .unwrap();
                assert_eq!(caller.caller.method, "onClick");
                on_click_callers.push(caller.caller.class.clone());
                assert_eq!(status_and_choice(s), (caption.to_owned(), expected));
                results_seen.push(caption.to_owned());
                assert_eq!(generation(s), before_generation + 1);
                assert_ne!(action(s, buttons[index]), handle);
                assert_eq!(
                    s.click(handle, 128),
                    Err(Input(PortableInputError::InvalidHandle))
                );
                event.steps
            };
        let full_steps = invoke(&mut a, 0, "Early slot picked", 1);
        assert_eq!(
            a.click(real_early, 128),
            Err(Input(PortableInputError::InvalidHandle))
        );
        assert_eq!(status_and_choice(&b), ("No time picked".into(), 0));

        let staged_late = action(&a, buttons[1]);
        let before_fuel = a.frame().unwrap().clone();
        let failed = a.click(staged_late, full_steps - 1);
        assert!(matches!(failed, Err(PortableError::Fuel { pc: 17, .. })));
        assert_eq!(a.frame(), Some(&before_fuel));
        assert_eq!(status_and_choice(&a), ("Early slot picked".into(), 1));
        assert_eq!(action(&a, buttons[1]), staged_late);
        invoke(&mut a, 1, "Late slot picked", 2);
        invoke(&mut a, 2, "No time picked", 0);
        invoke(&mut a, 0, "Early slot picked", 1);
        assert_eq!(on_click_callers.iter().collect::<BTreeSet<_>>().len(), 3);
        assert_eq!(status_and_choice(&b), ("No time picked".into(), 0));
        let b_late = action(&b, buttons[1]);
        b.click(b_late, 128).unwrap();
        assert_eq!(status_and_choice(&b), ("Late slot picked".into(), 2));
        assert_eq!(status_and_choice(&a), ("Early slot picked".into(), 1));
        let current = action(&a, buttons[0]);
        a.close();
        assert!(
            a.frame().is_none() && a.click(current, 128) == Err(Input(PortableInputError::Closed))
        );
        let mut cold = start();
        assert_eq!(status_and_choice(&cold), ("No time picked".into(), 0));
        assert_eq!(generation(&cold), 1);
        assert_eq!(
            cold.click(current, 128),
            Err(Input(PortableInputError::InvalidHandle))
        );
        assert_eq!(status_and_choice(&b), ("Late slot picked".into(), 2));
        assert_eq!(crate::apk_v2_digest::sha256(&bytes).unwrap(), expected);
        println!("WAVE62_CALLBACK_TEXT: {}", results_seen.join(" | "));
        println!("WAVE62_TYPED_BOUNDS: Early=(20,60) Late=(87,60), three unique live actions");
        println!(
            "WAVE62_TRANSACTION: late fuel refusal at return pc=17; field, text, frame and generation preserved; stale/foreign/cold/close checked"
        );
        println!(
            "WAVE62_WITHOUT_WIRE: public Daymark linker refusal and default nested-frame failure unchanged"
        );

        use crate::portable_nested_v1::{NestedHostError, NestedHostV1, decode_frame_v1};
        let mut host = NestedHostV1::new(start()).unwrap();
        let mut foreign = NestedHostV1::new(start()).unwrap();
        let decode = |h: &NestedHostV1<'_>| decode_frame_v1(h.frame_bytes().unwrap()).unwrap();
        let first = decode(&host);
        let status_index = 3;
        assert_eq!(first.leaves[status_index].caption, "No time picked");
        assert_eq!(
            first
                .leaves
                .iter()
                .filter(|leaf| leaf.action.is_some())
                .count(),
            3
        );
        assert_eq!(
            (
                first.leaves[1].rect.x,
                first.leaves[1].rect.y,
                first.leaves[2].rect.x,
                first.leaves[2].rect.y
            ),
            (20, 60, 87, 60)
        );
        assert!(matches!(
            first.click_packet(0, 128),
            Err(NestedHostError::Unroutable)
        ));
        assert!(matches!(
            first.click_packet(status_index, 128),
            Err(NestedHostError::Unroutable)
        ));
        let early_packet = first.click_packet(1, 128).unwrap();
        let foreign_packet = decode(&foreign).click_packet(1, 128).unwrap();
        let pristine = host.frame_bytes().unwrap().to_vec();
        assert_eq!(
            host.click_packet(&foreign_packet),
            Err(NestedHostError::ForeignOrStale)
        );
        assert_eq!(
            host.click_packet(&early_packet[..23]),
            Err(NestedHostError::InvalidEvent)
        );
        let mut unavailable = early_packet;
        unavailable[20..22].copy_from_slice(&17u16.to_be_bytes());
        assert_eq!(
            host.click_packet(&unavailable),
            Err(NestedHostError::Unroutable)
        );
        assert!(
            host.frame_bytes() == Some(pristine.as_slice()),
            "rejected event changed the prior publication"
        );

        let mut outcomes = Vec::new();
        for (label_index, expected) in [
            (1, "Early slot picked"),
            (2, "Late slot picked"),
            (4, "No time picked"),
            (1, "Early slot picked"),
        ] {
            let frame = decode(&host);
            let packet = frame.click_packet(label_index, 128).unwrap();
            if label_index == 2 {
                let live_bytes = host.frame_bytes().unwrap().to_vec();
                let budget = frame
                    .click_packet(label_index, (full_steps - 1) as u16)
                    .unwrap();
                assert!(matches!(
                    host.click_packet(&budget),
                    Err(NestedHostError::Vm(PortableError::Fuel { pc: 17, .. }))
                ));
                assert!(
                    host.frame_bytes() == Some(live_bytes.as_slice()),
                    "fuel refusal changed the prior publication"
                );
                assert_eq!(
                    decode(&host).leaves[status_index].caption,
                    "Early slot picked"
                );
            }
            let event = host.click_packet(&packet).unwrap();
            assert!(
                event
                    .trace
                    .iter()
                    .any(|e| e.caller.method == "onClick" && e.selected.method == "setText")
            );
            let next = decode(&host);
            assert_eq!(next.generation, frame.generation + 1);
            assert_eq!(next.leaves[status_index].caption, expected);
            outcomes.push(expected);
            let after = host.frame_bytes().unwrap().to_vec();
            assert_eq!(
                host.click_packet(&packet),
                Err(NestedHostError::ForeignOrStale)
            );
            assert!(
                host.frame_bytes() == Some(after.as_slice()),
                "a stale event changed the current publication"
            );
        }
        assert_eq!(
            decode(&foreign).leaves[status_index].caption,
            "No time picked"
        );
        foreign.click_packet(&foreign_packet).unwrap();
        assert_eq!(
            decode(&foreign).leaves[status_index].caption,
            "Early slot picked"
        );
        let generation_last = decode(&host);
        let packet_last = generation_last.click_packet(4, 128).unwrap();
        host.close();
        assert!(host.frame_bytes().is_none());
        assert_eq!(
            host.click_packet(&packet_last),
            Err(NestedHostError::Closed)
        );
        let mut new_host = NestedHostV1::new(start()).unwrap();
        assert_eq!(
            decode(&new_host).leaves[status_index].caption,
            "No time picked"
        );
        // The cold endpoint has generation 1 again, but cannot accept the
        // original endpoint's generation-1 action even with the same index.
        assert_eq!(decode(&new_host).generation, first.generation);
        assert_eq!(
            new_host.click_packet(&early_packet),
            Err(NestedHostError::ForeignOrStale)
        );

        let mut gated = start();
        let before = gated.frame().unwrap().clone();
        let original_action = action(&gated, buttons[1]);
        let forced = gated.click_with_publication(original_action, 128, |candidate| {
            let caption = candidate
                .leaves
                .iter()
                .find(|leaf| leaf.resource_id == Some(status))
                .unwrap();
            assert_eq!(caption.text, "Late slot picked"); // guest write actually staged
            assert_eq!(candidate.generation, before.generation + 1);
            Err::<(), _>(Input(PortableInputError::FrameRejected))
        });
        assert_eq!(forced, Err(Input(PortableInputError::FrameRejected)));
        assert_eq!(gated.frame(), Some(&before));
        assert_eq!(status_and_choice(&gated), ("No time picked".into(), 0));
        assert_eq!(action(&gated, buttons[1]), original_action);
        gated.click(original_action, 128).unwrap();
        assert_eq!(status_and_choice(&gated), ("Late slot picked".into(), 2));

        println!("WAVE63_TYPED_V1_CALLBACKS: {}", outcomes.join(" | "));
        println!(
            "WAVE63_ROUTE_GATES: actionless, bad packet, wrong endpoint, stale generation, fuel, close and cold proved"
        );
        println!(
            "WAVE63_PRECOMMIT: forced publication refusal saw staged guest text; before frame, route, decision and generation survived"
        );
        println!(
            "WAVE63_PRIVATE_ONLY: no worker route, SVG actions, original Daymark Activity, or Tk"
        );
    }

    #[cfg(windows)]
    mod wave64_test_pipe {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/owned_nested_tk/private_pipe.rs"
        ));
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires the exact original signed Daymark resource data and a configured withdrawn Tk test child"]
    fn original_signed_nested_guest_through_actual_withdrawn_tk_test_pipe() {
        use crate::portable_nested_v1::{NestedHostError, NestedHostV1, decode_frame_v1};
        use std::path::{Path, PathBuf};

        let env = |name: &str| std::env::var_os(format!("A64_WAVE64_{name}")).unwrap();
        let bytes = std::fs::read(env("APK")).unwrap();
        const PIN: &str = "a704dcbb8d060a23ff6eb26ff6f61ff74ada8c1ae22595a28ad252228f82f8fc";
        let expected: [u8; 32] =
            std::array::from_fn(|i| u8::from_str_radix(&PIN[2 * i..2 * i + 2], 16).unwrap());
        assert_eq!(bytes.len(), 12317);
        crate::verified_splits::inspect_verified_set(&[&bytes]).unwrap();
        assert_eq!(crate::apk_v2_digest::sha256(&bytes).unwrap(), expected);
        let id = |name: &str| u32::from_str_radix(&env(name).into_string().unwrap(), 16).unwrap();
        let buttons = [
            id("ID_EARLY_SLOT"),
            id("ID_LATE_SLOT"),
            id("ID_CLEAR_CHOICE"),
        ];
        let results = [
            id("STRING_EARLY_RESULT"),
            id("STRING_LATE_RESULT"),
            id("STRING_UNPICKED"),
        ];
        let unit = controlled_nested_listener_unit(
            id("LAYOUT_DAYMARK"),
            id("ID_STATUS"),
            buttons,
            results,
        );
        let program = link_owned_callback_with_literal_sibling(unit).unwrap();
        let table = crate::apk::read_resource_table(&bytes).unwrap();
        let vm = program
            .start_verified_nested_input(TAP_SCREEN, Some(table), 256, &bytes)
            .unwrap();
        let mut host = NestedHostV1::new(vm).unwrap();
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/owned_nested_tk/probe.py");
        let report = PathBuf::from(env("TK_REPORT"));
        assert!(!report.exists());
        let child =
            wave64_test_pipe::Probe::spawn(Path::new(&env("PYTHON")), &script, &report).unwrap();
        let decode = |h: &NestedHostV1<'_>| decode_frame_v1(h.frame_bytes().unwrap()).unwrap();
        let first = decode(&host);
        let first_early = first.click_packet(1, 128).unwrap();
        child.frame(host.frame_bytes().unwrap()).unwrap();

        for (step, (slot, expected_caption)) in [
            (1, "Early slot picked"),
            (1, "Early slot picked"), // child deliberately resends its retired real packet
            (2, "Early slot picked"), // real Late button, fuel exhausted at its return
            (2, "Late slot picked"),
            (4, "No time picked"),
            (1, "Early slot picked"),
        ]
        .into_iter()
        .enumerate()
        {
            let active = decode(&host);
            let before = host.frame_bytes().unwrap().to_vec();
            let packet = child
                .click()
                .expect("expected one private action from the Tk test child");
            let needed = if step == 1 {
                first_early
            } else {
                active
                    .click_packet(slot, if step == 2 { 8 } else { 128 })
                    .unwrap()
            };
            assert!(
                packet == needed,
                "Tk child did not send the current expected leaf action"
            );
            let next = host.click_packet(&packet);
            match step {
                1 => {
                    assert!(matches!(next, Err(NestedHostError::ForeignOrStale)));
                    assert!(host.frame_bytes() == Some(before.as_slice()));
                    child.refuse(b'S').unwrap();
                }
                2 => {
                    assert!(matches!(
                        next,
                        Err(NestedHostError::Vm(PortableError::Fuel { pc: 17, .. }))
                    ));
                    assert!(host.frame_bytes() == Some(before.as_slice()));
                    child.refuse(b'F').unwrap();
                }
                _ => {
                    let committed = next.unwrap();
                    assert!(committed.trace.iter().any(|t| t.caller.method == "onClick" && t.selected.method == "setText"));
                    assert_eq!(decode(&host).generation, active.generation + 1);
                    child.frame(host.frame_bytes().unwrap()).unwrap();
                }
            }
            assert_eq!(decode(&host).leaves[3].caption, expected_caption);
        }
        child
            .finish()
            .expect("Tk test child must return EOF and exit successfully");
        assert!(report.is_file());
        host.close();
        assert_eq!(crate::apk_v2_digest::sha256(&bytes).unwrap(), expected);
        println!(
            "WAVE64_REAL_TK: four genuine controlled guest commits and two precise server refusals"
        );
        println!(
            "WAVE64_TX: Rust rejected retired generation and late fuel after staged writes; old publication survived"
        );
        println!(
            "WAVE64_TEST_ONLY: one withdrawn Tk child killed/reaped on failure; no worker route or original Activity"
        );
    }

    const CAPTURED_LISTENER: &str = "Lcom/example/portablebutton/TapScreen$Counter;";

    fn portable_owned_object_int_callback() -> (PortableDexUnit, [u16; 2]) {
        let dex = crate::apk::read_classes_dex(TAP_APK).unwrap();
        let mut unit = dex::read_portable_unit(&dex).unwrap();
        let activity = unit.types.iter().position(|t| t == TAP_SCREEN).unwrap() as u16;
        let listener = unit.types.len() as u16;
        unit.types
            .extend([CAPTURED_LISTENER.into(), dex::PORTABLE_INTEGER.into()]);
        let root = unit
            .types
            .iter()
            .position(|t| t == ROOT)
            .unwrap_or_else(|| {
                unit.types.push(ROOT.into());
                unit.types.len() - 1
            }) as u16;
        let listener_interface = unit
            .classes
            .iter_mut()
            .find(|c| c.type_id == activity)
            .unwrap()
            .interface
            .take()
            .unwrap();
        let capture = unit.fields.len() as u16;
        unit.fields.push(dex::PortableFieldRef {
            owner: listener,
            name: "activity".into(),
            type_id: activity,
        });
        let root_ctor = unit
            .methods
            .iter()
            .position(|r| r.owner == root && r.name == "<init>")
            .unwrap_or_else(|| {
                unit.methods.push(dex::PortableMethodRef {
                    owner: root,
                    name: "<init>".into(),
                    params: 0,
                    returns: PortableReturn::Void,
                    param_kind: PortableParamKind::Ints,
                    bundle_param: false,
                });
                unit.methods.len() - 1
            }) as u16;
        let ctor = unit.methods.len() as u16;
        let (adjust, other, decimal) = (ctor + 1, ctor + 2, ctor + 3);
        for (owner, name, params, returns, param_kind) in [
            (
                listener,
                "<init>",
                0,
                PortableReturn::Void,
                PortableParamKind::Ints,
            ),
            (
                activity,
                "adjustOwned",
                2,
                PortableReturn::Int,
                PortableParamKind::OwnedObjectInt(activity),
            ),
            (
                activity,
                "adjustOwned",
                2,
                PortableReturn::Int,
                PortableParamKind::OwnedObjectInt(listener),
            ),
            (
                listener + 1,
                "toString",
                1,
                PortableReturn::String,
                PortableParamKind::Ints,
            ),
        ] {
            unit.methods.push(dex::PortableMethodRef {
                owner,
                name: name.into(),
                params,
                returns,
                param_kind,
                bundle_param: false,
            });
        }

        let screen = unit
            .classes
            .iter_mut()
            .find(|c| c.type_id == activity)
            .unwrap();
        let old_callback = screen.members.iter().position(|m| m.id == 6).unwrap();
        screen.members.remove(old_callback);
        // Match the real pinned compiler helper body, modulo the scoped
        // fixture's field ID. The expectable mutation is v1.count += v2.
        screen.members.extend([
            PortableMethod {
                id: adjust,
                flags: 0x1008,
                kind: PortableMethodKind::Static,
                outgoing: 0,
                body: dex::LifecycleMethod {
                    registers: 3,
                    incoming: 2,
                    code: vec![0x1052, 1, 0x20b0, 0x1059, 1, 0x000f],
                },
            },
            PortableMethod {
                id: other,
                flags: 8,
                kind: PortableMethodKind::Static,
                outgoing: 0,
                body: dex::LifecycleMethod {
                    registers: 2,
                    incoming: 2,
                    code: vec![0x010f],
                },
            },
        ]);
        unit.methods[6].owner = listener;
        unit.classes.push(dex::PortableClass {
            type_id: listener,
            super_type: root,
            interface: Some(listener_interface),
            flags: FINAL,
            fields: vec![dex::PortableField {
                id: capture,
                flags: 0,
                initial_int: None,
            }],
            members: vec![
                PortableMethod {
                    id: ctor,
                    flags: 0x10000,
                    kind: PortableMethodKind::Constructor,
                    outgoing: 1,
                    body: dex::LifecycleMethod {
                        registers: 1,
                        incoming: 1,
                        code: vec![0x1070, root_ctor, 0, 0x000e],
                    },
                },
                PortableMethod {
                    id: 6,
                    flags: PUBLIC,
                    kind: PortableMethodKind::Virtual,
                    outgoing: 2,
                    body: dex::LifecycleMethod {
                        registers: 4,
                        incoming: 2,
                        code: vec![
                            0x2054, capture, 0x0113, 5, // capture v0, delta v1
                            0x2071, adjust, 0x0010, 0x010a, 0x1071, decimal, 1, 0x010c, 0x206e, 4,
                            0x0013, 0x000e, // guest button receives actual result
                        ],
                    },
                },
            ],
        });
        let code = &mut patch(&mut unit, 7).body.code;
        assert_eq!(code[17..20], [0x206e, 3, 0x0012]);
        code.splice(
            17..20,
            [
                0x0022, listener, 0x1070, ctor, 0, 0x015b,
                capture, // save actual Activity v1 into listener v0
                0x206e, 3, 0x0002,
            ],
        );
        (unit, [adjust, other])
    }

    #[test]
    fn portable_owned_object_int_captured_callback_updates_only_its_actual_instance() {
        let (unit, _) = portable_owned_object_int_callback();
        let vm = link_owned_callback_with_literal_sibling(unit).unwrap();
        let mut a = vm.start_input_activity(TAP_SCREEN, None, 128).unwrap();
        let mut b = vm.start_input_activity(TAP_SCREEN, None, 128).unwrap();
        let first = a.handle().unwrap();
        let second = b.handle().unwrap();
        assert_eq!(b.frame(), BEFORE);
        let five = a.click(first, 128).unwrap();
        assert_eq!(five.text, "5");
        assert!(
            five.trace
                .iter()
                .any(|edge| edge.kind == DispatchKind::Static
                    && edge.caller.class == CAPTURED_LISTENER
                    && edge.selected.class == TAP_SCREEN
                    && edge.selected.method == "adjustOwned"
                    && edge.receiver.is_none())
        );
        let attached = a.run.objects[a.activity].fields.clone();
        // The helper has already executed by the last instruction. The failed
        // click still keeps the live field and frame unchanged.
        assert!(matches!(
            a.click(first, five.steps - 1),
            Err(PortableError::Fuel { .. })
        ));
        assert_eq!(a.run.objects[a.activity].fields, attached);
        assert_eq!(a.frame(), "5");
        assert_eq!(a.handle(), Some(first));
        assert_eq!(b.frame(), BEFORE);
        assert_eq!(b.click(second, 128).unwrap().text, "5");
        assert_eq!(a.click(first, 128).unwrap().text, "10");
        assert_eq!(b.frame(), "5");
        assert_eq!(
            vm.start_input_activity(TAP_SCREEN, None, 128)
                .unwrap()
                .frame(),
            BEFORE
        );
    }

    #[test]
    fn portable_owned_object_int_exact_parameter_is_linked_and_checked_before_execution() {
        let (unit, [actual, overload]) = portable_owned_object_int_callback();
        let mut missing = unit.clone();
        let undefined = missing.types.len() as u16;
        missing
            .types
            .push("Lcom/example/portablebutton/Unowned;".into());
        missing.methods[usize::from(overload)].param_kind =
            PortableParamKind::OwnedObjectInt(undefined);
        assert!(matches!(
            link_owned_callback_with_literal_sibling(missing),
            Err(PortableError::Link(_))
        ));
        let mut wrong_descriptor = unit.clone();
        let button = wrong_descriptor
            .types
            .iter()
            .position(|name| name == BUTTON)
            .unwrap() as u16;
        wrong_descriptor.methods[usize::from(actual)].param_kind =
            PortableParamKind::OwnedObjectInt(button);
        assert!(matches!(
            link_owned_callback_with_literal_sibling(wrong_descriptor),
            Err(PortableError::Link(_))
        ));
        let mut wrong_kind = unit.clone();
        patch(&mut wrong_kind, actual).kind = PortableMethodKind::Virtual;
        assert!(matches!(
            link_owned_callback_with_literal_sibling(wrong_kind),
            Err(PortableError::Link(_))
        ));

        let vm = link_owned_callback_with_literal_sibling(unit).unwrap();
        let mut session = vm.start_input_activity(TAP_SCREEN, None, 128).unwrap();
        let object = Value::Ref(session.activity);
        let listener = session.run.text.as_ref().unwrap().views[session.handle().unwrap().view]
            .listener
            .unwrap();
        let owned = |name: &str| vm.unit.types.iter().position(|ty| ty == name).unwrap() as u16;
        let signature = |ty| {
            vm.unit
                .methods
                .iter()
                .position(|r| {
                    r.name == "adjustOwned" && r.param_kind == PortableParamKind::OwnedObjectInt(ty)
                })
                .unwrap() as u16
        };
        let callback = vm
            .unit
            .methods
            .iter()
            .position(|r| r.owner == owned(CAPTURED_LISTENER) && r.name == "onClick")
            .unwrap() as u16;
        let external = vm
            .unit
            .methods
            .iter()
            .position(|r| r.owner == owned(TEXT_LITERAL) && r.name == "onCreate")
            .unwrap() as u16;
        let site = Site {
            method: callback,
            pc: 4,
            opcode: 0x71,
        };
        let unrelated_caller = Site {
            method: external,
            ..site
        };
        let arg = owned(TAP_SCREEN);
        let other_arg = owned(CAPTURED_LISTENER);
        let id = signature(arg);
        let distinct = signature(other_arg);
        assert_ne!(id, distinct);
        let fresh_object = session.run.new_object(arg).unwrap();
        assert_eq!(
            vm.invoke_owned_object_static(
                site,
                InvokeKind::Static,
                id,
                &[fresh_object, Value::Int(1)],
                &mut session.run,
                1
            ),
            Err(Runtime(
                "static object argument is uninitialized or not assignable"
            ))
        );
        assert_eq!(
            vm.invoke_owned_object_static(
                site,
                InvokeKind::Static,
                id,
                &[object, Value::Int(1)],
                &mut session.run,
                MAX_DEPTH
            ),
            Err(Runtime("call depth exhausted"))
        );
        let mut direct = |site, kind, id, incoming: &[Value]| {
            vm.invoke_owned_object_static(site, kind, id, incoming, &mut session.run, 1)
        };
        assert_eq!(
            direct(
                unrelated_caller,
                InvokeKind::Static,
                id,
                &[object, Value::Int(1)]
            ),
            Err(Runtime("method is not accessible"))
        );
        assert_eq!(
            direct(site, InvokeKind::Static, id, &[object]),
            Err(Runtime(
                "owned object-plus-int method requires two arguments"
            ))
        );
        assert_eq!(
            direct(
                site,
                InvokeKind::Static,
                id,
                &[Value::Ref(listener), Value::Int(1)]
            ),
            Err(Runtime(
                "static object argument is uninitialized or not assignable"
            ))
        );
        assert_eq!(
            direct(site, InvokeKind::Static, distinct, &[object, Value::Int(1)]),
            Err(Runtime(
                "static object argument is uninitialized or not assignable"
            ))
        );
        assert_eq!(
            direct(
                site,
                InvokeKind::Static,
                distinct,
                &[Value::Ref(listener), Value::Int(-9)]
            ),
            Ok(Some(Value::Int(-9)))
        );
        assert_eq!(
            direct(site, InvokeKind::Static, id, &[object, Value::Int(1)]),
            Ok(Some(Value::Int(1)))
        ); // no earlier failed or overload call mutated this Activity
    }

    #[test]
    fn portable_owned_object_int_bad_mode_access_or_arguments_preserve_callback_state() {
        let (unit, [target, _]) = portable_owned_object_int_callback();
        for (problem, error) in [
            (
                0,
                Runtime("static object argument is uninitialized or not assignable"),
            ),
            (1, Runtime("expected initialized i32")),
            (2, Runtime("method is not accessible")),
            (3, Runtime("expected owned object reference")),
        ] {
            let mut malformed = unit.clone();
            if problem == 2 {
                patch(&mut malformed, target).flags |= PRIVATE;
            } else {
                let code = &mut patch(&mut malformed, 6).body.code;
                match problem {
                    0 => code[6] = 0x0012, // listener object instead of captured Activity
                    1 => code[6] = 0x0030, // clicked Button instead of an integer
                    3 => {
                        code.splice(4..4, [0x0012]);
                    } // zero instead of owned Ref
                    _ => unreachable!(),
                }
            }
            let vm = link_owned_callback_with_literal_sibling(malformed).unwrap();
            let mut session = vm.start_input_activity(TAP_SCREEN, None, 128).unwrap();
            let handle = session.handle().unwrap();
            let fields = session.run.objects[session.activity].fields.clone();
            assert_eq!(&session.click(handle, 128).unwrap_err(), &error);
            assert_eq!(session.run.objects[session.activity].fields, fields);
            assert_eq!(session.frame(), BEFORE);
            assert_eq!(session.handle(), Some(handle));
        }
        let mut wrong_opcode = unit;
        patch(&mut wrong_opcode, 6).body.code[4] = 0x206e;
        let vm = link_owned_callback_with_literal_sibling(wrong_opcode).unwrap();
        let mut session = vm.start_input_activity(TAP_SCREEN, None, 128).unwrap();
        assert!(matches!(
            session.click(session.handle().unwrap(), 128),
            Err(PortableError::Unsupported(UnsupportedOp {
                reason: UnsupportedReason::DispatchKind,
                ..
            }))
        ));
        assert_eq!(session.frame(), BEFORE);
    }

    fn portable_owned_render_callback_unit(resource_text: bool) -> (PortableDexUnit, [u16; 2]) {
        let (mut unit, [adjust, _]) = portable_owned_object_int_callback();
        let owner = unit.methods[usize::from(adjust)].owner;
        let decimal = adjust + 2;
        let publish = unit.methods.len() as u16;
        let render = publish + 1;
        unit.methods.extend([
            dex::PortableMethodRef {
                owner,
                name: "publishOwned".into(),
                params: 1,
                returns: PortableReturn::Void,
                param_kind: PortableParamKind::OwnedObjectVoid(owner),
                bundle_param: false,
            },
            dex::PortableMethodRef {
                owner,
                name: "refreshSnapshot".into(),
                params: 0,
                returns: PortableReturn::Void,
                param_kind: PortableParamKind::Ints,
                bundle_param: false,
            },
        ]);
        let render_code = if resource_text {
            let array = unit.types.len() as u16;
            unit.types.push(dex::PORTABLE_OBJECT_ARRAY.into());
            let boxed = unit.methods.len() as u16;
            let format = boxed + 1;
            let integer = unit.methods[usize::from(decimal)].owner;
            unit.methods.extend([
                dex::PortableMethodRef {
                    owner: integer,
                    name: "valueOf".into(),
                    params: 1,
                    returns: PortableReturn::Integer,
                    param_kind: PortableParamKind::Ints,
                    bundle_param: false,
                },
                dex::PortableMethodRef {
                    owner,
                    name: "getString".into(),
                    params: 2,
                    returns: PortableReturn::String,
                    param_kind: PortableParamKind::IntObjectArray,
                    bundle_param: false,
                },
            ]);
            vec![
                0x5054, 0, // this.button
                0x0114, 0x0002, 0x7f03, // original ARSC format resource
                0x5252, 1, // this.count
                0x1071, boxed, 2, 0x020c, 0x1312, 0x3323, array, 0x0412, 0x024d, 0x0403, 0x306e,
                format, 0x0315, 0x010c, 0x206e, 4, 0x0010, 0x000e,
            ]
        } else {
            vec![
                0x5054, 0, 0x5152, 1, // actual button and count of this
                0x1071, decimal, 1, 0x010c, 0x206e, 4, 0x0010, 0x000e,
            ]
        };
        unit.classes
            .iter_mut()
            .find(|c| c.type_id == owner)
            .unwrap()
            .members
            .extend([
                PortableMethod {
                    id: publish,
                    flags: 0x1008,
                    kind: PortableMethodKind::Static,
                    outgoing: 1,
                    body: dex::LifecycleMethod {
                        registers: 1,
                        incoming: 1,
                        code: vec![0x1070, render, 0, 0x000e],
                    },
                },
                PortableMethod {
                    id: render,
                    flags: PRIVATE,
                    kind: PortableMethodKind::PrivateDirect,
                    outgoing: 3,
                    body: dex::LifecycleMethod {
                        registers: 6,
                        incoming: 1,
                        code: render_code,
                    },
                },
            ]);
        let listener = patch(&mut unit, 6);
        let captured_field = listener.body.code[1];
        listener.body.code = vec![
            0x2054,
            captured_field,
            0x0113,
            5,
            0x2071,
            adjust,
            0x0010, // intentionally ignore result
            0x2054,
            captured_field,
            0x1071,
            publish,
            0,
            0x000e,
        ];
        (unit, [publish, render])
    }

    #[test]
    fn portable_owned_render_static_then_private_dispatch_keeps_capture_and_transaction() {
        let (unit, _) = portable_owned_render_callback_unit(false);
        let vm = link_owned_callback_with_literal_sibling(unit).unwrap();
        let mut a = vm.start_input_activity(TAP_SCREEN, None, 128).unwrap();
        let mut b = vm.start_input_activity(TAP_SCREEN, None, 128).unwrap();
        let a_handle = a.handle().unwrap();
        let b_handle = b.handle().unwrap();
        let first = a.click(a_handle, 128).unwrap();
        assert_eq!(first.text, "5");
        assert!(
            first
                .trace
                .iter()
                .any(|edge| edge.kind == DispatchKind::Static
                    && edge.caller.class == CAPTURED_LISTENER
                    && edge.selected.method == "publishOwned"
                    && edge.receiver.is_none())
        );
        assert!(
            first
                .trace
                .iter()
                .any(|edge| edge.kind == DispatchKind::PrivateDirect
                    && edge.caller.class == TAP_SCREEN
                    && edge.caller.method == "publishOwned"
                    && edge.selected.method == "refreshSnapshot"
                    && edge.receiver.as_deref() == Some(TAP_SCREEN))
        );
        let fields = a.run.objects[a.activity].fields.clone();
        assert!(matches!(
            a.click(a_handle, first.steps - 1),
            Err(PortableError::Fuel { .. })
        ));
        assert_eq!(a.run.objects[a.activity].fields, fields);
        assert_eq!(a.frame(), "5");
        assert_eq!(a.handle(), Some(a_handle));
        assert_eq!(b.frame(), BEFORE);
        assert_eq!(b.click(b_handle, 128).unwrap().text, "5");
        assert_eq!(a.click(a_handle, 128).unwrap().text, "10");
        assert_eq!(b.frame(), "5");
        assert_eq!(
            vm.start_input_activity(TAP_SCREEN, None, 128)
                .unwrap()
                .frame(),
            BEFORE
        );
    }

    #[test]
    fn portable_owned_render_rejects_wrong_owner_kind_callers_and_values() {
        let (unit, [publish, render]) = portable_owned_render_callback_unit(false);
        let mut nonexistent = unit.clone();
        let missing = nonexistent.types.len() as u16;
        nonexistent
            .types
            .push("Lcom/example/portablebutton/NotOwned;".into());
        nonexistent.methods[usize::from(publish)].param_kind =
            PortableParamKind::OwnedObjectVoid(missing);
        assert!(matches!(
            link_owned_callback_with_literal_sibling(nonexistent),
            Err(PortableError::Link(_))
        ));
        let mut invalid_kind = unit.clone();
        patch(&mut invalid_kind, publish).kind = PortableMethodKind::PrivateDirect;
        assert!(matches!(
            link_owned_callback_with_literal_sibling(invalid_kind),
            Err(PortableError::Link(_))
        ));
        let mut public_direct = unit.clone();
        patch(&mut public_direct, render).flags = PUBLIC;
        assert!(matches!(
            link_owned_callback_with_literal_sibling(public_direct),
            Err(PortableError::Link(_))
        ));

        for scenario in 0..5 {
            let mut malformed = unit.clone();
            match scenario {
                0 => {
                    // same-package listener cannot call its sibling's private method
                    let code = &mut patch(&mut malformed, 6).body.code;
                    code[9] = 0x1070;
                    code[10] = render;
                }
                1 => patch(&mut malformed, publish).body.code[0] = 0x106e, // private target is not virtual
                2 => patch(&mut malformed, 6).body.code[11] = 2, // owned listener, wrong parameter class
                3 => {
                    patch(&mut malformed, publish)
                        .body
                        .code
                        .splice(..0, [0x0012]);
                } // null receiver
                4 => patch(&mut malformed, 6).body.code[9] = 0x106e, // owned void helper is static only
                _ => unreachable!(),
            }
            let vm = link_owned_callback_with_literal_sibling(malformed).unwrap();
            let mut session = vm.start_input_activity(TAP_SCREEN, None, 128).unwrap();
            let handle = session.handle().unwrap();
            let fields = session.run.objects[session.activity].fields.clone();
            let err = session.click(handle, 128).unwrap_err();
            match scenario {
                0 => assert_eq!(
                    err,
                    Runtime("private direct caller must be its declaring class")
                ),
                1 | 4 => assert!(matches!(
                    err,
                    PortableError::Unsupported(UnsupportedOp {
                        reason: UnsupportedReason::DispatchKind,
                        ..
                    })
                )),
                2 => assert_eq!(
                    err,
                    Runtime("static object argument is uninitialized or not assignable")
                ),
                3 => assert_eq!(err, Runtime("expected owned object reference")),
                _ => unreachable!(),
            }
            assert_eq!(session.run.objects[session.activity].fields, fields);
            assert_eq!(session.frame(), BEFORE);
            assert_eq!(session.handle(), Some(handle));
        }
    }

    #[test]
    fn portable_owned_render_declared_caller_and_ready_receiver_are_independent_checks() {
        let (mut unit, [publish, render]) = portable_owned_render_callback_unit(false);
        let parent = unit.methods[usize::from(render)].owner;
        let child = unit.types.len() as u16;
        unit.types
            .push("Lcom/example/portablebutton/TapScreenChild;".into());
        let parent_def = unit
            .classes
            .iter_mut()
            .find(|c| c.type_id == parent)
            .unwrap();
        parent_def.flags &= !FINAL;
        let ctor = unit.methods.len() as u16;
        unit.methods.push(dex::PortableMethodRef {
            owner: child,
            name: "<init>".into(),
            params: 0,
            returns: PortableReturn::Void,
            param_kind: PortableParamKind::Ints,
            bundle_param: false,
        });
        unit.classes.push(dex::PortableClass {
            type_id: child,
            super_type: parent,
            interface: None,
            flags: PUBLIC,
            fields: Vec::new(),
            members: vec![PortableMethod {
                id: ctor,
                flags: 0x10001,
                kind: PortableMethodKind::Constructor,
                outgoing: 1,
                body: dex::LifecycleMethod {
                    registers: 1,
                    incoming: 1,
                    code: vec![0x1070, 5, 0, 0x000e],
                },
            }],
        });
        let mut misowned = unit.clone();
        let alias = misowned.methods.len() as u16;
        misowned.methods.push(dex::PortableMethodRef {
            owner: child,
            ..misowned.methods[usize::from(render)].clone()
        });
        patch(&mut misowned, publish).body.code[1] = alias;
        assert!(matches!(
            link_owned_callback_with_literal_sibling(misowned),
            Err(PortableError::Link(_))
        ));
        let vm = PortableProgram::from_unit(unit).unwrap();
        let mut run = Execution::new(128, &vm.static_initializers);
        let fresh = run.new_object(child).unwrap();
        let direct_site = Site {
            method: publish,
            pc: 0,
            opcode: 0x70,
        };
        let static_site = Site {
            method: 6,
            pc: 9,
            opcode: 0x71,
        };
        let reference = vm.reference(render);
        assert_eq!(
            vm.invoke_private_direct(direct_site, reference, render, &[fresh], &mut run, 1),
            Err(Runtime(
                "private direct receiver is uninitialized or not assignable"
            ))
        );
        assert_eq!(
            vm.invoke_owned_object_static(
                static_site,
                InvokeKind::Static,
                publish,
                &[fresh],
                &mut run,
                1
            ),
            Err(Runtime(
                "static object argument is uninitialized or not assignable"
            ))
        );
        let mut ctor_frame = None;
        vm.invoke(
            direct_site,
            InvokeKind::Direct,
            ctor,
            &[fresh],
            &mut ctor_frame,
            &mut run,
            1,
        )
        .unwrap();
        let subclass_caller = Site {
            method: ctor,
            ..direct_site
        };
        assert_eq!(
            vm.invoke_private_direct(subclass_caller, reference, render, &[fresh], &mut run, 1),
            Err(Runtime("private direct caller must be its declaring class"))
        );
        // The declaring caller can select its private method on a Ready
        // subtype; it reaches the body, which cannot render outside a scene.
        let before = run.trace.len();
        assert!(
            vm.invoke_private_direct(direct_site, reference, render, &[fresh], &mut run, 1)
                .is_err()
        );
        assert!(
            run.trace[before..]
                .iter()
                .any(|edge| edge.kind == DispatchKind::PrivateDirect
                    && edge.receiver.as_deref()
                        == Some("Lcom/example/portablebutton/TapScreenChild;"))
        );
    }

    #[test]
    #[ignore = "supply the SHA-256 verified original Pocket Rally resources.arsc"]
    fn portable_owned_render_uses_pinned_format_through_real_captured_private_call() {
        let table = std::fs::read(std::env::var_os("A64_WAVE33_POCKET_ARSC").unwrap()).unwrap();
        let (unit, _) = portable_owned_render_callback_unit(true);
        let vm = link_owned_callback_with_literal_sibling(unit).unwrap();
        let mut session = vm
            .start_input_activity(TAP_SCREEN, Some(&table), 128)
            .unwrap();
        let click = session.handle().unwrap();
        let independent = vm
            .start_input_activity(TAP_SCREEN, Some(&table), 128)
            .unwrap();
        for oracle in ["Score: 5", "Score: 10"] {
            let report = session.click(click, 128).unwrap();
            assert_eq!(report.text, oracle);
            assert!(
                report
                    .trace
                    .iter()
                    .any(|edge| edge.kind == DispatchKind::PrivateDirect
                        && edge.selected.method == "refreshSnapshot")
            );
            assert_eq!(independent.frame(), BEFORE);
        }
        println!(
            "controlled captured Activity static accessor → private render: Score: 5 → Score: 10"
        );
    }

    fn portable_bundle_callback_unit(reject: bool) -> (PortableDexUnit, [u16; 3]) {
        let dex = crate::apk::read_classes_dex(TAP_APK).unwrap();
        let mut unit = dex::read_portable_unit(&dex).unwrap();
        let bundle = unit.types.iter().position(|ty| ty == BUNDLE).unwrap() as u16;
        let integer = unit.types.len() as u16;
        unit.types.push(dex::PORTABLE_INTEGER.into());
        let ctor = unit.methods.len() as u16;
        let (get, put, decimal) = (ctor + 1, ctor + 2, ctor + 3);
        for (owner, name, params, param_kind, returns) in [
            (
                bundle,
                "<init>",
                0,
                PortableParamKind::Ints,
                PortableReturn::Void,
            ),
            (
                bundle,
                "getInt",
                1,
                PortableParamKind::String,
                PortableReturn::Int,
            ),
            (
                bundle,
                "putInt",
                2,
                PortableParamKind::StringInt,
                PortableReturn::Void,
            ),
            (
                integer,
                "toString",
                1,
                PortableParamKind::Ints,
                PortableReturn::String,
            ),
        ] {
            unit.methods.push(dex::PortableMethodRef {
                owner,
                name: name.into(),
                params,
                param_kind,
                returns,
                bundle_param: false,
            });
        }
        let key = unit.strings.len() as u16;
        unit.strings.push("points".into());

        // A real cold event must take the null path and call Activity super.
        // If the VM synthesized a Bundle, this body would return before super.
        patch(&mut unit, 7)
            .body
            .code
            .splice(..0, [0x0238, 3, 0x000e]);
        let method = patch(&mut unit, 6);
        method.outgoing = 3;
        let end = method.body.code.len() - 1;
        let mut bytecode = vec![
            0x041a,
            key, // v4 = "points"
            0x0122,
            bundle,
            0x1070,
            ctor,
            1, // initialize Bundle v1
            0x0222,
            bundle,
            0x1070,
            ctor,
            2, // independently initialize v2
            0x0313,
            (-7i16) as u16,
            0x306e,
            put,
            0x0341, // v1.putInt(v4,-7)
        ];
        if reject {
            bytecode.extend([0x306e, put, 0x0241]); // a Bundle is not an int value
        }
        bytecode.extend([
            0x206e, get, 0x0042, 0x030a, 0x0338, 3, 0x000e, // v2.getInt(v4) must be zero
            0x206e, get, 0x0041, 0x030a, // v3 = v1.getInt(v4)
            0x1071, decimal, 3, 0x030c, // v3 = Integer.toString(v3)
            0x206e, 4, 0x0030, // button v0.setText(v3)
        ]);
        method.body.code.splice(end..end, bytecode);
        (unit, [ctor, get, put])
    }

    #[test]
    fn portable_guest_bundle_dex_proves_true_cold_null_and_independent_integer_values() {
        let (unit, _) = portable_bundle_callback_unit(false);
        let vm = link_owned_callback_with_literal_sibling(unit).unwrap();
        assert_eq!(vm.class_unit(TAP_SCREEN), Some(2));
        let mut session = vm.start_input_activity(TAP_SCREEN, None, 128).unwrap();
        let independent = vm.start_input_activity(TAP_SCREEN, None, 128).unwrap();
        let handle = session.handle().unwrap();
        assert_eq!(session.frame(), BEFORE);
        assert!(session.run.bundles.is_empty());
        assert!(
            session
                .start_trace()
                .iter()
                .any(|edge| edge.selected.class == ACTIVITY && edge.selected.method == "onCreate")
        );
        for _ in 0..2 {
            let report = session.click(handle, 128).unwrap();
            assert_eq!(report.text, "-7");
            let calls: Vec<_> = report
                .trace
                .iter()
                .filter(|edge| edge.selected.class == BUNDLE)
                .map(|edge| (edge.selected.method.as_str(), edge.kind))
                .collect();
            assert_eq!(
                calls,
                [
                    ("<init>", DispatchKind::Constructor),
                    ("<init>", DispatchKind::Constructor),
                    ("putInt", DispatchKind::Virtual),
                    ("getInt", DispatchKind::Virtual),
                    ("getInt", DispatchKind::Virtual),
                ]
            );
            assert_eq!(session.run.bundles.len(), 2);
            assert_eq!(independent.frame(), BEFORE);
            assert!(independent.run.bundles.is_empty());
        }
        session.close();
        assert!(session.run.bundles.is_empty());
        assert_eq!(
            vm.start_input_activity(TAP_SCREEN, None, 128)
                .unwrap()
                .frame(),
            BEFORE
        );
    }

    #[test]
    fn portable_guest_bundle_typed_defaults_presence_capacity_and_no_partial_update() {
        let (unit, [ctor, get, put]) = portable_bundle_callback_unit(false);
        let literal = unit.strings.iter().position(|s| s == "points").unwrap() as u32;
        let vm = PortableProgram::from_unit(unit).unwrap();
        let mut run = Execution::new(128, &vm.static_initializers);
        let site = Site {
            method: 6,
            pc: 0,
            opcode: 0x6e,
        };
        let key = Value::LiteralString(literal);
        let a = run.new_bundle().unwrap();
        let b = run.new_bundle().unwrap();
        assert_eq!(a.equals(b), Ok(false));
        assert_eq!(a.is_zero(), Ok(false));
        assert_eq!(
            vm.invoke_bundle(site, InvokeKind::Virtual, get, &[a, key], &mut run),
            Err(Runtime("expected initialized guest Bundle"))
        );
        assert!(
            vm.invoke_bundle(site, InvokeKind::Direct, ctor, &[Value::Null], &mut run)
                .is_err()
        );
        for bundle in [a, b] {
            vm.invoke_bundle(site, InvokeKind::Direct, ctor, &[bundle], &mut run)
                .unwrap();
        }
        assert!(
            vm.invoke_bundle(site, InvokeKind::Direct, ctor, &[a], &mut run)
                .is_err()
        );
        assert_eq!(
            vm.invoke_bundle(site, InvokeKind::Virtual, get, &[a, key], &mut run),
            Ok(Some(Value::Int(0)))
        );
        run.bundles[0]
            .entries
            .insert("points".into(), BundleEntry::Other);
        assert_eq!(
            vm.invoke_bundle(site, InvokeKind::Virtual, get, &[a, key], &mut run),
            Ok(Some(Value::Int(0)))
        );
        assert_eq!(
            vm.invoke_bundle(
                site,
                InvokeKind::Virtual,
                put,
                &[a, key, Value::Zero],
                &mut run
            ),
            Ok(None)
        );
        assert!(matches!(
            run.bundles[0].entries.get("points"),
            Some(BundleEntry::Int(0))
        ));
        assert!(!run.bundles[1].entries.contains_key("points"));
        run.strings = (0..MAX_BUNDLE_ENTRIES)
            .map(|i| format!("point{i}"))
            .chain([String::from("Points"), "x".repeat(MAX_BUNDLE_KEY_BYTES + 1)])
            .collect();
        for i in 0..MAX_BUNDLE_ENTRIES - 1 {
            let entry = Value::ResolvedString(i);
            assert_eq!(
                vm.invoke_bundle(
                    site,
                    InvokeKind::Virtual,
                    put,
                    &[a, entry, Value::Int(i as i32)],
                    &mut run
                ),
                Ok(None)
            );
        }
        assert_eq!(
            vm.invoke_bundle(
                site,
                InvokeKind::Virtual,
                put,
                &[a, Value::ResolvedString(MAX_BUNDLE_ENTRIES), Value::Int(9)],
                &mut run
            ),
            Err(Runtime("Bundle integer entry budget exhausted"))
        );
        assert_eq!(
            vm.invoke_bundle(
                site,
                InvokeKind::Virtual,
                put,
                &[
                    a,
                    Value::ResolvedString(MAX_BUNDLE_ENTRIES + 1),
                    Value::Int(9)
                ],
                &mut run
            ),
            Err(Runtime("Bundle integer key budget exhausted"))
        );
        assert!(
            vm.invoke_bundle(
                site,
                InvokeKind::Static,
                put,
                &[a, key, Value::Int(9)],
                &mut run
            )
            .is_err()
        );
        assert!(
            vm.invoke_bundle(site, InvokeKind::Virtual, put, &[a, key, b], &mut run)
                .is_err()
        );
        assert!(
            vm.invoke_bundle(site, InvokeKind::Virtual, get, &[a, Value::Null], &mut run)
                .is_err()
        );
        assert_eq!(run.bundles[0].entries.len(), MAX_BUNDLE_ENTRIES);
        assert!(matches!(
            run.bundles[0].entries.get("points"),
            Some(BundleEntry::Int(0))
        ));
        assert_eq!(
            vm.invoke_bundle(
                site,
                InvokeKind::Virtual,
                put,
                &[a, key, Value::Int(i32::MIN)],
                &mut run
            ),
            Ok(None)
        );
        assert_eq!(
            vm.invoke_bundle(site, InvokeKind::Virtual, get, &[a, key], &mut run),
            Ok(Some(Value::Int(i32::MIN)))
        );
        assert_eq!(
            vm.invoke_bundle(
                site,
                InvokeKind::Virtual,
                get,
                &[a, Value::ResolvedString(MAX_BUNDLE_ENTRIES)],
                &mut run
            ),
            Ok(Some(Value::Int(0)))
        ); // case-sensitive distinct key
        for _ in 2..MAX_OBJECTS {
            run.new_bundle().unwrap();
        }
        assert_eq!(run.new_bundle(), Err(Runtime("object budget exhausted")));
        assert_eq!(run.bundles.len(), MAX_OBJECTS);
    }

    #[test]
    fn portable_guest_bundle_bad_callback_rolls_back_and_saved_state_remains_unmodeled() {
        let (unit, [_, get, _]) = portable_bundle_callback_unit(true);
        let mut mismatched = unit.clone();
        mismatched.methods[usize::from(get)].owner =
            mismatched.types.iter().position(|ty| ty == BUTTON).unwrap() as u16;
        assert!(matches!(
            link_owned_callback_with_literal_sibling(mismatched),
            Err(PortableError::Link(_))
        ));
        let mut unsupported_save = unit.clone();
        let activity = unsupported_save
            .types
            .iter()
            .position(|ty| ty == ACTIVITY)
            .unwrap() as u16;
        unsupported_save.methods.push(dex::PortableMethodRef {
            owner: activity,
            name: "onSaveInstanceState".into(),
            params: 1,
            returns: PortableReturn::Void,
            param_kind: PortableParamKind::Bundle,
            bundle_param: true,
        });
        assert!(matches!(
            link_owned_callback_with_literal_sibling(unsupported_save),
            Err(PortableError::Link(_))
        ));

        let vm = link_owned_callback_with_literal_sibling(unit).unwrap();
        let mut session = vm.start_input_activity(TAP_SCREEN, None, 128).unwrap();
        let handle = session.handle().unwrap();
        let fields = session.run.objects[session.activity].fields.clone();
        for _ in 0..2 {
            assert_eq!(
                session.click(handle, 128),
                Err(Runtime("expected initialized i32"))
            );
            assert_eq!(session.run.objects[session.activity].fields, fields);
            assert_eq!(session.frame(), BEFORE);
            assert_eq!(session.handle(), Some(handle));
            assert!(session.run.bundles.is_empty());
        }
    }

    fn portable_formatted_callback_unit(resource: u32, store: &[u16]) -> PortableDexUnit {
        let dex = crate::apk::read_classes_dex(TAP_APK).unwrap();
        let mut unit = dex::read_portable_unit(&dex).unwrap();
        let inherited = unit.types.iter().position(|ty| ty == TAP_SCREEN).unwrap() as u16;
        let integer = unit.types.len() as u16;
        let array = integer + 1;
        unit.types.extend([
            dex::PORTABLE_INTEGER.into(),
            dex::PORTABLE_OBJECT_ARRAY.into(),
        ]);
        let boxed = unit.methods.len() as u16;
        let formatted = boxed + 1;
        unit.methods.extend([
            dex::PortableMethodRef {
                owner: integer,
                name: "valueOf".into(),
                params: 1,
                returns: PortableReturn::Integer,
                param_kind: PortableParamKind::Ints,
                bundle_param: false,
            },
            dex::PortableMethodRef {
                owner: inherited,
                name: "getString".into(),
                params: 2,
                returns: PortableReturn::String,
                param_kind: PortableParamKind::IntObjectArray,
                bundle_param: false,
            },
        ]);

        // Keep the fixture's original count update and first text write.
        let callback = patch(&mut unit, 6);
        callback.outgoing = 3;
        let end = callback.body.code.len() - 1;
        let mut render = vec![
            0x3152, 1, // iget v1, v3, count
            0x1071, boxed, 1, 0x010c, // v1 = Integer.valueOf(v1)
            0x1212, 0x2223, array, // v2 = new Object[v2 = 1]
        ];
        render.extend_from_slice(store);
        render.extend([
            0x0414,
            resource as u16,
            (resource >> 16) as u16,
            0x306e,
            formatted,
            0x0243,
            0x010c, // v1 = v3.getString(v4, v2)
            0x206e,
            4,
            0x0010, // v0.setText(v1)
        ]);
        callback.body.code.splice(end..end, render);
        unit
    }

    fn link_owned_callback_with_literal_sibling(unit: PortableDexUnit) -> Result<PortableProgram> {
        // Relocate the modeled array type and method references through the
        // ordinary multi-DEX linker, including a distinct harmless first unit.
        let sibling_dex = crate::apk::read_classes_dex(LITERAL_APK).unwrap();
        let sibling = dex::read_portable_unit_for_link(&sibling_dex).unwrap();
        let linked =
            link_portable_units(&[(1, sibling), (2, unit)]).map_err(PortableError::Link)?;
        PortableProgram::from_linked(linked.unit, linked.class_units)
    }

    fn portable_formatted_callback(resource: u32, store: &[u16]) -> PortableProgram {
        let unit = portable_formatted_callback_unit(resource, store);
        let vm = link_owned_callback_with_literal_sibling(unit).unwrap();
        assert_eq!(vm.class_unit(TAP_SCREEN), Some(2));
        vm
    }

    #[test]
    fn portable_formatted_resource_wrong_owner_or_boxing_opcode_rejects() {
        const STORE: &[u16] = &[0x0412, 0x014d, 0x0402];
        let unit = portable_formatted_callback_unit(0x7f010001, STORE);
        let mut unrelated = unit.clone();
        let button = unrelated.types.iter().position(|ty| ty == BUTTON).unwrap() as u16;
        unrelated.methods.last_mut().unwrap().owner = button;
        assert!(matches!(
            link_owned_callback_with_literal_sibling(unrelated),
            Err(PortableError::Link(_))
        ));
        let mut wrong_boxing_opcode = unit;
        let body = &mut patch(&mut wrong_boxing_opcode, 6).body.code;
        let pc = body.iter().position(|&op| op == 0x1071).unwrap();
        body[pc] = 0x106e;
        let vm = link_owned_callback_with_literal_sibling(wrong_boxing_opcode).unwrap();
        let table = crate::apk::read_resource_table(RESOURCE_A).unwrap();
        let mut session = vm
            .start_input_activity(TAP_SCREEN, Some(table), 128)
            .unwrap();
        assert!(matches!(
            session.click(session.handle().unwrap(), 128),
            Err(PortableError::Unsupported(UnsupportedOp {
                opcode: 0x6e,
                reason: UnsupportedReason::DispatchKind,
                ..
            }))
        ));
        assert_eq!(session.frame(), BEFORE);
    }

    #[test]
    fn portable_formatted_resource_arrays_are_initialized_bounded_and_isolated() {
        let initializers = BTreeMap::new();
        let mut first = Execution::new(128, &initializers);
        let second = &mut Execution::new(128, &initializers);
        let a = first.new_object_array(2).unwrap();
        let b = first.new_object_array(2).unwrap();
        let c = second.new_object_array(2).unwrap();
        assert_ne!(a, b);
        assert_eq!(a, c); // arena indices are local, not shared objects
        assert_eq!(first.object_arrays, [vec![None; 2], vec![None; 2]]);
        let cached = first.boxed_int(-128).unwrap();
        assert_eq!(first.boxed_int(-128).unwrap(), cached);
        assert_ne!(first.boxed_int(128).unwrap(), first.boxed_int(128).unwrap());
        for (array, index, value) in [
            (a, -1, cached),
            (a, 2, cached),
            (a, 0, Value::Int(7)),
            (a, 0, Value::BoxedInt(99)),
            (Value::Null, 0, cached),
        ] {
            assert!(first.put_object_array(array, index, value).is_err());
            assert_eq!(first.object_arrays, [vec![None; 2], vec![None; 2]]);
        }
        first.put_object_array(a, 1, cached).unwrap();
        assert_eq!(first.object_arrays, [vec![None, Some(0)], vec![None; 2]]);
        assert_eq!(second.object_arrays, [vec![None; 2]]);
        first.put_object_array(a, 1, Value::Null).unwrap();
        assert_eq!(first.object_arrays, [vec![None; 2], vec![None; 2]]);
        assert!(first.new_object_array(-1).is_err());
        assert!(
            first
                .new_object_array(MAX_RESOURCE_FORMAT_ARGS as i32 + 1)
                .is_err()
        );
        let count = first.object_arrays.len() + first.boxed_ints.len();
        for _ in count..MAX_OBJECTS {
            first.new_object_array(0).unwrap();
        }
        assert!(matches!(
            first.new_object_array(0),
            Err(Runtime("object budget exhausted"))
        ));
        assert_eq!(first.boxed_int(-128).unwrap(), cached);
        assert!(matches!(
            first.boxed_int(128),
            Err(Runtime("object budget exhausted"))
        ));
    }

    #[test]
    fn portable_formatted_resource_wrong_type_or_slot_rolls_back_click() {
        const STORE: &[u16] = &[0x0412, 0x014d, 0x0402];
        let table = crate::apk::read_resource_table(RESOURCE_A).unwrap();
        for (res, resources, store, expected) in [
            (
                0x7f010001,
                Some(table),
                &[][..],
                Runtime("resource format requires boxed integer arguments"),
            ),
            (
                0x7f010001,
                Some(table),
                &[0x1412, 0x014d, 0x0402][..],
                Runtime("formatted resource Object[] index outside bounds"),
            ),
            (
                0x7f010001,
                Some(table),
                &[0x1412, 0x044d, 0x0402][..],
                Runtime("expected initialized reference or null"),
            ),
            (
                0x7f010001,
                Some(table),
                &[0x0412, 0x004d, 0x0402][..],
                Runtime("formatted resource Object[] expects boxed integers or null"),
            ),
            (
                0x7f010001,
                None,
                STORE,
                PortableError::Text(PortableTextError::MissingResourceTable),
            ),
            (
                0x7f01007f,
                Some(table),
                STORE,
                PortableError::Text(PortableTextError::InvalidResource(0x7f01007f)),
            ),
        ] {
            let vm = portable_formatted_callback(res, store);
            let mut session = vm.start_input_activity(TAP_SCREEN, resources, 128).unwrap();
            let handle = session.handle().unwrap();
            let fields = session.run.objects[session.activity].fields.clone();
            for _ in 0..2 {
                assert_eq!(&session.click(handle, 128).unwrap_err(), &expected);
                assert_eq!(session.frame(), BEFORE);
                assert_eq!(session.handle(), Some(handle));
                assert_eq!(session.run.objects[session.activity].fields, fields);
                assert!(session.run.object_arrays.is_empty());
                assert!(session.run.boxed_ints.is_empty());
            }
        }
    }

    #[test]
    #[ignore = "supply hash-verified original owned Pocket Rally resources.arsc"]
    fn portable_formatted_resource_executes_with_pinned_pocket_rally_table() {
        let path = std::env::var_os("A64_WAVE33_POCKET_ARSC").unwrap();
        let table = std::fs::read(path).unwrap();
        let vm = portable_formatted_callback(0x7f030002, &[0x0412, 0x014d, 0x0402]);
        let mut session = vm
            .start_input_activity(TAP_SCREEN, Some(&table), 128)
            .unwrap();
        let other = vm
            .start_input_activity(TAP_SCREEN, Some(&table), 128)
            .unwrap();
        let handle = session.handle().unwrap();
        assert_eq!(session.frame(), BEFORE);
        for oracle in ["Score: 1", "Score: 2"] {
            let out = session.click(handle, 128).unwrap();
            assert_eq!(out.text, oracle);
            assert_eq!(
                out.trace
                    .iter()
                    .filter(|edge| edge.selected.class == dex::PORTABLE_INTEGER
                        && edge.selected.method == "valueOf"
                        && edge.kind == DispatchKind::Static)
                    .count(),
                1
            );
            assert_eq!(
                out.trace
                    .iter()
                    .filter(|edge| edge.selected.class == TAP_SCREEN
                        && edge.selected.method == "getString"
                        && edge.kind == DispatchKind::Virtual)
                    .count(),
                1
            );
            assert_eq!(session.handle(), Some(handle));
            assert_eq!(other.frame(), BEFORE);
        }
        assert_eq!(
            vm.start_input_activity(TAP_SCREEN, Some(&table), 128)
                .unwrap()
                .frame(),
            BEFORE
        );
        println!("controlled typed guest callback with Pocket Rally ARSC: Score: 1 -> Score: 2");
    }

    fn portable_text_resource_callback(resource: u32) -> PortableProgram {
        let dex = crate::apk::read_classes_dex(TAP_APK).unwrap();
        let mut unit = dex::read_portable_unit(&dex).unwrap();
        let method = portable_text_resource_method(&mut unit);
        let callback = &mut patch(&mut unit, 6).body.code;
        let end = callback.len() - 1;
        // The original callback first writes both its count and CharSequence;
        // resource setText now runs on that same Button through TextView owner.
        callback.splice(
            end..end,
            [
                0x0414,
                resource as u16,
                (resource >> 16) as u16,
                0x206e,
                method,
                0x0040,
            ],
        );
        PortableProgram::from_unit(unit).unwrap()
    }

    #[test]
    fn portable_text_resource_invalid_missing_or_wrong_type_rolls_back_guest_callback() {
        const ID: u32 = 0x7f010001;
        let table = crate::apk::read_resource_table(RESOURCE_A).unwrap();
        let mut wrong_type = table.to_vec();
        let string_type: Vec<_> = "string".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let layout_type: Vec<_> = "layout".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let pos = wrong_type
            .windows(string_type.len())
            .position(|bytes| bytes == string_type)
            .expect("fixture type-name pool contains UTF-16 string type");
        wrong_type[pos..pos + string_type.len()].copy_from_slice(&layout_type);

        for (id, resources, expected) in [
            (ID, None, PortableTextError::MissingResourceTable),
            (
                0x7f01007f,
                Some(table),
                PortableTextError::InvalidResource(0x7f01007f),
            ),
            (
                ID,
                Some(wrong_type.as_slice()),
                PortableTextError::InvalidResource(ID),
            ),
        ] {
            let vm = portable_text_resource_callback(id);
            let mut session = vm.start_input_activity(TAP_SCREEN, resources, 128).unwrap();
            let handle = session.handle().unwrap();
            let fields = session.run.objects[session.activity].fields.clone();
            for _ in 0..2 {
                assert_eq!(
                    session.click(handle, 128),
                    Err(PortableError::Text(expected.clone()))
                );
                assert_eq!(session.frame(), BEFORE);
                assert_eq!(session.run.objects[session.activity].fields, fields);
                let scene = session.run.text.as_ref().unwrap();
                assert_eq!(
                    scene.views[scene.attached.unwrap()].text.as_deref(),
                    Some(BEFORE)
                );
                assert_eq!(session.handle(), Some(handle));
            }
        }

        let vm = portable_text_resource_callback(ID);
        let mut session = vm
            .start_input_activity(TAP_SCREEN, Some(table), 128)
            .unwrap();
        let handle = session.handle().unwrap();
        assert_eq!(session.click(handle, 128).unwrap().text, "Café 58 ☀ <a>& A");
    }

    #[test]
    fn portable_text_resource_setter_budget_does_not_replace_text_on_rejection() {
        let vm = portable_text_resource_callback(0x7f010001);
        let table = crate::apk::read_resource_table(RESOURCE_A).unwrap();
        let mut session = vm
            .start_input_activity(TAP_SCREEN, Some(table), 128)
            .unwrap();
        session.run.click_activity = Some(session.activity);
        let view = session.run.text.as_ref().unwrap().attached.unwrap();
        let site = Site {
            method: 6,
            pc: 28,
            opcode: 0x6e,
        };
        let method = (vm.unit.methods.len() - 1) as u16;
        for _ in 0..MAX_TEXT_RESOURCE_SETS {
            vm.invoke_text(
                site,
                TextCall::SetTextResource,
                method,
                &[Value::TextView(view), Value::Int(0x7f010001)],
                &mut session.run,
            )
            .unwrap();
        }
        assert_eq!(
            vm.invoke_text(
                site,
                TextCall::SetTextResource,
                method,
                &[Value::TextView(view), Value::Int(0x7f010000)],
                &mut session.run
            ),
            Err(PortableError::Text(PortableTextError::TextLimit))
        );
        assert_eq!(
            session.run.text.as_ref().unwrap().views[view]
                .text
                .as_deref(),
            Some("Café 58 ☀ <a>& A")
        );
        assert_eq!(session.run.resource_text_sets, MAX_TEXT_RESOURCE_SETS);
        assert!(session.run.strings.is_empty());
        // A new event gets its own budget; it doesn't inherit scratch work.
        let handle = session.handle().unwrap();
        assert_eq!(session.click(handle, 128).unwrap().text, "Café 58 ☀ <a>& A");
        assert_eq!(session.run.resource_text_sets, 1);
    }

    #[test]
    fn signed_text_actual_activity_and_each_sdk_call_are_executed() {
        let dex = crate::apk::read_classes_dex(LITERAL_APK).unwrap();
        let vm = PortableProgram::from_dex(&dex).unwrap();
        let out = vm.run_text_activity(TEXT_LITERAL, None, 9).unwrap();
        assert_eq!(
            out.text,
            "Ch\u{e0}o th\u{1ebf} gi\u{1edb}i \u{2600} <tag>& \"7R\""
        );
        assert_eq!(out.steps, 9);
        let names: Vec<_> = out
            .trace
            .iter()
            .map(|edge| (edge.pc, edge.selected.method.as_str()))
            .collect();
        assert_eq!(
            names,
            [
                (0, "<init>"),
                (0, "onCreate"),
                (5, "<init>"),
                (10, "setText"),
                (13, "setContentView")
            ]
        );
        assert!(matches!(
            vm.run_text_activity(TEXT_LITERAL, None, 8),
            Err(PortableError::Fuel { .. })
        ));
    }

    #[test]
    fn resource_selected_by_actual_guest_id_and_typed_move_result() {
        let dex = crate::apk::read_classes_dex(RESOURCE_A).unwrap();
        assert_eq!(dex, crate::apk::read_classes_dex(RESOURCE_B).unwrap());
        let vm = PortableProgram::from_dex(&dex).unwrap();
        for (apk, expected) in [
            (RESOURCE_A, "Caf\u{e9} 58 \u{2600} <a>& A"),
            (RESOURCE_B, "Ch\u{e0}o 73 \u{2602} <b>& B"),
        ] {
            let table = crate::apk::read_resource_table(apk).unwrap();
            let out = vm
                .run_text_activity(TEXT_RESOURCE, Some(table), 11)
                .unwrap();
            assert_eq!(out.text, expected);
            assert_eq!(out.steps, 11);
            assert!(
                out.trace
                    .iter()
                    .any(|e| e.pc == 11 && e.selected.method == "getString")
            );
        }
        assert_eq!(
            vm.run_text_activity(TEXT_RESOURCE, None, 11),
            Err(PortableError::Text(PortableTextError::MissingResourceTable))
        );
        let table = crate::apk::read_resource_table(WRONG_RESOURCE).unwrap();
        assert_eq!(
            vm.run_text_activity(TEXT_RESOURCE, Some(table), 11),
            Err(PortableError::Text(PortableTextError::InvalidResource(
                0x7f010001
            )))
        );

        let mut unit = dex::read_portable_unit(&dex).unwrap();
        patch(&mut unit, 6).body.code[14] = 0x000a; // scalar move-result cannot copy String
        let vm = PortableProgram::from_unit(unit).unwrap();
        assert!(
            vm.run_text_activity(
                TEXT_RESOURCE,
                Some(crate::apk::read_resource_table(RESOURCE_A).unwrap()),
                128
            )
            .is_err()
        );
    }

    #[test]
    fn uninitialized_misbound_detached_or_unset_text_cannot_publish() {
        let unmounted = crate::apk::read_classes_dex(NONATTACHED_APK).unwrap();
        let vm = PortableProgram::from_dex(&unmounted).unwrap();
        assert_eq!(
            vm.run_text_activity(TEXT_LITERAL, None, 128),
            Err(PortableError::Text(PortableTextError::MissingAttachment))
        );

        let dex = crate::apk::read_classes_dex(LITERAL_APK).unwrap();
        let u = dex::read_portable_unit(&dex).unwrap();
        for (pc, word) in [
            (7, 0x0022),
            (11, 6),
            (12, 0x0020),
            (15, 0x0022),
            (9, 0xffff),
        ] {
            let mut u = u.clone();
            patch(&mut u, 5).body.code[pc] = word;
            let vm = PortableProgram::from_unit(u).unwrap();
            assert!(
                vm.run_text_activity(TEXT_LITERAL, None, 128).is_err(),
                "accepted mutation at {pc}"
            );
        }
        let mut no_constructor = u.clone();
        patch(&mut no_constructor, 5).body.code[5..8].fill(0);
        let vm = PortableProgram::from_unit(no_constructor).unwrap();
        assert!(vm.run_text_activity(TEXT_LITERAL, None, 128).is_err());

        let mut missing = u;
        patch(&mut missing, 5).body.code[10..13].fill(0);
        let vm = PortableProgram::from_unit(missing).unwrap();
        assert_eq!(
            vm.run_text_activity(TEXT_LITERAL, None, 128),
            Err(PortableError::Text(PortableTextError::MissingText))
        );
    }

    #[test]
    fn literal_pool_and_jumbo_provenance_and_xml_limits() {
        let dex = crate::apk::read_classes_dex(LITERAL_APK).unwrap();
        let mut u = dex::read_portable_unit(&dex).unwrap();
        patch(&mut u, 5).body.code.splice(8..10, [0x001b, 1, 0]);
        u.strings[1] = "literal from adjusted pool".into();
        let vm = PortableProgram::from_unit(u.clone()).unwrap();
        assert_eq!(
            vm.run_text_activity(TEXT_LITERAL, None, 128).unwrap().text,
            "literal from adjusted pool"
        );

        for (text, err) in [
            ("nul\0text".into(), PortableTextError::InvalidText),
            ("h".repeat(MAX_TEXT_BYTES + 1), PortableTextError::TextLimit),
        ] {
            let mut u = u.clone();
            u.strings[1] = text;
            let vm = PortableProgram::from_unit(u).unwrap();
            assert_eq!(
                vm.run_text_activity(TEXT_LITERAL, None, 128),
                Err(PortableError::Text(err))
            );
        }
    }

    const TAP_SCREEN: &str = "Lcom/example/portablebutton/TapScreen;";
    const TAP_APK: &[u8] =
        include_bytes!("../fixtures/portable_button/portable-button-taps-v2.apk");
    const NO_LISTENER_APK: &[u8] =
        include_bytes!("../fixtures/portable_button/portable-button-no-listener-v2.apk");
    const DETACHED_APK: &[u8] =
        include_bytes!("../fixtures/portable_button/portable-button-detached-v2.apk");
    const BEFORE: &str = "0 \u{b7} Ch\u{1edd} <tap>&";
    const FIRST: &str = "1 \u{b7} Ch\u{1ea1}m \u{2600} <one>&";
    const SECOND: &str = "2 \u{b7} Xong \u{2602} <two>&";

    fn input_program(apk: &[u8]) -> PortableProgram {
        let dex = crate::apk::read_classes_dex(apk).unwrap();
        PortableProgram::from_dex(&dex).unwrap()
    }

    #[test]
    fn actual_signed_button_callback_uses_persistent_owned_fields() {
        let vm = input_program(TAP_APK);
        let mut session = vm.start_input_activity(TAP_SCREEN, None, 13).unwrap();
        assert_eq!(session.start_steps(), 13);
        assert!(
            session
                .start_trace()
                .iter()
                .any(|e| e.pc == 0x11 && e.selected.method == "setOnClickListener")
        );
        assert_eq!(session.frame(), BEFORE);
        let h = session.handle().unwrap();
        for (expected, steps) in [(FIRST, 13), (SECOND, 12), (SECOND, 8)] {
            let got = session.click(h, steps).unwrap();
            assert_eq!((got.text.as_str(), got.steps), (expected, steps));
            assert_eq!(session.frame(), expected);
            assert_eq!(session.handle(), Some(h));
            if steps > 8 {
                assert!(got.trace.iter().any(|e| e.pc == 0x16
                    && e.caller.method == "onClick"
                    && e.selected.method == "setText"));
            } else {
                assert!(got.trace.is_empty());
            }
        }
    }

    #[test]
    fn session_scoping_view_identity_and_close_do_not_forge_input() {
        let vm = input_program(TAP_APK);
        let mut one = vm.start_input_activity(TAP_SCREEN, None, 128).unwrap();
        let two = vm.start_input_activity(TAP_SCREEN, None, 128).unwrap();
        let h = one.handle().unwrap();
        for bad in [
            two.handle().unwrap(),
            PortableViewHandle {
                view: h.view + 1,
                ..h
            },
            PortableViewHandle {
                generation: h.generation + 1,
                ..h
            },
        ] {
            assert_eq!(
                one.click(bad, 128),
                Err(Input(PortableInputError::InvalidHandle))
            );
            assert_eq!(one.frame(), BEFORE);
        }
        assert_eq!(two.frame(), BEFORE);
        // The registered callback tests the field against the actual host
        // delivered Button; a distinct null/foreign field cannot match.
        one.run.objects[one.activity].fields.insert(0, Value::Null);
        let ignored = one.click(h, 128).unwrap();
        assert_eq!((ignored.text.as_str(), ignored.steps), (BEFORE, 3));
        one.close();
        assert_eq!(one.handle(), None);
        assert_eq!(one.click(h, 128), Err(Input(PortableInputError::Closed)));
        assert_eq!(one.frame(), BEFORE);
    }

    #[test]
    fn rejected_click_rolls_back_field_and_text_even_after_guest_writes() {
        let vm = input_program(TAP_APK);
        let mut session = vm.start_input_activity(TAP_SCREEN, None, 128).unwrap();
        let h = session.handle().unwrap();
        assert!(matches!(
            session.click(h, 12),
            Err(PortableError::Fuel { .. })
        ));
        assert_eq!(session.frame(), BEFORE);
        assert_eq!(session.click(h, 13).unwrap().text, FIRST);

        let dex = crate::apk::read_classes_dex(TAP_APK).unwrap();
        let mut unit = dex::read_portable_unit(&dex).unwrap();
        unit.strings[1] =
            "a".repeat(crate::text_frame::MAX_LINE_CHARS * (crate::text_frame::MAX_LINES + 2));
        let vm = PortableProgram::from_unit(unit).unwrap();
        let mut session = vm.start_input_activity(TAP_SCREEN, None, 128).unwrap();
        let h = session.handle().unwrap();
        for _ in 0..2 {
            // If iput were not rolled back, the second click would choose and
            // publish the independent legal SECOND literal.
            assert_eq!(
                session.click(h, 128),
                Err(Input(PortableInputError::FrameRejected))
            );
            assert_eq!(session.frame(), BEFORE);
        }
    }

    #[test]
    fn no_listener_and_no_attachment_have_distinct_verified_failures() {
        let vm = input_program(NO_LISTENER_APK);
        let mut session = vm.start_input_activity(TAP_SCREEN, None, 128).unwrap();
        let h = session.handle().unwrap();
        assert_eq!(session.frame(), BEFORE);
        assert_eq!(
            session.click(h, 128),
            Err(Input(PortableInputError::NoListener))
        );
        assert_eq!(session.frame(), BEFORE);

        let vm = input_program(DETACHED_APK);
        assert!(matches!(
            vm.start_input_activity(TAP_SCREEN, None, 128),
            Err(PortableError::Text(PortableTextError::MissingAttachment))
        ));
    }

    #[test]
    fn button_context_field_and_typed_listener_are_not_interchangeable() {
        let dex = crate::apk::read_classes_dex(TAP_APK).unwrap();
        let u = dex::read_portable_unit(&dex).unwrap();
        for (pc, word) in [(7, 0x0022), (8, 0x1259), (19, 0x0022), (24, 0x0011)] {
            let mut u = u.clone();
            patch(&mut u, 7).body.code[pc] = word;
            let vm = PortableProgram::from_unit(u).unwrap();
            assert!(
                vm.start_input_activity(TAP_SCREEN, None, 128).is_err(),
                "accepted mutation at {pc}"
            );
        }
        let mut no_implementation = u;
        no_implementation.classes[0].interface = None;
        assert!(PortableProgram::from_unit(no_implementation).is_err());
    }
}
