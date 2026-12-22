//! Package-local symbolic linker for independently parsed portable DEX units.
//! Signing and canonical APK-member inventory are caller responsibilities.
//! Relocation takes place only in memory at checked instruction boundaries.

use crate::{
    dex::{
        PortableClass, PortableDexUnit, PortableField, PortableFieldRef, PortableMethod,
        PortableMethodKind, PortableMethodRef, PortableParamKind, PortableReturn, PORTABLE_BUNDLE, PORTABLE_INTEGER, PORTABLE_INTENT,
        PORTABLE_LINEAR_LAYOUT,
        PORTABLE_OBJECT_ARRAY, PORTABLE_STRING_BUILDER, portable_activity_formatted_get_string,
        portable_activity_get_intent, portable_activity_layout_attach, portable_activity_layout_lookup,
        portable_activity_start_activity, portable_bundle_reference,
        portable_intent_context_class_constructor, portable_intent_reference,
        portable_integer_to_string_reference, portable_integer_value_of_reference,
        portable_owned_class_descriptor, portable_owned_object_static_flags, portable_private_direct_definition,
        portable_linear_layout_reference, portable_set_text_resource, portable_string_builder_reference,
    },
    dex_decode::Op,
    portable_dex_vm::{UnsupportedReason, decode_portable_body},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

const ROOT: &str = "Ljava/lang/Object;";
const ACTIVITY: &str = "Landroid/app/Activity;";
const TEXT_VIEW: &str = "Landroid/widget/TextView;";
const BUTTON: &str = "Landroid/widget/Button;";
const VIEW: &str = "Landroid/view/View;";
const CLICK_LISTENER: &str = "Landroid/view/View$OnClickListener;";
const MAX_SOURCE_STRINGS: usize = 8192;
const MAX_LINK_STRINGS: usize = 4096;
const MAX_STRING_UNITS: usize = 4096;
const MAX_STRING_SOURCE_BYTES: usize = 1 << 20;
const MAX_UNITS: usize = 8;
const MAX_UNIQUE_IDS: usize = 512; // VM table caps; all relocated IDs fit u16
const MAX_SOURCE_IDS: usize = 2048;
const MAX_CLASSES: usize = 64;
const MAX_NAME: usize = 512;
const MAX_BODY: usize = 256;
const MAX_REGISTERS: u16 = 32;
const MAX_CODE_TOTAL: usize = 1 << 16;

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct LinkedPortableUnit {
    pub unit: PortableDexUnit,
    /// Canonical APK unit ordinal for each owned global type; None for
    /// primitives or unresolved framework/external type symbols.
    pub class_units: Vec<Option<u32>>,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum PortableLinkError {
    Bounds(&'static str),
    InvalidOrigin {
        expected: u32,
        actual: u32,
    },
    InvalidUnit {
        origin: u32,
        reason: &'static str,
    },
    DuplicateClass {
        class: String,
        first: u32,
        second: u32,
    },
    Hierarchy {
        class: String,
        reason: &'static str,
    },
    UnresolvedField {
        owner: String,
        name: String,
        ty: String,
    },
    UnresolvedMethod {
        owner: String,
        name: String,
        params: u8,
        returns: PortableReturn,
        param_kind: PortableParamKind,
        bundle_param: bool,
    },
    UnsupportedBody {
        origin: u32,
        method: u16,
        pc: usize,
        opcode: u8,
        reason: UnsupportedReason,
    },
    InvalidOperand {
        origin: u32,
        method: u16,
        pc: usize,
    },
}

impl fmt::Display for PortableLinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "portable DEX link: {self:?}")
    }
}

impl std::error::Error for PortableLinkError {}

type Result<T> = std::result::Result<T, PortableLinkError>;

#[derive(Copy, Clone, Eq, Ord, PartialEq, PartialOrd)]
struct MethodKey<'a> {
    owner: u16,
    name: &'a str,
    params: u8,
    returns: PortableReturn,
    param_kind: PortableParamKind,
    bundle_param: bool,
}

#[derive(Copy, Clone, Eq, Ord, PartialEq, PartialOrd)]
struct FieldKey<'a> {
    owner: u16,
    name: &'a str,
    ty: u16,
}

struct Local<'a> {
    ordinal: u32,
    unit: &'a PortableDexUnit,
    types: Vec<u16>,
    strings: Vec<u16>,
    fields: Vec<FieldKey<'a>>,
    methods: Vec<MethodKey<'a>>,
}

fn object_descriptor(s: &str) -> bool {
    s.strip_prefix('L')
        .and_then(|s| s.strip_suffix(';'))
        .is_some_and(|s| s.split('/').all(member_name))
}

fn member_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_NAME
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'$'))
}

fn invalid(origin: u32, reason: &'static str) -> PortableLinkError {
    PortableLinkError::InvalidUnit { origin, reason }
}

fn reserve(count: usize, rest: &mut usize, what: &'static str) -> Result<()> {
    *rest = rest
        .checked_sub(count)
        .ok_or(PortableLinkError::Bounds(what))?;
    Ok(())
}

struct ConstClassUse {
    origin: u32,
    method: u16,
    pc: usize,
    target: u16,
}

/// Link canonical units 1..=N, preserving raw guest instruction length and
/// PCs. DEX-local symbols are interned by full descriptor and signature.
/// Duplicate definitions are not accepted even if their bodies are identical.
pub fn link_portable_units(inputs: &[(u32, PortableDexUnit)]) -> Result<LinkedPortableUnit> {
    if !(1..=MAX_UNITS).contains(&inputs.len()) {
        return Err(PortableLinkError::Bounds("unit count"));
    }
    let mut type_sources = MAX_SOURCE_IDS;
    let mut field_sources = MAX_SOURCE_IDS;
    let mut method_sources = MAX_SOURCE_IDS;
    let mut classes_left = MAX_CLASSES;
    let mut string_sources = MAX_SOURCE_STRINGS;
    let mut string_bytes = MAX_STRING_SOURCE_BYTES;
    let mut strings = BTreeSet::new();
    let mut types = BTreeSet::new();
    for (i, (origin, unit)) in inputs.iter().enumerate() {
        let expected = i as u32 + 1;
        if *origin != expected {
            return Err(PortableLinkError::InvalidOrigin {
                expected,
                actual: *origin,
            });
        }
        if unit.classes.is_empty() {
            return Err(invalid(*origin, "unit has no classes"));
        }
        reserve(
            unit.types.len(),
            &mut type_sources,
            "aggregate type references",
        )?;
        reserve(
            unit.fields.len(),
            &mut field_sources,
            "aggregate field references",
        )?;
        reserve(
            unit.methods.len(),
            &mut method_sources,
            "aggregate method references",
        )?;
        reserve(unit.classes.len(), &mut classes_left, "aggregate classes")?;
        reserve(
            unit.strings.len(),
            &mut string_sources,
            "aggregate string references",
        )?;
        let mut local_strings = BTreeSet::new();
        for s in &unit.strings {
            reserve(s.len(), &mut string_bytes, "aggregate string bytes")?;
            if s.encode_utf16().count() > MAX_STRING_UNITS || !local_strings.insert(s.as_str()) {
                return Err(invalid(*origin, "invalid or duplicate local string"));
            }
            strings.insert(s.as_str());
        }
        let mut seen = BTreeSet::new();
        for ty in &unit.types {
            if ty.len() > MAX_NAME
                || (!matches!(ty.as_str(), "I" | "V" | PORTABLE_OBJECT_ARRAY) && !object_descriptor(ty))
                || !seen.insert(ty.as_str())
            {
                return Err(invalid(*origin, "invalid or duplicate local type"));
            }
            types.insert(ty.as_str());
        }
    }
    let types = id_table(types, MAX_UNIQUE_IDS, "distinct types")?;
    let strings = id_table(strings, MAX_LINK_STRINGS, "distinct strings")?;
    let mut fields = BTreeSet::new();
    let mut methods = BTreeSet::new();
    let mut locals = Vec::with_capacity(inputs.len());
    for (origin, unit) in inputs {
        let local = Local::new(*origin, unit, &types, &strings)?;
        fields.extend(local.fields.iter().copied());
        methods.extend(local.methods.iter().copied());
        locals.push(local);
    }
    let fields = id_table(fields, MAX_UNIQUE_IDS, "distinct fields")?;
    let methods = id_table(methods, MAX_UNIQUE_IDS, "distinct methods")?;
    let mut linked = LinkedPortableUnit {
        unit: PortableDexUnit {
            strings: strings.keys().map(|value| (*value).to_owned()).collect(),
            types: types.keys().map(|ty| (*ty).to_owned()).collect(),
            fields: fields
                .keys()
                .map(|key| PortableFieldRef {
                    owner: key.owner,
                    name: key.name.to_owned(),
                    type_id: key.ty,
                })
                .collect(),
            methods: methods
                .keys()
                .map(|key| PortableMethodRef {
                    owner: key.owner,
                    name: key.name.to_owned(),
                    params: key.params,
                    returns: key.returns,
                    param_kind: key.param_kind,
                    bundle_param: key.bundle_param,
                })
                .collect(),
            classes: Vec::new(),
        },
        class_units: vec![None; types.len()],
    };
    let mut code_left = MAX_CODE_TOTAL;
    let mut class_operands = Vec::new();
    for local in &locals {
        let field_ids: Vec<_> = local.fields.iter().map(|key| fields[key]).collect();
        let method_ids: Vec<_> = local.methods.iter().map(|key| methods[key]).collect();
        for class in &local.unit.classes {
            let ty = local.type_id(class.type_id)?;
            let descriptor = &linked.unit.types[usize::from(ty)];
            if !object_descriptor(descriptor)
                || ["Ljava/", "Ljavax/", "Landroid/", "Ldalvik/"]
                    .iter()
                    .any(|prefix| descriptor.starts_with(prefix))
                || class.flags & !0x11 != 0
            {
                return Err(invalid(local.ordinal, "invalid defined class or flags"));
            }
            if let Some(first) = linked.class_units[usize::from(ty)] {
                return Err(PortableLinkError::DuplicateClass {
                    class: descriptor.clone(),
                    first,
                    second: local.ordinal,
                });
            }
            linked.class_units[usize::from(ty)] = Some(local.ordinal);
            linked.unit.classes.push(local.relocate_class(
                class,
                &field_ids,
                &method_ids,
                &mut code_left,
                &mut class_operands,
            )?);
        }
    }
    linked
        .unit
        .classes
        .sort_unstable_by_key(|class| class.type_id);
    validate_linked(&linked.unit, &fields, &methods, &class_operands)?;
    Ok(linked)
}

fn id_table<T: Ord>(
    keys: BTreeSet<T>,
    limit: usize,
    what: &'static str,
) -> Result<BTreeMap<T, u16>> {
    if keys.len() > limit {
        return Err(PortableLinkError::Bounds(what));
    }
    Ok(keys
        .into_iter()
        .enumerate()
        .map(|(i, key)| (key, i as u16))
        .collect())
}

impl<'a> Local<'a> {
    fn new(
        ordinal: u32,
        unit: &'a PortableDexUnit,
        global_types: &BTreeMap<&str, u16>,
        string_ids: &BTreeMap<&str, u16>,
    ) -> Result<Self> {
        let mut local = Self {
            ordinal,
            unit,
            strings: unit
                .strings
                .iter()
                .map(|value| string_ids[value.as_str()])
                .collect(),
            types: unit
                .types
                .iter()
                .map(|ty| global_types[ty.as_str()])
                .collect(),
            fields: Vec::with_capacity(unit.fields.len()),
            methods: Vec::with_capacity(unit.methods.len()),
        };
        let mut seen = BTreeSet::new();
        for field in &unit.fields {
            if !member_name(&field.name) {
                return Err(invalid(ordinal, "invalid field name"));
            }
            let key = FieldKey {
                owner: local.type_id(field.owner)?,
                name: &field.name,
                ty: local.type_id(field.type_id)?,
            };
            if !seen.insert(key) {
                return Err(invalid(ordinal, "duplicate local field reference"));
            }
            local.fields.push(key);
        }
        let mut seen = BTreeSet::new();
        for method in &unit.methods {
            let owner = unit
                .types
                .get(usize::from(method.owner))
                .ok_or_else(|| invalid(ordinal, "type reference outside unit"))?;
            if !valid_method_signature(owner, method) {
                return Err(invalid(ordinal, "invalid method signature"));
            }
            let param_kind = match method.param_kind {
                PortableParamKind::OwnedObjectInt(argument) | PortableParamKind::OwnedObjectVoid(argument) => {
                    let descriptor = unit.types.get(usize::from(argument))
                        .ok_or_else(|| invalid(ordinal, "object parameter type outside unit"))?;
                    if !portable_owned_class_descriptor(descriptor) {
                        return Err(invalid(ordinal, "object parameter is not an owned class descriptor"));
                    }
                    let argument = local.type_id(argument)?;
                    match method.param_kind {
                        PortableParamKind::OwnedObjectInt(_) => PortableParamKind::OwnedObjectInt(argument),
                        _ => PortableParamKind::OwnedObjectVoid(argument),
                    }
                }
                kind => kind,
            };
            let key = MethodKey {
                owner: local.type_id(method.owner)?,
                name: &method.name,
                params: method.params,
                returns: method.returns,
                param_kind,
                bundle_param: method.bundle_param,
            };
            if !seen.insert(key) {
                return Err(invalid(ordinal, "duplicate local method reference"));
            }
            local.methods.push(key);
        }
        Ok(local)
    }

    fn type_id(&self, id: u16) -> Result<u16> {
        self.types
            .get(usize::from(id))
            .copied()
            .ok_or_else(|| invalid(self.ordinal, "type reference outside unit"))
    }

    fn relocate_class(
        &self,
        class: &PortableClass,
        fields: &[u16],
        methods: &[u16],
        budget: &mut usize,
        class_operands: &mut Vec<ConstClassUse>,
    ) -> Result<PortableClass> {
        if class.fields.len() > fields.len() || class.members.len() > methods.len() {
            return Err(invalid(
                self.ordinal,
                "class member count exceeds unit references",
            ));
        }
        let interface = class
            .interface
            .map(|id| {
                let desc = self
                    .unit
                    .types
                    .get(usize::from(id))
                    .ok_or_else(|| invalid(self.ordinal, "invalid interface type"))?;
                if desc != CLICK_LISTENER {
                    return Err(invalid(self.ordinal, "unsupported interface type"));
                }
                self.type_id(id)
            })
            .transpose()?;
        let mut has_callback = false;
        let mut out_fields = Vec::with_capacity(class.fields.len());
        let mut out_methods = Vec::with_capacity(class.members.len());
        let mut seen = BTreeSet::new();
        for definition in &class.fields {
            let i = usize::from(definition.id);
            let reference = self
                .unit
                .fields
                .get(i)
                .ok_or_else(|| invalid(self.ordinal, "field definition outside unit"))?;
            if reference.owner != class.type_id
                || !seen.insert(i)
                || if definition.initial_int.is_some() {
                    definition.flags != 0x09
                        || self.unit.types.get(usize::from(reference.type_id)).map(String::as_str)
                            != Some("I")
                } else {
                    definition.flags & !0x17 != 0 || (definition.flags & 7).count_ones() > 1
                }
            {
                return Err(invalid(self.ordinal, "invalid field declaration"));
            }
            out_fields.push(PortableField {
                id: fields[i],
                flags: definition.flags,
                initial_int: definition.initial_int,
            });
        }
        let mut seen = BTreeSet::new();
        for definition in &class.members {
            let i = usize::from(definition.id);
            let reference = self
                .unit
                .methods
                .get(i)
                .ok_or_else(|| invalid(self.ordinal, "method definition outside unit"))?;
            if reference.owner != class.type_id
                || !seen.insert(i)
                || !valid_declaration(reference, definition, interface.is_some())
            {
                return Err(invalid(self.ordinal, "invalid method declaration"));
            }
            has_callback |=
                reference.name == "onClick" && reference.param_kind == PortableParamKind::View;
            let incoming = u16::from(reference.params)
                + u16::from(definition.kind != PortableMethodKind::Static);
            let body = &definition.body;
            if body.incoming != incoming
                || body.registers < incoming
                || body.registers > MAX_REGISTERS
                || definition.outgoing > 4
                || !(1..=MAX_BODY).contains(&body.code.len())
            {
                return Err(invalid(self.ordinal, "invalid method frame"));
            }
            reserve(body.code.len(), budget, "aggregate code units")?;
            let mut rewritten = definition.clone();
            rewritten.id = methods[i];
            self.relocate_body(definition, &mut rewritten, fields, methods, class_operands)?;
            out_methods.push(rewritten);
        }
        if interface.is_some() && !has_callback {
            return Err(invalid(
                self.ordinal,
                "listener class has no concrete onClick(View)V",
            ));
        }
        Ok(PortableClass {
            type_id: self.type_id(class.type_id)?,
            super_type: self.type_id(class.super_type)?,
            interface,
            flags: class.flags,
            fields: out_fields,
            members: out_methods,
        })
    }

    fn relocate_body(
        &self,
        original: &PortableMethod,
        rewritten: &mut PortableMethod,
        fields: &[u16],
        methods: &[u16],
        class_operands: &mut Vec<ConstClassUse>,
    ) -> Result<()> {
        let decoded =
            decode_portable_body(original.body.registers, &original.body.code).map_err(|err| {
                PortableLinkError::UnsupportedBody {
                    origin: self.ordinal,
                    method: original.id,
                    pc: err.pc,
                    opcode: err.opcode,
                    reason: err.reason,
                }
            })?;
        let reference = &self.unit.methods[usize::from(original.id)];
        let allows_object_return = portable_activity_get_intent(
            &reference.name,
            reference.params,
            reference.returns,
            reference.param_kind,
        );
        for insn in decoded.instructions() {
            if insn.opcode == 0x11 && !allows_object_return {
                return Err(PortableLinkError::UnsupportedBody {
                    origin: self.ordinal,
                    method: original.id,
                    pc: insn.pc,
                    opcode: insn.opcode,
                    reason: UnsupportedReason::Opcode,
                });
            }
            let bad = || PortableLinkError::InvalidOperand {
                origin: self.ordinal,
                method: original.id,
                pc: insn.pc,
            };
            if let Op::ConstString { string, .. } = insn.op {
                let pos = insn.pc + 1;
                let old = usize::try_from(string.0).map_err(|_| bad())?;
                let new = *self.strings.get(old).ok_or_else(bad)?;
                match (insn.opcode, insn.next_pc - insn.pc) {
                    (0x1a, 2)
                        if original.body.code.get(pos).copied().map(u32::from)
                            == Some(string.0) =>
                    {
                        rewritten.body.code[pos] = new;
                    }
                    (0x1b, 3) => {
                        let pair = original.body.code.get(pos..pos + 2).ok_or_else(bad)?;
                        if u32::from(pair[0]) | (u32::from(pair[1]) << 16) != string.0 {
                            return Err(bad());
                        }
                        rewritten.body.code[pos] = new;
                        // The profile's canonical global ID cap fits u16. Preserve jumbo
                        // width instead of shrinking the instruction/renumbering any PCs.
                        rewritten.body.code[pos + 1] = 0;
                    }
                    _ => return Err(bad()),
                }
                continue;
            }
            let (old, table) = match insn.op {
                Op::NewInstance { ty, .. } | Op::ConstClass { ty, .. }
                | Op::NewObjectArray { ty, .. } | Op::CheckCast { ty, .. } => {
                    (ty.0, self.types.as_slice())
                }
                Op::GetField { field, .. } | Op::PutField { field, .. }
                | Op::GetStaticInt { field, .. } => (field.0, fields),
                Op::Invoke { method, args, .. } => {
                    if args.len() > usize::from(original.outgoing) {
                        return Err(bad());
                    }
                    (method.0, methods)
                }
                _ => continue,
            };
            let replacement = *table.get(usize::from(old)).ok_or_else(bad)?;
            let pos = insn.pc + 1;
            if pos >= insn.next_pc || original.body.code.get(pos).copied() != Some(old) {
                return Err(bad());
            }
            if matches!(insn.op, Op::ConstClass { .. }) {
                class_operands.push(ConstClassUse {
                    origin: self.ordinal,
                    method: original.id,
                    pc: insn.pc,
                    target: replacement,
                });
            }
            rewritten.body.code[pos] = replacement;
        }
        Ok(())
    }
}

fn valid_method_signature(owner: &str, method: &PortableMethodRef) -> bool {
    use PortableParamKind::{Bundle, CharSequence, Context, Ints, OnClickListener, View};
    if method.bundle_param != (method.param_kind == Bundle) {
        return false;
    }
    if method.returns == PortableReturn::View {
        return (owner == ACTIVITY || portable_owned_class_descriptor(owner))
            && portable_activity_layout_lookup(&method.name, method.params, method.returns, method.param_kind);
    }
    if method.param_kind.owned_object_parameter().is_some() {
        return portable_owned_class_descriptor(owner) && member_name(&method.name)
            && method.param_kind.is_owned_object_static(method.params, method.returns);
    }
    if owner == PORTABLE_BUNDLE {
        return portable_bundle_reference(
            owner, &method.name, method.params, method.returns, method.param_kind,
        );
    }
    if owner == PORTABLE_INTEGER {
        return portable_integer_to_string_reference(
            owner, &method.name, method.params, method.returns, method.param_kind,
        ) || portable_integer_value_of_reference(
            owner, &method.name, method.params, method.returns, method.param_kind,
        );
    }
    if method.returns == PortableReturn::Integer {
        return false;
    }
    if owner == PORTABLE_LINEAR_LAYOUT {
        return portable_linear_layout_reference(
            owner,
            &method.name,
            method.params,
            method.returns,
            method.param_kind,
        );
    }
    if owner == PORTABLE_STRING_BUILDER
        || method.param_kind == PortableParamKind::String
        || method.returns == PortableReturn::StringBuilder
        || (method.returns == PortableReturn::String && method.params == 0)
    {
        return portable_string_builder_reference(
            owner,
            &method.name,
            method.params,
            method.returns,
            method.param_kind,
        );
    }
    if method.param_kind == PortableParamKind::Intent {
        return owner != PORTABLE_INTENT
            && portable_activity_start_activity(
                &method.name,
                method.params,
                method.returns,
                method.param_kind,
            );
    }
    if portable_activity_get_intent(
        &method.name,
        method.params,
        method.returns,
        method.param_kind,
    ) {
        // Link-time ancestry is checked after all owned classes are known.
        return owner != PORTABLE_INTENT;
    }
    if method.param_kind == PortableParamKind::ContextClass {
        return portable_intent_context_class_constructor(
            owner,
            &method.name,
            method.params,
            method.returns,
            method.param_kind,
        );
    }
    if owner == PORTABLE_INTENT
        || method.param_kind == PortableParamKind::StringInt
        || method.returns == PortableReturn::Intent
    {
        return portable_intent_reference(
            owner,
            &method.name,
            method.params,
            method.returns,
            method.param_kind,
        );
    }
    match method.param_kind {
        PortableParamKind::String | PortableParamKind::StringInt => false,
        PortableParamKind::ContextClass | PortableParamKind::Intent
        | PortableParamKind::OwnedObjectInt(_) | PortableParamKind::OwnedObjectVoid(_) => false,
        PortableParamKind::IntObjectArray => portable_activity_formatted_get_string(
            &method.name, method.params, method.returns, method.param_kind,
        ),
        Bundle => {
            method.name == "onCreate"
                && method.returns == PortableReturn::Void
                && method.params == 1
        }
        Context => {
            method.name == "<init>" && method.returns == PortableReturn::Void && method.params == 1
        }
        CharSequence => {
            method.name == "setText" && method.returns == PortableReturn::Void && method.params == 1
        }
        View => {
            matches!(method.name.as_str(), "setContentView" | "onClick")
                && method.returns == PortableReturn::Void
                && method.params == 1
        }
        OnClickListener => {
            method.name == "setOnClickListener"
                && method.returns == PortableReturn::Void
                && method.params == 1
        }
        Ints if method.name == "<init>" => {
            method.returns == PortableReturn::Void && method.params == 0
        }
        Ints if method.returns == PortableReturn::String => {
            method.name == "getString" && method.params == 1
        }
        Ints => method.params <= 3 && member_name(&method.name),
    }
}

fn valid_declaration(
    reference: &PortableMethodRef,
    definition: &PortableMethod,
    listener: bool,
) -> bool {
    if reference.param_kind.owned_object_parameter().is_some() {
        return reference.param_kind.is_owned_object_static(reference.params, reference.returns)
            && definition.kind == PortableMethodKind::Static
            && portable_owned_object_static_flags(definition.flags);
    }
    if portable_activity_get_intent(
        &reference.name,
        reference.params,
        reference.returns,
        reference.param_kind,
    ) {
        return definition.kind == PortableMethodKind::Virtual
            && definition.flags & 1 != 0
            && definition.flags & !0x11 == 0;
    }
    if portable_activity_start_activity(
        &reference.name,
        reference.params,
        reference.returns,
        reference.param_kind,
    ) {
        return definition.kind == PortableMethodKind::Virtual
            && definition.flags & 1 != 0
            && definition.flags & !0x11 == 0;
    }
    if reference.param_kind == PortableParamKind::View {
        return listener
            && reference.name == "onClick"
            && definition.kind == PortableMethodKind::Virtual
            && definition.flags & 1 != 0
            && definition.flags & !0x11 == 0;
    }
    if matches!(
        reference.returns,
        PortableReturn::String | PortableReturn::Intent | PortableReturn::StringBuilder
            | PortableReturn::Integer | PortableReturn::View
    )
        || !matches!(
            reference.param_kind,
            PortableParamKind::Ints | PortableParamKind::Bundle
        )
    {
        return false;
    }
    if reference.name.starts_with('<') && reference.name != "<init>" {
        return false;
    }
    let flags = definition.flags;
    if (flags & 7).count_ones() > 1 {
        return false;
    }
    match definition.kind {
        PortableMethodKind::Constructor => {
            reference.name == "<init>" && flags & 0x10000 != 0 && flags & !0x10007 == 0
        }
        PortableMethodKind::Static => {
            reference.name != "<init>"
                && !reference.bundle_param
                && flags & 8 != 0
                && flags & !0x1f == 0
        }
        PortableMethodKind::PrivateDirect => portable_private_direct_definition(reference, flags),
        PortableMethodKind::Virtual => {
            reference.name != "<init>"
                && flags & !0x15 == 0
                && (!reference.bundle_param || flags & 5 != 0)
        }
    }
}

fn validate_linked(
    unit: &PortableDexUnit,
    fields: &BTreeMap<FieldKey<'_>, u16>,
    methods: &BTreeMap<MethodKey<'_>, u16>,
    class_operands: &[ConstClassUse],
) -> Result<()> {
    let mut classes = vec![None; unit.types.len()];
    let mut field_defined = vec![false; unit.fields.len()];
    let mut method_defined = vec![None; unit.methods.len()];
    for class in &unit.classes {
        classes[usize::from(class.type_id)] = Some(class);
        for field in &class.fields {
            field_defined[usize::from(field.id)] = true;
        }
        for method in &class.members {
            method_defined[usize::from(method.id)] = Some(method.kind);
        }
    }
    let mut chains = vec![Vec::new(); unit.types.len()];
    for class in &unit.classes {
        chains[usize::from(class.type_id)] = lineage(class.type_id, unit, &classes)?;
    }
    for operand in class_operands {
        let target = usize::from(operand.target);
        // Only owned concrete definitions enter the class map. Implementing
        // an allowed listener interface does not disqualify an Activity.
        // Validated ancestry can span all input DEX units.
        if classes[target].is_none()
            || !chains[target]
                .last()
                .is_some_and(|last| unit.types[usize::from(*last)] == ACTIVITY)
        {
            return Err(PortableLinkError::InvalidOperand {
                origin: operand.origin,
                method: operand.method,
                pc: operand.pc,
            });
        }
    }
    for key in fields.keys() {
        let owner = usize::from(key.owner);
        let ty = &unit.types[usize::from(key.ty)];
        if (!matches!(ty.as_str(), "I" | BUTTON | TEXT_VIEW)
            && classes[usize::from(key.ty)].is_none())
            || !chains[owner].iter().any(|owner| {
                fields
                    .get(&FieldKey {
                        owner: *owner,
                        ..*key
                    })
                    .is_some_and(|id| field_defined[usize::from(*id)])
            })
        {
            return Err(PortableLinkError::UnresolvedField {
                owner: unit.types[owner].clone(),
                name: key.name.to_owned(),
                ty: ty.clone(),
            });
        }
    }
    for key in methods.keys() {
        let owner = usize::from(key.owner);
        let owner_desc = &unit.types[owner];
        if let Some(argument) = key.param_kind.owned_object_parameter() {
            if classes[usize::from(argument)].is_none() || classes[owner].is_none()
                || method_defined[usize::from(methods[key])] != Some(PortableMethodKind::Static)
            {
                return Err(PortableLinkError::UnresolvedMethod {
                    owner: owner_desc.clone(),
                    name: key.name.to_owned(),
                    params: key.params,
                    returns: key.returns,
                    param_kind: key.param_kind,
                    bundle_param: key.bundle_param,
                });
            }
            continue;
        }
        let class_chain = &chains[owner];
        let activity_owner = owner_desc == ACTIVITY
            || class_chain
                .last()
                .is_some_and(|last| unit.types[usize::from(*last)] == ACTIVITY);
        let bundle_ok = !key.bundle_param || activity_owner;
        let callback_ok = key.param_kind != PortableParamKind::View
            || key.name != "onClick"
            || class_chain
                .iter()
                .any(|id| classes[usize::from(*id)].is_some_and(|c| c.interface.is_some()));
        let resolution = if key.name == "<init>" {
            methods.get(key).is_some_and(|id|
                method_defined[usize::from(*id)] == Some(PortableMethodKind::Constructor))
        } else {
            class_chain.iter().any(|owner| {
                methods
                    .get(&MethodKey { owner: *owner, ..*key })
                    .and_then(|id| method_defined[usize::from(*id)])
                    .is_some_and(|kind| kind != PortableMethodKind::PrivateDirect || *owner == key.owner)
            })
        };
        let get_intent = portable_activity_get_intent(
            key.name, key.params, key.returns, key.param_kind,
        );
        // The signature has already been checked, so every case is exact.
        let start_activity = portable_activity_start_activity(
            key.name, key.params, key.returns, key.param_kind,
        );
        let framework = match key.param_kind {
            _ if owner_desc == PORTABLE_BUNDLE => portable_bundle_reference(
                owner_desc, key.name, key.params, key.returns, key.param_kind,
            ),
            _ if owner_desc == PORTABLE_INTEGER => portable_integer_to_string_reference(
                owner_desc, key.name, key.params, key.returns, key.param_kind,
            ) || portable_integer_value_of_reference(
                owner_desc, key.name, key.params, key.returns, key.param_kind,
            ),
            _ if owner_desc == PORTABLE_LINEAR_LAYOUT => portable_linear_layout_reference(
                owner_desc,
                key.name,
                key.params,
                key.returns,
                key.param_kind,
            ),
            _ if owner_desc == PORTABLE_STRING_BUILDER => portable_string_builder_reference(
                owner_desc,
                key.name,
                key.params,
                key.returns,
                key.param_kind,
            ),
            PortableParamKind::String | PortableParamKind::OwnedObjectInt(_)
            | PortableParamKind::OwnedObjectVoid(_) => false,
            PortableParamKind::StringInt => portable_intent_reference(
                owner_desc,
                key.name,
                key.params,
                key.returns,
                key.param_kind,
            ),
            PortableParamKind::Intent => start_activity && activity_owner,
            PortableParamKind::IntObjectArray => activity_owner &&
                portable_activity_formatted_get_string(
                    key.name, key.params, key.returns, key.param_kind,
                ),
            PortableParamKind::Bundle => owner_desc == ACTIVITY,
            PortableParamKind::ContextClass => portable_intent_context_class_constructor(
                owner_desc, key.name, key.params, key.returns, key.param_kind,
            ),
            PortableParamKind::Context | PortableParamKind::CharSequence => {
                matches!(owner_desc.as_str(), TEXT_VIEW | BUTTON)
            }
            PortableParamKind::View => key.name == "setContentView" && activity_owner,
            PortableParamKind::OnClickListener => {
                matches!(owner_desc.as_str(), VIEW | TEXT_VIEW | BUTTON)
            }
            PortableParamKind::Ints if key.returns == PortableReturn::View
                || portable_activity_layout_attach(key.name, key.params, key.returns, key.param_kind) =>
            {
                activity_owner
            }
            PortableParamKind::Ints if key.returns == PortableReturn::String || get_intent => {
                activity_owner
            }
            PortableParamKind::Ints if portable_set_text_resource(
                owner_desc, key.name, key.params, key.returns, key.param_kind,
            ) => true,
            PortableParamKind::Ints => {
                key.name == "<init>"
                    && matches!(owner_desc.as_str(), ROOT | ACTIVITY | PORTABLE_INTENT)
            }
        };
        if !(framework || (!get_intent && !start_activity && bundle_ok && callback_ok && resolution)) {
            return Err(PortableLinkError::UnresolvedMethod {
                owner: owner_desc.clone(),
                name: key.name.to_owned(),
                params: key.params,
                returns: key.returns,
                param_kind: key.param_kind,
                bundle_param: key.bundle_param,
            });
        }
    }
    Ok(())
}

fn lineage(
    start: u16,
    unit: &PortableDexUnit,
    classes: &[Option<&PortableClass>],
) -> Result<Vec<u16>> {
    let failure = |reason| PortableLinkError::Hierarchy {
        class: unit.types[usize::from(start)].clone(),
        reason,
    };
    let mut chain = Vec::new();
    let mut current = start;
    loop {
        if chain.contains(&current) {
            return Err(failure("inheritance cycle"));
        }
        chain.push(current);
        let i = usize::from(current);
        let Some(class) = classes[i] else {
            if matches!(unit.types[i].as_str(), ROOT | ACTIVITY) {
                return Ok(chain);
            }
            return Err(failure("missing or unsupported superclass"));
        };
        if current != start && class.flags & 0x10 != 0 {
            return Err(failure("cannot extend final class"));
        }
        current = class.super_type;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{apk, dex};

    const PRIMARY: &[u8] =
        include_bytes!("../fixtures/portable_multidex/portable-multidex-primary-v2.apk");
    const SECONDARY: &[u8] =
        include_bytes!("../fixtures/portable_multidex/portable-multidex-secondary-v2.apk");
    const DUPLICATE: &[u8] =
        include_bytes!("../fixtures/portable_multidex/portable-multidex-duplicate-v2.apk");
    const SCREEN: &str = "Lcom/example/fieldmultidex/ReportScreen;";
    const BOOK: &str = "Lcom/example/fieldmultidex/CounterBook;";
    const TRIPLE: &str = "Lcom/example/fieldmultidex/TripleBranch;";

    fn units(apk: &[u8]) -> Vec<(u32, PortableDexUnit)> {
        (1..=2)
            .map(|i| {
                let bytes = apk::read_dex_member(apk, i).unwrap();
                (i, dex::read_portable_unit_for_link(&bytes).unwrap())
            })
            .collect()
    }

    fn ty(unit: &PortableDexUnit, name: &str) -> u16 {
        unit.types.iter().position(|ty| ty == name).unwrap() as u16
    }

    #[test]
    fn swapped_signed_units_link_to_identical_image_and_record_distinct_origins() {
        let primary_units = units(PRIMARY);
        let primary = link_portable_units(&primary_units).unwrap();
        let secondary = link_portable_units(&units(SECONDARY)).unwrap();
        assert_eq!(primary.unit, secondary.unit);
        let screen = usize::from(ty(&primary.unit, SCREEN));
        let book = usize::from(ty(&primary.unit, BOOK));
        assert_eq!(
            (primary.class_units[screen], primary.class_units[book]),
            (Some(1), Some(2))
        );
        assert_eq!(
            (secondary.class_units[screen], secondary.class_units[book]),
            (Some(2), Some(1))
        );
        // DEX 1's local field symbols and concrete members have different
        // numeric IDs from the canonical image, but unchanged opcodes/PCs.
        let original = &primary_units[0].1;
        let old_class = original
            .classes
            .iter()
            .find(|c| c.type_id == ty(original, SCREEN))
            .unwrap();
        let new_class = primary
            .unit
            .classes
            .iter()
            .find(|c| usize::from(c.type_id) == screen)
            .unwrap();
        let old = old_class
            .members
            .iter()
            .find(|m| original.methods[usize::from(m.id)].name == "onCreate")
            .unwrap();
        let new = new_class
            .members
            .iter()
            .find(|m| primary.unit.methods[usize::from(m.id)].name == "onCreate")
            .unwrap();
        assert_ne!(old.body.code, new.body.code);
        assert_eq!(old.body.code.len(), new.body.code.len());
        let pc_op = |m: &PortableMethod| {
            decode_portable_body(m.body.registers, &m.body.code)
                .unwrap()
                .instructions()
                .iter()
                .map(|i| (i.pc, i.opcode))
                .collect::<Vec<_>>()
        };
        assert_eq!(pc_op(old), pc_op(new));
    }

    #[test]
    fn portable_text_view_field_relocates_exact_cross_dex_instance_symbol() {
        const FIELD: &str = "textView";
        let mut input = units(PRIMARY);
        let mut source_field = 0;
        for (number, unit) in &mut input {
            let owner = ty(unit, BOOK);
            let type_id = unit.types.len() as u16;
            unit.types.push(TEXT_VIEW.into());
            let id = unit.fields.len() as u16;
            unit.fields.push(PortableFieldRef { owner, name: FIELD.into(), type_id });
            if *number == 1 {
                source_field = id;
                let ctor = unit.methods.iter().position(|m| m.owner == owner && m.name == "<init>").unwrap();
                let screen = ty(unit, SCREEN);
                let class = unit.classes.iter_mut().find(|c| c.type_id == screen).unwrap();
                let callback = class.members.iter_mut().find(
                    |m| unit.methods[usize::from(m.id)].name == "onCreate"
                ).unwrap();
                // new-instance v0, Book; invoke-direct {v0}, Book.<init>;
                // iget-object v0,v0, Book.textView; return-void.
                callback.body.code =
                    vec![0x0022, owner, 0x1070, ctor as u16, 0, 0x0054, id, 0x000e];
            } else {
                unit.classes.iter_mut().find(|c| c.type_id == owner).unwrap().fields.push(
                    PortableField { id, flags: 1, initial_int: None }
                );
            }
        }
        let linked = link_portable_units(&input).unwrap();
        let field = linked.unit.fields.iter().position(|f| {
            f.name == FIELD && linked.unit.types[usize::from(f.owner)] == BOOK
                && linked.unit.types[usize::from(f.type_id)] == TEXT_VIEW
        }).unwrap() as u16;
        assert!(linked.unit.classes.iter().any(|c| {
            linked.unit.types[usize::from(c.type_id)] == BOOK
                && c.fields.contains(&PortableField { id: field, flags: 1, initial_int: None })
        }));
        assert!(linked.unit.classes.iter().flat_map(|c| &c.members).any(
            |m| m.body.code.as_slice().windows(2).any(|ops| ops == [0x0054, field])
        ));

        let mut wrong_owner = input.clone();
        let screen = ty(&wrong_owner[0].1, SCREEN);
        wrong_owner[0].1.fields[usize::from(source_field)].owner = screen;
        assert!(matches!(
            link_portable_units(&wrong_owner),
            Err(PortableLinkError::UnresolvedField { owner, name, ty })
                if owner == SCREEN && name == FIELD && ty == TEXT_VIEW
        ));

        let button = input[0].1.types.len() as u16;
        input[0].1.types.push(BUTTON.into());
        input[0].1.fields[usize::from(source_field)].type_id = button;
        assert!(matches!(
            link_portable_units(&input),
            Err(PortableLinkError::UnresolvedField { owner, name, ty })
                if owner == BOOK && name == FIELD && ty == BUTTON
        ));
    }

    #[test]
    fn duplicate_owned_class_and_noncanonical_origins_are_rejected() {
        assert!(matches!(
            link_portable_units(&units(DUPLICATE)),
            Err(PortableLinkError::DuplicateClass {
                first: 1,
                second: 2,
                ..
            }),
        ));
        let mut unordered = units(PRIMARY);
        unordered[1].0 = 3;
        assert_eq!(
            link_portable_units(&unordered),
            Err(PortableLinkError::InvalidOrigin {
                expected: 2,
                actual: 3
            })
        );
    }

    #[test]
    fn descriptor_conflicts_do_not_resolve_the_same_field_or_method_name() {
        let mut changed = units(PRIMARY);
        let activity = &mut changed[0].1;
        let book = ty(activity, BOOK);
        let wrong_ty = ty(activity, TRIPLE);
        let field = activity
            .fields
            .iter_mut()
            .find(|field| field.owner == book && field.name == "count")
            .unwrap();
        field.type_id = wrong_ty;
        assert!(matches!(
            link_portable_units(&changed),
            Err(PortableLinkError::UnresolvedField{owner,name,ty})
                if owner == BOOK && name == "count" && ty == TRIPLE,
        ));

        let mut changed = units(PRIMARY);
        let method = changed[0]
            .1
            .methods
            .iter_mut()
            .find(|m| m.name == "score")
            .unwrap();
        method.params = 2;
        assert!(matches!(
            link_portable_units(&changed),
            Err(PortableLinkError::UnresolvedMethod{name,params:2,..}) if name == "score",
        ));
    }

    #[test]
    fn unsupported_or_out_of_range_operands_cannot_be_relocated() {
        let mut changed = units(PRIMARY);
        let activity = &mut changed[0].1;
        let wanted = ty(activity, SCREEN);
        let class = activity
            .classes
            .iter_mut()
            .find(|c| c.type_id == wanted)
            .unwrap();
        let method = class
            .members
            .iter_mut()
            .find(|m| activity.methods[usize::from(m.id)].name == "onCreate")
            .unwrap();
        let body = decode_portable_body(method.body.registers, &method.body.code).unwrap();
        let insn = body
            .instructions()
            .iter()
            .find(|i| matches!(i.op, Op::NewInstance { .. }))
            .unwrap();
        let (id, pc) = (method.id, insn.pc);
        method.body.code[pc + 1] = u16::MAX;
        assert_eq!(
            link_portable_units(&changed),
            Err(PortableLinkError::InvalidOperand {
                origin: 1,
                method: id,
                pc
            })
        );
    }
}

#[cfg(test)]
mod string_tests {
    use super::*;
    use crate::{apk, dex};

    fn literal() -> PortableDexUnit {
        let raw = include_bytes!("../fixtures/portable_android_view/portable-view-literal-v2.apk");
        let bytes = apk::read_classes_dex(raw).unwrap();
        dex::read_portable_unit_for_link(&bytes).unwrap()
    }

    #[test]
    fn portable_intent_links_only_exact_framework_signatures() {
        let mut unit = literal();
        let intent = unit.types.len() as u16;
        unit.types.push(PORTABLE_INTENT.into());
        let first = unit.methods.len();
        for (name, params, returns, param_kind) in [
            ("<init>", 0, PortableReturn::Void, PortableParamKind::Ints),
            ("getIntExtra", 2, PortableReturn::Int, PortableParamKind::StringInt),
            ("putExtra", 2, PortableReturn::Intent, PortableParamKind::StringInt),
        ] {
            unit.methods.push(PortableMethodRef {
                owner: intent,
                name: name.into(),
                params,
                returns,
                param_kind,
                bundle_param: false,
            });
        }
        assert!(link_portable_units(&[(1, unit.clone())]).is_ok());

        let mut wrong_owner = unit.clone();
        wrong_owner.methods[first + 1].owner = unit.classes[0].type_id;
        assert!(link_portable_units(&[(1, wrong_owner)]).is_err());

        let mut wrong_return = unit.clone();
        wrong_return.methods[first + 2].returns = PortableReturn::Int;
        assert!(link_portable_units(&[(1, wrong_return)]).is_err());

        let mut wrong_name = unit.clone();
        wrong_name.methods[first + 1].name = "getExtra".into();
        assert!(link_portable_units(&[(1, wrong_name)]).is_err());

        let method = &mut unit.methods[first + 2];
        method.name = "getIntent".into();
        method.params = 0;
        method.param_kind = PortableParamKind::Ints;
        assert!(link_portable_units(&[(1, unit)]).is_err());
    }

    #[test]
    fn portable_launch_intent_requires_activity_ancestry_and_public_virtual_override() {
        let mut unit = literal();
        let owner = unit.classes[0].type_id;
        let id = unit.methods.len() as u16;
        let activity = unit.types.iter().position(|ty| ty == ACTIVITY).unwrap() as u16;
        unit.methods.push(PortableMethodRef {
            owner,
            name: "getIntent".into(),
            params: 0,
            returns: PortableReturn::Intent,
            param_kind: PortableParamKind::Ints,
            bundle_param: false,
        });
        let mut framework = unit.clone();
        framework.methods[usize::from(id)].owner = activity;
        assert!(link_portable_units(&[(1, framework)]).is_ok());
        assert!(link_portable_units(&[(1, unit.clone())]).is_ok());

        let mut external = unit.clone();
        external.methods[usize::from(id)].owner = external.types.len() as u16;
        external.types.push("Lexample/unowned/Screen;".into());
        assert!(matches!(
            link_portable_units(&[(1, external)]),
            Err(PortableLinkError::UnresolvedMethod { name, .. }) if name == "getIntent"
        ));

        let mut lookalike = unit.clone();
        lookalike.methods[usize::from(id)].name = "otherIntent".into();
        assert!(link_portable_units(&[(1, lookalike)]).is_err());

        let class = &mut unit.classes[0];
        let mut method = class.members[0].clone();
        method.id = id;
        method.flags = 1;
        method.kind = PortableMethodKind::Virtual;
        method.body.incoming = 1;
        method.body.registers = 2;
        // Linker-only body marker. The VM's separate tests exercise the
        // checked return-object semantics and reject return-void here.
        method.body.code = vec![0x000e];
        method.outgoing = 0;
        let index = class.members.len();
        class.members.push(method);
        assert!(link_portable_units(&[(1, unit.clone())]).is_ok());

        let mut forged = unit.clone();
        let root = forged.types.iter().position(|ty| ty == ROOT).unwrap_or_else(|| {
            forged.types.push(ROOT.into());
            forged.types.len() - 1
        });
        forged.classes[0].super_type = root as u16;
        assert!(link_portable_units(&[(1, forged)]).is_err());

        for (kind, flags) in [
            (PortableMethodKind::Virtual, 2),
            (PortableMethodKind::Virtual, 4),
            (PortableMethodKind::Static, 9),
            (PortableMethodKind::Constructor, 0x10001),
        ] {
            let method = &mut unit.classes[0].members[index];
            method.kind = kind;
            method.flags = flags;
            assert!(link_portable_units(&[(1, unit.clone())]).is_err());
        }
    }

    #[test]
    fn portable_launch_intent_leaves_unrelated_return_object_unsupported() {
        let mut unit = literal();
        let method = unit.classes[0]
            .members
            .iter_mut()
            .find(|method| method.kind == PortableMethodKind::Virtual)
            .unwrap();
        let id = method.id;
        method.body.code = vec![0x0012, 0x0011]; // const/4 v0,#0; return-object v0
        assert_eq!(
            link_portable_units(&[(1, unit)]),
            Err(PortableLinkError::UnsupportedBody {
                origin: 1,
                method: id,
                pc: 1,
                opcode: 0x11,
                reason: UnsupportedReason::Opcode,
            })
        );
    }

    #[test]
    fn portable_string_builder_links_only_exact_framework_signatures() {
        let mut unit = literal();
        let owner = unit.types.len() as u16;
        unit.types.push(PORTABLE_STRING_BUILDER.into());
        let first = unit.methods.len();
        for (name, params, returns, param_kind) in [
            ("<init>", 0, PortableReturn::Void, PortableParamKind::Ints),
            ("append", 1, PortableReturn::StringBuilder, PortableParamKind::Ints),
            ("append", 1, PortableReturn::StringBuilder, PortableParamKind::String),
            ("toString", 0, PortableReturn::String, PortableParamKind::Ints),
        ] {
            unit.methods.push(PortableMethodRef {
                owner,
                name: name.into(),
                params,
                returns,
                param_kind,
                bundle_param: false,
            });
        }
        link_portable_units(&[(1, unit.clone())]).unwrap();

        for i in first + 1..unit.methods.len() {
            let mut wrong_owner = unit.clone();
            wrong_owner.methods[i].owner = wrong_owner.classes[0].type_id;
            assert!(link_portable_units(&[(1, wrong_owner)]).is_err());
        }
        let mut wrong_return = unit.clone();
        wrong_return.methods[first + 1].returns = PortableReturn::String;
        assert!(link_portable_units(&[(1, wrong_return)]).is_err());

        let mut wrong_arg = unit.clone();
        wrong_arg.methods[first + 2].param_kind = PortableParamKind::CharSequence;
        assert!(link_portable_units(&[(1, wrong_arg)]).is_err());

        let mut wrong_name = unit.clone();
        wrong_name.methods[first + 3].name = "getString".into();
        assert!(link_portable_units(&[(1, wrong_name)]).is_err());

        unit.methods[first].params = 1;
        unit.methods[first].param_kind = PortableParamKind::String;
        assert!(link_portable_units(&[(1, unit)]).is_err());
    }

    #[test]
    fn portable_explicit_intent_relocates_only_owned_activity_class_literals() {
        const TARGET: &str = "Laaa/ExplicitTarget;";
        let mut source = literal();
        let mut destination = source.clone();
        let target_def = usize::from(destination.classes[0].type_id);
        destination.types[target_def] = TARGET.into();
        let local_target = source.types.len() as u16;
        source.types.push(TARGET.into());
        let local_intent = source.types.len() as u16;
        source.types.push(PORTABLE_INTENT.into());
        let local_ctor = source.methods.len() as u16;
        source.methods.push(PortableMethodRef {
            owner: local_intent,
            name: "<init>".into(),
            params: 2,
            returns: PortableReturn::Void,
            param_kind: PortableParamKind::ContextClass,
            bundle_param: false,
        });
        let method = source.classes[0]
            .members
            .iter_mut()
            .find(|method| method.kind == PortableMethodKind::Virtual)
            .unwrap();
        let local_method = method.id;
        assert_eq!(method.body.incoming, 2);
        method.body.registers = 4;
        method.outgoing = 3;
        // new-instance v0, Intent; const-class v1, Target;
        // invoke-direct {v0, p0(v2), v1}, Intent.<init>; return-void
        method.body.code = vec![
            0x0022, local_intent, 0x011c, local_target, 0x3070, local_ctor, 0x0120, 0x000e,
        ];
        let linked = link_portable_units(&[(1, source.clone()), (2, destination.clone())]).unwrap();
        let global_type = linked.unit.types.iter().position(|ty| ty == TARGET).unwrap();
        assert_ne!(usize::from(local_target), global_type);
        assert_eq!(linked.class_units[global_type], Some(2));
        let global_intent = linked.unit.types.iter().position(|ty| ty == PORTABLE_INTENT).unwrap();
        let global_ctor = linked.unit.methods.iter().position(|method| {
            usize::from(method.owner) == global_intent
                && portable_intent_context_class_constructor(
                    PORTABLE_INTENT,
                    &method.name,
                    method.params,
                    method.returns,
                    method.param_kind,
                )
        }).unwrap();
        assert!(linked.unit.classes.iter().any(|class| class.members.iter().any(|method| {
            method.body.code.as_slice()
                == [
                    0x0022, global_intent as u16, 0x011c, global_type as u16, 0x3070,
                    global_ctor as u16, 0x0120, 0x000e,
                ]
        })));

        let mut wrong_owner = source.clone();
        wrong_owner.methods[usize::from(local_ctor)].owner = wrong_owner.classes[0].type_id;
        assert!(link_portable_units(&[(1, wrong_owner), (2, destination.clone())]).is_err());

        let expected = Err(PortableLinkError::InvalidOperand {
            origin: 1,
            method: local_method,
            pc: 2,
        });
        assert_eq!(link_portable_units(&[(1, source.clone())]), expected);
        let root = destination.types.iter().position(|ty| ty == ROOT).unwrap_or_else(|| {
            destination.types.push(ROOT.into());
            destination.types.len() - 1
        });
        destination.classes[0].super_type = root as u16;
        assert_eq!(link_portable_units(&[(1, source.clone()), (2, destination)]), expected);
        let framework = source.types.iter().position(|ty| ty == ACTIVITY).unwrap();
        source.classes[0].members.iter_mut().find(|m| m.id == local_method).unwrap()
            .body.code[3] = framework as u16;
        assert_eq!(link_portable_units(&[(1, source)]), expected);
    }

    #[test]
    fn portable_start_activity_requires_activity_ancestry_and_public_virtual_override() {
        let mut unit = literal();
        let owner = unit.classes[0].type_id;
        let activity = unit.types.iter().position(|ty| ty == ACTIVITY).unwrap() as u16;
        let id = unit.methods.len() as u16;
        unit.methods.push(PortableMethodRef {
            owner,
            name: "startActivity".into(),
            params: 1,
            returns: PortableReturn::Void,
            param_kind: PortableParamKind::Intent,
            bundle_param: false,
        });
        link_portable_units(&[(1, unit.clone())]).unwrap();
        let mut framework = unit.clone();
        framework.methods[usize::from(id)].owner = activity;
        link_portable_units(&[(1, framework)]).unwrap();

        for ty in ["Lexample/Other;", PORTABLE_INTENT] {
            let mut wrong_owner = unit.clone();
            wrong_owner.methods[usize::from(id)].owner = wrong_owner.types.len() as u16;
            wrong_owner.types.push(ty.into());
            assert!(link_portable_units(&[(1, wrong_owner)]).is_err());
        }
        let mut wrong_name = unit.clone();
        wrong_name.methods[usize::from(id)].name = "otherMethod".into();
        assert!(link_portable_units(&[(1, wrong_name)]).is_err());

        let mut method = unit.classes[0].members[0].clone();
        method.id = id;
        method.flags = 1;
        method.kind = PortableMethodKind::Virtual;
        method.body.incoming = 2;
        method.body.registers = 2;
        method.body.code = vec![0x000e];
        method.outgoing = 0;
        unit.classes[0].members.push(method);
        link_portable_units(&[(1, unit.clone())]).unwrap();

        for (kind, flags) in [
            (PortableMethodKind::Virtual, 2),
            (PortableMethodKind::Virtual, 4),
            (PortableMethodKind::Static, 9),
        ] {
            let method = unit.classes[0].members.last_mut().unwrap();
            method.kind = kind;
            method.flags = flags;
            assert!(link_portable_units(&[(1, unit.clone())]).is_err());
        }
    }

    #[test]
    fn portable_linear_layout_links_only_exact_framework_methods() {
        let mut unit = literal();
        let owner = unit.types.len() as u16;
        unit.types.push(PORTABLE_LINEAR_LAYOUT.into());
        let first = unit.methods.len();
        for (name, param_kind) in [
            ("<init>", PortableParamKind::Context),
            ("setOrientation", PortableParamKind::Ints),
            ("addView", PortableParamKind::View),
        ] {
            unit.methods.push(PortableMethodRef {
                owner,
                name: name.into(),
                params: 1,
                returns: PortableReturn::Void,
                param_kind,
                bundle_param: false,
            });
        }
        link_portable_units(&[(1, unit.clone())]).unwrap();

        let mut wrong_owner = unit.clone();
        wrong_owner.methods[first + 2].owner = wrong_owner.classes[0].type_id;
        assert!(link_portable_units(&[(1, wrong_owner)]).is_err());

        let mut wrong_shape = unit.clone();
        wrong_shape.methods[first + 2].params = 2;
        wrong_shape.methods[first + 2].param_kind = PortableParamKind::Ints;
        assert!(link_portable_units(&[(1, wrong_shape)]).is_err());

        let mut unknown_method = unit.clone();
        unknown_method.methods[first + 1].name = "unmodeled".into();
        assert!(link_portable_units(&[(1, unknown_method)]).is_err());

        let mut guest_definition = unit;
        guest_definition.classes[0].type_id = owner;
        assert!(link_portable_units(&[(1, guest_definition)]).is_err());
    }

    #[test]
    fn portable_text_resource_links_exact_framework_signature() {
        let mut unit = literal();
        let owner = unit.types.iter().position(|ty| ty == TEXT_VIEW).unwrap() as u16;
        let index = unit.methods.len();
        unit.methods.push(PortableMethodRef {
            owner,
            name: "setText".into(),
            params: 1,
            returns: PortableReturn::Void,
            param_kind: PortableParamKind::Ints,
            bundle_param: false,
        });
        // The literal fixture's existing CharSequence overload also remains linked.
        link_portable_units(&[(1, unit.clone())]).unwrap();

        let mut bad_owner = unit.clone();
        let button = match bad_owner.types.iter().position(|ty| ty == BUTTON) {
            Some(existing) => existing as u16,
            None => {
                bad_owner.types.push(BUTTON.into());
                (bad_owner.types.len() - 1) as u16
            }
        };
        bad_owner.methods[index].owner = button;
        assert!(link_portable_units(&[(1, bad_owner)]).is_err());

        let mut bad_return = unit.clone();
        bad_return.methods[index].returns = PortableReturn::Int;
        assert!(link_portable_units(&[(1, bad_return)]).is_err());

        unit.methods[index].params = 2;
        assert!(link_portable_units(&[(1, unit)]).is_err());
    }

    #[test]
    fn portable_integer_to_string_links_only_exact_framework_signature() {
        let mut unit = literal();
        let owner = unit.types.len() as u16;
        unit.types.push(PORTABLE_INTEGER.into());
        let index = unit.methods.len();
        unit.methods.push(PortableMethodRef {
            owner,
            name: "toString".into(),
            params: 1,
            returns: PortableReturn::String,
            param_kind: PortableParamKind::Ints,
            bundle_param: false,
        });
        link_portable_units(&[(1, unit.clone())]).unwrap();

        let mut wrong_owner = unit.clone();
        wrong_owner.methods[index].owner = wrong_owner.types.len() as u16;
        wrong_owner.types.push("Ljava/lang/Long;".into());
        assert!(link_portable_units(&[(1, wrong_owner)]).is_err());

        let mut wrong_return = unit.clone();
        wrong_return.methods[index].returns = PortableReturn::Int;
        assert!(link_portable_units(&[(1, wrong_return)]).is_err());

        let mut wrong_count = unit.clone();
        wrong_count.methods[index].params = 2;
        assert!(link_portable_units(&[(1, wrong_count)]).is_err());

        let mut wrong_kind = unit.clone();
        wrong_kind.methods[index].param_kind = PortableParamKind::String;
        assert!(link_portable_units(&[(1, wrong_kind)]).is_err());

        unit.methods[index].name = "toHexString".into();
        assert!(link_portable_units(&[(1, unit)]).is_err());
    }

    fn literal_location(unit: &PortableDexUnit) -> (usize, usize, usize, usize) {
        for (class, c) in unit.classes.iter().enumerate() {
            for (method, m) in c.members.iter().enumerate() {
                let code = decode_portable_body(m.body.registers, &m.body.code).unwrap();
                if let Some((pc, string)) =
                    code.instructions().iter().find_map(|ins| match ins.op {
                        Op::ConstString { string, .. } => Some((ins.pc, string.0 as usize)),
                        _ => None,
                    })
                {
                    return (class, method, pc, string);
                }
            }
        }
        panic!("expected literal in compiled fixture");
    }

    #[test]
    fn short_and_jumbo_string_relocation_keep_decoded_literal_and_pc_width() {
        let unit = literal();
        let (c, m, pc, old) = literal_location(&unit);
        let text = unit.strings[old].clone();
        for jumbo in [false, true] {
            let mut alt = unit.clone();
            alt.strings.reverse();
            let new_local = alt.strings.iter().position(|s| *s == text).unwrap() as u16;
            let code = &mut alt.classes[c].members[m].body.code;
            code[pc + 1] = new_local;
            if jumbo {
                code[pc] = (code[pc] & 0xff00) | 0x1b;
                code.insert(pc + 2, 0);
            }
            let total = code.len();
            let linked = link_portable_units(&[(1, alt.clone())]).unwrap();
            let (lc, lm, lp, ls) = literal_location(&linked.unit);
            assert_eq!(lp, pc);
            assert_eq!(linked.unit.strings[ls], text);
            let body = &linked.unit.classes[lc].members[lm].body;
            assert_eq!(body.code.len(), total);
            assert_eq!(body.code[pc] as u8, if jumbo { 0x1b } else { 0x1a });
            if jumbo {
                assert_eq!(body.code[pc + 2], 0);
                alt.classes[c].members[m].body.code[pc + 2] = u16::MAX;
            } else {
                alt.classes[c].members[m].body.code[pc + 1] = u16::MAX;
            }
            assert!(
                matches!(link_portable_units(&[(1,alt)]), Err(PortableLinkError::InvalidOperand{origin:1,pc:p,..}) if p == pc)
            );
        }
    }
}

#[cfg(test)]
mod listener_tests {
    use super::*;
    use crate::{apk, dex};

    #[test]
    fn linker_relocates_exact_listener_id_and_rejects_forged_interface() {
        let raw = include_bytes!("../fixtures/portable_button/portable-button-taps-v2.apk");
        let dex = apk::read_classes_dex(raw).unwrap();
        let mut unit = dex::read_portable_unit_for_link(&dex).unwrap();
        let linked = link_portable_units(&[(1, unit.clone())]).unwrap();
        let [class] = linked.unit.classes.as_slice() else {
            panic!("unexpected class set")
        };
        assert_eq!(
            linked.unit.types[usize::from(class.interface.unwrap())],
            CLICK_LISTENER
        );
        assert!(class.fields.iter().any(|field| linked.unit.types
            [usize::from(linked.unit.fields[usize::from(field.id)].type_id)]
            == BUTTON));
        let wrong = unit.types.iter().position(|desc| desc == VIEW).unwrap() as u16;
        unit.classes[0].interface = Some(wrong);
        assert_eq!(
            link_portable_units(&[(1, unit)]),
            Err(invalid(1, "unsupported interface type"))
        );
    }
}
