//! Bounded typed execution for the owned D8 Button Activity profiles. Methods
//! come from proved same-DEX metadata and the shared structural decoder, not
//! a raw instruction template. All objects and effects are session-local.

use crate::{
    dex::{ClickJniReferences, ClickReferences, LifecycleMethod},
    dex_decode::{
        self, Compare, DecodeError, DecodedMethod, InvokeArgs, InvokeKind, Math, Op, Register,
        ValueKind,
    },
};
use std::fmt;

const MAX_REGISTERS: u16 = 16;
const MAX_CODE_UNITS: usize = 192;
const MAX_STEPS: u64 = 192;
const BUTTON: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stage {
    OnCreate,
    OnClick,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClickError {
    Frame(Stage),
    Decode { stage: Stage, source: DecodeError },
    AmbiguousReferences,
    NotAllowed { stage: Stage, pc: usize },
    Type { stage: Stage, pc: usize },
    State { stage: Stage, pc: usize },
    Budget { stage: Stage, pc: usize },
    FellOffEnd { stage: Stage, pc: usize },
    Incomplete(Stage),
    NativeCallFailed { pc: usize },
}

impl fmt::Display for ClickError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "typed Button fixture: {self:?}")
    }
}
impl std::error::Error for ClickError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ClickState {
    button: u32,
    listener: u32,
    attached: u32,
    count: i32,
    label: i32,
}

impl ClickState {
    pub(crate) fn registered_view(&self) -> u32 {
        self.listener
    }
    pub(crate) fn label(&self) -> String {
        self.label.to_string()
    }
}

#[derive(Debug, Clone, Copy)]
struct Refs {
    super_id: u16,
    button_type: u16,
    button_field: u16,
    count_field: u16,
    ctor: u16,
    set_text: u16,
    listen: u16,
    attach: u16,
    formatter: u16,
    zero: u32,
    native: Option<NativeSpec>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NativeArgs {
    Empty,
    Count,
}

#[derive(Debug, Clone, Copy)]
struct NativeSpec {
    answer: u16,
    arguments: NativeArgs,
}

#[derive(Clone, Copy)]
enum Call {
    Super,
    Ctor,
    Text,
    Listen,
    Attach,
    Format,
    Smoke(NativeArgs),
}

impl Refs {
    fn call(self, stage: Stage, kind: InvokeKind, method: u16, args: InvokeArgs) -> Option<Call> {
        match (kind, args.len(), stage) {
            (InvokeKind::Super, 2, Stage::OnCreate) if method == self.super_id => Some(Call::Super),
            (InvokeKind::Direct, 2, Stage::OnCreate) if method == self.ctor => Some(Call::Ctor),
            (InvokeKind::Virtual, 2, _) if method == self.set_text => Some(Call::Text),
            (InvokeKind::Virtual, 2, Stage::OnCreate) if method == self.listen => {
                Some(Call::Listen)
            }
            (InvokeKind::Virtual, 2, Stage::OnCreate) if method == self.attach => {
                Some(Call::Attach)
            }
            (InvokeKind::Static, 1, Stage::OnClick) if method == self.formatter => {
                Some(Call::Format)
            }
            (InvokeKind::Static, words, Stage::OnClick) => self.native.and_then(|native| {
                (native.answer == method
                    && matches!(
                        (native.arguments, words),
                        (NativeArgs::Empty, 0) | (NativeArgs::Count, 1)
                    ))
                .then_some(Call::Smoke(native.arguments))
            }),
            _ => None,
        }
    }

    fn allows(self, stage: Stage, op: Op) -> bool {
        match op {
            Op::Nop
            | Op::Const { .. }
            | Op::Move { .. }
            | Op::Goto { .. }
            | Op::Math { .. }
            | Op::AddLiteral { .. }
            | Op::IfZero { .. }
            | Op::IfEqual { .. }
            | Op::IfCompare { .. }
            | Op::ReturnVoid => true,
            Op::ConstString { string, .. } => stage == Stage::OnCreate && string.0 == self.zero,
            Op::NewInstance { ty, .. } => stage == Stage::OnCreate && ty.0 == self.button_type,
            Op::GetField { kind, field, .. } => {
                stage == Stage::OnClick
                    && match kind {
                        ValueKind::Object => field.0 == self.button_field,
                        ValueKind::Scalar => field.0 == self.count_field,
                    }
            }
            Op::PutField { kind, field, .. } => match (stage, kind) {
                (Stage::OnCreate, ValueKind::Object) => field.0 == self.button_field,
                (Stage::OnClick, ValueKind::Scalar) => field.0 == self.count_field,
                _ => false,
            },
            Op::Invoke { kind, method, args } => self.call(stage, kind, method.0, args).is_some(),
            Op::MoveResult {
                kind: ValueKind::Object,
                ..
            } => stage == Stage::OnClick,
            Op::MoveResult {
                kind: ValueKind::Scalar,
                ..
            } => stage == Stage::OnClick && self.native.is_some(),
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Scalar {
    value: i32,
    // Records use of this invocation's typed native result through formatting.
    // It is never persisted, interpreted as a handle, or used as a numeric bit.
    from_native: bool,
    // A value read from this frame's actual Activity count field, or integer
    // arithmetic based on it. Constants don't acquire this mark.
    from_count: bool,
}

impl Scalar {
    const fn plain(value: i32) -> Self {
        Self {
            value,
            from_native: false,
            from_count: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Object {
    Activity,
    Bundle,
    UninitializedButton,
    View(u32),
    Text(Scalar), // owned subset's immutable decimal string
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Value {
    Unset,
    Int(Scalar),
    Ref(Object),
}
use Value::{Int, Ref};

#[derive(Default)]
struct Slots {
    button: Option<u32>,
    listener: Option<u32>,
    attached: Option<u32>,
    label: Option<(u32, Scalar)>,
    count: i32,
}

impl From<ClickState> for Slots {
    fn from(state: ClickState) -> Self {
        Self {
            button: Some(state.button),
            listener: Some(state.listener),
            attached: Some(state.attached),
            label: Some((state.attached, Scalar::plain(state.label))),
            count: state.count,
        }
    }
}

impl Slots {
    fn finish(self, stage: Stage) -> Result<ClickState, ClickError> {
        if let (Some(button), Some(listener), Some(attached), Some((labeled, label))) =
            (self.button, self.listener, self.attached, self.label)
            && button == BUTTON
            && button == listener
            && listener == attached
            && attached == labeled
        {
            return Ok(ClickState {
                button,
                listener,
                attached,
                count: self.count,
                label: label.value,
            });
        }
        Err(ClickError::Incomplete(stage))
    }
}

struct Frame {
    regs: [Value; MAX_REGISTERS as usize],
    p0: usize,
    p1: usize,
    stage: Stage,
    pc: usize,
    super_called: bool,
    allocated: bool,
    initialized: bool,
    pending: Option<Value>,
}

impl Frame {
    fn new(stage: Stage, registers: u16, clicked: u32) -> Self {
        let p1 = usize::from(registers) - 1;
        let p0 = p1 - 1;
        let mut regs = [Value::Unset; MAX_REGISTERS as usize];
        regs[p0] = Ref(Object::Activity);
        regs[p1] = Ref(match stage {
            Stage::OnCreate => Object::Bundle,
            Stage::OnClick => Object::View(clicked),
        });
        Self {
            regs,
            p0,
            p1,
            stage,
            pc: 0,
            super_called: false,
            allocated: false,
            initialized: stage == Stage::OnClick,
            pending: None,
        }
    }

    fn bad_type(&self) -> ClickError {
        ClickError::Type {
            stage: self.stage,
            pc: self.pc,
        }
    }
    fn bad_state(&self) -> ClickError {
        ClickError::State {
            stage: self.stage,
            pc: self.pc,
        }
    }
    fn read(&self, src: Register) -> Result<Value, ClickError> {
        self.regs
            .get(usize::from(src.index()))
            .copied()
            .filter(|&value| value != Value::Unset)
            .ok_or_else(|| self.bad_type())
    }
    fn write(&mut self, dst: Register, value: Value) -> Result<(), ClickError> {
        let index = usize::from(dst.index());
        if index > self.p1
            || index == self.p0
            || (self.stage == Stage::OnCreate && index == self.p1 && !self.super_called)
        {
            return Err(self.bad_state());
        }
        self.regs[index] = value;
        Ok(())
    }
    fn int(&self, src: Register) -> Result<Scalar, ClickError> {
        match self.read(src)? {
            Int(value) => Ok(value),
            _ => Err(self.bad_type()),
        }
    }
    fn values_equal(&self, lhs: Register, rhs: Register) -> Result<bool, ClickError> {
        match (self.read(lhs)?, self.read(rhs)?) {
            (Int(a), Int(b)) => Ok(a.value == b.value),
            (Ref(Object::View(a)), Ref(Object::View(b))) => Ok(a == b),
            _ => Err(self.bad_type()),
        }
    }
    fn activity(&self, src: Register) -> Result<(), ClickError> {
        if self.read(src)? == Ref(Object::Activity) {
            Ok(())
        } else {
            Err(self.bad_type())
        }
    }
    fn button(&self, value: Value) -> Result<u32, ClickError> {
        match value {
            Ref(Object::View(BUTTON)) if self.initialized => Ok(BUTTON),
            _ => Err(self.bad_type()),
        }
    }

    fn invoke(
        &mut self,
        call: Call,
        args: InvokeArgs,
        slots: &mut Slots,
    ) -> Result<(), ClickError> {
        let arg0 = args.register(0).ok_or_else(|| self.bad_type())?;
        let a = self.read(arg0)?;
        if let Call::Format = call {
            let Int(value) = a else {
                return Err(self.bad_type());
            };
            // Integer.toString(I) returns a text object, not an int or a view.
            self.pending = Some(Ref(Object::Text(value)));
            return Ok(());
        }
        let b = self.read(args.register(1).ok_or_else(|| self.bad_type())?)?;
        match call {
            Call::Super => {
                if a != Ref(Object::Activity) || b != Ref(Object::Bundle) {
                    return Err(self.bad_type());
                }
                if self.super_called {
                    return Err(self.bad_state());
                }
                self.super_called = true;
            }
            Call::Ctor => {
                if a != Ref(Object::UninitializedButton) || b != Ref(Object::Activity) {
                    return Err(self.bad_type());
                }
                if !self.super_called || !self.allocated || self.initialized {
                    return Err(self.bad_state());
                }
                self.write(arg0, Ref(Object::View(BUTTON)))?;
                self.initialized = true;
            }
            Call::Text => {
                let id = self.button(a)?;
                let Ref(Object::Text(value)) = b else {
                    return Err(self.bad_type());
                };
                slots.label = Some((id, value));
            }
            Call::Listen => {
                let id = self.button(a)?;
                if b != Ref(Object::Activity) {
                    return Err(self.bad_type());
                }
                if slots.listener.replace(id).is_some() {
                    return Err(self.bad_state());
                }
            }
            Call::Attach => {
                if a != Ref(Object::Activity) {
                    return Err(self.bad_type());
                }
                let id = self.button(b)?;
                if slots.attached.replace(id).is_some() {
                    return Err(self.bad_state());
                }
            }
            Call::Format | Call::Smoke(_) => return Err(self.bad_state()), // handled without two arguments
        }
        Ok(())
    }
}

#[derive(Debug)]
pub(crate) struct ClickProgram {
    refs: Refs,
    create: DecodedMethod,
    click: DecodedMethod,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ClickJniError {
    Vm(ClickError),
    Native(String),
}

#[derive(Debug)]
pub(crate) struct ClickJniProgram(ClickProgram);

#[derive(Debug)]
pub(crate) struct ClickArgJniProgram(ClickProgram);

type NativeCall<'a> = dyn FnMut(Option<i32>, u64) -> Option<(i32, u64)> + 'a;

fn prepare(body: &LifecycleMethod, refs: Refs, stage: Stage) -> Result<DecodedMethod, ClickError> {
    if body.incoming != 2
        || !(2..=MAX_REGISTERS).contains(&body.registers)
        || body.code.len() > MAX_CODE_UNITS
    {
        return Err(ClickError::Frame(stage));
    }
    let code = dex_decode::decode(body.registers, &body.code)
        .map_err(|source| ClickError::Decode { stage, source })?;
    for insn in code.instructions() {
        if !refs.allows(stage, insn.op) {
            return Err(ClickError::NotAllowed { stage, pc: insn.pc });
        }
    }
    Ok(code)
}

impl ClickProgram {
    pub(crate) fn verify(refs: &ClickReferences) -> Result<Self, ClickError> {
        Self::verify_profile(refs, None)
    }

    fn verify_profile(
        refs: &ClickReferences,
        native: Option<(NativeSpec, u16)>,
    ) -> Result<Self, ClickError> {
        let method_ids = [
            refs.activity.super_ctor,
            refs.activity.super_on_create,
            refs.button_ctor,
            refs.set_text,
            refs.set_on_click_listener,
            refs.set_content_view,
            refs.integer_to_string,
            refs.on_click_id,
        ];
        if refs.button_field == refs.count_field
            || method_ids
                .iter()
                .enumerate()
                .any(|(i, id)| method_ids[..i].contains(id))
            || native.is_some_and(|(spec, entry)| {
                spec.answer == entry
                    || method_ids.contains(&spec.answer)
                    || method_ids.contains(&entry)
            })
        {
            return Err(ClickError::AmbiguousReferences);
        }
        let ids = Refs {
            super_id: refs.activity.super_on_create,
            button_type: refs.button_type,
            button_field: refs.button_field,
            count_field: refs.count_field,
            ctor: refs.button_ctor,
            set_text: refs.set_text,
            listen: refs.set_on_click_listener,
            attach: refs.set_content_view,
            formatter: refs.integer_to_string,
            zero: u32::from(refs.zero_string),
            native: native.map(|(spec, _)| spec),
        };
        Ok(Self {
            refs: ids,
            create: prepare(&refs.activity.on_create, ids, Stage::OnCreate)?,
            click: prepare(&refs.on_click, ids, Stage::OnClick)?,
        })
    }

    pub(crate) fn start(&self, budget: u64) -> Result<(ClickState, u64), ClickError> {
        self.execute(
            &self.create,
            Stage::OnCreate,
            Slots::default(),
            0,
            budget,
            None,
        )
    }

    pub(crate) fn on_click(
        &self,
        state: &mut ClickState,
        view: u32,
        budget: u64,
    ) -> Result<(String, u64), ClickError> {
        self.dispatch(state, view, budget, None)
    }

    fn dispatch(
        &self,
        state: &mut ClickState,
        view: u32,
        budget: u64,
        native: Option<&mut NativeCall<'_>>,
    ) -> Result<(String, u64), ClickError> {
        let (candidate, used) = self.execute(
            &self.click,
            Stage::OnClick,
            (*state).into(),
            view,
            budget,
            native,
        )?;
        if view != state.registered_view() && candidate != *state {
            return Err(ClickError::Incomplete(Stage::OnClick));
        }
        let label = candidate.label();
        *state = candidate;
        Ok((label, used))
    }

    fn execute(
        &self,
        code: &DecodedMethod,
        stage: Stage,
        mut slots: Slots,
        clicked: u32,
        budget: u64,
        mut native: Option<&mut NativeCall<'_>>,
    ) -> Result<(ClickState, u64), ClickError> {
        let mut frame = Frame::new(stage, code.registers(), clicked);
        let mut retired = 0;
        let cap = budget.min(MAX_STEPS);
        let mut native_called = false;
        let mut count_written = false;
        loop {
            let pc = frame.pc;
            let insn = code
                .instruction_at(pc)
                .ok_or(ClickError::FellOffEnd { stage, pc })?;
            if retired == cap {
                return Err(ClickError::Budget { stage, pc });
            }
            retired += 1;
            if frame.pending.is_some() && !matches!(insn.op, Op::MoveResult { .. }) {
                return Err(frame.bad_state());
            }
            let mut next = insn.next_pc;
            match insn.op {
                Op::Nop => {}
                Op::Const { dst, value } => frame.write(dst, Int(Scalar::plain(value)))?,
                Op::ConstString { dst, .. } => {
                    frame.write(dst, Ref(Object::Text(Scalar::plain(0))))?
                }
                Op::NewInstance { dst, .. } => {
                    if frame.allocated || !frame.super_called {
                        return Err(frame.bad_state());
                    }
                    frame.write(dst, Ref(Object::UninitializedButton))?;
                    frame.allocated = true;
                }
                Op::Move { kind, dst, src } => {
                    let value = frame.read(src)?;
                    match (kind, value) {
                        (ValueKind::Scalar, Int(_)) => {}
                        (ValueKind::Object, Ref(object))
                            if object != Object::UninitializedButton => {}
                        _ => return Err(frame.bad_type()),
                    }
                    frame.write(dst, value)?;
                }
                Op::Math {
                    kind,
                    dst,
                    left,
                    right,
                } => {
                    let (a, b) = (frame.int(left)?, frame.int(right)?);
                    let value = match kind {
                        Math::Add => a.value.wrapping_add(b.value),
                        Math::Sub => a.value.wrapping_sub(b.value),
                        Math::Mul => a.value.wrapping_mul(b.value),
                    };
                    frame.write(
                        dst,
                        Int(Scalar {
                            value,
                            from_native: a.from_native || b.from_native,
                            from_count: a.from_count || b.from_count,
                        }),
                    )?;
                }
                Op::AddLiteral { dst, src, value } => {
                    let mut src = frame.int(src)?;
                    src.value = src.value.wrapping_add(value);
                    frame.write(dst, Int(src))?
                }
                Op::GetField {
                    kind, dst, object, ..
                } => {
                    frame.activity(object)?;
                    let value = match kind {
                        ValueKind::Scalar => Int(Scalar {
                            value: slots.count,
                            from_native: false,
                            from_count: true,
                        }),
                        ValueKind::Object => {
                            Ref(Object::View(slots.button.ok_or_else(|| frame.bad_state())?))
                        }
                    };
                    frame.write(dst, value)?;
                }
                Op::PutField {
                    kind, src, object, ..
                } => {
                    frame.activity(object)?;
                    match kind {
                        ValueKind::Scalar => {
                            let value = frame.int(src)?;
                            if self
                                .refs
                                .native
                                .is_some_and(|spec| spec.arguments == NativeArgs::Count)
                                && (!value.from_count || value.from_native)
                            {
                                return Err(frame.bad_state());
                            }
                            slots.count = value.value;
                            count_written = true;
                        }
                        ValueKind::Object => {
                            let button = frame.button(frame.read(src)?)?;
                            if slots.button.replace(button).is_some() {
                                return Err(frame.bad_state());
                            }
                        }
                    }
                }
                Op::Goto { target } => next = target,
                Op::IfZero {
                    reg,
                    equals,
                    target,
                } => {
                    if (frame.int(reg)?.value == 0) == equals {
                        next = target;
                    }
                }
                Op::IfEqual {
                    left,
                    right,
                    equals,
                    target,
                } => {
                    if frame.values_equal(left, right)? == equals {
                        next = target;
                    }
                }
                Op::IfCompare {
                    kind,
                    left,
                    right,
                    target,
                } => {
                    let left = frame.int(left)?.value;
                    let right = right
                        .map(|r| frame.int(r).map(|scalar| scalar.value))
                        .transpose()?
                        .unwrap_or(0);
                    let taken = match kind {
                        Compare::Lt => left < right,
                        Compare::Ge => left >= right,
                        Compare::Gt => left > right,
                        Compare::Le => left <= right,
                    };
                    if taken {
                        next = target;
                    }
                }
                Op::Invoke { kind, method, args } => {
                    let call = self
                        .refs
                        .call(stage, kind, method.0, args)
                        .ok_or(ClickError::NotAllowed { stage, pc })?;
                    if let Call::Smoke(arguments) = call {
                        if native_called || slots.listener != Some(clicked) {
                            return Err(frame.bad_state());
                        }
                        let argument = match arguments {
                            NativeArgs::Empty => None,
                            NativeArgs::Count => {
                                let src = args.register(0).ok_or_else(|| frame.bad_type())?;
                                let argument = frame.int(src)?;
                                // D8 may reread count or reuse the incremented local.
                                // Both must pass the staged count, not a literal, stale
                                // read, or supplied host value.
                                if !count_written
                                    || !argument.from_count
                                    || argument.from_native
                                    || argument.value != slots.count
                                {
                                    return Err(frame.bad_state());
                                }
                                Some(argument.value)
                            }
                        };
                        let remaining = cap - retired;
                        if remaining == 0 {
                            return Err(ClickError::Budget { stage, pc });
                        }
                        let callback = native.as_mut().ok_or_else(|| frame.bad_state())?;
                        let (value, used) = callback(argument, remaining)
                            .ok_or(ClickError::NativeCallFailed { pc })?;
                        if used == 0 {
                            return Err(frame.bad_state());
                        }
                        retired = retired
                            .checked_add(used)
                            .filter(|&total| total <= cap)
                            .ok_or(ClickError::Budget { stage, pc })?;
                        frame.pending = Some(Int(Scalar {
                            value,
                            from_native: true,
                            from_count: false,
                        }));
                        native_called = true;
                    } else {
                        frame.invoke(call, args, &mut slots)?;
                    }
                }
                Op::MoveResult { kind, dst } => {
                    let value = frame.pending.take().ok_or_else(|| frame.bad_state())?;
                    if !matches!(
                        (kind, value),
                        (ValueKind::Object, Ref(Object::Text(_))) | (ValueKind::Scalar, Int(_))
                    ) {
                        return Err(frame.bad_type());
                    }
                    frame.write(dst, value)?;
                }
                Op::ReturnVoid => {
                    if stage == Stage::OnCreate && (!frame.super_called || !frame.initialized) {
                        return Err(ClickError::Incomplete(stage));
                    }
                    if stage == Stage::OnClick
                        && self.refs.native.is_some()
                        && slots.listener == Some(clicked)
                        && (!native_called
                            || !slots.label.is_some_and(|(_, label)| label.from_native))
                    {
                        return Err(ClickError::Incomplete(stage));
                    }
                    return Ok((slots.finish(stage)?, retired));
                }
                _ => return Err(ClickError::NotAllowed { stage, pc }),
            }
            frame.pc = next;
        }
    }
}

impl ClickJniProgram {
    pub(crate) fn verify(refs: &ClickJniReferences) -> Result<Self, ClickError> {
        verify_native_profile(refs, NativeArgs::Empty).map(Self)
    }

    pub(crate) fn start(&self, budget: u64) -> Result<(ClickState, u64), ClickError> {
        self.0.start(budget)
    }

    /// Run the approved Smoke.answer call only on the matching guest view. The
    /// callback is given the remaining fuel after its DEX invoke and supplies
    /// a typed result plus the count of its verified nested DEX and ARM steps.
    pub(crate) fn on_click(
        &self,
        state: &mut ClickState,
        view: u32,
        budget: u64,
        mut callback: impl FnMut(u64) -> Result<(i32, u64), String>,
    ) -> Result<(String, u64), ClickJniError> {
        self.0
            .dispatch_native(state, view, budget, |argument, remaining| {
                if argument.is_some() {
                    return Err("unexpected argument to no-arg native fixture".into());
                }
                callback(remaining)
            })
    }
}

impl ClickArgJniProgram {
    pub(crate) fn verify(refs: &ClickJniReferences) -> Result<Self, ClickError> {
        verify_native_profile(refs, NativeArgs::Count).map(Self)
    }

    pub(crate) fn start(&self, budget: u64) -> Result<(ClickState, u64), ClickError> {
        self.0.start(budget)
    }

    /// Interpret the argument out of the verified guest caller's register, not
    /// the host's event payload. The callback reports its combined nested fuel.
    pub(crate) fn on_click(
        &self,
        state: &mut ClickState,
        view: u32,
        budget: u64,
        mut callback: impl FnMut(i32, u64) -> Result<(i32, u64), String>,
    ) -> Result<(String, u64), ClickJniError> {
        self.0
            .dispatch_native(state, view, budget, |argument, remaining| {
                let argument = argument.ok_or("missing guest count in native fixture")?;
                callback(argument, remaining)
            })
    }
}

fn verify_native_profile(
    refs: &ClickJniReferences,
    arguments: NativeArgs,
) -> Result<ClickProgram, ClickError> {
    ClickProgram::verify_profile(
        &refs.click,
        Some((
            NativeSpec {
                answer: refs.smoke_answer,
                arguments,
            },
            refs.native_answer,
        )),
    )
}

impl ClickProgram {
    fn dispatch_native(
        &self,
        state: &mut ClickState,
        view: u32,
        budget: u64,
        mut callback: impl FnMut(Option<i32>, u64) -> Result<(i32, u64), String>,
    ) -> Result<(String, u64), ClickJniError> {
        let mut failure = None;
        let result = self.dispatch(
            state,
            view,
            budget,
            Some(
                &mut |argument, remaining| match callback(argument, remaining) {
                    Ok(value) => Some(value),
                    Err(error) => {
                        failure = Some(error);
                        None
                    }
                },
            ),
        );
        match failure {
            Some(error) => Err(ClickJniError::Native(error)),
            None => result.map_err(ClickJniError::Vm),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        click_vm,
        dex::{find_click_arg_jni_references, find_click_jni_references, find_click_references},
    };

    const ACTIVITY: &str = "Lcom/example/clickfixture/MainActivity;";
    const A: &[u8] = include_bytes!("../fixtures/signed_click_general/classes-A.dex");
    const B: &[u8] = include_bytes!("../fixtures/signed_click_general/classes-B.dex");
    const JNI: &[u8] = include_bytes!("../fixtures/signed_click_jni/classes.dex");
    const ARG_JNI: &[u8] = include_bytes!("../fixtures/signed_click_arg_jni/classes.dex");

    fn metadata(bytes: &[u8]) -> ClickReferences {
        find_click_references(bytes, ACTIVITY).unwrap()
    }

    #[test]
    fn arg_jni_passes_actual_d8_count_values_and_rolls_back_before_return() {
        let refs = find_click_arg_jni_references(ARG_JNI).unwrap();
        assert!(ClickJniProgram::verify(&refs).is_err());
        assert!(ClickArgJniProgram::verify(&find_click_jni_references(JNI).unwrap()).is_err());
        let program = ClickArgJniProgram::verify(&refs).unwrap();
        let (mut state, steps) = program.start(9).unwrap();
        let (before, view) = (state, state.registered_view());
        assert_eq!((state.label().as_str(), steps), ("0", 9));
        assert_eq!(
            program.on_click(&mut state, view + 1, 3, |_, _| panic!(
                "wrong view called native"
            )),
            Ok(("0".into(), 3))
        );
        assert_eq!(
            program.on_click(&mut state, view, 25, |argument, remaining| {
                assert_eq!((argument, remaining), (1, 19));
                Ok((argument.wrapping_add(7), 15))
            }),
            Err(ClickJniError::Vm(ClickError::Budget {
                stage: Stage::OnClick,
                pc: 22
            }))
        );
        assert_eq!(state, before);
        for (expected_argument, label) in [(1, "8"), (2, "9")] {
            assert_eq!(
                program.on_click(&mut state, view, 26, |argument, remaining| {
                    assert_eq!((argument, remaining), (expected_argument, 20));
                    Ok((argument.wrapping_add(7), 15))
                }),
                Ok((label.into(), 26))
            );
        }
    }

    #[test]
    fn owned_dex_and_jni_preserve_signed_int_bits_across_the_boundary() {
        use crate::signed_click_arg_jni::call_owned_argument;

        const CONSUMER: &[u8] = include_bytes!("../fixtures/signed_jni_plt/libconsumer.so");
        const PROVIDER: &[u8] = include_bytes!("../fixtures/signed_click_arg_jni/libprovider.so");

        let refs = find_click_arg_jni_references(ARG_JNI).unwrap();
        let program = ClickArgJniProgram::verify(&refs).unwrap();
        for (seed, actual_arg, label) in [
            (0, 1, "8"),
            (-9, -8, "-1"),
            (i32::MAX - 1, i32::MAX, "-2147483642"),
            (i32::MAX, i32::MIN, "-2147483641"),
        ] {
            let (mut state, _) = program.start(9).unwrap();
            state.count = seed;
            let (before, view) = (state, state.registered_view());
            let invoke = |argument, fuel| {
                assert_eq!(argument, actual_arg);
                call_owned_argument(CONSUMER, PROVIDER, argument, fuel)
            };
            assert_eq!(
                program.on_click(&mut state, view, 25, invoke),
                Err(ClickJniError::Vm(ClickError::Budget {
                    stage: Stage::OnClick,
                    pc: 22
                }))
            );
            assert_eq!(state, before);
            assert_eq!(
                program.on_click(&mut state, view, 26, invoke),
                Ok((label.into(), 26))
            );
            assert_eq!(state.count, actual_arg);
            assert_eq!(state.label(), label);
        }
    }

    #[test]
    fn arg_jni_rejects_equal_literal_without_count_field_provenance() {
        let mut refs = find_click_arg_jni_references(ARG_JNI).unwrap();
        // Keep the real iget/add/iput but pass literal v0=1, which has the same
        // numeric value as the first staged count and is not that guest value.
        refs.click.on_click.code.splice(11..11, [0x0013, 1]);
        refs.click.on_click.code[15] = 0;
        let program = ClickArgJniProgram::verify(&refs).unwrap();
        let (mut state, _) = program.start(9).unwrap();
        let (before, view) = (state, state.registered_view());
        assert_eq!(
            program.on_click(&mut state, view, 27, |_, _| panic!("literal called native")),
            Err(ClickJniError::Vm(ClickError::State {
                stage: Stage::OnClick,
                pc: 13
            }))
        );
        assert_eq!(state, before);
    }

    #[test]
    fn real_d8_button_native_dataflow_charges_both_budgets_and_isolates_sessions() {
        let refs = find_click_jni_references(JNI).unwrap();
        assert!(ClickProgram::verify(&refs.click).is_err()); // plain profile cannot invoke Smoke
        let program = ClickJniProgram::verify(&refs).unwrap();
        for (native, first, second) in [(42, "43", "44"), (99, "100", "101")] {
            let (mut state, used) = program.start(9).unwrap();
            assert_eq!((state.label().as_str(), used), ("0", 9));
            let (before, view) = (state, state.registered_view());
            assert_eq!(
                program.on_click(&mut state, view + 1, 3, |_| panic!(
                    "wrong view called native"
                )),
                Ok(("0".into(), 3))
            );
            assert_eq!(state, before);
            assert_eq!(
                program.on_click(&mut state, view, 6, |_| panic!("empty fuel called native")),
                Err(ClickJniError::Vm(ClickError::Budget {
                    stage: Stage::OnClick,
                    pc: 11
                }))
            );
            assert_eq!(
                program.on_click(&mut state, view, 28, |remaining| {
                    assert_eq!(remaining, 22);
                    Ok((native, 16))
                }),
                Err(ClickJniError::Vm(ClickError::Budget {
                    stage: Stage::OnClick,
                    pc: 25
                }))
            );
            assert_eq!(state, before);
            assert_eq!(
                program.on_click(&mut state, view, 29, |_| Err("native failed".into())),
                Err(ClickJniError::Native("native failed".into()))
            );
            assert_eq!(state, before);
            for label in [first, second] {
                assert_eq!(
                    program.on_click(&mut state, view, 29, |remaining| {
                        assert_eq!(remaining, 23);
                        Ok((native, 16))
                    }),
                    Ok((label.into(), 29))
                );
            }
        }
    }

    #[test]
    fn direct_native_id_wrong_move_result_and_constant_label_are_rejected() {
        let mut refs = find_click_jni_references(JNI).unwrap();
        refs.click.on_click.code[12] = refs.native_answer;
        assert!(matches!(
            ClickJniProgram::verify(&refs),
            Err(ClickError::NotAllowed {
                stage: Stage::OnClick,
                pc: 11
            })
        ));

        let mut refs = find_click_jni_references(JNI).unwrap();
        refs.click.on_click.code[14] = 0x030c; // typed scalar native return cannot become an object
        let wrong_kind = ClickJniProgram::verify(&refs).unwrap();
        let (mut state, _) = wrong_kind.start(9).unwrap();
        let (before, view) = (state, state.registered_view());
        assert_eq!(
            wrong_kind.on_click(&mut state, view, 29, |_| Ok((42, 16))),
            Err(ClickJniError::Vm(ClickError::Type {
                stage: Stage::OnClick,
                pc: 14
            }))
        );
        assert_eq!(state, before);

        let mut refs = find_click_jni_references(JNI).unwrap();
        refs.click.on_click.code[17] = 0x1301; // discard the native result, copy just count into v3
        let not_native = ClickJniProgram::verify(&refs).unwrap();
        assert_eq!(
            not_native.on_click(&mut state, view, 29, |_| Ok((42, 16))),
            Err(ClickJniError::Vm(ClickError::Incomplete(Stage::OnClick)))
        );
        assert_eq!(state, before);
    }

    #[test]
    fn executes_both_real_d8_cfgs_with_the_same_labels_and_exact_fuel() {
        let refs_a = metadata(A);
        let refs_b = metadata(B);
        assert_ne!(refs_a.on_click.code, refs_b.on_click.code);
        assert!(click_vm::ClickProgram::verify(&refs_a).is_ok());
        assert!(click_vm::ClickProgram::verify(&refs_b).is_err()); // old template oracle
        for (refs, mismatch_ret, matched_ret) in [(&refs_a, 4, 18), (&refs_b, 17, 17)] {
            let program = ClickProgram::verify(refs).unwrap();
            assert_eq!(
                program.start(8),
                Err(ClickError::Budget {
                    stage: Stage::OnCreate,
                    pc: 21
                })
            );
            let (mut state, init) = program.start(9).unwrap();
            assert_eq!((state.label().as_str(), init), ("0", 9));
            let real = state.registered_view();
            let wrong = real + 1;
            let before = state;
            assert_eq!(
                program.on_click(&mut state, wrong, 2),
                Err(ClickError::Budget {
                    stage: Stage::OnClick,
                    pc: mismatch_ret
                })
            );
            assert_eq!(program.on_click(&mut state, wrong, 3), Ok(("0".into(), 3)));
            assert_eq!(
                program.on_click(&mut state, real, 8),
                Err(ClickError::Budget {
                    stage: Stage::OnClick,
                    pc: matched_ret
                })
            );
            assert_eq!(state, before);
            assert_eq!(program.on_click(&mut state, real, 9), Ok(("1".into(), 9)));
            assert_eq!(program.on_click(&mut state, wrong, 3), Ok(("1".into(), 3)));
            assert_eq!(program.on_click(&mut state, real, 9), Ok(("2".into(), 9)));
        }
    }

    #[test]
    fn no_frame_without_real_registration_and_typed_field_access() {
        let mut refs = metadata(A);
        refs.activity.on_create.code[16] = refs.set_text;
        let invalid_start = ClickProgram::verify(&refs).unwrap();
        assert_eq!(
            invalid_start.start(9),
            Err(ClickError::Type {
                stage: Stage::OnCreate,
                pc: 15
            })
        );

        let mut refs = metadata(B);
        refs.on_click.code[0] = 0x2054; // read button field on clicked View, not Activity
        let invalid_click = ClickProgram::verify(&refs).unwrap();
        let (mut state, _) = invalid_click.start(9).unwrap();
        let (before, view) = (state, state.registered_view());
        assert_eq!(
            invalid_click.on_click(&mut state, view, 9),
            Err(ClickError::Type {
                stage: Stage::OnClick,
                pc: 0
            })
        );
        assert_eq!(state, before);

        let mut refs = metadata(B);
        refs.on_click.code[13] = 0x0000; // skip required object result transfer
        let invalid_click = ClickProgram::verify(&refs).unwrap();
        assert_eq!(
            invalid_click.on_click(&mut state, view, 9),
            Err(ClickError::State {
                stage: Stage::OnClick,
                pc: 13
            })
        );
        assert_eq!(state, before);
    }
}
