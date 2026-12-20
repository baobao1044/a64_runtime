//! Executes the owned binder-ui Activity, Button listener and render DEX.
//! References and framework operations are modeled. This is not Android UI,
//! a real View/Looper, a compositor, or delivery to an unverified listener.
use crate::dex::{self, BinderUiMetadata, DexError, LifecycleMethod};
use crate::dex_decode::{
    self as decode, DecodeError, DecodedMethod, InvokeArgs, InvokeKind, Math, Op, Register,
    ValueKind,
};
use std::{error::Error, fmt};

const SERVICE: &str = "Lcom/example/binderactivity/EchoService;";
const MAX_FUEL: u64 = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiMethod {
    Constructor,
    OnCreate,
    ConnectionConstructor,
    OnClick,
    Render,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UiTrace {
    pub method: UiMethod,
    pub pc: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiBindRequest {
    pub service_descriptor: &'static str,
    pub bind_flags: i32,
    pub bind_return: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct UiClick {
    pub label: String,
    pub taps: i32,
    pub trace: Vec<UiTrace>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum UiActivityError {
    Dex(DexError),
    Decode(DecodeError),
    Profile(&'static str),
    Runtime(&'static str),
    Fuel,
}

impl fmt::Display for UiActivityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "owned Button Activity DEX: {self:?}")
    }
}
impl Error for UiActivityError {}

type Result<T> = std::result::Result<T, UiActivityError>;
use UiActivityError::{Profile, Runtime};
use UiMethod::{ConnectionConstructor, Constructor, OnClick, OnCreate, Render};

// The sole allocation of a given kind in this Activity's owned heap is its
// identity. Ids are never serialized, accepted via the host API, or shared
// across instances. Registers hold typed references, never host addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Id {
    Activity,
    Button,
    Connection,
    Intent,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Slot {
    Empty,
    Bundle,
    Object(Id),
    ServiceClass,
    Int(i32),
    Reply(i32),
    Taps(i32),
    UpdatedTaps(i32),
    Sum(i32),
    Text(String),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Init {
    #[default]
    Missing,
    Allocated,
    Ready,
}

#[derive(Clone, Default)]
struct Scene {
    activity_ready: bool,
    super_create: bool,
    button: Init,
    connection: Init,
    intent: Init,
    button_field: Option<Id>,
    connection_field: Option<Id>,
    content_view: Option<Id>,
    listener: Option<Id>,
    taps: i32,
    last_reply: i32,
    bind: Option<UiBindRequest>,
    label: String,
}

struct Body {
    method: DecodedMethod,
    class_literals: Vec<usize>,
}

struct Program {
    refs: BinderUiMetadata,
    constructor: Body,
    create: Body,
    connection: Body,
    click: Body,
    render: Body,
}

fn body(m: &LifecycleMethod, phase: UiMethod, incoming: u16) -> Result<Body> {
    if m.incoming != incoming || !(incoming..=16).contains(&m.registers) || m.code.len() > 96 {
        return Err(Profile("unexpected method frame or size"));
    }
    let mut wire = m.code.clone();
    let mut class_literals = Vec::new();
    let mut pc = 0;
    while let Some(&word) = m.code.get(pc) {
        let opcode = word as u8;
        let permitted = match phase {
            Constructor | ConnectionConstructor => matches!(opcode, 0x70 | 0x0e),
            OnCreate => matches!(
                opcode,
                0x6f | 0x22 | 0x70 | 0x5b | 0x6e | 0x54 | 0x1c | 0x12 | 0x0e
            ),
            OnClick => matches!(opcode, 0x52 | 0xd8 | 0x59 | 0x70 | 0x0e),
            Render => matches!(
                opcode,
                0x54 | 0x52 | 0x90 | 0xb0 | 0x71 | 0x0c | 0x6e | 0x0e
            ),
        };
        if !permitted {
            return Err(Profile("opcode not permitted in this guest method"));
        }
        let width = match opcode {
            0x0c | 0x0e | 0x12 | 0xb0 => 1,
            0x1c | 0x22 | 0x52 | 0x54 | 0x59 | 0x5b | 0x90 | 0xd8 => 2,
            0x6e..=0x71 => 3,
            _ => return Err(Profile("unexpected instruction shape")),
        };
        if pc + width > m.code.len() {
            return Err(Profile("truncated instruction"));
        }
        if opcode == 0x1c {
            // Both const-class and new-instance encode the same 21c operands.
            // Preserve the real operation in the PC-indexed side table.
            class_literals.push(pc);
            wire[pc] = (word & 0xff00) | 0x22;
        }
        if opcode == 0x0e && (word != 0x000e || pc + 1 != m.code.len()) {
            return Err(Profile("noncanonical return or trailing instructions"));
        }
        pc += width;
    }
    if m.code.last() != Some(&0x000e) {
        return Err(Profile("method does not end in return-void"));
    }
    let method = decode::decode(m.registers, &wire).map_err(UiActivityError::Decode)?;
    if !matches!(
        method.instructions().last().map(|ins| ins.op),
        Some(Op::ReturnVoid)
    ) {
        return Err(Profile("method does not end in decoded return-void"));
    }
    Ok(Body {
        method,
        class_literals,
    })
}

struct Execution {
    left: u64,
    trace: Vec<UiTrace>,
    renders: u8,
    text_writes: u8,
    tap_writes: u8,
}

impl Execution {
    fn new(fuel: u64) -> Self {
        Self {
            left: fuel.min(MAX_FUEL),
            trace: Vec::new(),
            renders: 0,
            text_writes: 0,
            tap_writes: 0,
        }
    }
    fn step(&mut self, method: UiMethod, pc: usize) -> Result<()> {
        self.left = self.left.checked_sub(1).ok_or(UiActivityError::Fuel)?;
        self.trace.push(UiTrace { method, pc });
        Ok(())
    }
}

impl Program {
    fn new(refs: BinderUiMetadata) -> Result<Self> {
        Ok(Self {
            constructor: body(&refs.activity.activity.constructor, Constructor, 1)?,
            create: body(&refs.activity.activity.on_create, OnCreate, 2)?,
            connection: body(
                &refs.activity.connection_constructor,
                ConnectionConstructor,
                1,
            )?,
            click: body(&refs.on_click, OnClick, 2)?,
            render: body(&refs.render, Render, 1)?,
            refs,
        })
    }

    fn execute(
        &self,
        phase: UiMethod,
        incoming: &[Slot],
        scene: &mut Scene,
        execution: &mut Execution,
    ) -> Result<()> {
        let selected = match phase {
            Constructor => &self.constructor,
            OnCreate => &self.create,
            ConnectionConstructor => &self.connection,
            OnClick => &self.click,
            Render => &self.render,
        };
        let mut regs = vec![Slot::Empty; usize::from(selected.method.registers())];
        let p0 = regs.len() - incoming.len();
        regs[p0..].clone_from_slice(incoming);
        if phase == OnClick
            && (incoming != [Slot::Object(Id::Activity), Slot::Object(Id::Button)]
                || scene.content_view != Some(Id::Button)
                || scene.listener != Some(Id::Activity))
        {
            return Err(Runtime(
                "click target is not the attached Button's listener",
            ));
        }
        let mut pending = None;
        for ins in selected.method.instructions() {
            execution.step(phase, ins.pc)?;
            let result = pending.take();
            match ins.op {
                Op::Const { dst, value } => regs[idx(dst)] = Slot::Int(value),
                Op::NewInstance { dst, ty } => {
                    let a = &self.refs.activity;
                    regs[idx(dst)] = if selected.class_literals.contains(&ins.pc) {
                        if ty.0 != a.service_type {
                            return Err(Runtime(
                                "Intent target must be the verified Service class",
                            ));
                        }
                        Slot::ServiceClass
                    } else {
                        let (state, id) = match ty.0 {
                            t if t == self.refs.button_type => (&mut scene.button, Id::Button),
                            t if t == a.connection_type => (&mut scene.connection, Id::Connection),
                            t if t == a.intent_type => (&mut scene.intent, Id::Intent),
                            _ => return Err(Runtime("unexpected guest object allocation")),
                        };
                        if *state != Init::Missing || !scene.super_create {
                            return Err(Runtime(
                                "duplicate allocation or missing superclass onCreate",
                            ));
                        }
                        *state = Init::Allocated;
                        Slot::Object(id)
                    };
                }
                Op::GetField {
                    kind,
                    dst,
                    object,
                    field,
                } => {
                    regs[idx(dst)] = self.get_field(scene, kind, &regs[idx(object)], field.0)?;
                }
                Op::PutField {
                    kind,
                    src,
                    object,
                    field,
                } => {
                    self.put_field(
                        scene,
                        execution,
                        kind,
                        &regs[idx(object)],
                        field.0,
                        &regs[idx(src)],
                    )?;
                }
                Op::AddLiteral { dst, src, value } => {
                    let Slot::Taps(old) = regs[idx(src)] else {
                        return Err(Runtime("click arithmetic must use actual taps field"));
                    };
                    regs[idx(dst)] = Slot::UpdatedTaps(old.wrapping_add(value));
                }
                Op::Math {
                    kind: Math::Add,
                    dst,
                    left,
                    right,
                } => {
                    let [Slot::Reply(reply), Slot::Taps(taps)] =
                        [&regs[idx(left)], &regs[idx(right)]]
                    else {
                        return Err(Runtime("render must add actual callback and taps fields"));
                    };
                    regs[idx(dst)] = Slot::Sum(reply.wrapping_add(*taps));
                }
                Op::Invoke { kind, method, args } => {
                    let args = read_args(&regs, args)?;
                    pending = self.invoke(phase, kind, method.0, &args, scene, execution)?;
                }
                Op::MoveResult {
                    kind: ValueKind::Object,
                    dst,
                } => {
                    let Some(text @ Slot::Text(_)) = result else {
                        return Err(Runtime("missing typed Integer.toString result"));
                    };
                    regs[idx(dst)] = text;
                }
                Op::ReturnVoid => return Ok(()),
                _ => return Err(Runtime("unexpected decoded instruction")),
            }
        }
        Err(Runtime("missing guest return"))
    }

    fn get_field(&self, s: &Scene, kind: ValueKind, object: &Slot, field: u16) -> Result<Slot> {
        match (kind, object, field) {
            (ValueKind::Object, Slot::Object(Id::Activity), f) if f == self.refs.button_field => s
                .button_field
                .map(Slot::Object)
                .ok_or(Runtime("Button field not initialized")),
            (ValueKind::Object, Slot::Object(Id::Activity), f)
                if f == self.refs.connection_field =>
            {
                s.connection_field
                    .map(Slot::Object)
                    .ok_or(Runtime("Connection field not initialized"))
            }
            (ValueKind::Scalar, Slot::Object(Id::Connection), f)
                if f == self.refs.last_reply_field && s.connection == Init::Ready =>
            {
                Ok(Slot::Reply(s.last_reply))
            }
            (ValueKind::Scalar, Slot::Object(Id::Activity), f) if f == self.refs.taps_field => {
                Ok(Slot::Taps(s.taps))
            }
            _ => Err(Runtime(
                "wrong field declaring object, type, or resolved ID",
            )),
        }
    }

    fn put_field(
        &self,
        s: &mut Scene,
        e: &mut Execution,
        kind: ValueKind,
        object: &Slot,
        field: u16,
        value: &Slot,
    ) -> Result<()> {
        let Slot::Object(Id::Activity) = object else {
            return Err(Runtime("field write must target the real owned Activity"));
        };
        match (kind, field, value) {
            (ValueKind::Object, f, Slot::Object(Id::Button))
                if f == self.refs.button_field
                    && s.button == Init::Ready
                    && s.button_field.is_none() =>
            {
                s.button_field = Some(Id::Button)
            }
            (ValueKind::Object, f, Slot::Object(Id::Connection))
                if f == self.refs.connection_field
                    && s.connection == Init::Ready
                    && s.connection_field.is_none() =>
            {
                s.connection_field = Some(Id::Connection)
            }
            (ValueKind::Scalar, f, Slot::UpdatedTaps(value))
                if f == self.refs.taps_field && e.tap_writes == 0 =>
            {
                s.taps = *value;
                e.tap_writes += 1;
            }
            _ => {
                return Err(Runtime(
                    "wrong field type, value provenance, or duplicate write",
                ));
            }
        }
        Ok(())
    }

    fn invoke(
        &self,
        phase: UiMethod,
        kind: InvokeKind,
        target: u16,
        args: &[Slot],
        scene: &mut Scene,
        execution: &mut Execution,
    ) -> Result<Option<Slot>> {
        use Id::{Activity, Button, Connection, Intent};
        use InvokeKind::{Direct, Static, Super, Virtual};
        use Slot::Object;
        let a = &self.refs.activity;
        let u = &self.refs;
        match (phase, kind, target, args) {
            (Constructor, Direct, t, [Object(Activity)])
                if t == a.activity.super_ctor && !scene.activity_ready =>
            {
                scene.activity_ready = true
            }
            (OnCreate, Super, t, [Object(Activity), Slot::Bundle])
                if t == a.activity.super_on_create
                    && scene.activity_ready
                    && !scene.super_create =>
            {
                scene.super_create = true
            }
            (OnCreate, Direct, t, [Object(Button), Object(Activity)])
                if t == u.button_ctor && scene.button == Init::Allocated =>
            {
                scene.button = Init::Ready
            }
            (OnCreate, Virtual, t, [Object(Button), Object(Activity)])
                if t == u.set_on_click_listener
                    && scene.button == Init::Ready
                    && scene.listener.is_none() =>
            {
                scene.listener = Some(Activity)
            }
            (OnCreate, Virtual, t, [Object(Activity), Object(Button)])
                if t == u.set_content_view
                    && scene.button_field == Some(Button)
                    && scene.content_view.is_none() =>
            {
                scene.content_view = Some(Button)
            }
            (OnCreate, Direct, t, [Object(Connection)])
                if t == a.connection_ctor && scene.connection == Init::Allocated =>
            {
                self.execute(ConnectionConstructor, args, scene, execution)?;
                if scene.connection != Init::Ready {
                    return Err(Runtime(
                        "guest connection constructor never initialized receiver",
                    ));
                }
            }
            (ConnectionConstructor, Direct, t, [Object(Connection)])
                if t == a.object_ctor && scene.connection == Init::Allocated =>
            {
                scene.connection = Init::Ready
            }
            (OnCreate, Direct, t, [Object(Intent), Object(Activity), Slot::ServiceClass])
                if t == a.intent_ctor && scene.intent == Init::Allocated =>
            {
                scene.intent = Init::Ready
            }
            (
                OnCreate,
                Virtual,
                t,
                [
                    Object(Activity),
                    Object(Intent),
                    Object(Connection),
                    Slot::Int(flags),
                ],
            ) if t == a.bind_service
                && scene.intent == Init::Ready
                && scene.connection == Init::Ready
                && scene.connection_field == Some(Connection)
                && scene.bind.is_none()
                && *flags == 1 =>
            {
                scene.bind = Some(UiBindRequest {
                    service_descriptor: SERVICE,
                    bind_flags: *flags,
                    bind_return: true,
                });
            }
            (OnCreate | OnClick, Direct, t, [Object(Activity)])
                if t == u.render_id
                    && scene.bind.is_some()
                    && execution.renders == 0
                    && (phase != OnClick || execution.tap_writes == 1) =>
            {
                execution.renders += 1;
                self.execute(Render, args, scene, execution)?;
            }
            (Render, Static, t, [Slot::Sum(value)]) if t == u.integer_to_string => {
                // Modeled java.lang.Integer.toString for the real DEX scalar;
                // pending result ownership stays in the guest register file.
                return Ok(Some(Slot::Text(value.to_string())));
            }
            (Render, Virtual, t, [Object(Button), Slot::Text(text)])
                if t == u.set_text
                    && scene.button == Init::Ready
                    && scene.content_view == Some(Button)
                    && execution.text_writes == 0 =>
            {
                execution.text_writes += 1;
                scene.label.clone_from(text);
            }
            _ => {
                return Err(Runtime(
                    "wrong invoke target, receiver, arguments, or stage",
                ));
            }
        }
        Ok(None)
    }
}

fn idx(r: Register) -> usize {
    usize::from(r.index())
}

fn read_args(regs: &[Slot], args: InvokeArgs) -> Result<Vec<Slot>> {
    (0..args.len())
        .map(|i| {
            args.register(i)
                .map(|r| regs[idx(r)].clone())
                .ok_or(Runtime("missing invoke register"))
        })
        .collect()
}

/// One owned, verified-profile Activity with an attached Button. The worker
/// separately pins and verifies the signed APK and fulfills bind through its
/// modeled session. This state holds no transferable Android capability.
pub struct BinderUiActivity {
    program: Program,
    scene: Scene,
    start_trace: Vec<UiTrace>,
}

impl BinderUiActivity {
    pub fn start(dex: &[u8], fuel: u64) -> Result<Self> {
        let refs = dex::find_binder_ui_metadata(dex).map_err(UiActivityError::Dex)?;
        Self::start_program(Program::new(refs)?, fuel)
    }

    fn start_program(program: Program, fuel: u64) -> Result<Self> {
        let mut scene = Scene::default();
        let mut e = Execution::new(fuel);
        program.execute(
            Constructor,
            &[Slot::Object(Id::Activity)],
            &mut scene,
            &mut e,
        )?;
        program.execute(
            OnCreate,
            &[Slot::Object(Id::Activity), Slot::Bundle],
            &mut scene,
            &mut e,
        )?;
        if scene.bind.is_none()
            || scene.button_field != Some(Id::Button)
            || scene.connection_field != Some(Id::Connection)
            || scene.content_view != Some(Id::Button)
            || scene.listener != Some(Id::Activity)
            || e.renders != 1
            || e.text_writes != 1
        {
            return Err(Runtime(
                "onCreate failed to deliver bind, Button attachment, and rendered text",
            ));
        }
        Ok(Self {
            program,
            scene,
            start_trace: e.trace,
        })
    }

    pub fn label(&self) -> &str {
        &self.scene.label
    }

    pub fn taps(&self) -> i32 {
        self.scene.taps
    }

    pub fn bind_request(&self) -> &UiBindRequest {
        self.scene
            .bind
            .as_ref()
            .expect("startup proved guest bind request")
    }

    pub fn start_trace(&self) -> &[UiTrace] {
        &self.start_trace
    }

    /// The owner supplies the latest real guest callback field snapshot.
    /// A click can only come from the attached Button of this Activity. Neither
    /// callback delivery nor snapshot observation causes a synthetic render.
    pub fn click_attached_button(&mut self, last_reply: i32, fuel: u64) -> Result<UiClick> {
        let mut candidate = self.scene.clone();
        candidate.last_reply = last_reply;
        let view = candidate
            .content_view
            .ok_or(Runtime("no attached Button"))?;
        let listener = candidate
            .listener
            .ok_or(Runtime("no registered listener"))?;
        let mut e = Execution::new(fuel);
        self.program.execute(
            OnClick,
            &[Slot::Object(listener), Slot::Object(view)],
            &mut candidate,
            &mut e,
        )?;
        if e.tap_writes != 1 || e.renders != 1 || e.text_writes != 1 {
            return Err(Runtime(
                "guest click never completed field write and render",
            ));
        }
        self.scene = candidate;
        Ok(UiClick {
            label: self.scene.label.clone(),
            taps: self.scene.taps,
            trace: e.trace,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> std::borrow::Cow<'static, [u8]> {
        crate::apk::read_classes_dex(include_bytes!("../fixtures/binder_ui/binder-ui-v2.apk"))
            .unwrap()
    }

    fn get() -> BinderUiMetadata {
        dex::find_binder_ui_metadata(&fixture()).unwrap()
    }

    fn pcs(trace: &[UiTrace], method: UiMethod) -> Vec<usize> {
        trace
            .iter()
            .filter(|step| step.method == method)
            .map(|step| step.pc)
            .collect()
    }

    #[test]
    fn signed_ui_starts_with_real_bound_button_and_only_clicks_mutate_label() {
        let mut ui = BinderUiActivity::start(&fixture(), 31).unwrap();
        assert_eq!(ui.label(), "0");
        assert_eq!(ui.taps(), 0);
        assert_eq!(
            ui.bind_request(),
            &UiBindRequest {
                service_descriptor: SERVICE,
                bind_flags: 1,
                bind_return: true
            }
        );
        assert_eq!(ui.start_trace().len(), 31);
        assert_eq!(pcs(ui.start_trace(), Constructor), [0, 3]);
        assert_eq!(pcs(ui.start_trace(), ConnectionConstructor), [0, 3]);
        assert_eq!(
            pcs(ui.start_trace(), OnCreate),
            [
                0, 3, 5, 8, 10, 13, 15, 18, 20, 23, 25, 27, 29, 32, 34, 35, 38, 41
            ]
        );
        assert_eq!(
            pcs(ui.start_trace(), Render),
            [0, 2, 4, 6, 8, 9, 12, 13, 16]
        );
        ui.scene.last_reply = 42; // what the caller-owned callback would commit
        assert_eq!(ui.label(), "0");
        let first = ui.click_attached_button(42, 14).unwrap();
        assert_eq!(first.label, "43");
        assert_eq!(first.taps, 1);
        assert_eq!(pcs(&first.trace, OnClick), [0, 2, 4, 6, 9]);
        assert_eq!(pcs(&first.trace, Render), [0, 2, 4, 6, 8, 9, 12, 13, 16]);
        assert_eq!(first.trace.len(), 14);
        assert_eq!(ui.click_attached_button(42, 14).unwrap().label, "44");
        assert_eq!(ui.click_attached_button(-9, 14).unwrap().label, "-6");
    }

    #[test]
    fn alternate_guest_increment_and_signed_wrapping_are_observable() {
        let mut refs = get();
        refs.on_click.code[3] = 0x0301; // same add-int/lit8 instruction, increment by 3
        let mut ui = BinderUiActivity::start_program(Program::new(refs).unwrap(), 128).unwrap();
        let next = ui.click_attached_button(42, 128).unwrap();
        assert_eq!((next.taps, next.label.as_str()), (3, "45"));
        let next = ui.click_attached_button(i32::MAX, 128).unwrap();
        assert_eq!((next.taps, next.label), (6, (i32::MIN + 5).to_string()));
    }

    #[test]
    fn wrong_targets_and_partial_clicks_do_not_publish() {
        let mut ui = BinderUiActivity::start(&fixture(), 128).unwrap();
        for fuel in 0..14 {
            assert_eq!(
                ui.click_attached_button(42, fuel),
                Err(UiActivityError::Fuel)
            );
            assert_eq!((ui.taps(), ui.label()), (0, "0"));
        }
        assert!(matches!(
            BinderUiActivity::start(&fixture(), 30),
            Err(UiActivityError::Fuel)
        ));
        ui.scene.content_view = Some(Id::Connection);
        assert!(ui.click_attached_button(42, 128).is_err());
        ui.scene.content_view = Some(Id::Button);
        ui.scene.listener = Some(Id::Button);
        assert!(ui.click_attached_button(42, 128).is_err());
        assert_eq!((ui.taps(), ui.label()), (0, "0"));
    }

    #[test]
    fn invalid_activity_operands_cannot_create_frame_or_bind() {
        let m = get();
        for (pc, word) in [
            (2, 0x23),                       // swap the superclass call receiver/bundle
            (4, m.activity.connection_type), // new wrong class
            (7, 0x32),                       // Button constructed with swapped context
            (9, m.connection_field),         // storing the Button in the Connection field
            (12, 0x32),                      // reversed listener/receiver
            (17, 0x23),                      // reverse setContentView arguments
            (22, 2), // Connection ctor on Activity instead of allocated Connection
            (28, m.button_type), // wrong const-class for the explicit Intent
            (34, 0x2112), // wrong bind flags
            (36, m.render_id), // wrong bind target
            (39, m.activity.object_ctor), // wrong render target
        ] {
            let mut changed = m.clone();
            changed.activity.activity.on_create.code[pc] = word;
            let r = Program::new(changed).and_then(|p| BinderUiActivity::start_program(p, 128));
            assert!(r.is_err(), "accepted mutation at PC {pc}");
        }
    }

    #[test]
    fn sink_requires_owned_button_and_true_decimal_result() {
        let m = get();
        for (pc, word) in [
            (3, m.button_field),
            (5, m.taps_field),
            (7, m.last_reply_field),
            (10, m.activity.object_ctor),
            (12, 0x010a),
            (15, 0x13),
        ] {
            let mut changed = m.clone();
            changed.render.code[pc] = word;
            let r = Program::new(changed).and_then(|p| BinderUiActivity::start_program(p, 128));
            assert!(r.is_err(), "accepted mutation at PC {pc}");
        }
        let mut changed = m;
        changed.on_click.code[5] = changed.last_reply_field;
        let mut ui = BinderUiActivity::start_program(Program::new(changed).unwrap(), 128).unwrap();
        assert!(ui.click_attached_button(42, 128).is_err());
        assert_eq!((ui.taps(), ui.label()), (0, "0"));
    }
}
