//! Owned EchoBinder.onTransact bytecode adapter. This executes the guest
//! control flow and typed calls against modeled Parcels; no system Binder,
//! callbacks, framework method execution, or Android IPC is involved.
use crate::binder_guest_parcel::{GuestParcel, GuestParcelError, GuestReply, GuestRequest};
use crate::binder_parcel::{INTERFACE_TOKEN, TRANSACTION_MIX};
use crate::dex::{self, BinderActivityMetadata, DexError};
use crate::dex_decode::{self, DecodeError, DecodedMethod, InvokeArgs, InvokeKind, Op, ValueKind};
use crate::dex_scalar_cfg::{ScalarError, ScalarProgram};
use std::{error::Error, fmt};

pub const INTERFACE_TRANSACTION: u32 = 0x5f4e_5446;
const BINDER: &str = "Lcom/example/binderactivity/EchoBinder;";
const MAX_REGS: u16 = 16;
const MAX_CODE: usize = 128;
const MAX_FUEL: u64 = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraceEvent {
    EnforceInterface,
    ReadInt,
    WriteNoException,
    Mix { steps: u64 },
    WriteInt,
    WriteString,
    SuperFallback,
    Return { handled: bool },
}

#[derive(Debug, PartialEq, Eq)]
pub struct OnTransactRun {
    pub handled: bool,
    pub reply: Option<GuestReply>,
    /// Counts executed onTransact instructions plus executed mix instructions.
    pub steps: u64,
    pub trace: Vec<TraceEvent>,
    /// Code-unit offsets actually executed in the outer guest method.
    pub pcs: Vec<usize>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum OnTransactError {
    Parcel(GuestParcelError),
    Decode(DecodeError),
    Dex(DexError),
    Profile(&'static str),
    Runtime(&'static str),
    Scalar(ScalarError),
    Fuel,
}

impl fmt::Display for OnTransactError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "owned EchoBinder.onTransact: {self:?}")
    }
}
impl Error for OnTransactError {}

type Result<T> = std::result::Result<T, OnTransactError>;
use OnTransactError::{Profile, Runtime};

#[derive(Debug, Clone, Copy)]
enum Call {
    EnforceInterface,
    ReadInt,
    WriteNoException,
    WriteInt,
    WriteString,
    Mix,
    SuperFallback,
}
impl Call {
    fn returns(self) -> bool {
        matches!(self, Self::ReadInt | Self::Mix | Self::SuperFallback)
    }
    fn arity(self) -> usize {
        match self {
            Self::EnforceInterface | Self::WriteInt | Self::WriteString => 2,
            Self::ReadInt | Self::WriteNoException | Self::Mix => 1,
            Self::SuperFallback => 5,
        }
    }
}

pub struct OnTransactProgram {
    entry: DecodedMethod,
    refs: BinderActivityMetadata,
    mixer: ScalarProgram,
}

// Provenance matters at the framework boundary. A newly loaded integer cannot
// replace the request value at mix(), nor mix's return at writeInt().
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Slot {
    Empty,
    Endpoint,
    RequestParcel,
    ReplyParcel,
    TokenLiteral,
    Int(i32),
    Code(i32),
    Flags(i32),
    InputInt(i32),
    MixedInt(i32),
    SuperResult,
}

impl Slot {
    fn as_int(self) -> Result<i32> {
        match self {
            Self::Int(n)
            | Self::Code(n)
            | Self::Flags(n)
            | Self::InputInt(n)
            | Self::MixedInt(n) => Ok(n),
            Self::SuperResult => Ok(0),
            _ => Err(Runtime("expected initialized scalar register")),
        }
    }
}

fn call_for(refs: &BinderActivityMetadata, kind: InvokeKind, id: u16) -> Result<Call> {
    match (kind, id) {
        (InvokeKind::Virtual, n) if n == refs.enforce_interface => Ok(Call::EnforceInterface),
        (InvokeKind::Virtual, n) if n == refs.read_int => Ok(Call::ReadInt),
        (InvokeKind::Virtual, n) if n == refs.write_no_exception => Ok(Call::WriteNoException),
        (InvokeKind::Virtual, n) if n == refs.write_int => Ok(Call::WriteInt),
        (InvokeKind::Virtual, n) if n == refs.write_string => Ok(Call::WriteString),
        (InvokeKind::Static, n) if n == refs.mix => Ok(Call::Mix),
        (InvokeKind::Super, n) if n == refs.binder_super_transact => Ok(Call::SuperFallback),
        _ => Err(Profile("unsupported invoke kind or resolved target")),
    }
}

fn verify(refs: &BinderActivityMetadata) -> Result<DecodedMethod> {
    let m = &refs.on_transact;
    if m.incoming != 5 || !(5..=MAX_REGS).contains(&m.registers) || m.code.len() > MAX_CODE {
        return Err(Profile("unexpected onTransact frame or code size"));
    }
    let entry = dex_decode::decode(m.registers, &m.code).map_err(OnTransactError::Decode)?;
    let mut pending = false;
    for ins in entry.instructions() {
        let previous_result = std::mem::take(&mut pending);
        match ins.op {
            Op::Const { .. } if matches!(ins.opcode, 0x12 | 0x14) => {}
            Op::ConstString { string, .. }
                if ins.opcode == 0x1a && string.0 == u32::from(refs.descriptor_string) => {}
            Op::IfEqual { target, .. } if target > ins.pc => {}
            Op::Invoke { kind, method, args } if matches!(ins.opcode, 0x6e | 0x6f | 0x71) => {
                let call = call_for(refs, kind, method.0)?;
                if args.len() != call.arity() {
                    return Err(Profile("invalid invoke argument count"));
                }
                pending = call.returns();
            }
            Op::MoveResult {
                kind: ValueKind::Scalar,
                ..
            } if previous_result => {}
            Op::Return {
                kind: ValueKind::Scalar,
                ..
            } => {}
            _ => return Err(Profile("unsupported or ill-formed onTransact instruction")),
        }
        if ins.next_pc >= entry.code_units() && !matches!(ins.op, Op::Return { .. }) {
            return Err(Profile("onTransact falls off code"));
        }
    }
    Ok(entry)
}

impl OnTransactProgram {
    /// Prepare once using separately authorized DEX. This validates the
    /// structure and call-site references; register values and Parcel states
    /// are checked again along each actually executed path.
    pub fn from_dex(dex: &[u8]) -> Result<Self> {
        let refs =
            dex::find_supported_binder_component_metadata(dex).map_err(OnTransactError::Dex)?;
        let compiled =
            dex::find_static_unary_i32_method(dex, BINDER, "mix").map_err(OnTransactError::Dex)?;
        if compiled.code.len() > MAX_CODE || !(1..=MAX_REGS).contains(&compiled.registers) {
            return Err(Profile("unexpected mix frame or code size"));
        }
        let mixer = ScalarProgram::verify_unary(compiled.registers, &compiled.code)
            .map_err(OnTransactError::Scalar)?;
        Self::with_verified_mixer(refs, mixer)
    }

    fn with_verified_mixer(refs: BinderActivityMetadata, mixer: ScalarProgram) -> Result<Self> {
        let entry = verify(&refs)?;
        Ok(Self { entry, refs, mixer })
    }

    /// Execute the real guest branch for the supplied code. Caller authority
    /// belongs to the outer broker, not this VM. The Parcel is local and cannot
    /// expose an unsealed reply even if execution stops after a reply write.
    pub fn run(&self, code: u32, request: GuestRequest<'_>, fuel: u64) -> Result<OnTransactRun> {
        match (code, &request) {
            (TRANSACTION_MIX, GuestRequest::Mix { .. })
            | (INTERFACE_TRANSACTION, GuestRequest::Descriptor) => {}
            (TRANSACTION_MIX | INTERFACE_TRANSACTION, _) => {
                return Err(Runtime("request shape disagrees with transaction code"));
            }
            (_, GuestRequest::Unknown) => {}
            _ => return Err(Runtime("request shape disagrees with transaction code")),
        }
        let mut parcel = GuestParcel::new(request);
        let mut regs = vec![Slot::Empty; usize::from(self.entry.registers())];
        let p0 = regs.len() - 5;
        regs[p0..].copy_from_slice(&[
            Slot::Endpoint,
            Slot::Code(code as i32),
            Slot::RequestParcel,
            Slot::ReplyParcel,
            Slot::Flags(0),
        ]);
        let mut pc = 0;
        let limit = fuel.min(MAX_FUEL);
        let mut left = limit;
        let mut pending = None;
        let mut trace = Vec::new();
        let mut pcs = Vec::new();
        let mut dispatched_mixer = false;

        loop {
            left = left.checked_sub(1).ok_or(OnTransactError::Fuel)?;
            let ins = self
                .entry
                .instruction_at(pc)
                .ok_or(Runtime("invalid execution PC"))?;
            pcs.push(ins.pc);
            pc = ins.next_pc;
            let result = pending.take(); // only immediate move-result may consume
            match ins.op {
                Op::Const { dst, value } => regs[usize::from(dst.index())] = Slot::Int(value),
                Op::ConstString { dst, .. } => regs[usize::from(dst.index())] = Slot::TokenLiteral,
                Op::IfEqual {
                    left,
                    right,
                    equals,
                    target,
                } => {
                    let a = regs[usize::from(left.index())].as_int()?;
                    let b = regs[usize::from(right.index())].as_int()?;
                    if (a == b) == equals {
                        pc = target;
                    }
                }
                Op::MoveResult { dst, .. } => {
                    regs[usize::from(dst.index())] = result.ok_or(Runtime("no pending result"))?;
                }
                Op::Invoke { kind, method, args } => {
                    let call = call_for(&self.refs, kind, method.0)?;
                    let values = collect_args(&regs, args)?;
                    let (event, returned) = match (call, &values[..args.len()]) {
                        (Call::EnforceInterface, [Slot::RequestParcel, Slot::TokenLiteral]) => {
                            parcel
                                .enforce_interface(INTERFACE_TOKEN)
                                .map_err(OnTransactError::Parcel)?;
                            (TraceEvent::EnforceInterface, None)
                        }
                        (Call::ReadInt, [Slot::RequestParcel]) => {
                            let n = parcel.read_int().map_err(OnTransactError::Parcel)?;
                            (TraceEvent::ReadInt, Some(Slot::InputInt(n)))
                        }
                        (Call::WriteNoException, [Slot::ReplyParcel]) => {
                            parcel
                                .write_no_exception()
                                .map_err(OnTransactError::Parcel)?;
                            (TraceEvent::WriteNoException, None)
                        }
                        (Call::WriteInt, [Slot::ReplyParcel, Slot::MixedInt(n)]) => {
                            parcel.write_int(*n).map_err(OnTransactError::Parcel)?;
                            (TraceEvent::WriteInt, None)
                        }
                        (Call::WriteString, [Slot::ReplyParcel, Slot::TokenLiteral]) => {
                            parcel
                                .write_string(INTERFACE_TOKEN)
                                .map_err(OnTransactError::Parcel)?;
                            (TraceEvent::WriteString, None)
                        }
                        (Call::Mix, [Slot::InputInt(n)]) if !dispatched_mixer => {
                            let run = self.mixer.run_unary(*n, left).map_err(|err| match err {
                                ScalarError::Fuel { .. } => OnTransactError::Fuel,
                                _ => OnTransactError::Scalar(err),
                            })?;
                            dispatched_mixer = true;
                            left = left
                                .checked_sub(run.guest_steps)
                                .ok_or(OnTransactError::Fuel)?;
                            (
                                TraceEvent::Mix {
                                    steps: run.guest_steps,
                                },
                                Some(Slot::MixedInt(run.value)),
                            )
                        }
                        (
                            Call::SuperFallback,
                            [
                                Slot::Endpoint,
                                Slot::Code(_),
                                Slot::RequestParcel,
                                Slot::ReplyParcel,
                                Slot::Flags(0),
                            ],
                        ) if code != TRANSACTION_MIX && code != INTERFACE_TRANSACTION => {
                            // Only the unsupported-code behavior of the parent
                            // is modeled. This is not the Android framework.
                            (TraceEvent::SuperFallback, Some(Slot::SuperResult))
                        }
                        _ => return Err(Runtime("invoke operands or control path not permitted")),
                    };
                    trace.push(event);
                    pending = returned;
                }
                Op::Return { src, .. } => {
                    let (handled, value) = match regs[usize::from(src.index())] {
                        Slot::Int(1)
                            if code == TRANSACTION_MIX || code == INTERFACE_TRANSACTION =>
                        {
                            (true, parcel.finish(true).map_err(OnTransactError::Parcel)?)
                        }
                        Slot::SuperResult
                            if code != TRANSACTION_MIX && code != INTERFACE_TRANSACTION =>
                        {
                            (
                                false,
                                parcel.finish(false).map_err(OnTransactError::Parcel)?,
                            )
                        }
                        _ => return Err(Runtime("unexpected boolean return or provenance")),
                    };
                    trace.push(TraceEvent::Return { handled });
                    return Ok(OnTransactRun {
                        handled,
                        reply: value,
                        steps: limit - left,
                        trace,
                        pcs,
                    });
                }
                _ => return Err(Runtime("unexpected decoded op")),
            }
        }
    }
}

fn collect_args(regs: &[Slot], args: InvokeArgs) -> Result<[Slot; 5]> {
    let mut out = [Slot::Empty; 5];
    for (i, dest) in out.iter_mut().enumerate().take(args.len()) {
        let r = args
            .register(i)
            .ok_or(Runtime("invalid argument register"))?;
        *dest = regs[usize::from(r.index())];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> std::borrow::Cow<'static, [u8]> {
        crate::apk::read_classes_dex(include_bytes!(
            "../fixtures/binder_activity/binder-activity-v2.apk"
        ))
        .unwrap()
    }

    fn mixer(delta: i8) -> ScalarProgram {
        ScalarProgram::verify_unary(1, &[0x00d8, u16::from(delta as u8) << 8, 0x000f]).unwrap()
    }

    fn request(n: i32) -> GuestRequest<'static> {
        GuestRequest::Mix {
            token: Some(INTERFACE_TOKEN),
            request: Some(n),
        }
    }

    #[test]
    fn guest_routes_mix_and_emits_int_after_marker_and_helper() {
        let program = OnTransactProgram::from_dex(&fixture()).unwrap();
        for (n, reply) in [(35, 42), (92, 99), (-9, -2), (i32::MAX, i32::MIN + 6)] {
            let out = program.run(TRANSACTION_MIX, request(n), 15).unwrap();
            assert!(out.handled);
            assert_eq!(out.reply, Some(GuestReply::Mix(reply)));
            assert_eq!(out.steps, 15);
            assert_eq!(out.pcs, [0, 3, 5, 6, 12, 19, 22, 25, 26, 29, 32, 33, 36]);
            assert_eq!(
                out.trace,
                [
                    TraceEvent::EnforceInterface,
                    TraceEvent::ReadInt,
                    TraceEvent::WriteNoException,
                    TraceEvent::Mix { steps: 2 },
                    TraceEvent::WriteInt,
                    TraceEvent::Return { handled: true },
                ]
            );
        }
    }

    #[test]
    fn descriptor_and_unknown_take_different_actual_branches() {
        let program = OnTransactProgram::from_dex(&fixture()).unwrap();
        let out = program
            .run(INTERFACE_TRANSACTION, GuestRequest::Descriptor, 6)
            .unwrap();
        assert_eq!(
            out.reply,
            Some(GuestReply::Descriptor(INTERFACE_TOKEN.into()))
        );
        assert_eq!(out.pcs, [0, 3, 5, 6, 8, 11]);
        assert_eq!(
            out.trace,
            [
                TraceEvent::WriteString,
                TraceEvent::Return { handled: true }
            ]
        );
        for code in [0, 2, u32::MAX] {
            let out = program.run(code, GuestRequest::Unknown, 8).unwrap();
            assert!(!out.handled);
            assert_eq!(out.reply, None);
            assert_eq!(out.pcs, [0, 3, 5, 6, 12, 14, 17, 18]);
            assert_eq!(
                out.trace,
                [
                    TraceEvent::SuperFallback,
                    TraceEvent::Return { handled: false }
                ]
            );
        }
    }

    #[test]
    fn missing_and_wrong_interface_fail_in_guest_parcel_call() {
        let program = OnTransactProgram::from_dex(&fixture()).unwrap();
        for (token, err) in [
            (None, GuestParcelError::MissingInterface),
            (Some("wrong"), GuestParcelError::BadInterface),
        ] {
            let q = GuestRequest::Mix {
                token,
                request: Some(35),
            };
            assert_eq!(
                program.run(TRANSACTION_MIX, q, 5),
                Err(OnTransactError::Fuel)
            );
            assert_eq!(
                program.run(TRANSACTION_MIX, q, 6),
                Err(OnTransactError::Parcel(err))
            );
        }
        let q = GuestRequest::Mix {
            token: Some(INTERFACE_TOKEN),
            request: None,
        };
        assert_eq!(
            program.run(TRANSACTION_MIX, q, 15),
            Err(OnTransactError::Parcel(GuestParcelError::MissingRequest))
        );
        assert!(program.run(42, request(35), 128).is_err());
        assert!(
            program
                .run(TRANSACTION_MIX, GuestRequest::Unknown, 128)
                .is_err()
        );
    }

    #[test]
    fn atomic_termination_and_nested_fuel() {
        let program = OnTransactProgram::from_dex(&fixture()).unwrap();
        // Includes failures after staging the success marker and after
        // writeInt; neither state is externally returned without guest return.
        for budget in 0..15 {
            assert_eq!(
                program.run(TRANSACTION_MIX, request(35), budget),
                Err(OnTransactError::Fuel),
                "fuel {budget}"
            );
        }
        assert!(program.run(TRANSACTION_MIX, request(35), 15).is_ok());
    }

    #[test]
    fn helper_is_executed_and_result_provenance_is_required() {
        let refs = dex::find_binder_activity_metadata(&fixture()).unwrap();
        let program = OnTransactProgram::with_verified_mixer(refs.clone(), mixer(-4)).unwrap();
        assert_eq!(
            program.run(TRANSACTION_MIX, request(35), 15).unwrap().reply,
            Some(GuestReply::Mix(31))
        );
        for (pc, word) in [
            (16, 0x6542), // wrong endpoint argument in super fallback
            (21, 0x16),   // enforceInterface invoked on reply, not data
            (24, 6),      // readInt invoked on reply
            (31, 2),      // mix consumes constant, not the Parcel result
            (35, 0x26),   // writeInt constant, not helper result
            (35, 0x45),   // writeInt on request, not reply
            (36, 0x040f), // return mixes integer result with Java boolean
        ] {
            let mut m = refs.clone();
            m.on_transact.code[pc] = word;
            let code = if pc == 16 { 2 } else { TRANSACTION_MIX };
            let q = if code == 2 {
                GuestRequest::Unknown
            } else {
                request(35)
            };
            let program = OnTransactProgram::with_verified_mixer(m, mixer(7)).unwrap();
            assert!(program.run(code, q, 128).is_err(), "mutation at {pc}");
        }
    }

    #[test]
    fn invalid_targets_and_structural_ops_are_rejected_even_when_unreachable() {
        let refs = dex::find_binder_activity_metadata(&fixture()).unwrap();
        for (pc, word) in [
            (4, refs.descriptor_string.wrapping_add(1)),
            (9, refs.read_int),     // wrong dispatch/arity on descriptor branch
            (13, 5),                // branch into the fallback move-result
            (20, refs.intent_ctor), // do not allow another method by index
            (25, 0x040c),           // object move-result has no matching result
            (29, 0x106e),           // helper requires static dispatch
            (36, 0x000e),           // no void return
        ] {
            let mut m = refs.clone();
            m.on_transact.code[pc] = word;
            assert!(
                OnTransactProgram::with_verified_mixer(m, mixer(7)).is_err(),
                "mutation at {pc}"
            );
        }
    }
}
