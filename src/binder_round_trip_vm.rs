//! Executes the owned EchoConnection.roundTrip client DEX against two modeled
//! Parcel leases and a separately authorized endpoint shim. Not Android IPC.
use crate::binder_parcel::INTERFACE_TOKEN;
use crate::dex::{self, BinderCallbackMetadata, DexError};
use crate::dex_decode::{self, DecodeError, DecodedMethod, InvokeArgs, InvokeKind, Op, ValueKind};
use std::{error::Error, fmt};

const MAX_REGS: u16 = 16;
const MAX_CODE: usize = 128;
const MAX_FUEL: u64 = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransactRequest {
    pub code: u32,
    pub token: &'static str,
    pub value: i32,
    pub flags: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransactOutcome {
    /// Only after a handled, complete, typed, exception-free remote reply.
    Reply(i32),
    Unhandled,
    RemoteException,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoundTripOutcome {
    Returned(i32),
    ThrewRemoteException,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParcelLease {
    Request,
    Reply,
}

#[derive(Debug, PartialEq, Eq)]
pub struct RoundTripRun {
    pub outcome: RoundTripOutcome,
    pub steps: u64,
    pub pcs: Vec<usize>,
    /// Actual guest recycle call order, using the two distinct leases.
    pub recycle: Vec<ParcelLease>,
    pub transact_count: u8,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RoundTripError {
    Dex(DexError),
    Decode(DecodeError),
    Profile(&'static str),
    Runtime(&'static str),
    Fuel,
}

impl fmt::Display for RoundTripError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "owned EchoConnection.roundTrip: {self:?}")
    }
}
impl Error for RoundTripError {}

type Result<T> = std::result::Result<T, RoundTripError>;
use RoundTripError::{Profile, Runtime};

#[derive(Clone, Copy)]
enum Special {
    Normal,
    InvokeInterface,
    MoveException(usize),
    Throw(usize),
}

#[derive(Clone, Copy)]
enum Call {
    Obtain,
    InterfaceToken,
    WriteInt,
    Transact,
    ReadException,
    ReadInt,
    Recycle,
    RemoteExceptionCtor,
}

impl Call {
    fn arity(self) -> usize {
        match self {
            Self::Obtain => 0,
            Self::ReadException | Self::ReadInt | Self::Recycle => 1,
            Self::InterfaceToken | Self::WriteInt | Self::RemoteExceptionCtor => 2,
            Self::Transact => 5,
        }
    }
    fn result(self) -> Option<ValueKind> {
        match self {
            Self::Obtain => Some(ValueKind::Object),
            Self::Transact | Self::ReadInt => Some(ValueKind::Scalar),
            _ => None,
        }
    }
}

pub struct RoundTripProgram {
    refs: BinderCallbackMetadata,
    method: DecodedMethod,
    special: Vec<Special>,
}

fn call_for(refs: &BinderCallbackMetadata, op: Special, kind: InvokeKind, id: u16) -> Result<Call> {
    match (op, kind, id) {
        (Special::InvokeInterface, InvokeKind::Virtual, i) if i == refs.transact => {
            Ok(Call::Transact)
        }
        (Special::Normal, InvokeKind::Static, i) if i == refs.obtain => Ok(Call::Obtain),
        (Special::Normal, InvokeKind::Virtual, i) if i == refs.write_interface_token => {
            Ok(Call::InterfaceToken)
        }
        (Special::Normal, InvokeKind::Virtual, i) if i == refs.write_int => Ok(Call::WriteInt),
        (Special::Normal, InvokeKind::Virtual, i) if i == refs.read_exception => {
            Ok(Call::ReadException)
        }
        (Special::Normal, InvokeKind::Virtual, i) if i == refs.read_int => Ok(Call::ReadInt),
        (Special::Normal, InvokeKind::Virtual, i) if i == refs.recycle => Ok(Call::Recycle),
        (Special::Normal, InvokeKind::Direct, i) if i == refs.remote_exception_ctor => {
            Ok(Call::RemoteExceptionCtor)
        }
        _ => Err(Profile("unexpected dispatch kind or method reference")),
    }
}

/// Mark a small set of actual instruction boundaries and temporarily replace
/// three unsupported opcodes with same-width forms for the common structural
/// decoder. The marks retain/restore their real semantics. No operand word is
/// modified, and a branch still cannot target the middle of an instruction.
fn decode(code: &[u16], registers: u16) -> Result<(DecodedMethod, Vec<Special>)> {
    let mut wire = code.to_vec();
    let mut special = vec![Special::Normal; code.len()];
    let mut pc = 0;
    while let Some(&word) = code.get(pc) {
        let op = word as u8;
        let width = match op {
            0x0a | 0x0c | 0x0d | 0x0f | 0x12 | 0x27 => 1,
            0x1a | 0x22 | 0x38 => 2,
            0x6e | 0x70 | 0x71 | 0x72 => 3,
            _ => return Err(Profile("unsupported roundTrip opcode")),
        };
        if pc + width > code.len() {
            return Err(Profile("truncated roundTrip instruction"));
        }
        let register = usize::from(word >> 8);
        match op {
            0x72 => {
                special[pc] = Special::InvokeInterface;
                wire[pc] = (word & 0xff00) | 0x6e;
            }
            0x0d => {
                if register >= usize::from(registers) {
                    return Err(Profile("move-exception register outside frame"));
                }
                special[pc] = Special::MoveException(register);
                // const/4 vA, 0 is used only to decode the boundary.
                wire[pc] = (word & 0xff00) | 0x12;
            }
            0x27 => {
                special[pc] = Special::Throw(register);
                // return vAA gives the common decoder the identical register.
                wire[pc] = (word & 0xff00) | 0x0f;
            }
            _ => {}
        }
        pc += width;
    }
    let method = dex_decode::decode(registers, &wire).map_err(RoundTripError::Decode)?;
    Ok((method, special))
}

impl RoundTripProgram {
    /// The surrounding worker separately pins and verifies the signed APK.
    pub fn from_dex(dex: &[u8]) -> Result<Self> {
        let refs = dex::find_binder_callback_metadata(dex).map_err(RoundTripError::Dex)?;
        Self::from_metadata(refs)
    }

    fn from_metadata(refs: BinderCallbackMetadata) -> Result<Self> {
        let m = &refs.round_trip.method;
        if m.incoming != 2 || !(2..=MAX_REGS).contains(&m.registers) || m.code.len() > MAX_CODE {
            return Err(Profile("unexpected roundTrip frame or code size"));
        }
        let (method, special) = decode(&m.code, m.registers)?;
        if refs.round_trip.tries.len() != 2 {
            return Err(Profile("unexpected roundTrip finally ranges"));
        }
        let mut previous_end = 0;
        for block in &refs.round_trip.tries {
            let [handler] = block.handlers.as_slice() else {
                return Err(Profile(
                    "expected one finally catch-all per protected range",
                ));
            };
            if block.start < previous_end
                || block.start >= block.end
                || method.instruction_at(block.start).is_none()
                || (block.end != method.code_units() && method.instruction_at(block.end).is_none())
                || handler.type_id.is_some()
                || handler.target < block.end
                || !matches!(special.get(handler.target), Some(Special::MoveException(_)))
            {
                return Err(Profile("invalid roundTrip finally metadata"));
            }
            previous_end = block.end;
        }

        let mut pending = None;
        for ins in method.instructions() {
            let result = pending.take();
            match special[ins.pc] {
                Special::MoveException(_) => {
                    if !refs
                        .round_trip
                        .tries
                        .iter()
                        .any(|b| b.handlers[0].target == ins.pc)
                    {
                        return Err(Profile("unreferenced move-exception"));
                    }
                }
                Special::Throw(_) => continue, // no ordinary successor
                s => match ins.op {
                    Op::Invoke { kind, method, args } => {
                        let c = call_for(&refs, s, kind, method.0)?;
                        if c.arity() != args.len() {
                            return Err(Profile("wrong invoke argument count"));
                        }
                        pending = c.result();
                    }
                    Op::MoveResult { kind, .. } if result == Some(kind) => {}
                    Op::Const { .. } => {}
                    Op::ConstString { string, .. }
                        if string.0 == u32::from(refs.descriptor_string)
                            || string.0 == u32::from(refs.remote_failure_string) => {}
                    Op::NewInstance { ty, .. } if ty.0 == refs.remote_exception_type => {}
                    Op::IfZero {
                        equals: true,
                        target,
                        ..
                    } if target > ins.pc
                        && !matches!(special[target], Special::MoveException(_)) => {}
                    Op::Return {
                        kind: ValueKind::Scalar,
                        ..
                    } => continue,
                    _ => return Err(Profile("unsupported or ill-formed roundTrip instruction")),
                },
            }
            if ins.next_pc == method.code_units()
                || matches!(special[ins.next_pc], Special::MoveException(_))
            {
                return Err(Profile(
                    "normal execution falls off code or enters a handler",
                ));
            }
        }
        Ok(Self {
            refs,
            method,
            special,
        })
    }

    fn handler_at(&self, pc: usize) -> Option<usize> {
        self.refs
            .round_trip
            .tries
            .iter()
            .find(|b| (b.start..b.end).contains(&pc))
            .map(|b| b.handlers[0].target)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Origin {
    GuestFalse,
    Endpoint,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slot {
    Empty,
    Endpoint,
    Input(i32),
    Literal(i32),
    ReplyInt(i32),
    InterfaceLiteral,
    FailureLiteral,
    Lease(ParcelLease),
    Handled(bool),
    NewException,
    Remote(Origin),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LeaseState {
    NotObtained,
    Empty,
    Token,
    Request(i32),
    Sent,
    Response(i32),
    StatusRead(i32),
    ResponseRead,
    Recycled,
}

struct Frame {
    request: LeaseState,
    reply: LeaseState,
    transact_count: u8,
    recycle: Vec<ParcelLease>,
    pending: Option<Slot>,
    exception_edge: Option<Origin>,
    caught: Option<Origin>,
    pcs: Vec<usize>,
}

impl Frame {
    fn new() -> Self {
        Self {
            request: LeaseState::NotObtained,
            reply: LeaseState::NotObtained,
            transact_count: 0,
            recycle: Vec::with_capacity(2),
            pending: None,
            exception_edge: None,
            caught: None,
            pcs: Vec::new(),
        }
    }

    fn invoke(
        &mut self,
        call: Call,
        args: &[Slot],
        transact: &mut impl FnMut(TransactRequest) -> TransactOutcome,
    ) -> Result<Option<Origin>> {
        use LeaseState as L;
        use ParcelLease::{Reply, Request};
        use Slot::Lease;
        match (call, args) {
            (Call::Obtain, []) if self.request == L::NotObtained => {
                self.request = L::Empty;
                self.pending = Some(Lease(Request));
            }
            (Call::Obtain, []) if self.reply == L::NotObtained => {
                self.reply = L::Empty;
                self.pending = Some(Lease(Reply));
            }
            (Call::InterfaceToken, [Lease(Request), Slot::InterfaceLiteral])
                if self.request == L::Empty =>
            {
                self.request = L::Token
            }
            (Call::WriteInt, [Lease(Request), Slot::Input(n)]) if self.request == L::Token => {
                self.request = L::Request(*n)
            }
            (
                Call::Transact,
                [
                    Slot::Endpoint,
                    Slot::Literal(code),
                    Lease(Request),
                    Lease(Reply),
                    Slot::Literal(0),
                ],
            ) if self.transact_count == 0 && self.reply == L::Empty => {
                let L::Request(value) = self.request else {
                    return Err(Runtime("request Parcel was not populated"));
                };
                self.request = L::Sent;
                self.transact_count = 1;
                let actual = transact(TransactRequest {
                    code: *code as u32,
                    token: INTERFACE_TOKEN,
                    value,
                    flags: 0,
                });
                match actual {
                    TransactOutcome::Reply(n) => {
                        self.reply = L::Response(n);
                        self.pending = Some(Slot::Handled(true));
                    }
                    TransactOutcome::Unhandled => self.pending = Some(Slot::Handled(false)),
                    TransactOutcome::RemoteException => return Ok(Some(Origin::Endpoint)),
                }
            }
            (Call::ReadException, [Lease(Reply)]) => {
                let L::Response(value) = self.reply else {
                    return Err(Runtime("reply has no successful status"));
                };
                self.reply = L::StatusRead(value);
            }
            (Call::ReadInt, [Lease(Reply)]) => {
                let L::StatusRead(value) = self.reply else {
                    return Err(Runtime("reply status not consumed or reply already read"));
                };
                self.reply = L::ResponseRead;
                self.pending = Some(Slot::ReplyInt(value));
            }
            (Call::Recycle, [Lease(Request)]) if self.request == L::Sent => {
                self.request = L::Recycled;
                self.recycle.push(Request);
            }
            (Call::Recycle, [Lease(Reply)])
                if self.transact_count == 1 && matches!(self.reply, L::Empty | L::ResponseRead) =>
            {
                self.reply = L::Recycled;
                self.recycle.push(Reply);
            }
            // The matching new-instance register is initialized separately,
            // since the receiver can never be manufactured by the host shim.
            (Call::RemoteExceptionCtor, [Slot::NewException, Slot::FailureLiteral])
                if self.transact_count == 1 && self.reply == L::Empty => {}
            _ => return Err(Runtime("unexpected invoke operands or Parcel phase")),
        }
        Ok(None)
    }

    fn finish(self, outcome: RoundTripOutcome) -> Result<RoundTripRun> {
        if self.transact_count != 1
            || self.request != LeaseState::Recycled
            || self.reply != LeaseState::Recycled
            || self.recycle.len() != 2
        {
            return Err(Runtime(
                "guest exited without recycling each distinct lease once",
            ));
        }
        Ok(RoundTripRun {
            outcome,
            steps: self.pcs.len() as u64,
            pcs: self.pcs,
            recycle: self.recycle,
            transact_count: self.transact_count,
        })
    }
}

impl RoundTripProgram {
    /// Endpoint authority stays with the caller's shim. The symbolic endpoint
    /// cannot be copied into a Parcel or substituted by the input scalar.
    pub fn run(
        &self,
        input: i32,
        fuel: u64,
        mut transact: impl FnMut(TransactRequest) -> TransactOutcome,
    ) -> Result<RoundTripRun> {
        let mut frame = Frame::new();
        let mut regs = vec![Slot::Empty; usize::from(self.method.registers())];
        let p0 = regs.len() - 2;
        regs[p0] = Slot::Endpoint;
        regs[p0 + 1] = Slot::Input(input);
        let mut pc = 0;
        let mut left = fuel.min(MAX_FUEL);
        let mut new_exception = false;

        loop {
            left = left.checked_sub(1).ok_or(RoundTripError::Fuel)?;
            let ins = self
                .method
                .instruction_at(pc)
                .ok_or(Runtime("invalid guest PC"))?;
            frame.pcs.push(ins.pc);
            pc = ins.next_pc;
            let result = frame.pending.take();
            match self.special[ins.pc] {
                Special::MoveException(r) => {
                    let origin = frame
                        .exception_edge
                        .take()
                        .ok_or(Runtime("no exception on handler edge"))?;
                    frame.caught = Some(origin);
                    regs[r] = Slot::Remote(origin);
                    continue;
                }
                Special::Throw(r) => {
                    let Slot::Remote(origin) = regs[r] else {
                        return Err(Runtime("throw requires initialized RemoteException"));
                    };
                    if let Some(target) = self.handler_at(ins.pc) {
                        if frame.caught.is_some() {
                            return Err(Runtime("nested finally exception is not supported"));
                        }
                        frame.exception_edge = Some(origin);
                        pc = target;
                        continue;
                    }
                    if frame.caught != Some(origin) {
                        return Err(Runtime("guest exception escaped without compiled finally"));
                    }
                    return frame.finish(RoundTripOutcome::ThrewRemoteException);
                }
                Special::Normal | Special::InvokeInterface => {}
            }
            match ins.op {
                Op::Const { dst, value } => regs[idx(dst)] = Slot::Literal(value),
                Op::ConstString { dst, string } => {
                    regs[idx(dst)] = if string.0 == u32::from(self.refs.descriptor_string) {
                        Slot::InterfaceLiteral
                    } else {
                        Slot::FailureLiteral
                    };
                }
                Op::NewInstance { dst, .. }
                    if !new_exception
                        && frame.transact_count == 1
                        && frame.reply == LeaseState::Empty =>
                {
                    new_exception = true;
                    regs[idx(dst)] = Slot::NewException;
                }
                Op::MoveResult { dst, .. } => {
                    regs[idx(dst)] = result.ok_or(Runtime("no pending invoke result"))?;
                }
                Op::IfZero { reg, target, .. } => {
                    let Slot::Handled(ok) = regs[idx(reg)] else {
                        return Err(Runtime("branch requires actual transact result"));
                    };
                    if !ok {
                        pc = target;
                    }
                }
                Op::Invoke { kind, method, args } => {
                    let call = call_for(&self.refs, self.special[ins.pc], kind, method.0)?;
                    let vals = load_args(&regs, args)?;
                    if let Some(origin) = frame.invoke(call, &vals[..args.len()], &mut transact)? {
                        frame.exception_edge = Some(origin);
                        pc = self
                            .handler_at(ins.pc)
                            .ok_or(Runtime("transact exception has no compiled finally"))?;
                    }
                    if matches!(call, Call::RemoteExceptionCtor) {
                        let r = args
                            .register(0)
                            .ok_or(Runtime("missing exception receiver"))?;
                        regs[idx(r)] = Slot::Remote(Origin::GuestFalse);
                    }
                }
                Op::Return { src, .. } => {
                    let Slot::ReplyInt(value) = regs[idx(src)] else {
                        return Err(Runtime("return requires actual consumed reply"));
                    };
                    if frame.caught.is_some() {
                        return Err(Runtime("return would suppress a modeled exception"));
                    }
                    return frame.finish(RoundTripOutcome::Returned(value));
                }
                _ => return Err(Runtime("unexpected instruction or state")),
            }
        }
    }
}

fn idx(r: dex_decode::Register) -> usize {
    usize::from(r.index())
}
fn load_args(regs: &[Slot], args: InvokeArgs) -> Result<[Slot; 5]> {
    let mut out = [Slot::Empty; 5];
    for (i, slot) in out.iter_mut().enumerate().take(args.len()) {
        let r = args.register(i).ok_or(Runtime("missing invoke argument"))?;
        *slot = regs[idx(r)];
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

    #[test]
    fn signed_fixture_consumes_real_server_reply_and_ids() {
        let dex = fixture();
        let client = RoundTripProgram::from_dex(&dex).unwrap();
        let server = crate::binder_on_transact_vm::OnTransactProgram::from_dex(&dex).unwrap();
        let session = &mut crate::binder_parcel::BinderSession::new(true).unwrap();
        let package = crate::binder_parcel::APP_PACKAGE;
        let handle = session.bind(package).unwrap();

        for (n, expected) in [(35, 42), (92, 99), (-9, -2)] {
            let run = client
                .run(n, 128, |sent| {
                    assert_eq!(
                        sent,
                        TransactRequest {
                            code: 1,
                            token: INTERFACE_TOKEN,
                            value: n,
                            flags: 0
                        }
                    );
                    let encoded =
                        crate::binder_parcel::encode_request_with_token(sent.token, sent.value)
                            .unwrap();
                    let response = session
                        .transact_guest(package, handle, sent.code, &encoded, |req| {
                            server.run(sent.code, req, 128)
                        })
                        .unwrap();
                    let Some(crate::binder_guest_parcel::GuestReply::Mix(actual)) = response.reply
                    else {
                        panic!("missing committed reply");
                    };
                    assert!(response.handled);
                    TransactOutcome::Reply(actual)
                })
                .unwrap();
            assert_eq!(run.outcome, RoundTripOutcome::Returned(expected));
            assert_eq!(run.transact_count, 1);
            assert_eq!(
                run.pcs,
                [
                    0, 3, 4, 7, 8, 10, 13, 16, 17, 18, 21, 22, 24, 27, 30, 31, 34, 37
                ]
            );
            assert_eq!(run.steps, 18);
            assert_eq!(run.recycle, [ParcelLease::Reply, ParcelLease::Request]);
        }
    }

    #[test]
    fn real_finally_runs_for_both_false_and_throwing_endpoint() {
        let client = RoundTripProgram::from_dex(&fixture()).unwrap();
        for result in [TransactOutcome::Unhandled, TransactOutcome::RemoteException] {
            let run = client.run(35, 128, |_| result).unwrap();
            assert_eq!(run.outcome, RoundTripOutcome::ThrewRemoteException);
            assert_eq!(run.transact_count, 1);
            assert!(run.pcs.ends_with(&[46, 47, 50, 53]));
            assert_eq!(run.recycle, [ParcelLease::Reply, ParcelLease::Request]);
            assert_eq!(run.pcs.contains(&45), result == TransactOutcome::Unhandled);
            assert_eq!(run.pcs.contains(&21), result == TransactOutcome::Unhandled);
            assert!(!run.pcs.contains(&24));
        }
    }

    #[test]
    fn ignores_no_actual_guest_argument_and_no_fixed_return() {
        let mut metadata = dex::find_binder_callback_metadata(&fixture()).unwrap();
        metadata.round_trip.method.code[16] = 0x2412; // guest transact code = 2
        let client = RoundTripProgram::from_metadata(metadata).unwrap();
        let run = client
            .run(11, 128, |request| {
                assert_eq!(request.code, 2);
                assert_eq!(request.value, 11);
                TransactOutcome::Unhandled
            })
            .unwrap();
        assert_eq!(run.outcome, RoundTripOutcome::ThrewRemoteException);

        let client = RoundTripProgram::from_dex(&fixture()).unwrap();
        let run = client
            .run(35, 18, |_| TransactOutcome::Reply(-731))
            .unwrap();
        assert_eq!(run.outcome, RoundTripOutcome::Returned(-731));
    }

    #[test]
    fn fuel_and_bad_lease_references_fail_without_publishing() {
        let client = RoundTripProgram::from_dex(&fixture()).unwrap();
        for fuel in 0..18 {
            assert_eq!(
                client.run(35, fuel, |_| TransactOutcome::Reply(42)),
                Err(RoundTripError::Fuel)
            );
        }
        let metadata = dex::find_binder_callback_metadata(&fixture()).unwrap();
        for (pc, word) in [
            (12, 0x21),              // token on the reply
            (15, 0x41),              // input on the reply
            (19, metadata.read_int), // invoke-interface cannot target a Parcel method
            (20, 0x0043),            // alias the two Parcel args
            (26, 0),                 // readException via request
            (29, 0),                 // readInt via request
            (36, 1),                 // recycle reply twice
            (37, 0x040f),            // return code rather than consumed reply
        ] {
            let mut m = metadata.clone();
            m.round_trip.method.code[pc] = word;
            let result = RoundTripProgram::from_metadata(m)
                .and_then(|p| p.run(35, 128, |_| TransactOutcome::Reply(42)));
            assert!(result.is_err(), "mutation at {pc}");
        }
    }

    #[test]
    fn cannot_fake_finally_or_jump_into_move_exception() {
        let m = dex::find_binder_callback_metadata(&fixture()).unwrap();
        let mut wrong_target = m.clone();
        wrong_target.round_trip.tries[0].handlers[0].target += 1;
        assert!(RoundTripProgram::from_metadata(wrong_target).is_err());

        let mut jump_into_handler = m.clone();
        jump_into_handler.round_trip.method.code[23] = 24; // 22+24 = move-exception
        assert!(RoundTripProgram::from_metadata(jump_into_handler).is_err());

        for (pc, word) in [(51, m.read_int), (52, 1), (53, 0x0227)] {
            let mut bad_finally = m.clone();
            bad_finally.round_trip.method.code[pc] = word;
            let result = RoundTripProgram::from_metadata(bad_finally)
                .and_then(|p| p.run(35, 128, |_| TransactOutcome::Unhandled));
            assert!(result.is_err(), "mutation at {pc}");
        }
    }
}
