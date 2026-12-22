//! Owned EchoConnection callbacks. Executes typed Dalvik operations, including
//! the verified RemoteException catch; it does not implement Android lifecycle,
//! framework objects, or native Binder. Host broker remains the authority.
use crate::binder_parcel::{BinderError, BinderHandle};
use crate::binder_round_trip_vm::{
    RoundTripError, RoundTripOutcome, RoundTripProgram, RoundTripRun, TransactOutcome,
    TransactRequest,
};
use crate::dex::{self, BinderCallbackMetadata, BinderCatchMethod, DexError};
use std::{error::Error, fmt};

const MAX_REGISTERS: usize = 16;
const MAX_CODE: usize = 64;
const MAX_FUEL: u64 = 256;

#[derive(Debug)]
pub enum ConnectionError {
    Dex(DexError),
    Profile(&'static str),
    Runtime(&'static str),
    RoundTrip(RoundTripError),
    Contract(BinderError),
    NotBound,
    AlreadyConnected,
    EndpointMismatch,
    Fuel,
}

impl fmt::Display for ConnectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "owned EchoConnection callback: {self:?}")
    }
}

impl Error for ConnectionError {}

type Result<T> = std::result::Result<T, ConnectionError>;
use ConnectionError::{Profile, Runtime};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionOutcome {
    Returned,
    ThrewIllegalStateException,
}

#[derive(Debug)]
pub struct ConnectionRun {
    pub outcome: ConnectionOutcome,
    /// Code-unit offsets executed by the callback itself.
    pub pcs: Vec<usize>,
    /// Counts callback plus client roundTrip instructions.
    pub steps: u64,
    pub round_trip: Option<RoundTripRun>,
}

#[derive(Clone, Copy)]
enum Op {
    Const { dst: usize, value: i32 },
    RoundTrip { endpoint: usize, input: usize },
    MoveResult(usize),
    PutField { src: usize, object: usize },
    Return,
    MoveException(usize),
    NewIllegalState(usize),
    InitIllegalState { object: usize, cause: usize },
    Throw(usize),
}

struct Callback {
    registers: usize,
    code: Vec<(usize, Op)>,
    remote_handler: Option<usize>,
}

fn decode(
    item: &BinderCatchMethod,
    meta: &BinderCallbackMetadata,
    connected: bool,
) -> Result<Callback> {
    let m = &item.method;
    let incoming = if connected { 3 } else { 2 };
    if m.incoming != incoming
        || !(incoming..=MAX_REGISTERS as u16).contains(&m.registers)
        || m.code.len() > MAX_CODE
    {
        return Err(Profile("callback frame limit"));
    }
    let reg = |index: u16| -> Result<usize> {
        if index >= m.registers {
            return Err(Profile("register outside callback frame"));
        }
        Ok(usize::from(index))
    };
    let mut pc = 0;
    let mut code = Vec::new();
    while pc < m.code.len() {
        let head = m.code[pc];
        let a = head >> 8;
        let next = |delta: usize| {
            m.code
                .get(pc + delta)
                .copied()
                .ok_or(Profile("truncated callback instruction"))
        };
        let invoke2 = || -> Result<(usize, usize)> {
            let args = next(2)?;
            if a != 0x20 || args >> 8 != 0 {
                return Err(Profile("callback invoke must have exactly two operands"));
            }
            Ok((reg(args & 0xf)?, reg((args >> 4) & 0xf)?))
        };
        let (op, width) = match head as u8 {
            0x12 => (
                Op::Const {
                    dst: reg(a & 0xf)?,
                    value: i32::from((a as i8) >> 4),
                },
                1,
            ),
            0x13 => (
                Op::Const {
                    dst: reg(a)?,
                    value: i32::from(next(1)? as i16),
                },
                2,
            ),
            0x71 if next(1)? == meta.round_trip_id => {
                let (endpoint, input) = invoke2()?;
                (Op::RoundTrip { endpoint, input }, 3)
            }
            0x0a => (Op::MoveResult(reg(a)?), 1),
            0x59 if next(1)? == meta.last_reply_field => (
                Op::PutField {
                    src: reg(a & 0xf)?,
                    object: reg(a >> 4)?,
                },
                2,
            ),
            0x0e if a == 0 => (Op::Return, 1),
            0x0d => (Op::MoveException(reg(a)?), 1),
            0x22 if next(1)? == meta.illegal_state_type => (Op::NewIllegalState(reg(a)?), 2),
            0x70 if next(1)? == meta.illegal_state_ctor => {
                let (object, cause) = invoke2()?;
                (Op::InitIllegalState { object, cause }, 3)
            }
            0x27 => (Op::Throw(reg(a)?), 1),
            _ => return Err(Profile("unexpected callback opcode or resolved reference")),
        };
        code.push((pc, op));
        pc += width;
    }
    // Both paths are checked before exposing a callable program. All accesses
    // remain typed at runtime, including the origin of the int written to the field.
    let receiver = usize::from(m.registers - incoming);
    let remote_handler = if connected {
        let [
            (_, Op::Const { dst: literal, .. }),
            (invoke_pc, Op::RoundTrip { endpoint, input }),
            (_, Op::MoveResult(result)),
            (_, Op::PutField { src, object }),
            (return_pc, Op::Return),
            (handler_pc, Op::MoveException(exception)),
            (_, Op::NewIllegalState(new)),
            (
                _,
                Op::InitIllegalState {
                    object: init,
                    cause,
                },
            ),
            (_, Op::Throw(throw)),
        ] = code.as_slice()
        else {
            return Err(Profile("unsupported connected callback shape"));
        };
        if *object != receiver
            || *endpoint != receiver + 2
            || *literal == receiver
            || literal == endpoint
            || literal != input
            || *result == receiver
            || result != src
            || exception == new
            || exception != cause
            || new != init
            || new != throw
        {
            return Err(Profile("wrong connected callback operand provenance"));
        }
        let [guard] = item.tries.as_slice() else {
            return Err(Profile("expected one connected callback try"));
        };
        let [handler] = guard.handlers.as_slice() else {
            return Err(Profile("expected one connected callback catch"));
        };
        if guard.start != *invoke_pc
            || guard.end != *return_pc
            || handler.type_id != Some(meta.remote_exception_type)
            || handler.target != *handler_pc
        {
            return Err(Profile("wrong callback RemoteException handler"));
        }
        Some(5)
    } else {
        let [
            (_, Op::Const { dst, .. }),
            (_, Op::PutField { src, object }),
            (_, Op::Return),
        ] = code.as_slice()
        else {
            return Err(Profile("unsupported disconnected callback shape"));
        };
        if !item.tries.is_empty() || *object != receiver || dst == object || dst != src {
            return Err(Profile("wrong disconnected callback operand provenance"));
        }
        None
    };
    Ok(Callback {
        registers: usize::from(m.registers),
        code,
        remote_handler,
    })
}

pub struct ConnectionProgram {
    connected: Callback,
    disconnected: Callback,
    round_trip: RoundTripProgram,
}

impl ConnectionProgram {
    /// The worker must select DEX bytes from the verified owned package first.
    pub fn from_dex(dex: &[u8]) -> Result<Self> {
        let meta = dex::find_binder_callback_metadata(dex).map_err(ConnectionError::Dex)?;
        Ok(Self {
            connected: decode(&meta.on_service_connected, &meta, true)?,
            disconnected: decode(&meta.on_service_disconnected, &meta, false)?,
            round_trip: RoundTripProgram::from_dex(dex).map_err(ConnectionError::RoundTrip)?,
        })
    }
}

/// One persistent runtime-owned EchoConnection instance. Neither the field
/// nor endpoint membership has a public setter.
#[derive(Default)]
pub struct ConnectionObject {
    last_reply: i32,
    attached: Option<BinderHandle>,
}

impl ConnectionObject {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn last_reply(&self) -> i32 {
        self.last_reply
    }

    /// The host supplies the bound handle and a broker closure that must check
    /// its caller and generation. An authority failure is not a guest throw.
    pub fn on_service_connected(
        &mut self,
        program: &ConnectionProgram,
        endpoint: Option<BinderHandle>,
        fuel: u64,
        mut transact: impl FnMut(
            BinderHandle,
            TransactRequest,
        ) -> std::result::Result<TransactOutcome, BinderError>,
    ) -> Result<ConnectionRun> {
        let handle = endpoint.ok_or(ConnectionError::NotBound)?;
        if self.attached.is_some() {
            return Err(ConnectionError::AlreadyConnected);
        }
        let (run, field) = execute(
            &program.connected,
            Some(&program.round_trip),
            fuel,
            |request| transact(handle, request),
        )?;
        if let Some(field) = field {
            self.last_reply = field;
            self.attached = Some(handle);
        }
        Ok(run)
    }

    /// Host must schedule this for the same committed connection. The guest
    /// reset executes before releasing local callback state.
    pub fn on_service_disconnected(
        &mut self,
        program: &ConnectionProgram,
        endpoint: BinderHandle,
        fuel: u64,
    ) -> Result<ConnectionRun> {
        match self.attached {
            None => return Err(ConnectionError::NotBound),
            Some(handle) if handle != endpoint => return Err(ConnectionError::EndpointMismatch),
            Some(_) => (),
        }
        let (run, field) = execute(&program.disconnected, None, fuel, |_| {
            Err(BinderError::InvalidHandle)
        })?;
        let field = field.ok_or(Runtime("disconnect did not return a field value"))?;
        self.last_reply = field;
        self.attached = None;
        Ok(run)
    }
}

#[derive(Clone, Copy)]
enum Slot {
    Empty,
    This,
    ComponentName,
    Endpoint,
    Int(i32),
    Reply(i32),
    RemoteException,
    UninitializedIllegalState,
    IllegalState,
}

fn execute(
    callback: &Callback,
    round_trip: Option<&RoundTripProgram>,
    fuel: u64,
    mut transact: impl FnMut(TransactRequest) -> std::result::Result<TransactOutcome, BinderError>,
) -> Result<(ConnectionRun, Option<i32>)> {
    let connected = round_trip.is_some();
    let mut fuel = fuel.min(MAX_FUEL);
    let initial_fuel = fuel;
    let mut regs = [Slot::Empty; MAX_REGISTERS];
    let p0 = callback.registers - if connected { 3 } else { 2 };
    regs[p0] = Slot::This;
    regs[p0 + 1] = Slot::ComponentName;
    if connected {
        regs[p0 + 2] = Slot::Endpoint;
    }
    let mut index = 0;
    let mut result = None;
    let mut remote_exception = false;
    let mut staged = None;
    let mut pcs = Vec::with_capacity(callback.code.len());
    let mut client_trace = None;
    let report = |outcome, pcs, fuel, round_trip| ConnectionRun {
        outcome,
        pcs,
        steps: initial_fuel - fuel,
        round_trip,
    };
    loop {
        fuel = fuel.checked_sub(1).ok_or(ConnectionError::Fuel)?;
        let &(pc, op) = callback
            .code
            .get(index)
            .ok_or(Runtime("callback fell through"))?;
        pcs.push(pc);
        index += 1;
        match op {
            Op::Const { dst, value } => regs[dst] = Slot::Int(value),
            Op::RoundTrip { endpoint, input } => {
                let (Some(round_trip), Slot::Endpoint, Slot::Int(input)) =
                    (round_trip, regs[endpoint], regs[input])
                else {
                    return Err(Runtime("wrong roundTrip argument types"));
                };
                let mut contract_failure = None;
                let client = round_trip.run(input, fuel, |request| {
                    if contract_failure.is_some() {
                        return TransactOutcome::RemoteException;
                    }
                    match transact(request) {
                        Ok(outcome) => outcome,
                        Err(error) => {
                            contract_failure = Some(error);
                            // Let the inner Parcel VM unwind its scratch pair.
                            // The parent treats this as a hard host failure.
                            TransactOutcome::RemoteException
                        }
                    }
                });
                if let Some(error) = contract_failure {
                    return Err(ConnectionError::Contract(error));
                }
                let client = client.map_err(ConnectionError::RoundTrip)?;
                fuel = fuel
                    .checked_sub(client.steps)
                    .ok_or(ConnectionError::Fuel)?;
                match client.outcome {
                    RoundTripOutcome::Returned(value) => result = Some(value),
                    RoundTripOutcome::ThrewRemoteException => {
                        remote_exception = true;
                        index = callback
                            .remote_handler
                            .ok_or(Runtime("missing RemoteException catch"))?;
                    }
                }
                client_trace = Some(client);
            }
            Op::MoveResult(dst) => {
                regs[dst] = Slot::Reply(result.take().ok_or(Runtime("missing roundTrip result"))?);
            }
            Op::PutField { src, object } => {
                let (Slot::This, None) = (regs[object], staged) else {
                    return Err(Runtime("invalid or repeated lastReply write"));
                };
                staged = match (connected, regs[src]) {
                    (true, Slot::Reply(value)) => Some(value),
                    (false, Slot::Int(value @ 0)) => Some(value),
                    _ => return Err(Runtime("invalid lastReply source or reset value")),
                };
            }
            Op::Return => {
                if staged.is_none() || remote_exception || result.is_some() {
                    return Err(Runtime("callback returned without valid state"));
                }
                return Ok((
                    report(ConnectionOutcome::Returned, pcs, fuel, client_trace),
                    staged,
                ));
            }
            Op::MoveException(dst) => {
                if !std::mem::take(&mut remote_exception) {
                    return Err(Runtime("move-exception without a throw"));
                }
                regs[dst] = Slot::RemoteException;
            }
            Op::NewIllegalState(dst) => regs[dst] = Slot::UninitializedIllegalState,
            Op::InitIllegalState { object, cause } => {
                if !matches!(
                    (regs[object], regs[cause]),
                    (Slot::UninitializedIllegalState, Slot::RemoteException)
                ) {
                    return Err(Runtime("wrong IllegalStateException constructor operands"));
                }
                regs[object] = Slot::IllegalState;
            }
            Op::Throw(src) => {
                if !matches!(regs[src], Slot::IllegalState) || staged.is_some() {
                    return Err(Runtime("invalid propagated IllegalStateException"));
                }
                return Ok((
                    report(
                        ConnectionOutcome::ThrewIllegalStateException,
                        pcs,
                        fuel,
                        client_trace,
                    ),
                    None,
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        apk, binder_activity_vm,
        binder_guest_parcel::GuestReply,
        binder_on_transact_vm::OnTransactProgram,
        binder_parcel::{self, APP_PACKAGE, BinderSession, TransactionError},
        binder_service_vm, verified_splits,
    };

    const APK: &[u8] = include_bytes!("../fixtures/binder_activity/binder-activity-v2.apk");

    fn dex() -> Vec<u8> {
        verified_splits::inspect_verified_set(&[APK]).unwrap();
        apk::read_classes_dex(APK).unwrap().into_owned()
    }

    fn dispatch(
        session: &BinderSession,
        endpoint: BinderHandle,
        server: &OnTransactProgram,
        r: TransactRequest,
    ) -> std::result::Result<TransactOutcome, BinderError> {
        assert_eq!(r.flags, 0);
        let bytes = binder_parcel::encode_request_with_token(r.token, r.value)?;
        match session.transact_guest(APP_PACKAGE, endpoint, r.code, &bytes, |values| {
            server.run(r.code, values, 128)
        }) {
            Err(TransactionError::Contract(e)) => Err(e),
            Err(TransactionError::Invoke(e)) => panic!("unexpected server result: {e:?}"),
            Ok(result) => match (result.handled, result.reply) {
                (true, Some(GuestReply::Mix(i))) => Ok(TransactOutcome::Reply(i)),
                (false, None) => Ok(TransactOutcome::Unhandled),
                other => panic!("unexpected server outcome: {other:?}"),
            },
        }
    }

    #[test]
    #[cfg_attr(not(windows), ignore = "signed owned APK admission requires Windows CNG")]
    fn signed_guest_callback_calls_real_guest_endpoint_and_resets_same_field() {
        let dex = dex();
        let activity = "Lcom/example/binderactivity/MainActivity;";
        let connection = "Lcom/example/binderactivity/EchoConnection;";
        let service = "Lcom/example/binderactivity/EchoService;";
        let binder = "Lcom/example/binderactivity/EchoBinder;";
        assert!(
            binder_activity_vm::run(&dex, activity, service, connection, 128)
                .unwrap()
                .bind_return
        );
        binder_service_vm::activate_endpoint(&dex, service, binder).unwrap();
        let program = ConnectionProgram::from_dex(&dex).unwrap();
        let server = OnTransactProgram::from_dex(&dex).unwrap();
        let mut session = BinderSession::new(true).unwrap();
        let mut instance = ConnectionObject::new();
        let mut previous = None;
        for _ in 0..2 {
            let endpoint = session.bind(APP_PACKAGE).unwrap();
            assert_ne!(Some(endpoint), previous);
            let run = instance
                .on_service_connected(&program, Some(endpoint), 128, |h, r| {
                    assert_eq!(r.value, 35);
                    dispatch(&session, h, &server, r)
                })
                .unwrap();
            assert_eq!(run.outcome, ConnectionOutcome::Returned);
            assert_eq!(run.pcs, [0, 2, 5, 6, 8]);
            assert_eq!(run.steps, 5 + run.round_trip.unwrap().steps);
            assert_eq!(instance.last_reply(), 42);
            let reset = instance
                .on_service_disconnected(&program, endpoint, 128)
                .unwrap();
            assert_eq!(reset.outcome, ConnectionOutcome::Returned);
            assert!(reset.round_trip.is_none());
            assert_eq!(reset.pcs, [0, 1, 3]);
            assert_eq!(reset.steps, 3);
            assert_eq!(instance.last_reply(), 0);
            session.unbind(APP_PACKAGE, endpoint).unwrap();
            previous = Some(endpoint);
        }
    }

    #[test]
    #[cfg_attr(not(windows), ignore = "signed owned APK admission requires Windows CNG")]
    fn real_remote_exception_handler_throws_without_field_publication() {
        let program = ConnectionProgram::from_dex(&dex()).unwrap();
        let mut session = BinderSession::new(true).unwrap();
        let endpoint = session.bind(APP_PACKAGE).unwrap();
        let mut instance = ConnectionObject::new();
        for outcome in [TransactOutcome::Unhandled, TransactOutcome::RemoteException] {
            let mut outcome = Some(outcome);
            let run = instance
                .on_service_connected(&program, Some(endpoint), 128, |_, _| {
                    Ok(outcome.take().expect("at most one endpoint call"))
                })
                .unwrap();
            assert!(outcome.is_none());
            assert_eq!(run.outcome, ConnectionOutcome::ThrewIllegalStateException);
            assert_eq!(run.pcs, [0, 2, 9, 10, 12, 15]);
            assert_eq!(instance.last_reply(), 0);
            assert!(matches!(
                instance.on_service_disconnected(&program, endpoint, 128),
                Err(ConnectionError::NotBound)
            ));
        }
    }

    #[test]
    #[cfg_attr(not(windows), ignore = "signed owned APK admission requires Windows CNG")]
    fn unbound_foreign_stale_and_fuel_limited_callbacks_do_not_publish() {
        let dex = dex();
        let program = ConnectionProgram::from_dex(&dex).unwrap();
        let server = OnTransactProgram::from_dex(&dex).unwrap();
        let mut session = BinderSession::new(true).unwrap();
        let mut other = BinderSession::new(true).unwrap();
        let foreign = other.bind(APP_PACKAGE).unwrap();
        let stale = session.bind(APP_PACKAGE).unwrap();
        session.unbind(APP_PACKAGE, stale).unwrap();
        let actual = session.bind(APP_PACKAGE).unwrap();
        let mut instance = ConnectionObject::new();

        assert!(matches!(
            instance.on_service_connected(&program, None, 128, |_, _| unreachable!()),
            Err(ConnectionError::NotBound)
        ));
        for invalid in [stale, foreign] {
            assert!(matches!(
                instance.on_service_connected(&program, Some(invalid), 128, |h, r| {
                    dispatch(&session, h, &server, r)
                }),
                Err(ConnectionError::Contract(BinderError::InvalidHandle))
            ));
        }
        let mut server_called = false;
        let run = instance
            .on_service_connected(&program, Some(actual), 128, |h, r| {
                server_called = true;
                dispatch(&session, h, &server, r)
            })
            .unwrap();
        let mut after_call = false;
        let mut other_instance = ConnectionObject::new();
        assert!(matches!(
            other_instance.on_service_connected(&program, Some(actual), run.steps - 1, |h, r| {
                after_call = true;
                dispatch(&session, h, &server, r)
            }),
            Err(ConnectionError::Fuel)
        ));
        assert!(server_called && after_call);
        assert_eq!(other_instance.last_reply(), 0);
        assert_eq!(instance.last_reply(), 42);
        assert!(matches!(
            instance.on_service_connected(&program, Some(actual), 128, |_, _| unreachable!()),
            Err(ConnectionError::AlreadyConnected)
        ));
        assert!(matches!(
            instance.on_service_disconnected(&program, stale, 128),
            Err(ConnectionError::EndpointMismatch)
        ));
        assert!(matches!(
            instance.on_service_disconnected(&program, actual, 2),
            Err(ConnectionError::Fuel)
        ));
        assert_eq!(instance.last_reply(), 42);
    }

    #[test]
    #[cfg_attr(not(windows), ignore = "signed owned APK admission requires Windows CNG")]
    fn malformed_resolved_references_handlers_and_registers_rejected() {
        let dex = dex();
        let meta = dex::find_binder_callback_metadata(&dex).unwrap();
        for word in [3, 7, 11, 13] {
            let mut mutated = dex::find_binder_callback_metadata(&dex).unwrap();
            mutated.on_service_connected.method.code[word] = u16::MAX;
            assert!(decode(&mutated.on_service_connected, &meta, true).is_err());
        }
        let mut mutated = dex::find_binder_callback_metadata(&dex).unwrap();
        mutated.on_service_connected.tries[0].handlers[0].target += 1;
        assert!(decode(&mutated.on_service_connected, &meta, true).is_err());

        let mut malformed = dex::find_binder_callback_metadata(&dex).unwrap();
        malformed.on_service_connected.method.code[4] |= 0x000f;
        assert!(decode(&malformed.on_service_connected, &meta, true).is_err());
    }

    #[test]
    #[cfg_attr(not(windows), ignore = "signed owned APK admission requires Windows CNG")]
    fn authoritative_request_comes_from_executed_dex_literal_not_host_default() {
        let dex = dex();
        let mut meta = dex::find_binder_callback_metadata(&dex).unwrap();
        meta.on_service_connected.method.code[1] = (-21i16) as u16;
        let program = ConnectionProgram {
            connected: decode(&meta.on_service_connected, &meta, true).unwrap(),
            disconnected: decode(&meta.on_service_disconnected, &meta, false).unwrap(),
            round_trip: RoundTripProgram::from_dex(&dex).unwrap(),
        };
        let server = OnTransactProgram::from_dex(&dex).unwrap();
        let mut session = BinderSession::new(true).unwrap();
        let endpoint = session.bind(APP_PACKAGE).unwrap();
        let mut instance = ConnectionObject::new();
        instance
            .on_service_connected(&program, Some(endpoint), 128, |h, r| {
                assert_eq!(r.value, -21);
                dispatch(&session, h, &server, r)
            })
            .unwrap();
        assert_eq!(instance.last_reply(), -14);
    }
}
