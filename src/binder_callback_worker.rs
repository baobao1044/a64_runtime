//! User-owned guest-started Binder client proof; not a system ServiceManager.
//! Each CLI worker models its own private connection in ordinary Windows process.
use crate::{
    binder_activity_worker::{activate, prepare, request, write},
    binder_connection_vm::{ConnectionObject, ConnectionOutcome, ConnectionProgram, ConnectionRun},
    binder_guest_parcel::{GuestReply, GuestRequest},
    binder_on_transact_vm::OnTransactProgram,
    binder_parcel::{
        BinderError, BinderHandle, BinderSession, INTERFACE_TOKEN, TRANSACTION_MIX,
        TransactionError, encode_request_with_token,
    },
    binder_round_trip_vm::{
        ParcelLease, RoundTripOutcome, RoundTripProgram, RoundTripRun, TransactOutcome,
        TransactRequest,
    },
};
use std::io::{BufRead, Write};

const MAX_COMMANDS: u32 = 48;
const FUEL: u64 = 128;

fn pc_list(pcs: &[usize]) -> String {
    pcs.iter()
        .map(|pc| format!("{pc:x}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn checked_cleanup(run: &RoundTripRun) -> Result<(), String> {
    if run.recycle == [ParcelLease::Reply, ParcelLease::Request] && run.transact_count == 1 {
        Ok(())
    } else {
        Err("guest failed to transact and recycle both leases exactly once".into())
    }
}

fn print_round(output: &mut impl Write, run: &RoundTripRun) -> Result<(), String> {
    checked_cleanup(run)?;
    write(
        output,
        &format!(
            "CLIENTTRACE pcs={} recycle=reply,request",
            pc_list(&run.pcs)
        ),
    )
}

pub(crate) fn dispatch(
    session: &BinderSession,
    caller: &str,
    handle: BinderHandle,
    program: &OnTransactProgram,
    tx: TransactRequest,
    force_unhandled: bool,
) -> Result<TransactOutcome, BinderError> {
    if tx.flags != 0 || tx.code != TRANSACTION_MIX {
        return Err(BinderError::WrongTransaction);
    }
    let frame = encode_request_with_token(tx.token, tx.value)?;
    session
        .transact_guest(caller, handle, tx.code, &frame, |request| {
            if force_unhandled {
                // An explicit local test double *after* the ordinary host authority
                // and wire checks. Guest catch/finally must still execute.
                return match request {
                    GuestRequest::Mix {
                        token: Some(INTERFACE_TOKEN),
                        request: Some(_),
                    } => Ok(TransactOutcome::Unhandled),
                    _ => Err(BinderError::MalformedParcel),
                };
            }
            let value = program
                .run(tx.code, request, FUEL)
                .map_err(|_| BinderError::GuestDispatchFailed)?;
            match (value.handled, value.reply) {
                (true, Some(GuestReply::Mix(n))) => Ok(TransactOutcome::Reply(n)),
                (false, None) => Ok(TransactOutcome::Unhandled),
                _ => Err(BinderError::GuestDispatchFailed),
            }
        })
        .map_err(|e| match e {
            TransactionError::Contract(cause) | TransactionError::Invoke(cause) => cause,
        })
}

fn validate_connected<'a>(
    obj: &ConnectionObject,
    run: &'a ConnectionRun,
) -> Result<(i32, &'a RoundTripRun), String> {
    let helper = run
        .round_trip
        .as_ref()
        .ok_or("guest callback did not invoke roundTrip")?;
    let RoundTripOutcome::Returned(reply) = helper.outcome else {
        return Err("guest callback roundTrip did not return normally".into());
    };
    if run.outcome != ConnectionOutcome::Returned || obj.last_reply() != reply {
        return Err("guest callback failed to commit the actual reply".into());
    }
    checked_cleanup(helper)?;
    Ok((reply, helper))
}

fn print_connected(
    output: &mut impl Write,
    obj: &ConnectionObject,
    run: &ConnectionRun,
) -> Result<(), String> {
    let (reply, helper) = validate_connected(obj, run)?;
    write(
        output,
        &format!("CONNECTED value={reply} cb={}", pc_list(&run.pcs)),
    )?;
    print_round(output, helper)
}

fn parse_seq(raw: &str, expected: u32) -> Result<u32, String> {
    let got = raw.parse::<u32>().map_err(|_| "invalid sequence")?;
    if got != expected || raw != got.to_string() {
        return Err("out-of-order sequence".into());
    }
    Ok(got)
}

pub fn serve<R: BufRead, W: Write>(
    archive: &[u8],
    mut input: R,
    mut output: W,
) -> Result<(), String> {
    let (caller, dex) = prepare(archive)?;
    let server =
        OnTransactProgram::from_dex(&dex).map_err(|e| format!("guest Binder server: {e:?}"))?;
    let client = RoundTripProgram::from_dex(&dex).map_err(|e| format!("guest roundTrip: {e:?}"))?;
    let callback =
        ConnectionProgram::from_dex(&dex).map_err(|e| format!("guest callback: {e:?}"))?;
    activate(&dex)?;
    let mut session = BinderSession::new(true).map_err(|e| e.to_string())?;
    let first = session.bind(&caller).map_err(|e| e.to_string())?;
    let mut bound = Some(first);
    let mut object = ConnectionObject::new();
    let boot = object
        .on_service_connected(&callback, bound, FUEL, |h, tx| {
            dispatch(&session, &caller, h, &server, tx, false)
        })
        .map_err(|e| format!("guest callback on boot: {e:?}"))?;
    validate_connected(&object, &boot)?;
    write(&mut output, &format!("READY {}", std::process::id()))?;
    print_connected(&mut output, &object, &boot)?;

    let mut expected = 1;
    for command in 0..=MAX_COMMANDS {
        let raw = request(&mut input)?;
        if raw == "QUIT" {
            session.disconnect();
            write(&mut output, "BYE")?;
            return Ok(());
        }
        if command == MAX_COMMANDS {
            return Err("worker command limit reached".into());
        }
        if raw == "DISCONNECT" {
            let handle = bound.ok_or("connection is already disconnected")?;
            let run = object
                .on_service_disconnected(&callback, handle, FUEL)
                .map_err(|e| format!("guest disconnect callback: {e:?}"))?;
            session.unbind(&caller, handle).map_err(|e| e.to_string())?;
            bound = None;
            if run.outcome != ConnectionOutcome::Returned || object.last_reply() != 0 {
                return Err("disconnect callback did not clear field".into());
            }
            write(
                &mut output,
                &format!(
                    "DISCONNECTED value={} cb={}",
                    object.last_reply(),
                    pc_list(&run.pcs)
                ),
            )?;
            continue;
        }
        if raw == "RECONNECT" {
            if bound.is_some() {
                return Err("cannot reconnect an active endpoint".into());
            }
            activate(&dex)?;
            let handle = session.bind(&caller).map_err(|e| e.to_string())?;
            let run = object
                .on_service_connected(&callback, Some(handle), FUEL, |h, tx| {
                    dispatch(&session, &caller, h, &server, tx, false)
                })
                .map_err(|e| format!("guest reconnect callback: {e:?}"))?;
            print_connected(&mut output, &object, &run)?;
            bound = Some(handle);
            continue;
        }
        let parts: Vec<_> = raw.split(' ').collect();
        let seq = match parts.as_slice() {
            ["STATE" | "FAULT", seq] | ["ROUND", seq, _] => parse_seq(seq, expected)?,
            _ => return Err("unsupported command or malformed call".into()),
        };
        expected += 1;
        if parts[0] == "STATE" {
            write(&mut output, &format!("STATE {seq} {}", object.last_reply()))?;
            continue;
        }
        let Some(handle) = bound else {
            write(&mut output, &format!("REJECT {seq} disconnected"))?;
            continue;
        };
        if parts[0] == "FAULT" {
            let mut scratch = ConnectionObject::new();
            let run = scratch
                .on_service_connected(&callback, Some(handle), FUEL, |h, tx| {
                    dispatch(&session, &caller, h, &server, tx, true)
                })
                .map_err(|e| format!("guest false-result callback: {e:?}"))?;
            let helper = run
                .round_trip
                .as_ref()
                .ok_or("guest fault callback did not invoke roundTrip")?;
            if run.outcome != ConnectionOutcome::ThrewIllegalStateException
                || helper.outcome != RoundTripOutcome::ThrewRemoteException
                || scratch.last_reply() != 0
            {
                return Err("guest failure path did not preserve field and typed exception".into());
            }
            checked_cleanup(helper)?;
            write(
                &mut output,
                &format!(
                    "FAULT {seq} outcome=illegal-state field={} cb={}",
                    scratch.last_reply(),
                    pc_list(&run.pcs)
                ),
            )?;
            print_round(&mut output, helper)?;
            continue;
        }
        let raw_value = parts[2];
        let value = raw_value
            .parse::<i32>()
            .map_err(|_| "invalid signed integer")?;
        if raw_value != value.to_string() {
            return Err("non-canonical integer".into());
        }
        // The standalone helper has no Rust error type in its transport ABI.
        // Preserve an actual host authority/integrity failure separately; no
        // successful result may be emitted if the scoped broker rejected it.
        let mut broker_error = None;
        let run = client
            .run(value, FUEL, |tx| {
                match dispatch(&session, &caller, handle, &server, tx, false) {
                    Ok(reply) => reply,
                    Err(e) => {
                        broker_error = Some(e);
                        TransactOutcome::RemoteException
                    }
                }
            })
            .map_err(|e| format!("guest roundTrip: {e:?}"))?;
        if let Some(e) = broker_error {
            return Err(format!("modeled Binder broker rejected call: {e}"));
        }
        let RoundTripOutcome::Returned(result) = run.outcome else {
            return Err("guest roundTrip did not return normally".into());
        };
        checked_cleanup(&run)?;
        write(&mut output, &format!("RESULT {seq} {result}"))?;
        print_round(&mut output, &run)?;
    }
    Err("worker command limit reached".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    const SIGNED: &[u8] = include_bytes!("../fixtures/binder_activity/binder-activity-v2.apk");
    const UNSIGNED: &[u8] = include_bytes!("../fixtures/binder_activity/binder-activity.apk");

    #[test]
    #[cfg_attr(not(windows), ignore = "signed owned APK admission requires Windows CNG")]
    fn genuine_callback_writes_field_and_lifecycle_connections_stay_scoped() {
        let mut out = Vec::new();
        let script=b"STATE 1\nROUND 2 92\nSTATE 3\nDISCONNECT\nSTATE 4\nROUND 5 95\nRECONNECT\nSTATE 6\nQUIT\n";
        serve(SIGNED, script.as_slice(), &mut out).unwrap();
        let got = std::str::from_utf8(&out).unwrap();
        assert!(got.contains("\nCONNECTED value=42 cb=0,2,5,6,8\n"));
        assert!(got.contains("\nSTATE 1 42\nRESULT 2 99\n"));
        assert!(got.contains("\nSTATE 3 42\nDISCONNECTED value=0 cb=0,1,3\nSTATE 4 0\nREJECT 5 disconnected\nCONNECTED value=42"));
        assert!(got.ends_with("\nSTATE 6 42\nBYE\n"));
    }

    #[test]
    #[cfg_attr(not(windows), ignore = "signed owned APK admission requires Windows CNG")]
    fn guest_finally_and_callback_catch_never_publish_a_partial_field() {
        let mut out = Vec::new();
        serve(SIGNED, &b"FAULT 1\nSTATE 2\nQUIT\n"[..], &mut out).unwrap();
        let got = std::str::from_utf8(&out).unwrap();
        assert!(got.ends_with(concat!(
            "FAULT 1 outcome=illegal-state field=0 cb=0,2,9,a,c,f\n",
            "CLIENTTRACE pcs=0,3,4,7,8,a,d,10,11,12,15,16,26,28,2a,2d,2e,2f,32,35 recycle=reply,request\n",
            "STATE 2 42\nBYE\n"
        )), "{got}");
    }

    #[test]
    fn unsigned_archive_is_rejected_without_guest_output() {
        let mut out = Vec::new();
        assert!(serve(UNSIGNED, &b"QUIT\n"[..], &mut out).is_err());
        assert!(out.is_empty());
    }

    #[test]
    #[cfg_attr(not(windows), ignore = "signed owned APK admission requires Windows CNG")]
    fn unverified_apk_and_invalid_sequence_fail_without_guest_result() {
        // The unsigned case is covered independently above on every host;
        // sequence handling here requires successful signed guest startup.
        let mut out = Vec::new();
        let err = serve(SIGNED, &b"ROUND 2 92\nQUIT\n"[..], &mut out).unwrap_err();
        assert_eq!(err, "out-of-order sequence");
        assert!(!std::str::from_utf8(&out).unwrap().contains("RESULT"));
    }
}
