//! Narrow owned-APK broker proof. These references are not Android kernel Binder
//! handles. Each invocation models both guest endpoints in its own process.
use crate::{
    apk, binder_activity_vm,
    binder_guest_parcel::{GuestParcelError, GuestReply},
    binder_on_transact_vm::{OnTransactError, OnTransactProgram, OnTransactRun},
    binder_parcel, binder_service_vm, classpath, manifest, verified_splits,
};
use std::io::{BufRead, Read, Write};

const FIXTURE: &[u8] = include_bytes!("../fixtures/binder_activity/binder-activity-v2.apk");
const PACKAGE: &str = "com.example.binderactivity";
const ACTIVITY: &str = "Lcom/example/binderactivity/MainActivity;";
const SERVICE: &str = "Lcom/example/binderactivity/EchoService;";
const CONNECTION: &str = "Lcom/example/binderactivity/EchoConnection;";
const BINDER: &str = "Lcom/example/binderactivity/EchoBinder;";
const MAX_MESSAGES: u32 = 64;
const MAX_LINE: usize = 128;

pub(crate) fn request(input: &mut impl BufRead) -> Result<String, String> {
    let mut data = Vec::with_capacity(MAX_LINE + 1);
    let n = input
        .by_ref()
        .take((MAX_LINE + 1) as u64)
        .read_until(b'\n', &mut data)
        .map_err(|e| e.to_string())?;
    if n == 0 {
        return Err("unexpected EOF: missing QUIT".into());
    }
    if n > MAX_LINE || data.pop() != Some(b'\n') {
        return Err("malformed or overlength line".into());
    }
    if data.last() == Some(&b'\r') {
        data.pop();
    }
    if data.is_empty() || !data.iter().all(|b| (b' '..=b'~').contains(b)) {
        return Err("invalid request bytes".into());
    }
    String::from_utf8(data).map_err(|e| e.to_string())
}

pub(crate) fn write(output: &mut impl Write, s: &str) -> Result<(), String> {
    writeln!(output, "{s}")
        .and_then(|()| output.flush())
        .map_err(|e| e.to_string())
}

pub(crate) fn prepare(archive: &[u8]) -> Result<(String, std::borrow::Cow<'_, [u8]>), String> {
    prepare_owned(archive, FIXTURE)
}

pub(crate) fn prepare_owned<'a>(
    archive: &'a [u8],
    owned_fixture: &[u8],
) -> Result<(String, std::borrow::Cow<'a, [u8]>), String> {
    // Integrity verification precedes inspection/execution. A valid signature
    // alone is not the trust decision: execute only these exact first-party bytes.
    verified_splits::inspect_verified_set(&[archive])
        .map_err(|e| format!("signature verification: {e:?}"))?;
    if archive != owned_fixture {
        return Err("only the unchanged project-owned binder-activity fixture is enabled".into());
    }
    let manifest = apk::read_manifest(archive).map_err(|e| e.to_string())?;
    let app = manifest::inspect_manifest(&manifest).map_err(|e| e.to_string())?;
    let services = manifest::inspect_private_services(&manifest).map_err(|e| e.to_string())?;
    let [service] = services.as_slice() else {
        return Err("expected exactly one declared private-process service".into());
    };
    if app.package != PACKAGE
        || app.launcher.as_deref() != Some("com.example.binderactivity.MainActivity")
        || service.class_name != "com.example.binderactivity.EchoService"
        || service.process_name != "com.example.binderactivity:worker"
    {
        return Err("unexpected service profile".into());
    }
    let unit =
        classpath::find_unit(archive, ACTIVITY).map_err(|e| format!("defined activity: {e:?}"))?;
    Ok((app.package, unit.bytes))
}

pub(crate) fn activate(dex: &[u8]) -> Result<(), String> {
    let called = binder_activity_vm::run(dex, ACTIVITY, SERVICE, CONNECTION, 128)
        .map_err(|e| format!("activity binding: {e:?}"))?;
    if called.service_descriptor != SERVICE || called.bind_flags != 1 || !called.bind_return {
        return Err("Activity did not produce the expected binding request".into());
    }
    binder_service_vm::activate_endpoint(dex, SERVICE, BINDER)
}

pub fn serve<R: BufRead, W: Write>(archive: &[u8], input: R, output: W) -> Result<(), String> {
    serve_inner(archive, input, output, false)
}

pub fn serve_trace<R: BufRead, W: Write>(
    archive: &[u8],
    input: R,
    output: W,
) -> Result<(), String> {
    serve_inner(archive, input, output, true)
}

fn serve_inner<R: BufRead, W: Write>(
    archive: &[u8],
    mut input: R,
    mut output: W,
    trace: bool,
) -> Result<(), String> {
    let (caller, dex) = prepare(archive)?;
    activate(&dex)?;
    let program =
        OnTransactProgram::from_dex(&dex).map_err(|e| format!("guest transaction body: {e:?}"))?;
    let mut session =
        binder_parcel::BinderSession::new(true).map_err(|e| format!("binder session: {e:?}"))?;
    let mut handle = Some(session.bind(&caller).map_err(|e| format!("bind: {e:?}"))?);
    let mut expected = 1u32;
    write(&mut output, &format!("READY {}", std::process::id()))?;
    for command in 0..=MAX_MESSAGES {
        let raw = request(&mut input)?;
        if raw == "QUIT" {
            session.disconnect();
            write(&mut output, "BYE")?;
            return Ok(());
        }
        if command == MAX_MESSAGES {
            return Err("worker command limit reached".into());
        }
        if raw == "DISCONNECT" {
            session.disconnect();
            handle = None;
            write(&mut output, "DISCONNECTED")?;
            continue;
        }
        if raw == "RECONNECT" {
            if handle.is_some() {
                return Err("cannot reconnect an active endpoint".into());
            }
            activate(&dex)?;
            handle = Some(
                session
                    .bind(&caller)
                    .map_err(|e| format!("rebind: {e:?}"))?,
            );
            write(&mut output, "RECONNECTED")?;
            continue;
        }
        let parts: Vec<_> = raw.split(' ').collect();
        let (seq, code, encoded) = match parts.as_slice() {
            ["CALL", seq, code_raw, token_raw, arg_raw] => {
                let signed_arg = arg_raw
                    .parse::<i32>()
                    .map_err(|_| "invalid signed integer")?;
                let code = code_raw
                    .parse::<u32>()
                    .map_err(|_| "invalid transaction code")?;
                if *arg_raw != signed_arg.to_string() || *code_raw != code.to_string() {
                    return Err("non-canonical integer".into());
                }
                let token = if *token_raw == "-" { "" } else { token_raw };
                let encoded = binder_parcel::encode_request_with_token(token, signed_arg)
                    .map_err(|e| format!("parcel encode: {e:?}"))?;
                (*seq, code, encoded)
            }
            ["DESCRIBE", seq] => (*seq, binder_parcel::TRANSACTION_DESCRIPTOR, Vec::new()),
            _ => return Err("unsupported command or malformed call".into()),
        };
        let seq_no = seq.parse::<u32>().map_err(|_| "invalid sequence")?;
        if seq_no != expected || seq != seq_no.to_string() {
            return Err("out-of-order sequence".into());
        }
        expected += 1;
        let Some(endpoint) = handle.as_ref() else {
            write(&mut output, &format!("REJECT {seq_no} disconnected"))?;
            continue;
        };
        let result = session.transact_guest(&caller, *endpoint, code, &encoded, |request| {
            program.run(code, request, 128)
        });
        use binder_parcel::{BinderError, ReplyParcel, TransactionError};
        match result {
            Ok(
                run @ OnTransactRun {
                    handled: true,
                    reply: Some(GuestReply::Mix(value)),
                    ..
                },
            ) => {
                let encoded = ReplyParcel::from_guest_value(value).to_bytes();
                let decoded = ReplyParcel::from_bytes(&encoded).map_err(|e| e.to_string())?;
                write(&mut output, &format!("RESULT {seq_no} {}", decoded.value()))?;
                if trace {
                    write_receipt(&mut output, seq_no, &run)?;
                }
            }
            Ok(
                ref run @ OnTransactRun {
                    handled: true,
                    reply: Some(GuestReply::Descriptor(ref descriptor)),
                    ..
                },
            ) => {
                if descriptor != binder_parcel::INTERFACE_TOKEN {
                    return Err("guest returned an unrecognized interface descriptor".into());
                }
                write(&mut output, &format!("DESCRIPTOR {seq_no} {descriptor}"))?;
                if trace {
                    write_receipt(&mut output, seq_no, run)?;
                }
            }
            Ok(OnTransactRun {
                handled: false,
                reply: None,
                ..
            }) => {
                write(&mut output, &format!("REJECT {seq_no} code"))?;
            }
            Ok(_) => return Err("guest returned an inconsistent reply".into()),
            Err(TransactionError::Contract(BinderError::TrailingData))
                if code == binder_parcel::TRANSACTION_DESCRIPTOR =>
            {
                write(&mut output, &format!("REJECT {seq_no} code"))?;
            }
            Err(TransactionError::Invoke(OnTransactError::Parcel(
                GuestParcelError::MissingInterface | GuestParcelError::BadInterface,
            ))) => {
                write(&mut output, &format!("REJECT {seq_no} interface"))?;
            }
            Err(e) => return Err(format!("transaction rejected: {e:?}")),
        }
    }
    Err("worker command limit reached".into())
}

fn write_receipt(output: &mut impl Write, seq: u32, run: &OnTransactRun) -> Result<(), String> {
    let pcs = run
        .pcs
        .iter()
        .map(|pc| format!("{pc:x}"))
        .collect::<Vec<_>>()
        .join(",");
    write(
        output,
        &format!("DEXTRACE {seq} steps={} pcs={pcs}", run.pcs.len()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg_attr(not(windows), ignore = "signed owned APK admission requires Windows CNG")]
    fn signed_bind_transaction_and_disconnect_sequence() {
        let input = format!(
            "CALL 1 1 {0} 35\nCALL 2 1 wrong.descriptor 35\nCALL 3 1 - 35\nCALL 4 5 {0} 35\nDISCONNECT\nCALL 5 1 {0} 35\nRECONNECT\nCALL 6 1 {0} 92\nCALL 7 1 {0} 2147483647\nQUIT\n",
            binder_parcel::INTERFACE_TOKEN
        );
        let mut output = Vec::new();
        serve(FIXTURE, input.as_bytes(), &mut output).unwrap();
        let actual = String::from_utf8(output).unwrap();
        assert!(actual.starts_with(&format!("READY {}\n", std::process::id())));
        assert!(actual.ends_with(
            "RESULT 1 42\nREJECT 2 interface\nREJECT 3 interface\nREJECT 4 code\nDISCONNECTED\nREJECT 5 disconnected\nRECONNECTED\nRESULT 6 99\nRESULT 7 -2147483642\nBYE\n"
        ), "{actual}");
    }

    #[test]
    #[cfg_attr(not(windows), ignore = "signed owned APK admission requires Windows CNG")]
    fn independent_compiled_trace_for_actual_guest_success_and_descriptor() {
        let input = format!(
            "DESCRIBE 1\nCALL 2 1 - 35\nCALL 3 1 {0} 35\nCALL 4 5 - 35\nQUIT\n",
            binder_parcel::INTERFACE_TOKEN
        );
        let mut output = Vec::new();
        serve_trace(FIXTURE, input.as_bytes(), &mut output).unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(
            text.ends_with(concat!(
                "DESCRIPTOR 1 com.example.binderactivity.IEcho\n",
                "DEXTRACE 1 steps=6 pcs=0,3,5,6,8,b\n",
                "REJECT 2 interface\n",
                "RESULT 3 42\n",
                "DEXTRACE 3 steps=13 pcs=0,3,5,6,c,13,16,19,1a,1d,20,21,24\n",
                "REJECT 4 code\n",
                "BYE\n"
            )),
            "{text}"
        );
    }

    #[test]
    fn unauthenticated_or_unpinned_archive_never_becomes_ready() {
        let unsigned = include_bytes!("../fixtures/binder_activity/binder-activity.apk");
        let different = include_bytes!("../fixtures/private_service/private-service-v2.apk");
        let mut tampered = FIXTURE.to_vec();
        let pos = tampered
            .windows(8)
            .position(|s| s == b"dex\n035\0")
            .unwrap();
        tampered[pos + 32] ^= 1;
        for archive in [unsigned.as_slice(), different.as_slice(), &tampered] {
            let mut output = Vec::new();
            assert!(serve(archive, &b"QUIT\n"[..], &mut output).is_err());
            assert!(output.is_empty());
        }
    }

    #[test]
    #[cfg_attr(not(windows), ignore = "signed owned APK admission requires Windows CNG")]
    fn malformed_framing_is_terminal_and_no_further_command_runs() {
        for input in [
            "CALL 2 1 com.example.binderactivity.IEcho 35\nQUIT\n",
            "CALL 1 1 com.example.binderactivity.IEcho +35\nQUIT\n",
            "CALL 1 1 - 35 SURPLUS\nQUIT\n",
            "CALL 1 1 - 2147483648\nQUIT\n",
            "RECONNECT\nQUIT\n",
            "CALL 1 1 - 35",
        ] {
            let mut output = Vec::new();
            assert!(serve(FIXTURE, input.as_bytes(), &mut output).is_err());
            let text = String::from_utf8(output).unwrap();
            assert_eq!(text.lines().count(), 1, "{text}");
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn owned_signed_binder_activity_stays_closed_without_cng() {
        let mut out = Vec::new();
        let err = serve(FIXTURE, &b"QUIT\n"[..], &mut out).unwrap_err();
        assert!(err.starts_with("signature verification:") && err.contains("UnsupportedPlatform"), "{err}");
        assert!(out.is_empty());
    }
}
