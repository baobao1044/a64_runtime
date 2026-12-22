//! One unchanged signed owned guest drives its own modeled Button lifecycle,
//! private Binder callback and user input. No stock Android window or IPC.
use crate::{
    binder_activity_worker::{prepare_owned, request, write},
    binder_callback_worker::dispatch,
    binder_connection_vm::{ConnectionObject, ConnectionOutcome, ConnectionProgram},
    binder_on_transact_vm::OnTransactProgram,
    binder_parcel::{BinderHandle, BinderSession},
    binder_round_trip_vm::{ParcelLease, RoundTripOutcome},
    binder_service_vm,
    binder_ui_activity_vm::{BinderUiActivity, UiMethod, UiTrace},
};
use std::io::{BufRead, Write};

const FIXTURE: &[u8] = include_bytes!("../fixtures/binder_ui/binder-ui-v2.apk");
const SERVICE: &str = "Lcom/example/binderactivity/EchoService;";
const BINDER: &str = "Lcom/example/binderactivity/EchoBinder;";
const MAX_COMMANDS: u32 = 48;
const FUEL: u64 = 256;

fn frame(
    output: &mut impl Write,
    seq: &str,
    activity: &BinderUiActivity,
    connection: &ConnectionObject,
) -> Result<(), String> {
    let label = activity.label();
    let value = label.parse::<i32>().map_err(|_| "bad profile label type")?;
    if value.to_string() != label {
        return Err("noncanonical profile label".into());
    }
    // Output the actual guest view value, never a host guess from lastReply or taps.
    write(
        output,
        &format!(
            "FRAME {seq} text={label} callback={} taps={}",
            connection.last_reply(),
            activity.taps()
        ),
    )
}

fn trace_pcs(trace: &[UiTrace], method: UiMethod) -> String {
    trace
        .iter()
        .filter(|t| t.method == method)
        .map(|t| format!("{:x}", t.pc))
        .collect::<Vec<_>>()
        .join(",")
}

fn deliver_connection(
    dex: &[u8],
    session: &mut BinderSession,
    caller: &str,
    program: &ConnectionProgram,
    server: &OnTransactProgram,
    connection: &mut ConnectionObject,
) -> Result<BinderHandle, String> {
    binder_service_vm::activate_endpoint(dex, SERVICE, BINDER)?;
    let endpoint = session.bind(caller).map_err(|e| e.to_string())?;
    let run = connection
        .on_service_connected(program, Some(endpoint), FUEL, |h, tx| {
            dispatch(session, caller, h, server, tx, false)
        })
        .map_err(|e| format!("guest UI connection callback: {e:?}"))?;
    let round = run
        .round_trip
        .ok_or("guest callback never sent the modeled request")?;
    let RoundTripOutcome::Returned(reply) = round.outcome else {
        return Err("guest callback did not get a typed integer".into());
    };
    if run.outcome != ConnectionOutcome::Returned
        || connection.last_reply() != reply
        || round.recycle != [ParcelLease::Reply, ParcelLease::Request]
        || round.transact_count != 1
    {
        return Err("guest callback did not commit the typed reply and release both leases".into());
    }
    Ok(endpoint)
}

pub fn serve<R: BufRead, W: Write>(
    archive: &[u8],
    mut input: R,
    mut output: W,
) -> Result<(), String> {
    let (caller, dex) = prepare_owned(archive, FIXTURE)?;
    let mut activity =
        BinderUiActivity::start(&dex, FUEL).map_err(|e| format!("guest UI onCreate: {e:?}"))?;
    let bind = activity.bind_request();
    if bind.service_descriptor != SERVICE || bind.bind_flags != 1 || !bind.bind_return {
        return Err("attached activity did not request the checked service".into());
    }
    let program =
        ConnectionProgram::from_dex(&dex).map_err(|e| format!("guest callback setup: {e:?}"))?;
    let server =
        OnTransactProgram::from_dex(&dex).map_err(|e| format!("guest transaction setup: {e:?}"))?;
    let mut session = BinderSession::new(true).map_err(|e| e.to_string())?;
    let mut connection = ConnectionObject::new();
    let mut endpoint = Some(deliver_connection(
        &dex,
        &mut session,
        &caller,
        &program,
        &server,
        &mut connection,
    )?);
    write(&mut output, &format!("READY {}", std::process::id()))?;
    frame(&mut output, "boot", &activity, &connection)?;
    let mut expected = 1;
    for cmd in 0..=MAX_COMMANDS {
        let line = request(&mut input)?;
        if line == "QUIT" {
            session.disconnect();
            write(&mut output, "BYE")?;
            return Ok(());
        }
        if cmd == MAX_COMMANDS {
            return Err("worker command limit reached".into());
        }
        if line == "DISCONNECT" {
            let h = endpoint.ok_or("connection is already disconnected")?;
            let run = connection
                .on_service_disconnected(&program, h, FUEL)
                .map_err(|e| format!("guest UI disconnect callback: {e:?}"))?;
            if run.outcome != ConnectionOutcome::Returned {
                return Err("guest disconnect failed".into());
            }
            session.unbind(&caller, h).map_err(|e| e.to_string())?;
            endpoint = None;
            write(&mut output, "DISCONNECTED")?;
            continue;
        }
        if line == "RECONNECT" {
            if endpoint.is_some() {
                return Err("cannot reconnect an active endpoint".into());
            }
            endpoint = Some(deliver_connection(
                &dex,
                &mut session,
                &caller,
                &program,
                &server,
                &mut connection,
            )?);
            write(&mut output, "RECONNECTED")?;
            continue;
        }
        let words: Vec<_> = line.split(' ').collect();
        let [op @ ("CLICK" | "STATE"), seq] = words.as_slice() else {
            return Err("unsupported command or malformed call".into());
        };
        let n = seq.parse::<u32>().map_err(|_| "invalid sequence")?;
        if n != expected || *seq != n.to_string() {
            return Err("out-of-order sequence".into());
        }
        expected += 1;
        if *op == "CLICK" {
            // There is no caller-supplied widget ID: deliver input only to the
            // live Button actually attached/registered by the guest Activity.
            let change = activity
                .click_attached_button(connection.last_reply(), FUEL)
                .map_err(|e| format!("guest button event: {e:?}"))?;
            if change.label != activity.label() || change.taps != activity.taps() {
                return Err("guest changed snapshot without committing state".into());
            }
            let click = trace_pcs(&change.trace, UiMethod::OnClick);
            let render = trace_pcs(&change.trace, UiMethod::Render);
            if click.is_empty() || render.is_empty() {
                return Err("empty guest UI instruction trace".into());
            }
            frame(&mut output, seq, &activity, &connection)?;
            write(
                &mut output,
                &format!("UITRACE {seq} click={click} render={render}"),
            )?;
        } else {
            frame(&mut output, seq, &activity, &connection)?;
        }
    }
    Err("worker command limit reached".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg_attr(not(windows), ignore = "signed owned APK admission requires Windows CNG")]
    fn signed_guest_lifecycle_and_button_frame_are_one_app() {
        let mut output = Vec::new();
        serve(
            FIXTURE,
            &b"CLICK 1\nCLICK 2\nDISCONNECT\nSTATE 3\nCLICK 4\nRECONNECT\nSTATE 5\nCLICK 6\nQUIT\n"
                [..],
            &mut output,
        )
        .unwrap();
        let got = String::from_utf8(output).unwrap();
        for line in [
            "FRAME boot text=0 callback=42 taps=0",
            "FRAME 1 text=43 callback=42 taps=1",
            "UITRACE 1 click=0,2,4,6,9 render=0,2,4,6,8,9,c,d,10",
            "FRAME 2 text=44 callback=42 taps=2",
            "DISCONNECTED\nFRAME 3 text=44 callback=0 taps=2\nFRAME 4 text=3 callback=0 taps=3",
            "RECONNECTED\nFRAME 5 text=3 callback=42 taps=3",
            "FRAME 6 text=46 callback=42 taps=4",
        ] {
            assert!(got.contains(line), "missing {line}: {got}");
        }
        assert!(got.ends_with("\nBYE\n"));
    }

    #[test]
    fn unverified_wrong_owned_and_tampered_packages_never_start() {
        let unsigned = include_bytes!("../fixtures/binder_ui/binder-ui.apk");
        let wrong = include_bytes!("../fixtures/binder_activity/binder-activity-v2.apk");
        let mut tampered = FIXTURE.to_vec();
        let dx = tampered
            .windows(8)
            .position(|s| s == b"dex\n035\0")
            .unwrap();
        tampered[dx + 32] ^= 1;
        for archive in [unsigned.as_slice(), wrong.as_slice(), &tampered] {
            let mut out = Vec::new();
            assert!(serve(archive, &b"QUIT\n"[..], &mut out).is_err());
            assert!(out.is_empty());
        }
    }

    #[test]
    #[cfg_attr(not(windows), ignore = "signed owned APK admission requires Windows CNG")]
    fn no_arbitrary_host_widget_target_or_unexpected_sequence() {
        for packet in ["CLICK 1 pointer-id\n", "CLICK 2\n", "STATE +1\n"] {
            let mut out = Vec::new();
            assert!(serve(FIXTURE, packet.as_bytes(), &mut out).is_err());
            let contents = String::from_utf8(out).unwrap();
            assert_eq!(contents.lines().count(), 2);
            assert!(!contents.contains("UITRACE "));
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn owned_signed_binder_ui_stays_closed_without_cng() {
        let mut out = Vec::new();
        let err = serve(FIXTURE, &b"QUIT\n"[..], &mut out).unwrap_err();
        assert!(err.starts_with("signature verification:") && err.contains("UnsupportedPlatform"), "{err}");
        assert!(out.is_empty());
    }
}
