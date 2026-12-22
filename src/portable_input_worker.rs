//! Bounded, private-stdio host adapter for the shared portable SDK input VM.
//! The caller authorizes an exact owned APK. This is not Android OS input,
//! a network service, or an authentication channel.
use crate::{
    portable_dex_vm::{PortableError, PortableInputError, PortableInputSession, PortableViewHandle},
    portable_dex_worker::prepare_verified_activity,
    text_frame::{LayoutRow, render_layout_frame, render_text_frame},
};
use std::io::{BufRead, Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_INPUT_LINE: u64 = 128;
const MAX_COMMANDS: usize = 4096;
const MAX_GUEST_FUEL: u64 = 4096;
const TITLE: &str = "Portable Activity";

#[derive(Debug, PartialEq, Eq)]
enum Command<'a> {
    Click { token: &'a str, fuel: u64 },
    Back { header: &'a str },
    State,
    Close,
}

fn parse_command(line: &[u8]) -> Result<Command<'_>, &'static str> {
    let line = line.strip_suffix(b"\n").ok_or("protocol")?;
    if !line.iter().all(|c| matches!(c, b' '..=b'~')) {
        return Err("protocol");
    }
    let line = std::str::from_utf8(line).map_err(|_| "protocol")?;
    match line {
        "STATE" => Ok(Command::State),
        "CLOSE" => Ok(Command::Close),
        _ if line.starts_with("BACK ") => {
            let header = &line[5..];
            if header.len() != 72
                || !header.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                return Err("protocol");
            }
            Ok(Command::Back { header })
        }
        _ => {
            let mut words = line.split(' ');
            let (Some("CLICK"), Some(token), Some(fuel), None) =
                (words.next(), words.next(), words.next(), words.next())
            else {
                return Err("protocol");
            };
            if token.is_empty() || fuel.is_empty() {
                return Err("protocol");
            }
            let limit = fuel.parse::<u64>().map_err(|_| "fuel")?;
            if !(1..=MAX_GUEST_FUEL).contains(&limit) || limit.to_string() != fuel {
                return Err("fuel");
            }
            Ok(Command::Click { token, fuel: limit })
        }
    }
}

fn reject_reason(error: &PortableError) -> &'static str {
    match error {
        PortableError::Fuel { .. } => "fuel",
        PortableError::Input(PortableInputError::NoListener) => "listener",
        PortableError::Input(PortableInputError::InvalidHandle | PortableInputError::Closed) => {
            "handle"
        }
        _ => "runtime",
    }
}

struct TokenIssuer {
    epoch: u128,
    session: u64,
    generation: u64,
}
impl TokenIssuer {
    fn new() -> Result<Self, String> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "portable input client clock precedes the reference epoch")?
            .as_nanos();
        let session = NEXT
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| "portable input session counter exhausted")?;
        Ok(Self {
            epoch,
            session,
            generation: 0,
        })
    }
    // Accidental routing/staleness guard for a trusted parent process, not a
    // password. Concurrent worker processes have distinct OS PIDs.
    fn next(&mut self) -> Result<String, String> {
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or("portable input token counter exhausted")?;
        Ok(format!(
            "{:08x}{:032x}{:016x}{:016x}",
            std::process::id(),
            self.epoch,
            self.session,
            self.generation
        ))
    }
}

fn write_line(output: &mut impl Write, line: &str) -> Result<(), String> {
    writeln!(output, "{line}").map_err(|e| format!("portable input response: {e}"))?;
    output
        .flush()
        .map_err(|e| format!("portable input flush: {e}"))
}

enum Routes {
    Single(PortableViewHandle, String),
    Layout { header: String, actions: Vec<(PortableViewHandle, String)> },
}

impl Routes {
    fn header(&self) -> &str {
        match self {
            Self::Single(_, token) => token,
            Self::Layout { header, .. } => header,
        }
    }

    fn token_for(&self, handle: PortableViewHandle) -> Option<&str> {
        match self {
            Self::Layout { actions, .. } => actions.iter().find(|(view, _)| *view == handle)
                .map(|(_, token)| token.as_str()),
            Self::Single(..) => None,
        }
    }

    fn handle_for(&self, requested: &str) -> Option<PortableViewHandle> {
        match self {
            Self::Single(view, token) if token == requested => Some(*view),
            Self::Layout { actions, .. } => actions.iter().find(|(_, token)| token == requested)
                .map(|(view, _)| *view),
            Self::Single(..) => None,
        }
    }
}

fn routes_for_scene(
    session: &PortableInputSession<'_>,
    issuer: &mut TokenIssuer,
) -> Result<Routes, String> {
    if let Some(rows) = session.rows() {
        let header = issuer.next()?;
        let mut actions = Vec::new();
        for row in rows {
            match (row.button, row.handle) {
                (true, Some(view)) if !actions.iter().any(|(other, _)| *other == view) => {
                    actions.push((view, issuer.next()?));
                }
                (_, None) => (),
                _ => return Err("portable input invalid or duplicate layout action".into()),
            }
        }
        Ok(Routes::Layout { header, actions })
    } else {
        let view = session
            .handle()
            .ok_or("portable input boot has no attached click view")?;
        Ok(Routes::Single(view, issuer.next()?))
    }
}

fn frame(
    output: &mut impl Write,
    kind: &str,
    routes: &Routes,
    steps: u64,
    session: &PortableInputSession<'_>,
    single_text: &str,
) -> Result<(), String> {
    let (token, svg) = match routes {
        Routes::Single(_, token) => (token.as_str(), render_text_frame(TITLE, single_text)),
        Routes::Layout { header, .. } => {
            let rows = session.rows().ok_or("portable input layout disappeared")?;
            let rows = rows.iter().map(|row| {
                let token = match (row.button, row.handle) {
                    (true, Some(view)) => Some(routes.token_for(view)
                        .ok_or("portable input layout action changed")?),
                    (_, None) => None,
                    _ => return Err("portable input invalid layout action"),
                };
                Ok(LayoutRow { text: row.text.as_str(), button: row.button, token })
            }).collect::<Result<Vec<_>, _>>()?;
            (header.as_str(), render_layout_frame(TITLE, &rows))
        }
    };
    let svg = svg.map_err(|e| format!("portable input frame: {e}"))?;
    // Header is emitted only after complete validation, and body framed by
    // bytes rather than Unicode character count or embedded line endings.
    writeln!(output, "FRAME {kind} {token} {steps} {}", svg.len())
        .and_then(|()| output.write_all(svg.as_bytes()))
        .and_then(|()| output.flush())
        .map_err(|e| format!("portable input response: {e}"))
}

/// One package-local Activity and its attached controls per private stdin session.
/// Boot failure writes no line. Normal rejects preserve the prior frame.
/// CLOSE drops all guest state. Broken transport ends the process rather
/// than accepting a truncated command or printing a guessed response.
pub fn serve<R: BufRead, W: Write>(
    archive: &[u8],
    expected_sha256: &[u8; 32],
    boot_fuel: u64,
    mut input: R,
    mut output: W,
) -> Result<(), String> {
    let prepared = prepare_verified_activity(archive, expected_sha256)?;
    let mut session = prepared
        .program
        .start_verified_layout_input_activity(
            &prepared.class,
            prepared.resources,
            boot_fuel,
            &prepared.destinations,
            archive,
        )
        .map_err(|e| format!("portable input boot: {e:?}"))?;
    let mut issuer = TokenIssuer::new()?;
    let mut routes = routes_for_scene(&session, &mut issuer)?;
    frame(
        &mut output,
        "boot",
        &routes,
        session.start_steps(),
        &session,
        session.frame(),
    )?;

    let mut line = Vec::with_capacity(MAX_INPUT_LINE as usize + 1);
    for handled in 0..=MAX_COMMANDS {
        line.clear();
        let count = (&mut input)
            .take(MAX_INPUT_LINE + 1)
            .read_until(b'\n', &mut line)
            .map_err(|e| format!("portable input read: {e}"))?;
        if count == 0 {
            return Err("portable input unexpected EOF: missing CLOSE".into());
        }
        if count as u64 > MAX_INPUT_LINE || !line.ends_with(b"\n") {
            write_line(&mut output, "REJECT protocol")?;
            return Err("portable input oversized or truncated command".into());
        }
        let command = parse_command(&line);
        if command == Ok(Command::Close) {
            session.close();
            write_line(&mut output, "CLOSED")?;
            return Ok(());
        }
        if handled == MAX_COMMANDS {
            write_line(&mut output, "REJECT runtime")?;
            return Err("portable input command limit reached".into());
        }
        match command {
            Err(reason) => write_line(&mut output, &format!("REJECT {reason}"))?,
            Ok(Command::State) => {
                frame(&mut output, "state", &routes, 0, &session, session.frame())?
            }
            Ok(Command::Back { header }) => {
                if header != routes.header() {
                    write_line(&mut output, "REJECT handle")?;
                    continue;
                }
                let previous_scene = session.scene_epoch();
                match session.back() {
                    Ok(run) => {
                        if session.scene_epoch() == previous_scene || run.steps != 0 {
                            return Err("portable input back did not commit a zero-step scene transition".into());
                        }
                        routes = routes_for_scene(&session, &mut issuer)?;
                        frame(&mut output, "back", &routes, 0, &session, &run.text)?;
                    }
                    Err(_) => write_line(&mut output, "REJECT runtime")?,
                }
            }
            Ok(Command::Click { token, fuel }) => {
                let Some(view) = routes.handle_for(token) else {
                    write_line(&mut output, "REJECT handle")?;
                    continue;
                };
                let previous_scene = session.scene_epoch();
                match session.click(view, fuel) {
                    Ok(run) => {
                        // Refresh only after the VM commits a scene transition. A
                        // failed publication ends the worker without routing stale actions.
                        if session.scene_epoch() != previous_scene {
                            routes = routes_for_scene(&session, &mut issuer)?;
                        } else if let Routes::Single(view, token) = &mut routes {
                            let now = session
                                .handle()
                                .ok_or("portable input callback lost its attached view")?;
                            if now != *view {
                                *view = now;
                                *token = issuer.next()?;
                            }
                        }
                        frame(&mut output, "click", &routes, run.steps, &session, &run.text)?;
                    }
                    Err(error) => {
                        write_line(&mut output, &format!("REJECT {}", reject_reason(&error)))?;
                    }
                }
            }
            Ok(Command::Close) => unreachable!("CLOSE handled before command cap"),
        }
    }
    unreachable!("bounded loop returns at the cap")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portable_back_navigation_header_grammar() {
        let header = "a0".repeat(36);
        let command = format!("BACK {header}\n");
        assert_eq!(parse_command(command.as_bytes()), Ok(Command::Back { header: &header }));
        for invalid in [
            "BACK\n".to_owned(),
            "BACK \n".to_owned(),
            format!("BACK  {header}\n"),
            format!("BACK {header}"),
            format!("BACK {header}\r\n"),
            format!("BACK {header} 1\n"),
            format!("BACK {}\n", &header[..71]),
            format!("BACK {}\n", header.to_uppercase()),
        ] {
            assert_eq!(parse_command(invalid.as_bytes()), Err("protocol"));
        }
    }

    #[test]
    fn portable_linear_scene_neutral_header_is_not_routable() {
        let mut issuer = TokenIssuer::new().unwrap();
        let header = issuer.next().unwrap();
        let routes = Routes::Layout { header: header.clone(), actions: Vec::new() };
        assert_eq!(header.len(), 72);
        assert!(header.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert_ne!(header, issuer.next().unwrap());
        assert_eq!(routes.handle_for(&header), None);
    }

    #[test]
    #[ignore = "requires the original pinned owned APK downloaded by the Windows workflow"]
    fn portable_linear_scene_pinned_summary_reports_exact_inherited_stop() {
        const HEX: &str = "0aaed041ef79486c8eb000faa1540dcb685ac2dc7012af878cbc4190ec415dd9";
        let pin = std::array::from_fn(|i| u8::from_str_radix(&HEX[2 * i..2 * i + 2], 16).unwrap());
        let path = std::env::var_os("A64_WAVE14_PINNED_APK").expect("original pinned APK path");
        let bytes = std::fs::read(path).expect("read original pinned APK");
        assert_eq!(bytes.len(), 10359);
        let prepared = prepare_verified_activity(&bytes, &pin).unwrap();
        let mut session = prepared.program
            .start_input_activity(&prepared.class, prepared.resources, 1024).unwrap();
        let rows = session.rows().unwrap();
        assert_eq!(rows.iter().map(|r| r.text.as_str()).collect::<Vec<_>>(),
            ["Settings", "0", "Increment", "Show summary"]);
        let increment = rows[2].handle.unwrap();
        let summary = rows[3].handle.unwrap();
        assert_ne!(increment, summary);
        session.click(increment, 256).unwrap();
        session.click(increment, 256).unwrap();
        assert_eq!(session.rows().unwrap()[1].text, "2");
        assert_eq!(
            session.click(summary, 256),
            Err(PortableError::Runtime(
                "inherited startActivity requires an authenticated manifest destination and retained Activity transition"
            )),
        );
        assert_eq!(session.rows().unwrap()[1].text, "2");
    }

    #[test]
    #[ignore = "requires the original pinned owned APK downloaded by the Windows workflow"]
    fn portable_forward_navigation_pinned_target_fuel_rolls_back() {
        const HEX: &str = "0aaed041ef79486c8eb000faa1540dcb685ac2dc7012af878cbc4190ec415dd9";
        const TARGET: &str = "Lexample/settingssummary/SummaryActivity;";
        let pin = std::array::from_fn(|i| u8::from_str_radix(&HEX[2 * i..2 * i + 2], 16).unwrap());
        let path = std::env::var_os("A64_WAVE15_PINNED_APK").expect("original pinned APK path");
        let bytes = std::fs::read(path).expect("read original pinned APK");
        assert_eq!(bytes.len(), 10359);
        let prepared = prepare_verified_activity(&bytes, &pin).unwrap();
        assert!(prepared.destinations.permits(TARGET));
        let mut session = prepared.program.start_verified_input_activity(
            &prepared.class, prepared.resources, 1024, &prepared.destinations,
        ).unwrap();
        let rows = session.rows().unwrap();
        assert_eq!(rows.iter().map(|r| r.text.as_str()).collect::<Vec<_>>(),
            ["Settings", "0", "Increment", "Show summary"]);
        let increment = rows[2].handle.unwrap();
        let summary = rows[3].handle.unwrap();
        session.click(increment, 256).unwrap();
        session.click(increment, 256).unwrap();
        let before = session.frame().to_owned();
        let epoch = session.scene_epoch();
        assert!(matches!(session.click(summary, 20),
            Err(PortableError::Fuel { method, .. }) if method.class == TARGET));
        assert_eq!(session.scene_epoch(), epoch);
        assert_eq!(session.frame(), before);
        assert_eq!(session.rows().unwrap()[3].handle, Some(summary));
        let out = session.click(summary, 256).unwrap();
        assert_eq!(out.text, "Summary: 2");
        assert!(out.trace.iter().any(|call| call.caller.class == TARGET && call.selected.method == "getIntent"));
        assert!(session.rows().unwrap().iter().all(|row| row.handle.is_none()));
    }

    #[test]
    fn strict_ascii_line_and_canonical_fuel() {
        assert_eq!(parse_command(b"STATE\n"), Ok(Command::State));
        assert_eq!(parse_command(b"CLOSE\n"), Ok(Command::Close));
        assert_eq!(
            parse_command(b"CLICK abc123 4096\n"),
            Ok(Command::Click {
                token: "abc123",
                fuel: 4096,
            })
        );
        for line in [
            b"STATE".as_slice(),
            b"CLOSE\r\n",
            b"CLICK  1\n",
            b"CLICK foo 2 x\n",
            b"\xff\n",
        ] {
            assert_eq!(parse_command(line), Err("protocol"));
        }
        for line in [
            b"CLICK x 0\n".as_slice(),
            b"CLICK x 4097\n",
            b"CLICK x 01\n",
            b"CLICK x -1\n",
        ] {
            assert_eq!(parse_command(line), Err("fuel"));
        }
    }

    #[test]
    fn routing_tokens_differ_for_sessions_even_in_one_process() {
        let mut a = TokenIssuer::new().unwrap();
        let mut b = TokenIssuer::new().unwrap();
        let aa = a.next().unwrap();
        let ab = a.next().unwrap();
        let ba = b.next().unwrap();
        assert_eq!(aa.len(), 72);
        assert_ne!(aa, ab);
        assert_ne!(aa, ba);
        assert_ne!(ab, ba);
    }
}
