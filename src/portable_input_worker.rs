//! Bounded, private-stdio host adapter for the shared portable SDK input VM.
//! The caller authorizes an exact owned APK. This is not Android OS input,
//! a network service, or an authentication channel.
use crate::{
    portable_dex_vm::{PortableError, PortableInputError},
    portable_dex_worker::prepare_verified_activity,
    text_frame::render_text_frame,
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

fn frame(
    output: &mut impl Write,
    kind: &str,
    token: &str,
    steps: u64,
    text: &str,
) -> Result<(), String> {
    let svg = render_text_frame(TITLE, text).map_err(|e| format!("portable input frame: {e}"))?;
    // Header is emitted only after complete validation, and body framed by
    // bytes rather than Unicode character count or embedded line endings.
    writeln!(output, "FRAME {kind} {token} {steps} {}", svg.len())
        .and_then(|()| output.write_all(svg.as_bytes()))
        .and_then(|()| output.flush())
        .map_err(|e| format!("portable input response: {e}"))
}

/// One package-local Activity/attached Button per private stdin session.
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
        .start_input_activity(&prepared.class, prepared.resources, boot_fuel)
        .map_err(|e| format!("portable input boot: {e:?}"))?;
    let mut view = session
        .handle()
        .ok_or("portable input boot has no attached click view")?;
    let mut issuer = TokenIssuer::new()?;
    let mut token = issuer.next()?;
    frame(
        &mut output,
        "boot",
        &token,
        session.start_steps(),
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
            Ok(Command::State) => frame(&mut output, "state", &token, 0, session.frame())?,
            Ok(Command::Click {
                token: requested, ..
            }) if requested != token => {
                write_line(&mut output, "REJECT handle")?;
            }
            Ok(Command::Click { fuel, .. }) => match session.click(view, fuel) {
                Ok(run) => {
                    let now = session
                        .handle()
                        .ok_or("portable input callback lost its attached view")?;
                    if now != view {
                        view = now;
                        token = issuer.next()?;
                    }
                    frame(&mut output, "click", &token, run.steps, &run.text)?;
                }
                Err(error) => {
                    write_line(&mut output, &format!("REJECT {}", reject_reason(&error)))?
                }
            },
            Ok(Command::Close) => unreachable!("CLOSE handled before command cap"),
        }
    }
    unreachable!("bounded loop returns at the cap")
}

#[cfg(test)]
mod tests {
    use super::*;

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
