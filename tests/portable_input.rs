//! Transport gates for the owned SDK Button, independent of the blind APK.
use a64_runtime::{apk_v2_digest, portable_input_worker::serve};
use std::io::Cursor;

const TAPS: &[u8] = include_bytes!("../fixtures/portable_button/portable-button-taps-v2.apk");
const DETACHED: &[u8] =
    include_bytes!("../fixtures/portable_button/portable-button-detached-v2.apk");
const UNSIGNED: &[u8] = include_bytes!("../fixtures/portable_button/portable-button-taps.apk");

fn execute(archive: &[u8], fuel: u64, requests: &[u8]) -> (Result<(), String>, Vec<u8>) {
    let mut out = Vec::new();
    let pin = apk_v2_digest::sha256(archive).unwrap();
    let result = serve(archive, &pin, fuel, Cursor::new(requests), &mut out);
    (result, out)
}

fn next_frame<'a>(bytes: &mut &'a [u8], expect: &str, steps: u64) -> (&'a str, &'a [u8]) {
    let idx = bytes.iter().position(|b| *b == b'\n').unwrap();
    let header = std::str::from_utf8(&bytes[..idx]).unwrap();
    let mut parts = header.split(' ');
    assert_eq!(parts.next(), Some("FRAME"));
    assert_eq!(parts.next(), Some(expect));
    let token = parts.next().unwrap();
    assert_eq!(token.len(), 72);
    assert!(token.bytes().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(parts.next().unwrap().parse::<u64>().unwrap(), steps);
    let count = parts.next().unwrap().parse::<usize>().unwrap();
    assert!(parts.next().is_none());
    let (frame, tail) = bytes[idx + 1..].split_at(count);
    *bytes = tail;
    assert!(frame.ends_with(b"</svg>\n"));
    (token, frame)
}

#[test]
fn output_is_framed_by_utf8_bytes_and_bad_commands_do_not_mutate_button() {
    let (result, output) = execute(
        TAPS,
        13,
        b"CLICK foreign 13\nCLICK x 01\nRESET\nSTATE\nCLOSE\n",
    );
    result.unwrap();
    let mut stream = output.as_slice();
    let (token, boot) = next_frame(&mut stream, "boot", 13);
    let svg = std::str::from_utf8(boot).unwrap();
    assert!(svg.contains("0 \u{00b7} Ch\u{1edd} &lt;tap&gt;&amp;"));
    let mut stream = stream
        .strip_prefix(b"REJECT handle\nREJECT fuel\nREJECT protocol\n")
        .unwrap();
    let (state_token, state) = next_frame(&mut stream, "state", 0);
    assert_eq!(state_token, token);
    assert_eq!(state, boot);
    assert_eq!(stream, b"CLOSED\n");
}

#[test]
fn malformed_transport_is_bounded_and_eof_does_not_manufacture_a_frame() {
    let oversized = [b'x'; 129];
    for data in [b"CLI".as_slice(), oversized.as_slice()] {
        let (result, out) = execute(TAPS, 13, data);
        assert!(
            result
                .unwrap_err()
                .contains("oversized or truncated command")
        );
        let mut out = out.as_slice();
        next_frame(&mut out, "boot", 13);
        assert_eq!(out, b"REJECT protocol\n");
    }
    let (result, out) = execute(TAPS, 13, b"");
    assert!(result.unwrap_err().contains("missing CLOSE"));
    let mut out = out.as_slice();
    next_frame(&mut out, "boot", 13);
    assert!(out.is_empty());
}

#[test]
fn boot_failure_does_not_publish_a_frame_on_any_transport() {
    for (archive, fuel) in [(UNSIGNED, 1024), (DETACHED, 1024), (TAPS, 12)] {
        let (result, out) = execute(archive, fuel, b"STATE\nCLOSE\n");
        assert!(result.is_err());
        assert!(out.is_empty());
    }
}
