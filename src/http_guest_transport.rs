//! One private HTTP/1.0 wire fixture over an owned, ephemeral IPv4 loopback
//! pair. No DNS, caller-supplied endpoint, proxying, HTTP parser, or access to
//! any preexisting service. The raw response is for the guest to interpret.

use crate::loopback_os::{OsLoopbackError, open_pair};
use std::{
    error::Error,
    fmt,
    io::{self, Read, Write},
    net::{Shutdown, TcpStream},
    time::{Duration, Instant},
};

pub(crate) const REQUEST: &[u8] = b"GET /probe HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n";
const REPLY_42: &[u8] = b"HTTP/1.0 200 OK\r\nContent-Length: 1\r\n\r\n\x2a";
const REPLY_99: &[u8] = b"HTTP/1.0 200 OK\r\nContent-Length: 1\r\n\r\n\x63";
const MAX_WIRE_BYTES: usize = 128;
const BUDGET: Duration = Duration::from_secs(1);

#[derive(Debug)]
pub(crate) enum HttpTransportError {
    PermissionDenied,
    UnsupportedRequest,
    UnsupportedReply,
    UnexpectedWireRequest,
    FrameTooLarge(&'static str),
    Timeout(&'static str),
    Connect(OsLoopbackError),
    Io {
        stage: &'static str,
        source: io::Error,
    },
}

impl fmt::Display for HttpTransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PermissionDenied => f.write_str("HTTP loopback fixture grant denied"),
            Self::UnsupportedRequest => f.write_str("HTTP loopback fixture request is not allowed"),
            Self::UnsupportedReply => f.write_str("HTTP loopback fixture reply is not 42 or 99"),
            Self::UnexpectedWireRequest => f.write_str("unexpected request on fixture wire"),
            Self::FrameTooLarge(stage) => write!(f, "HTTP fixture wire cap exceeded while {stage}"),
            Self::Timeout(stage) => write!(f, "HTTP fixture timeout while {stage}"),
            Self::Connect(source) => write!(f, "HTTP fixture endpoint setup: {source}"),
            Self::Io { stage, source } => write!(f, "HTTP fixture I/O while {stage}: {source}"),
        }
    }
}

impl Error for HttpTransportError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Connect(source) => Some(source),
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct HttpLoopbackRun {
    pub(crate) response: Vec<u8>,
    pub(crate) port: u16,
}

fn io_error(stage: &'static str, source: io::Error) -> HttpTransportError {
    match source.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => HttpTransportError::Timeout(stage),
        _ => HttpTransportError::Io { stage, source },
    }
}

fn remaining(deadline: Instant, stage: &'static str) -> Result<Duration, HttpTransportError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or(HttpTransportError::Timeout(stage))
}

fn write_then_fin(
    stream: &mut TcpStream,
    mut wire: &[u8],
    deadline: Instant,
    stage: &'static str,
) -> Result<(), HttpTransportError> {
    while !wire.is_empty() {
        stream
            .set_write_timeout(Some(remaining(deadline, stage)?))
            .map_err(|e| io_error(stage, e))?;
        match stream.write(wire) {
            Ok(0) => return Err(io_error(stage, io::ErrorKind::WriteZero.into())),
            Ok(n) => wire = &wire[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(io_error(stage, e)),
        }
    }
    remaining(deadline, stage)?;
    stream
        .shutdown(Shutdown::Write)
        .map_err(|e| io_error(stage, e))
}

fn read_through_eof(
    stream: &mut TcpStream,
    deadline: Instant,
    stage: &'static str,
) -> Result<Vec<u8>, HttpTransportError> {
    let mut buf = [0; MAX_WIRE_BYTES + 1];
    let mut used = 0;
    loop {
        stream
            .set_read_timeout(Some(remaining(deadline, stage)?))
            .map_err(|e| io_error(stage, e))?;
        match stream.read(&mut buf[used..]) {
            Ok(0) => {
                remaining(deadline, stage)?;
                return Ok(buf[..used].to_vec());
            }
            Ok(n) => {
                used += n;
                if used > MAX_WIRE_BYTES {
                    return Err(HttpTransportError::FrameTooLarge(stage));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(io_error(stage, e)),
        }
    }
}

/// Check the grant and fixture parameters before any socket is opened; return
/// only the bytes actually observed at the receiving endpoint after FIN/EOF.
pub(crate) fn round_trip(
    permitted: bool,
    guest_request: &[u8],
    reply_value: u8,
) -> Result<HttpLoopbackRun, HttpTransportError> {
    if !permitted {
        return Err(HttpTransportError::PermissionDenied);
    }
    if guest_request != REQUEST {
        return Err(HttpTransportError::UnsupportedRequest);
    }
    let reply = match reply_value {
        42 => REPLY_42,
        99 => REPLY_99,
        _ => return Err(HttpTransportError::UnsupportedReply),
    };
    let deadline = Instant::now() + BUDGET;
    let (mut client, mut server, port) =
        open_pair(deadline).map_err(HttpTransportError::Connect)?;
    write_then_fin(&mut client, guest_request, deadline, "sending request")?;
    let request = read_through_eof(&mut server, deadline, "receiving request and EOF")?;
    if request != REQUEST {
        return Err(HttpTransportError::UnexpectedWireRequest);
    }
    write_then_fin(&mut server, reply, deadline, "sending response")?;
    let response = read_through_eof(&mut client, deadline, "receiving response and EOF")?;
    Ok(HttpLoopbackRun { response, port })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn received_bytes_include_the_full_headers_and_distinct_bodies() {
        for (value, expected) in [(42, REPLY_42), (99, REPLY_99)] {
            let run = round_trip(true, REQUEST, value).unwrap();
            assert_eq!(run.response, expected);
            assert_eq!(run.response.len(), 39);
            assert_eq!(run.response.last(), Some(&value));
            assert_ne!(run.port, 0);
        }
    }

    #[test]
    fn grant_exact_method_path_host_and_reply_are_required() {
        assert!(matches!(
            round_trip(false, b"", 0),
            Err(HttpTransportError::PermissionDenied)
        ));
        for request in [
            &b"POST /probe HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n"[..],
            &b"GET /other HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n"[..],
            &b"GET /probe HTTP/1.0\r\nHost: example.invalid\r\n\r\n"[..],
            &b"GET /probe HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\nextra"[..],
        ] {
            assert!(matches!(
                round_trip(true, request, 42),
                Err(HttpTransportError::UnsupportedRequest)
            ));
        }
        assert!(matches!(
            round_trip(true, REQUEST, 41),
            Err(HttpTransportError::UnsupportedReply)
        ));
    }

    #[test]
    fn reader_rejects_oversize_and_requires_eof_before_success() {
        let deadline = Instant::now() + BUDGET;
        let (mut client, mut server, _) = open_pair(deadline).unwrap();
        write_then_fin(&mut client, &[0; MAX_WIRE_BYTES + 1], deadline, "test send").unwrap();
        assert!(matches!(
            read_through_eof(&mut server, deadline, "test oversize"),
            Err(HttpTransportError::FrameTooLarge("test oversize"))
        ));
        let deadline = Instant::now() + BUDGET;
        let (mut client, mut server, _) = open_pair(deadline).unwrap();
        client.set_write_timeout(Some(BUDGET)).unwrap();
        client.write_all(REQUEST).unwrap();
        let deadline = Instant::now() + Duration::from_millis(40);
        assert!(matches!(
            read_through_eof(&mut server, deadline, "test missing FIN"),
            Err(HttpTransportError::Timeout("test missing FIN"))
        ));
    }
}
