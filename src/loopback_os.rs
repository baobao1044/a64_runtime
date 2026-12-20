//! Isolated OS TCP transport check, not Android networking or the signed DEX
//! virtual broker. Uses only an owned IPv4 loopback listener on an ephemeral
//! port, with no caller-supplied address or access to any other service.

use std::{
    fmt,
    io::{self, Read, Write},
    net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream},
    thread,
    time::{Duration, Instant},
};

const REQUEST: u8 = 37;
const BUDGET: Duration = Duration::from_secs(1);

#[derive(Debug)]
pub(crate) enum OsLoopbackError {
    PermissionDenied,
    UnsupportedRequest,
    UnsupportedReply,
    EndpointMismatch,
    TimedOut(&'static str),
    InvalidFrame(&'static str),
    Io {
        stage: &'static str,
        source: io::Error,
    },
}

impl fmt::Display for OsLoopbackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PermissionDenied => f.write_str("OS loopback fixture grant denied"),
            Self::UnsupportedRequest => f.write_str("OS loopback fixture request is not 37"),
            Self::UnsupportedReply => f.write_str("OS loopback fixture reply is not 42 or 99"),
            Self::EndpointMismatch => f.write_str("unexpected OS loopback endpoint"),
            Self::TimedOut(stage) => write!(f, "OS loopback timeout while {stage}"),
            Self::InvalidFrame(stage) => {
                write!(f, "invalid one-byte OS loopback frame while {stage}")
            }
            Self::Io { stage, source } => write!(f, "OS loopback I/O while {stage}: {source}"),
        }
    }
}
impl std::error::Error for OsLoopbackError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OsLoopbackRun {
    pub(crate) request: u8,
    pub(crate) reply: u8,
    pub(crate) port: u16,
}

fn io_err(stage: &'static str, source: io::Error) -> OsLoopbackError {
    match source.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => OsLoopbackError::TimedOut(stage),
        io::ErrorKind::UnexpectedEof => OsLoopbackError::InvalidFrame(stage),
        _ => OsLoopbackError::Io { stage, source },
    }
}

fn remaining(deadline: Instant, stage: &'static str) -> Result<Duration, OsLoopbackError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or(OsLoopbackError::TimedOut(stage))
}

fn require_local(addr: SocketAddr) -> Result<SocketAddrV4, OsLoopbackError> {
    match addr {
        SocketAddr::V4(v4) if *v4.ip() == Ipv4Addr::LOCALHOST && v4.port() != 0 => Ok(v4),
        _ => Err(OsLoopbackError::EndpointMismatch),
    }
}

pub(crate) fn open_pair(deadline: Instant) -> Result<(TcpStream, TcpStream, u16), OsLoopbackError> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|e| io_err("binding", e))?;
    let accept_addr = require_local(
        listener
            .local_addr()
            .map_err(|e| io_err("checking listener", e))?,
    )?;
    listener
        .set_nonblocking(true)
        .map_err(|e| io_err("setting bounded accept", e))?;

    let client = TcpStream::connect_timeout(
        &SocketAddr::V4(accept_addr),
        remaining(deadline, "connecting")?,
    )
    .map_err(|e| io_err("connecting", e))?;
    let client_local = require_local(
        client
            .local_addr()
            .map_err(|e| io_err("checking client", e))?,
    )?;
    if require_local(
        client
            .peer_addr()
            .map_err(|e| io_err("checking client peer", e))?,
    )? != accept_addr
    {
        return Err(OsLoopbackError::EndpointMismatch);
    }

    // Connect can complete against the kernel's listening backlog before we
    // accept; no detached worker or blocking join is required. The listener
    // drops on return so it never stays up as a service.
    let accepted = loop {
        let wait = remaining(deadline, "accepting")?;
        match listener.accept() {
            Ok(pair) => break pair,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(wait.min(Duration::from_millis(1)));
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(io_err("accepting", err)),
        }
    };
    let (server, remote) = accepted;
    // An unrelated local connector must not participate even if it reached
    // the ephemeral port first. Do not read or reply before all checks pass.
    if require_local(remote)? != client_local
        || require_local(
            server
                .peer_addr()
                .map_err(|e| io_err("checking server peer", e))?,
        )? != client_local
        || require_local(
            server
                .local_addr()
                .map_err(|e| io_err("checking server", e))?,
        )? != accept_addr
    {
        return Err(OsLoopbackError::EndpointMismatch);
    }
    client
        .set_nonblocking(false)
        .map_err(|e| io_err("setting client I/O mode", e))?;
    server
        .set_nonblocking(false)
        .map_err(|e| io_err("setting server I/O mode", e))?;
    Ok((client, server, accept_addr.port()))
}

fn write_frame(
    stream: &mut TcpStream,
    byte: u8,
    deadline: Instant,
    stage: &'static str,
) -> Result<(), OsLoopbackError> {
    stream
        .set_write_timeout(Some(remaining(deadline, stage)?))
        .map_err(|e| io_err(stage, e))?;
    stream.write_all(&[byte]).map_err(|e| io_err(stage, e))?;
    stream
        .shutdown(Shutdown::Write)
        .map_err(|e| io_err(stage, e))
}

fn read_frame(
    stream: &mut TcpStream,
    deadline: Instant,
    stage: &'static str,
) -> Result<u8, OsLoopbackError> {
    let mut byte = [0];
    stream
        .set_read_timeout(Some(remaining(deadline, stage)?))
        .map_err(|e| io_err(stage, e))?;
    stream.read_exact(&mut byte).map_err(|e| io_err(stage, e))?;
    let mut extra = [0];
    stream
        .set_read_timeout(Some(remaining(deadline, stage)?))
        .map_err(|e| io_err(stage, e))?;
    if stream.read(&mut extra).map_err(|e| io_err(stage, e))? != 0 {
        return Err(OsLoopbackError::InvalidFrame(stage));
    }
    Ok(byte[0])
}

/// Send the validated guest-supplied request through one strict one-byte OS
/// loopback exchange. Neither a denied grant nor an unexpected request/reply
/// can open a listener. The guest cannot select an address or port.
pub(crate) fn round_trip_with_request(
    permitted: bool,
    guest_request: u8,
    reply: u8,
) -> Result<OsLoopbackRun, OsLoopbackError> {
    if !permitted {
        return Err(OsLoopbackError::PermissionDenied);
    }
    if guest_request != REQUEST {
        return Err(OsLoopbackError::UnsupportedRequest);
    }
    if !matches!(reply, 42 | 99) {
        return Err(OsLoopbackError::UnsupportedReply);
    }
    let deadline = Instant::now() + BUDGET;
    let (mut client, mut server, port) = open_pair(deadline)?;

    write_frame(&mut client, guest_request, deadline, "writing request")?;
    let observed_request = read_frame(&mut server, deadline, "reading request and EOF")?;
    if observed_request != REQUEST {
        return Err(OsLoopbackError::InvalidFrame("checking request byte"));
    }
    write_frame(&mut server, reply, deadline, "writing reply")?;
    let observed_reply = read_frame(&mut client, deadline, "reading reply and EOF")?;
    if observed_reply != reply {
        return Err(OsLoopbackError::InvalidFrame("checking reply byte"));
    }
    Ok(OsLoopbackRun {
        request: observed_request,
        reply: observed_reply,
        port,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(permitted: bool, reply: u8) -> Result<OsLoopbackRun, OsLoopbackError> {
        round_trip_with_request(permitted, 37, reply)
    }

    #[test]
    fn owned_ipv4_tcp_observes_both_actual_bytes_and_eof() {
        for reply in [42, 99] {
            let report = round_trip(true, reply).unwrap();
            assert_ne!(report.port, 0);
            assert_eq!((report.request, report.reply), (37, reply));
        }
    }

    #[test]
    fn explicit_denial_precedes_reply_validation_and_nonlocal_addr_is_rejected() {
        assert!(matches!(
            round_trip(false, 0),
            Err(OsLoopbackError::PermissionDenied)
        ));
        assert!(matches!(
            round_trip(true, 0),
            Err(OsLoopbackError::UnsupportedReply)
        ));
        assert!(matches!(
            round_trip_with_request(true, 36, 42),
            Err(OsLoopbackError::UnsupportedRequest)
        ));
        assert!(matches!(
            require_local(SocketAddr::from(([0, 0, 0, 0], 25))),
            Err(OsLoopbackError::EndpointMismatch)
        ));
        assert!(matches!(
            require_local(SocketAddr::from(([127, 0, 0, 2], 25))),
            Err(OsLoopbackError::EndpointMismatch)
        ));
    }

    #[test]
    fn reads_require_eof_after_exactly_one_byte_and_bound_silence() {
        let deadline = Instant::now() + BUDGET;
        let (mut client, mut server, _) = open_pair(deadline).unwrap();
        client
            .set_write_timeout(Some(remaining(deadline, "test write").unwrap()))
            .unwrap();
        client.write_all(&[37, 42]).unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        assert!(matches!(
            read_frame(&mut server, deadline, "test read"),
            Err(OsLoopbackError::InvalidFrame("test read"))
        ));

        let short = Duration::from_millis(40);
        let deadline = Instant::now() + BUDGET;
        let (mut client, mut server, _) = open_pair(deadline).unwrap();
        client
            .set_write_timeout(Some(remaining(deadline, "test write").unwrap()))
            .unwrap();
        client.write_all(&[37]).unwrap(); // No FIN: the exact frame is not yet confirmed.
        let deadline = Instant::now() + short;
        assert!(matches!(
            read_frame(&mut server, deadline, "test EOF wait"),
            Err(OsLoopbackError::TimedOut("test EOF wait"))
        ));
    }
}
