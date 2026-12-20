//! Deterministic virtual loopback for one owned fixture. This is an
//! in-memory conversation, not TCP, HTTP, a host service, or a host socket.
//! Only the exact fixture endpoint is admitted; no DNS, FFI, threads or I/O.

use std::fmt;

pub const MAX_FRAME_BYTES: usize = 256;
pub const MAX_WAIT_MS: u64 = 60_000;
pub const MAX_EXCHANGES: u16 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Endpoint {
    pub ipv4: [u8; 4],
    pub port: u16,
}

/// Logical endpoint of this simulation. The port is never used by the OS.
pub const FIXTURE_ENDPOINT: Endpoint = Endpoint {
    ipv4: [127, 0, 0, 1],
    port: 4242,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExchangeId(u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PollOutcome<'a> {
    Pending,
    /// Borrow the exact configured peer bytes, only after virtual readiness.
    Reply {
        at_ms: u64,
        bytes: &'a [u8],
    },
    TimedOut {
        at_ms: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopbackError {
    PermissionDenied,
    TokenMismatch,
    EndpointDenied,
    EmptyRequest,
    FrameLimit,
    WaitLimit,
    ClockOverflow,
    ClockReversed,
    Busy,
    ExchangeLimit,
    UnknownExchange,
}

impl fmt::Display for LoopbackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "virtual loopback: {self:?}")
    }
}
impl std::error::Error for LoopbackError {}

#[derive(Debug)]
struct Frame {
    bytes: [u8; MAX_FRAME_BYTES],
    len: usize,
}

impl Frame {
    fn new(bytes: &[u8]) -> Result<Self, LoopbackError> {
        if bytes.len() > MAX_FRAME_BYTES {
            return Err(LoopbackError::FrameLimit);
        }
        let mut frame = Self {
            bytes: [0; MAX_FRAME_BYTES],
            len: bytes.len(),
        };
        frame.bytes[..frame.len].copy_from_slice(bytes);
        Ok(frame)
    }

    fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

#[derive(Debug)]
struct PeerReply {
    frame: Frame,
    delay_ms: u64,
}

#[derive(Debug, Clone, Copy)]
struct Pending {
    id: ExchangeId,
    deadline_ms: u64,
    ready_ms: Option<u64>,
}

/// One session with one active exchange and a fixed-capacity peer observation.
/// The session's clock advances only by caller-supplied virtual timestamps.
#[derive(Debug)]
pub struct VirtualLoopback {
    permitted: bool,
    control_token: u64,
    peer_reply: Option<PeerReply>,
    accepted: u16,
    now_ms: u64,
    pending: Option<Pending>,
    last_request: Option<Frame>,
}

impl VirtualLoopback {
    /// The trusted caller decides the fixture grant independently of the
    /// caller-pinned equality token. Tokens are not credentials. None models
    /// a silent peer; an explicitly empty reply still counts as delivery.
    pub fn new(
        permitted: bool,
        control_token: u64,
        peer_reply: Option<(&[u8], u64)>,
    ) -> Result<Self, LoopbackError> {
        let peer_reply = peer_reply
            .map(|(bytes, delay_ms)| {
                if delay_ms > MAX_WAIT_MS {
                    return Err(LoopbackError::WaitLimit);
                }
                Ok(PeerReply {
                    frame: Frame::new(bytes)?,
                    delay_ms,
                })
            })
            .transpose()?;
        Ok(Self {
            permitted,
            control_token,
            peer_reply,
            accepted: 0,
            now_ms: 0,
            pending: None,
            last_request: None,
        })
    }

    pub fn now_ms(&self) -> u64 {
        self.now_ms
    }

    pub fn accepted_exchanges(&self) -> u16 {
        self.accepted
    }

    /// Host fixture observation only: exact bytes admitted to the local peer.
    pub fn last_request(&self) -> Option<&[u8]> {
        self.last_request.as_ref().map(Frame::bytes)
    }

    fn check_grant(&self, control_token: u64) -> Result<(), LoopbackError> {
        if !self.permitted {
            return Err(LoopbackError::PermissionDenied);
        }
        if control_token != self.control_token {
            return Err(LoopbackError::TokenMismatch);
        }
        Ok(())
    }

    /// Admit one binary request at the current virtual time. Rejected calls
    /// do not publish a request, allocate a ticket, or consume the session cap.
    pub fn begin(
        &mut self,
        endpoint: Endpoint,
        control_token: u64,
        request: &[u8],
        timeout_ms: u64,
    ) -> Result<ExchangeId, LoopbackError> {
        self.check_grant(control_token)?;
        if endpoint != FIXTURE_ENDPOINT {
            return Err(LoopbackError::EndpointDenied);
        }
        if self.pending.is_some() {
            return Err(LoopbackError::Busy);
        }
        if self.accepted >= MAX_EXCHANGES {
            return Err(LoopbackError::ExchangeLimit);
        }
        if request.is_empty() {
            return Err(LoopbackError::EmptyRequest);
        }
        if timeout_ms > MAX_WAIT_MS {
            return Err(LoopbackError::WaitLimit);
        }
        let deadline_ms = self
            .now_ms
            .checked_add(timeout_ms)
            .ok_or(LoopbackError::ClockOverflow)?;
        let ready_ms = self
            .peer_reply
            .as_ref()
            .map(|reply| {
                self.now_ms
                    .checked_add(reply.delay_ms)
                    .ok_or(LoopbackError::ClockOverflow)
            })
            .transpose()?;
        let frame = Frame::new(request)?;

        self.accepted += 1;
        let id = ExchangeId(self.accepted);
        self.last_request = Some(frame);
        self.pending = Some(Pending {
            id,
            deadline_ms,
            ready_ms,
        });
        Ok(id)
    }

    /// Poll a ticket at a monotonic virtual timestamp. The earlier event wins
    /// even when polling jumps over both; a reply wins an exact deadline tie.
    /// Completion consumes the ticket. Err leaves protocol state unchanged.
    pub fn poll(
        &mut self,
        id: ExchangeId,
        control_token: u64,
        at_ms: u64,
    ) -> Result<PollOutcome<'_>, LoopbackError> {
        self.check_grant(control_token)?;
        let pending = self
            .pending
            .filter(|pending| pending.id == id)
            .ok_or(LoopbackError::UnknownExchange)?;
        if at_ms < self.now_ms {
            return Err(LoopbackError::ClockReversed);
        }

        self.now_ms = at_ms;
        if let (Some(ready), Some(reply)) = (pending.ready_ms, self.peer_reply.as_ref())
            && ready <= pending.deadline_ms
            && ready <= at_ms
        {
            self.pending = None;
            return Ok(PollOutcome::Reply {
                at_ms: ready,
                bytes: reply.frame.bytes(),
            });
        }
        if pending.deadline_ms <= at_ms {
            self.pending = None;
            return Ok(PollOutcome::TimedOut {
                at_ms: pending.deadline_ms,
            });
        }
        Ok(PollOutcome::Pending)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: u64 = 7;

    #[test]
    fn same_request_observes_different_peers_at_exact_deadline() {
        for byte in [42, 99] {
            let mut broker = VirtualLoopback::new(true, TOKEN, Some((&[byte], 100))).unwrap();
            let ticket = broker.begin(FIXTURE_ENDPOINT, TOKEN, &[37], 100).unwrap();
            assert_eq!(broker.accepted_exchanges(), 1);
            assert_eq!(broker.last_request(), Some(&[37][..]));
            assert_eq!(broker.poll(ticket, TOKEN, 99), Ok(PollOutcome::Pending));
            assert_eq!(
                broker.poll(ticket, TOKEN, 100),
                Ok(PollOutcome::Reply {
                    at_ms: 100,
                    bytes: &[byte],
                })
            );
            assert_eq!(broker.now_ms(), 100);
            assert_eq!(
                broker.poll(ticket, TOKEN, 101),
                Err(LoopbackError::UnknownExchange)
            );
            assert_eq!(broker.now_ms(), 100);
        }
    }

    #[test]
    fn absent_or_late_peer_times_out_even_when_poll_jumps_over_both_events() {
        for reply in [None, Some((&[99][..], 101))] {
            let mut broker = VirtualLoopback::new(true, TOKEN, reply).unwrap();
            let ticket = broker.begin(FIXTURE_ENDPOINT, TOKEN, &[37], 100).unwrap();
            assert_eq!(broker.poll(ticket, TOKEN, 99), Ok(PollOutcome::Pending));
            assert_eq!(
                broker.poll(ticket, TOKEN, 120),
                Ok(PollOutcome::TimedOut { at_ms: 100 })
            );
            assert_eq!(broker.now_ms(), 120);
        }

        let mut broker = VirtualLoopback::new(true, TOKEN, Some((&[], 0))).unwrap();
        let id = broker.begin(FIXTURE_ENDPOINT, TOKEN, &[37], 0).unwrap();
        assert_eq!(
            broker.poll(id, TOKEN, 0),
            Ok(PollOutcome::Reply {
                at_ms: 0,
                bytes: &[]
            })
        );
    }

    #[test]
    fn denied_grants_tokens_and_endpoints_produce_no_peer_observation() {
        let other_port = Endpoint {
            port: 42,
            ..FIXTURE_ENDPOINT
        };
        let other_ip = Endpoint {
            ipv4: [127, 0, 0, 2],
            ..FIXTURE_ENDPOINT
        };
        let cases = [
            (
                false,
                FIXTURE_ENDPOINT,
                TOKEN,
                LoopbackError::PermissionDenied,
            ),
            (
                true,
                FIXTURE_ENDPOINT,
                TOKEN + 1,
                LoopbackError::TokenMismatch,
            ),
            (true, other_port, TOKEN, LoopbackError::EndpointDenied),
            (true, other_ip, TOKEN, LoopbackError::EndpointDenied),
        ];
        for (permitted, endpoint, token, expected) in cases {
            let mut broker = VirtualLoopback::new(permitted, TOKEN, Some((&[42], 5))).unwrap();
            assert_eq!(broker.begin(endpoint, token, &[37], 10), Err(expected));
            assert_eq!(broker.accepted_exchanges(), 0);
            assert_eq!(broker.last_request(), None);
            assert_eq!(broker.now_ms(), 0);
        }
    }

    #[test]
    fn frames_lifetimes_and_clock_errors_are_strictly_bounded() {
        let big = [0; MAX_FRAME_BYTES + 1];
        assert!(matches!(
            VirtualLoopback::new(true, TOKEN, Some((&big, 0))),
            Err(LoopbackError::FrameLimit)
        ));
        assert!(matches!(
            VirtualLoopback::new(true, TOKEN, Some((&[], MAX_WAIT_MS + 1))),
            Err(LoopbackError::WaitLimit)
        ));
        let mut broker = VirtualLoopback::new(true, TOKEN, Some((&[], 1))).unwrap();
        assert_eq!(
            broker.begin(FIXTURE_ENDPOINT, TOKEN, &big, 1),
            Err(LoopbackError::FrameLimit)
        );
        assert_eq!(
            broker.begin(FIXTURE_ENDPOINT, TOKEN, &[37], MAX_WAIT_MS + 1),
            Err(LoopbackError::WaitLimit)
        );
        assert_eq!(broker.accepted_exchanges(), 0);
        let frame = [42; MAX_FRAME_BYTES];
        for i in 0..MAX_EXCHANGES {
            let ticket = broker.begin(FIXTURE_ENDPOINT, TOKEN, &frame, 1).unwrap();
            assert_eq!(broker.last_request(), Some(frame.as_slice()));
            assert_eq!(
                broker.begin(FIXTURE_ENDPOINT, TOKEN, &[99], 1),
                Err(LoopbackError::Busy)
            );
            if i != 0 {
                let now = broker.now_ms();
                assert_eq!(
                    broker.poll(ticket, TOKEN, now - 1),
                    Err(LoopbackError::ClockReversed)
                );
                assert_eq!(broker.now_ms(), now);
            }
            let ready = broker.now_ms() + 1;
            assert_eq!(
                broker.poll(ticket, TOKEN, ready),
                Ok(PollOutcome::Reply {
                    at_ms: ready,
                    bytes: &[]
                })
            );
        }
        assert_eq!(
            broker.begin(FIXTURE_ENDPOINT, TOKEN, &[37], 1),
            Err(LoopbackError::ExchangeLimit)
        );
        assert_eq!(broker.accepted_exchanges(), MAX_EXCHANGES);
    }

    #[test]
    fn overflowing_later_deadline_does_not_accept_second_request() {
        let mut broker = VirtualLoopback::new(true, TOKEN, None).unwrap();
        let ticket = broker.begin(FIXTURE_ENDPOINT, TOKEN, &[37], 0).unwrap();
        assert_eq!(
            broker.poll(ticket, TOKEN, u64::MAX),
            Ok(PollOutcome::TimedOut { at_ms: 0 })
        );
        assert_eq!(
            broker.begin(FIXTURE_ENDPOINT, TOKEN, &[99], 1),
            Err(LoopbackError::ClockOverflow)
        );
        assert_eq!(broker.accepted_exchanges(), 1);
        assert_eq!(broker.last_request(), Some(&[37][..]));
    }
}
