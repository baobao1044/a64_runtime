//! Typed lowering of one project-owned D8 static exchange()I fixture.
//! The default path is entirely virtual. An independently granted probe can
//! use an owned ephemeral IPv4 loopback pair, not the APK's literal port.
//! Neither path exposes general sockets, DNS, FFI, or Java host APIs.

use crate::dex::LoopbackReferences;
use crate::loopback_broker::{
    Endpoint, ExchangeId, LoopbackError, MAX_WAIT_MS, PollOutcome, VirtualLoopback,
};
use crate::loopback_os::{self, OsLoopbackError, OsLoopbackRun};
use std::fmt;

const PORT: u16 = 4242;
const REQUEST: [u8; 1] = [37];
const ENDPOINT: Endpoint = Endpoint {
    ipv4: [127, 0, 0, 1],
    port: PORT,
};
const OPCODE_PCS: [usize; 14] = [0, 2, 4, 6, 9, 12, 13, 15, 18, 21, 22, 25, 26, 29];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LoopbackVmError {
    InvalidFrame,
    AmbiguousReferences,
    InvalidCodeLength,
    UnexpectedWord { pc: usize },
    Budget { pc: usize },
    Broker(LoopbackError),
    PollBeforeDeadline { poll_at_ms: u64, deadline_ms: u64 },
    Timeout { at_ms: u64 },
    UnexpectedPending,
    UnsupportedReply,
    MissingRequestObservation,
}

impl fmt::Display for LoopbackVmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "guest virtual loopback: {self:?}")
    }
}
impl std::error::Error for LoopbackVmError {}
impl From<LoopbackError> for LoopbackVmError {
    fn from(err: LoopbackError) -> Self {
        Self::Broker(err)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LoopbackRun {
    pub(crate) value: i32,
    pub(crate) request: [u8; 1],
    pub(crate) guest_steps: u64,
    pub(crate) replied_at_ms: u64,
}

struct VerifiedProbe {
    request: [u8; 1],
}
impl VerifiedProbe {
    fn new(refs: &LoopbackReferences) -> Result<Self, LoopbackVmError> {
        // Incoming=0, outgoing=3, no handlers, and exact method/type/name
        // declarations were checked by the sealed same-DEX metadata reader.
        if refs.exchange.registers != 3 {
            return Err(LoopbackVmError::InvalidFrame);
        }
        let ids = [
            refs.exchange_id,
            refs.socket_ctor,
            refs.get_output_stream,
            refs.write,
            refs.get_input_stream,
            refs.read,
            refs.close,
        ];
        if ids.iter().enumerate().any(|(i, id)| ids[..i].contains(id)) {
            return Err(LoopbackVmError::AmbiguousReferences);
        }
        let expected = [
            0x0022,
            refs.socket_type, // new-instance v0, Socket
            0x011a,
            refs.loopback_string, // const-string v1, exact IPv4 literal
            0x0213,
            PORT, // const/16 v2, 4242
            0x3070,
            refs.socket_ctor,
            0x0210, // invoke-direct {v0,v1,v2}
            0x106e,
            refs.get_output_stream,
            0,      // invoke-virtual {v0}
            0x010c, // move-result-object v1 (OutputStream)
            0x0213,
            u16::from(REQUEST[0]), // const/16 v2, 37
            0x206e,
            refs.write,
            0x0021, // OutputStream.write {v1,v2}
            0x106e,
            refs.get_input_stream,
            0,      // invoke-virtual {v0}
            0x010c, // move-result-object v1 (InputStream)
            0x106e,
            refs.read,
            1,      // InputStream.read {v1}
            0x010a, // move-result v1 (int)
            0x106e,
            refs.close,
            0,      // Socket.close {v0}
            0x010f, // return v1 (int)
        ];
        if refs.exchange.code.len() != expected.len() {
            return Err(LoopbackVmError::InvalidCodeLength);
        }
        if let Some(pc) = refs
            .exchange
            .code
            .iter()
            .zip(expected)
            .position(|(&word, expected)| word != expected)
        {
            return Err(LoopbackVmError::UnexpectedWord { pc });
        }
        // The validated const/16 operand at PC 13 supplies the actual byte.
        let literal = i16::from_le_bytes(refs.exchange.code[14].to_le_bytes());
        let byte = u8::try_from(literal).map_err(|_| LoopbackVmError::UnexpectedWord { pc: 14 })?;
        Ok(Self { request: [byte] })
    }

    fn reserve_budget(budget: u64) -> Result<u64, LoopbackVmError> {
        let steps = OPCODE_PCS.len() as u64;
        if budget < steps {
            return Err(LoopbackVmError::Budget {
                pc: OPCODE_PCS[budget as usize],
            });
        }
        Ok(steps)
    }
}

struct SocketAllocation;
struct Socket(Endpoint);
struct OutputStream<'a>(&'a Socket);
struct InputStream<'a>(&'a Socket);
struct OutstandingWrite<'a> {
    socket: &'a Socket,
    ticket: ExchangeId,
}

impl SocketAllocation {
    fn init(self, endpoint: Endpoint) -> Socket {
        Socket(endpoint)
    }
}
impl Socket {
    fn output(&self) -> OutputStream<'_> {
        OutputStream(self)
    }
    fn input(&self) -> InputStream<'_> {
        InputStream(self)
    }
    fn close(self) {} // one completed scoped exchange; consumes the guest socket
}
impl<'a> OutputStream<'a> {
    fn write(
        self,
        broker: &mut VirtualLoopback,
        token: u64,
        request: [u8; 1],
        timeout_ms: u64,
    ) -> Result<OutstandingWrite<'a>, LoopbackVmError> {
        let ticket = broker.begin(self.0.0, token, &request, timeout_ms)?;
        Ok(OutstandingWrite {
            socket: self.0,
            ticket,
        })
    }
}
impl InputStream<'_> {
    fn read(
        self,
        broker: &mut VirtualLoopback,
        token: u64,
        write: OutstandingWrite<'_>,
        poll_at_ms: u64,
    ) -> Result<(i32, u64), LoopbackVmError> {
        // A static verified probe derives both streams from the same socket.
        // Compare guest endpoint values, never expose the borrow as an address.
        if self.0.0 != write.socket.0 {
            return Err(LoopbackVmError::Broker(LoopbackError::EndpointDenied));
        }
        match broker.poll(write.ticket, token, poll_at_ms)? {
            PollOutcome::Reply {
                at_ms,
                bytes: &[value @ (42 | 99)],
            } => Ok((i32::from(value), at_ms)),
            PollOutcome::Reply { .. } => Err(LoopbackVmError::UnsupportedReply),
            PollOutcome::TimedOut { at_ms } => Err(LoopbackVmError::Timeout { at_ms }),
            PollOutcome::Pending => Err(LoopbackVmError::UnexpectedPending),
        }
    }
}

/// Execute the exact typed, straight-line probe. Validation and reservation of
/// its complete 14 guest instructions precede admission of any request. The
/// poll timestamp is host virtual policy, not a Java `setSoTimeout` call. It
/// must cover the deadline so this one-shot lowering cannot strand a ticket.
pub(crate) fn run_loopback(
    refs: &LoopbackReferences,
    broker: &mut VirtualLoopback,
    token: u64,
    budget: u64,
    timeout_ms: u64,
    poll_at_ms: u64,
) -> Result<LoopbackRun, LoopbackVmError> {
    let verified = VerifiedProbe::new(refs)?;
    let guest_steps = VerifiedProbe::reserve_budget(budget)?;
    if timeout_ms > MAX_WAIT_MS {
        return Err(LoopbackError::WaitLimit.into());
    }
    let deadline_ms = broker
        .now_ms()
        .checked_add(timeout_ms)
        .ok_or(LoopbackError::ClockOverflow)?;
    if poll_at_ms < deadline_ms {
        return Err(LoopbackVmError::PollBeforeDeadline {
            poll_at_ms,
            deadline_ms,
        });
    }

    // Lower the fully checked dataflow. The constants below are the operands
    // in that method, not configuration borrowed from the host or manifest.
    let allocated = SocketAllocation; // 0 new-instance
    let endpoint = ENDPOINT; // 2 const-string, 4 const/16 port
    let socket = allocated.init(endpoint); // 6 invoke-direct
    let out = socket.output(); // 9 getOutputStream, 12 move-result-object
    let request = verified.request; // 13 const/16
    let write = out.write(broker, token, request, timeout_ms)?; // 15 invoke-virtual
    let input = socket.input(); // 18 getInputStream, 21 move-result-object
    let (value, replied_at_ms) = input.read(broker, token, write, poll_at_ms)?; // 22 read, 25 move-result
    socket.close(); // 26 invoke-virtual
    let observed = broker
        .last_request()
        .and_then(|bytes| <[u8; 1]>::try_from(bytes).ok())
        .filter(|&bytes| bytes == request)
        .ok_or(LoopbackVmError::MissingRequestObservation)?;
    Ok(LoopbackRun {
        value,
        request: observed,
        guest_steps,
        replied_at_ms,
    }) // 29 return
}

#[derive(Debug)]
pub(crate) enum OsLoopbackVmError {
    Probe(LoopbackVmError),
    Transport(OsLoopbackError),
}

impl fmt::Display for OsLoopbackVmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Probe(e) => write!(f, "OS loopback DEX preflight: {e:?}"),
            Self::Transport(e) => e.fmt(f),
        }
    }
}
impl std::error::Error for OsLoopbackVmError {}
impl From<LoopbackVmError> for OsLoopbackVmError {
    fn from(value: LoopbackVmError) -> Self {
        Self::Probe(value)
    }
}
impl From<OsLoopbackError> for OsLoopbackVmError {
    fn from(value: OsLoopbackError) -> Self {
        Self::Transport(value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OsLoopbackVmRun {
    pub(crate) value: i32,
    pub(crate) request: [u8; 1],
    pub(crate) guest_steps: u64,
    pub(crate) port: u16,
}

struct OsWrite<'a> {
    socket: &'a Socket,
    wire: OsLoopbackRun,
}

impl<'a> OutputStream<'a> {
    fn write_os(
        self,
        permitted: bool,
        request: [u8; 1],
        reply: u8,
        transport: impl FnOnce(bool, u8, u8) -> Result<OsLoopbackRun, OsLoopbackError>,
    ) -> Result<OsWrite<'a>, OsLoopbackVmError> {
        if self.0.0 != ENDPOINT {
            return Err(LoopbackVmError::Broker(LoopbackError::EndpointDenied).into());
        }
        // There is intentionally no OS endpoint argument. The loopback
        // transport owns both ends and chooses its private ephemeral port.
        let wire = transport(permitted, request[0], reply)?;
        if wire.request != request[0] {
            return Err(LoopbackVmError::MissingRequestObservation.into());
        }
        Ok(OsWrite {
            socket: self.0,
            wire,
        })
    }
}

impl InputStream<'_> {
    fn read_os(self, sent: OsWrite<'_>) -> Result<(i32, OsLoopbackRun), OsLoopbackVmError> {
        if !std::ptr::eq(self.0, sent.socket) {
            return Err(LoopbackVmError::Broker(LoopbackError::EndpointDenied).into());
        }
        let value = match sent.wire.reply {
            observed @ (42 | 99) => i32::from(observed),
            _ => return Err(LoopbackVmError::UnsupportedReply.into()),
        };
        Ok((value, sent.wire))
    }
}

/// Execute the verified, explicitly granted DEX probe using its observed
/// one-byte result from an owned OS loopback exchange. This does not use
/// the guest literal's port on the host. All 14 instructions are reserved
/// before the transport can bind or connect.
pub(crate) fn run_os_loopback(
    refs: &LoopbackReferences,
    permitted: bool,
    reply: u8,
    budget: u64,
) -> Result<OsLoopbackVmRun, OsLoopbackVmError> {
    run_os_loopback_using(
        refs,
        permitted,
        reply,
        budget,
        loopback_os::round_trip_with_request,
    )
}

fn run_os_loopback_using(
    refs: &LoopbackReferences,
    permitted: bool,
    reply: u8,
    budget: u64,
    transport: impl FnOnce(bool, u8, u8) -> Result<OsLoopbackRun, OsLoopbackError>,
) -> Result<OsLoopbackVmRun, OsLoopbackVmError> {
    let verified = VerifiedProbe::new(refs)?;
    let guest_steps = VerifiedProbe::reserve_budget(budget)?;
    if !permitted {
        return Err(OsLoopbackError::PermissionDenied.into());
    }

    let allocated = SocketAllocation; // 0 new-instance
    let endpoint = ENDPOINT; // 2 const-string, 4 const/16 logical port
    let socket = allocated.init(endpoint); // 6 invoke-direct
    let out = socket.output(); // 9 getOutputStream, 12 move-result-object
    let request = verified.request; // 13 const/16
    let sent = out.write_os(permitted, request, reply, transport)?; // 15 write
    let input = socket.input(); // 18 getInputStream, 21 move-result-object
    let (value, wire) = input.read_os(sent)?; // 22 read, 25 move-result
    socket.close(); // 26 close
    Ok(OsLoopbackVmRun {
        value,
        request: [wire.request],
        guest_steps,
        port: wire.port,
    }) // 29 return
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dex::find_loopback_references;

    const TOKEN: u64 = 11;
    const TIMEOUT: u64 = 100;

    fn refs() -> LoopbackReferences {
        find_loopback_references(include_bytes!("../fixtures/signed_loopback/classes.dex")).unwrap()
    }

    #[test]
    fn same_d8_program_reads_both_virtual_peers_and_records_guest_byte() {
        let refs = refs();
        for byte in [42, 99] {
            let mut broker = VirtualLoopback::new(true, TOKEN, Some((&[byte], 77))).unwrap();
            assert_eq!(
                run_loopback(&refs, &mut broker, TOKEN, 14, TIMEOUT, TIMEOUT),
                Ok(LoopbackRun {
                    value: i32::from(byte),
                    request: [37],
                    guest_steps: 14,
                    replied_at_ms: 77,
                })
            );
            assert_eq!(broker.last_request(), Some(&[37][..]));
            assert_eq!(broker.accepted_exchanges(), 1);
        }
    }

    #[test]
    fn budget_code_grant_and_time_preflight_do_not_admit_a_request() {
        let verified = refs();
        let mut broker = VirtualLoopback::new(true, TOKEN, None).unwrap();
        for (budget, pc) in OPCODE_PCS.into_iter().enumerate() {
            assert_eq!(
                run_loopback(
                    &verified,
                    &mut broker,
                    TOKEN,
                    budget as u64,
                    TIMEOUT,
                    TIMEOUT
                ),
                Err(LoopbackVmError::Budget { pc })
            );
        }
        let mut changed = refs();
        changed.exchange.code[5] = 4243;
        assert_eq!(
            run_loopback(&changed, &mut broker, TOKEN, 14, TIMEOUT, TIMEOUT),
            Err(LoopbackVmError::UnexpectedWord { pc: 5 })
        );
        changed = refs();
        changed.exchange.code[25] = 0x010c; // move-result-object where int is required
        assert_eq!(
            run_loopback(&changed, &mut broker, TOKEN, 14, TIMEOUT, TIMEOUT),
            Err(LoopbackVmError::UnexpectedWord { pc: 25 })
        );
        assert_eq!(
            run_loopback(&verified, &mut broker, TOKEN, 14, TIMEOUT, TIMEOUT - 1),
            Err(LoopbackVmError::PollBeforeDeadline {
                poll_at_ms: 99,
                deadline_ms: 100
            })
        );
        assert_eq!(
            run_loopback(&verified, &mut broker, TOKEN + 1, 14, TIMEOUT, TIMEOUT),
            Err(LoopbackVmError::Broker(LoopbackError::TokenMismatch))
        );
        assert_eq!(broker.last_request(), None);
        assert_eq!(broker.accepted_exchanges(), 0);
        assert_eq!(broker.now_ms(), 0);

        let mut denied = VirtualLoopback::new(false, TOKEN, None).unwrap();
        assert_eq!(
            run_loopback(&verified, &mut denied, TOKEN, 14, TIMEOUT, TIMEOUT),
            Err(LoopbackVmError::Broker(LoopbackError::PermissionDenied))
        );
        assert_eq!(denied.last_request(), None);
        assert_eq!(denied.accepted_exchanges(), 0);
    }

    #[test]
    fn exact_d8_probe_reads_both_private_os_loopback_peer_replies() {
        let refs = refs();
        for byte in [42, 99] {
            let result = run_os_loopback(&refs, true, byte, 14).unwrap();
            assert_eq!(result.value, i32::from(byte));
            assert_eq!(result.request, [37]);
            assert_eq!(result.guest_steps, 14);
            assert_ne!(result.port, 0);
        }
    }

    #[test]
    fn os_preflight_rejects_before_invoking_even_a_test_transport() {
        let verified = refs();
        let unopened = |_, _, _| panic!("rejected OS probe reached transport");
        for (budget, pc) in OPCODE_PCS.into_iter().enumerate() {
            assert!(matches!(
                run_os_loopback_using(&verified, true, 42, budget as u64, unopened),
                Err(OsLoopbackVmError::Probe(LoopbackVmError::Budget { pc: found }))
                    if found == pc
            ));
        }
        assert!(matches!(
            run_os_loopback_using(&verified, false, 42, 14, unopened),
            Err(OsLoopbackVmError::Transport(
                OsLoopbackError::PermissionDenied
            ))
        ));
        for (word, change) in [(3, 1), (5, 4243), (14, 38), (25, 0x010c)] {
            let mut changed = refs();
            changed.exchange.code[word] = change;
            assert!(matches!(
                run_os_loopback_using(&changed, true, 42, 14, unopened),
                Err(OsLoopbackVmError::Probe(LoopbackVmError::UnexpectedWord { pc }))
                    if pc == word
            ));
        }
    }

    #[test]
    fn os_dex_return_uses_the_wire_receipt_not_the_peer_configuration() {
        let verified = refs();
        let result = run_os_loopback_using(&verified, true, 42, 14, |allowed, request, reply| {
            assert!(allowed);
            assert_eq!((request, reply), (37, 42));
            Ok(OsLoopbackRun {
                request,
                reply: 99,
                port: 12001,
            })
        })
        .unwrap();
        assert_eq!(
            result,
            OsLoopbackVmRun {
                value: 99,
                request: [37],
                guest_steps: 14,
                port: 12001
            }
        );
        assert!(matches!(
            run_os_loopback_using(&verified, true, 42, 14, |_, _, _| {
                Ok(OsLoopbackRun {
                    request: 38,
                    reply: 42,
                    port: 12001,
                })
            }),
            Err(OsLoopbackVmError::Probe(
                LoopbackVmError::MissingRequestObservation
            ))
        ));
    }

    #[test]
    fn late_silent_or_invalid_peers_never_publish_a_guest_value() {
        let refs = refs();
        for reply in [None, Some((&[99][..], TIMEOUT + 1))] {
            let mut broker = VirtualLoopback::new(true, TOKEN, reply).unwrap();
            assert_eq!(
                run_loopback(&refs, &mut broker, TOKEN, 14, TIMEOUT, TIMEOUT),
                Err(LoopbackVmError::Timeout { at_ms: TIMEOUT })
            );
            assert_eq!(broker.last_request(), Some(&[37][..]));
            assert_eq!(broker.accepted_exchanges(), 1);
            assert_eq!(
                run_loopback(&refs, &mut broker, TOKEN, 14, TIMEOUT, 2 * TIMEOUT),
                Err(LoopbackVmError::Timeout { at_ms: 2 * TIMEOUT })
            );
        }
        for bytes in [b"".as_slice(), &[42, 99], &[17]] {
            let mut broker = VirtualLoopback::new(true, TOKEN, Some((bytes, 0))).unwrap();
            assert_eq!(
                run_loopback(&refs, &mut broker, TOKEN, 14, TIMEOUT, TIMEOUT),
                Err(LoopbackVmError::UnsupportedReply)
            );
        }
    }
}
