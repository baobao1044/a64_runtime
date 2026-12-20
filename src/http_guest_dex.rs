//! Sealed lowering of one owned D8 HTTP wire probe, not a general Socket
//! implementation. No networking is performed here. The caller admits one
//! private loopback exchange after this module verifies the method and fuel.
use crate::dex::HttpGuestReferences;
use std::{error::Error, fmt};

const REQUEST: &[u8; 40] = b"GET /probe HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n";
const HEADER: &[u8; 38] = b"HTTP/1.0 200 OK\r\nContent-Length: 1\r\n\r\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HttpGuestError {
    Frame,
    AmbiguousReferences,
    Instruction { code_unit: usize },
    DataPayload { code_unit: usize },
    RequestPolicy,
    ResponseProfile,
    Budget { needed: u64, supplied: u64 },
    IncompleteResponse,
    WrongHeader { offset: usize },
    ExtraResponseBytes,
}
impl fmt::Display for HttpGuestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "owned DEX HTTP probe: {self:?}")
    }
}
impl Error for HttpGuestError {}

pub(crate) struct PreparedHttp {
    request: [u8; REQUEST.len()],
    header: [u8; HEADER.len()],
    guest_steps: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct HttpGuestRun {
    pub(crate) marker: u8,
    pub(crate) guest_steps: u64,
}

impl PreparedHttp {
    /// Request bytes extracted from the checked DEX array operand. Only the
    /// exact project-owned route is admissible to the independent transport.
    pub(crate) fn request(&self) -> &[u8; REQUEST.len()] {
        &self.request
    }

    /// Consume only bytes from a complete bounded exchange whose peer EOF
    /// was observed by the caller. A caller's timeout or withheld EOF cannot
    /// be translated into a successful return. This models header-loop
    /// reads, one body byte, and the final explicit EOF sentinel.
    pub(crate) fn finish(self, complete_response: &[u8]) -> Result<HttpGuestRun, HttpGuestError> {
        for (offset, &expected) in self.header.iter().enumerate() {
            let observed = complete_response
                .get(offset)
                .ok_or(HttpGuestError::IncompleteResponse)?;
            if *observed != expected {
                return Err(HttpGuestError::WrongHeader { offset });
            }
        }
        let [marker] = &complete_response[self.header.len()..] else {
            return Err(if complete_response.len() == self.header.len() {
                HttpGuestError::IncompleteResponse
            } else {
                HttpGuestError::ExtraResponseBytes
            });
        };
        Ok(HttpGuestRun {
            marker: *marker,
            guest_steps: self.guest_steps,
        })
    }
}

fn byte_payload<const N: usize>(code: &[u16], pc: usize) -> Result<[u8; N], HttpGuestError> {
    let malformed = HttpGuestError::DataPayload { code_unit: pc };
    if !pc.is_multiple_of(2) {
        return Err(malformed);
    }
    let words = code
        .get(pc..pc.checked_add(4 + N.div_ceil(2)).ok_or(malformed)?)
        .ok_or(malformed)?;
    let len = u32::from(words[2]) | (u32::from(words[3]) << 16);
    if words[0] != 0x0300
        || words[1] != 1
        || usize::try_from(len).ok() != Some(N)
        || (N % 2 == 1 && words.last().is_some_and(|word| word >> 8 != 0))
    {
        return Err(malformed);
    }
    let mut bytes = [0; N];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = words[4 + index / 2].to_le_bytes()[index % 2];
    }
    Ok(bytes)
}

const REGISTER_WORDS: u16 = 7;
const REQUEST_PAYLOAD: usize = 70;
const HEADER_PAYLOAD: usize = 94;
const CODE_UNITS: usize = 117;
// Setup (including cursor=0), each successful byte iteration, final
// loop-bound branch and the straight-line successful body/EOF/close tail.
// Array payload code units and the unreachable alignment nop cost no fuel.
const SUCCESS_STEPS: u64 = 17 + 7 * HEADER.len() as u64 + 1 + 10;

/// Validate the complete typed profile before allowing any I/O. The initial
/// DEX reader already bound each method to its owner, return and argument
/// types and rejected handlers. This layer checks receiver identity, exact
/// register lifetimes, branch targets and payload linkage for the chosen
/// compiler output. It does not accept other method bodies or expose Java
/// networking APIs. Short budgets always fail before opening a connection.
pub(crate) fn prepare(
    refs: &HttpGuestReferences,
    budget: u64,
) -> Result<PreparedHttp, HttpGuestError> {
    let code = &refs.exchange.code;
    if refs.exchange.registers != REGISTER_WORDS || code.len() != CODE_UNITS {
        return Err(HttpGuestError::Frame);
    }
    let methods = [
        refs.socket_ctor,
        refs.get_output_stream,
        refs.write,
        refs.shutdown_output,
        refs.get_input_stream,
        refs.read,
        refs.close,
    ];
    if refs.socket_type == refs.byte_array_type
        || methods
            .iter()
            .enumerate()
            .any(|(i, method)| methods[..i].contains(method))
    {
        return Err(HttpGuestError::AmbiguousReferences);
    }

    // Each row verifies the complete Dalvik instruction, with foreign-DEX
    // table indices resolved by the metadata reader rather than hardcoded.
    // v0 is the socket throughout. v1/v2/v3 change types only at the checked
    // boundaries indicated below; no unchecked branch can enter there.
    let prefix: [u16; REQUEST_PAYLOAD] = [
        0x0022,
        refs.socket_type, // new-instance v0: Socket
        0x011a,
        refs.loopback_string, // v1: String 127.0.0.1
        0x0213,
        4242, // v2: logical capability port
        0x3070,
        refs.socket_ctor,
        0x0210, // invoke-direct {v0,v1,v2}
        0x0113,
        REQUEST.len() as u16, // redefine v1: array size
        0x1123,
        refs.byte_array_type, // redefine v1: new byte[v1]
        0x0126,
        (REQUEST_PAYLOAD - 13) as u16,
        0, // fill-array-data v1 -> 70
        0x106e,
        refs.get_output_stream,
        0,      // Socket(v0).getOutputStream()
        0x020c, // redefine v2: OutputStream
        0x206e,
        refs.write,
        0x0012, // v2.write(v1 byte[])
        0x106e,
        refs.shutdown_output,
        0, // Socket(v0).shutdownOutput()
        0x106e,
        refs.get_input_stream,
        0,      // same Socket(v0).getInputStream()
        0x010c, // redefine v1: InputStream
        0x0213,
        HEADER.len() as u16, // redefine v2: header len
        0x2323,
        refs.byte_array_type, // v3: new byte[v2]
        0x0326,
        (HEADER_PAYLOAD - 34) as u16,
        0,      // fill-array-data v3 -> 94
        0x0412, // v4: cursor=0
        // Exactly seven instructions per matched header byte (pc 38..50).
        0x2435,
        13, // if-ge v4,v2 -> 51
        0x106e,
        refs.read,
        0x0001, // InputStream(v1).read()
        0x050a, // v5: observed byte or -1
        0x0648,
        0x0403, // aget-byte v6,v3,v4
        0x6533,
        5, // if-ne v5,v6 -> 51
        0x04d8,
        0x0104, // add-int/lit8 v4,v4,1
        0xf428, // goto -12 -> 38
        // Common branch exit (pc 51); incomplete or bad header falls
        // through to close/return of sentinel -1, no body marker.
        0xf312, // redefine v3: default -1
        0x2433,
        13, // if-ne v4,v2 -> 65
        0x106e,
        refs.read,
        0x0001, // InputStream(v1).read()
        0x020a, // redefine v2: body marker
        0x106e,
        refs.read,
        0x0001, // InputStream(v1).read()
        0x010a, // redefine v1: next byte/-1
        0x3133,
        3,      // if-ne v1,v3 -> 65
        0x2301, // move v3,v2
        0x106e,
        refs.close,
        0,      // Socket(v0).close()
        0x030f, // return v3
        0,      // alignment pad (not executed)
    ];
    if let Some(code_unit) = code[..REQUEST_PAYLOAD]
        .iter()
        .zip(&prefix)
        .position(|(actual, expected)| actual != expected)
    {
        return Err(HttpGuestError::Instruction { code_unit });
    }
    let request = byte_payload(code, REQUEST_PAYLOAD)?;
    let header = byte_payload(code, HEADER_PAYLOAD)?;
    if &request != REQUEST {
        return Err(HttpGuestError::RequestPolicy);
    }
    if &header != HEADER {
        return Err(HttpGuestError::ResponseProfile);
    }
    if budget < SUCCESS_STEPS {
        return Err(HttpGuestError::Budget {
            needed: SUCCESS_STEPS,
            supplied: budget,
        });
    }
    Ok(PreparedHttp {
        request,
        header,
        guest_steps: SUCCESS_STEPS,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dex::find_http_guest_references;

    const DEX: &[u8] = include_bytes!("../fixtures/http_guest_vk/classes.dex");

    fn refs() -> HttpGuestReferences {
        find_http_guest_references(DEX).unwrap()
    }

    #[test]
    fn genuine_owned_d8_method_drives_exact_wire_request_and_body() {
        let refs = refs();
        for marker in [42, 99] {
            let prepared = prepare(&refs, 294).unwrap();
            assert_eq!(prepared.request(), REQUEST);
            let complete = [HEADER.as_slice(), &[marker]].concat();
            assert_eq!(
                prepared.finish(&complete).unwrap(),
                HttpGuestRun {
                    marker,
                    guest_steps: 294
                }
            );
        }
        assert!(matches!(
            prepare(&refs, 293),
            Err(HttpGuestError::Budget {
                needed: 294,
                supplied: 293
            })
        ));
    }

    #[test]
    fn checked_method_rejects_register_branch_payload_and_route_changes() {
        let mut refs = refs();
        let originals = refs.exchange.code.clone();
        for code_unit in [8, 14, 55] {
            refs.exchange.code[code_unit] ^= 1;
            assert!(
                matches!(prepare(&refs, 294), Err(HttpGuestError::Instruction { code_unit: bad }) if bad == code_unit)
            );
            refs.exchange.code[code_unit] = originals[code_unit];
        }
        refs.exchange.code[REQUEST_PAYLOAD + 4] ^= 1;
        assert!(matches!(
            prepare(&refs, 294),
            Err(HttpGuestError::RequestPolicy)
        ));
        refs.exchange.code[REQUEST_PAYLOAD + 4] ^= 1;
        refs.exchange.code[HEADER_PAYLOAD + 1] ^= 1;
        assert!(matches!(
            prepare(&refs, 294),
            Err(HttpGuestError::DataPayload {
                code_unit: HEADER_PAYLOAD
            })
        ));
        refs.exchange.code[HEADER_PAYLOAD + 1] ^= 1;
        refs.exchange.code[HEADER_PAYLOAD + 4] ^= 1;
        assert!(matches!(
            prepare(&refs, 294),
            Err(HttpGuestError::ResponseProfile)
        ));
    }

    #[test]
    fn completed_wire_requires_every_header_byte_one_body_byte_and_no_extra() {
        let refs = refs();
        let finish = |response: &[u8]| prepare(&refs, 294).unwrap().finish(response);
        assert_eq!(finish(b""), Err(HttpGuestError::IncompleteResponse));
        assert_eq!(finish(HEADER), Err(HttpGuestError::IncompleteResponse));
        assert_eq!(
            finish(&[HEADER.as_slice(), &[42, 99]].concat()),
            Err(HttpGuestError::ExtraResponseBytes)
        );
        let mut wrong = [HEADER.as_slice(), &[42]].concat();
        wrong[9] ^= 1;
        assert_eq!(
            finish(&wrong),
            Err(HttpGuestError::WrongHeader { offset: 9 })
        );
    }
}
