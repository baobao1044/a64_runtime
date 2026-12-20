//! Owned-fixture Binder/Parcel model, not Android Binder or its wire format.
//! Handles stay in the host session. Neither an app identity nor a capability
//! may be supplied by a Parcel. The host vouches for all trusted caller input.
use std::{
    error::Error,
    fmt,
    sync::atomic::{AtomicU64, Ordering},
};

pub const APP_PACKAGE: &str = "com.example.binderactivity";
pub const INTERFACE_TOKEN: &str = "com.example.binderactivity.IEcho";
pub const TRANSACTION_MIX: u32 = 1;
pub const TRANSACTION_DESCRIPTOR: u32 = 0x5f4e5446;
pub const MAX_PARCEL_BYTES: usize = 64;
pub const REQUEST_BYTES: usize = 2 + INTERFACE_TOKEN.len() + 5;

const INTERFACE_TAG: u8 = 1;
const I32_TAG: u8 = 2;

static NEXT_OWNER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinderError {
    Unauthorized,
    AlreadyBound,
    InvalidHandle,
    CounterExhausted,
    WrongTransaction,
    ParcelTooLarge,
    MissingInterface,
    BadInterface,
    WrongValueType,
    MalformedParcel,
    TrailingData,
    GuestDispatchFailed,
}

impl fmt::Display for BinderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "modeled Binder contract: {self:?}")
    }
}

impl Error for BinderError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransactionError<E> {
    Contract(BinderError),
    Invoke(E),
}

impl<E: fmt::Display> fmt::Display for TransactionError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Contract(cause) => cause.fmt(f),
            Self::Invoke(cause) => write!(f, "modeled Binder invocation: {cause}"),
        }
    }
}

impl<E: Error + 'static> Error for TransactionError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(match self {
            Self::Contract(cause) => cause,
            Self::Invoke(cause) => cause,
        })
    }
}

/// Opaque host capability. No numeric API or wire representation.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BinderHandle {
    owner: u64,
    generation: u64,
}

impl fmt::Debug for BinderHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BinderHandle(..)")
    }
}

/// One-slot capability table for one fixed private endpoint. The owner is
/// unique within this process, even if two sessions have the same generation.
pub struct BinderSession {
    owner: u64,
    generation: u64,
    active: Option<BinderHandle>,
    private_component_eligible: bool,
}

impl BinderSession {
    /// The host must derive eligibility from verified package/component policy.
    /// This accepts no manifest bytes, guest references or host pointers.
    pub fn new(private_component_eligible: bool) -> Result<Self, BinderError> {
        let owner = NEXT_OWNER
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| BinderError::CounterExhausted)?;
        Ok(Self {
            owner,
            generation: 0,
            active: None,
            private_component_eligible,
        })
    }

    fn authorize(&self, trusted_caller_app: &str) -> Result<(), BinderError> {
        if !self.private_component_eligible || trusted_caller_app != APP_PACKAGE {
            return Err(BinderError::Unauthorized);
        }
        Ok(())
    }

    fn check_handle(
        &self,
        trusted_caller_app: &str,
        handle: BinderHandle,
    ) -> Result<(), BinderError> {
        self.authorize(trusted_caller_app)?;
        if self.active != Some(handle) {
            return Err(BinderError::InvalidHandle);
        }
        Ok(())
    }

    /// Bind the one endpoint with host/runtime identity, not a guest string.
    pub fn bind(&mut self, trusted_caller_app: &str) -> Result<BinderHandle, BinderError> {
        self.authorize(trusted_caller_app)?;
        if self.active.is_some() {
            return Err(BinderError::AlreadyBound);
        }
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or(BinderError::CounterExhausted)?;
        let handle = BinderHandle {
            owner: self.owner,
            generation: self.generation,
        };
        self.active = Some(handle);
        Ok(handle)
    }

    pub fn unbind(
        &mut self,
        trusted_caller_app: &str,
        handle: BinderHandle,
    ) -> Result<(), BinderError> {
        self.check_handle(trusted_caller_app, handle)?;
        self.disconnect();
        Ok(())
    }

    /// Host-side teardown (e.g., child exit). A later bind uses a new generation.
    pub fn disconnect(&mut self) {
        self.active = None;
    }

    /// Validate the host authority and bounded typed envelope before running the
    /// guest implementation. Preserve missing or wrong interface tokens so the
    /// guest's actual enforceInterface call decides them, not the broker.
    pub fn transact_guest<T, E>(
        &self,
        trusted_caller_app: &str,
        handle: BinderHandle,
        code: u32,
        request: &[u8],
        invoke: impl FnOnce(crate::binder_guest_parcel::GuestRequest<'_>) -> Result<T, E>,
    ) -> Result<T, TransactionError<E>> {
        use crate::binder_guest_parcel::GuestRequest;
        self.check_handle(trusted_caller_app, handle)
            .map_err(TransactionError::Contract)?;
        check_cap(request).map_err(TransactionError::Contract)?;
        let request = match code {
            TRANSACTION_MIX => decode_guest_values(request).map_err(TransactionError::Contract)?,
            TRANSACTION_DESCRIPTOR if request.is_empty() => GuestRequest::Descriptor,
            TRANSACTION_DESCRIPTOR => {
                return Err(TransactionError::Contract(BinderError::TrailingData));
            }
            _ => GuestRequest::Unknown,
        };
        invoke(request).map_err(TransactionError::Invoke)
    }

    /// Validate authority, endpoint, transaction code and exact typed frame
    /// before calling the supplied guest dispatch once.
    pub fn transact<E>(
        &self,
        trusted_caller_app: &str,
        handle: BinderHandle,
        code: u32,
        request: &[u8],
        mut invoke: impl FnMut(i32) -> Result<i32, E>,
    ) -> Result<ReplyParcel, TransactionError<E>> {
        self.check_handle(trusted_caller_app, handle)
            .map_err(TransactionError::Contract)?;
        if code != TRANSACTION_MIX {
            return Err(TransactionError::Contract(BinderError::WrongTransaction));
        }
        let value = read_request(request).map_err(TransactionError::Contract)?;
        invoke(value)
            .map(ReplyParcel)
            .map_err(TransactionError::Invoke)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplyParcel(i32);

impl ReplyParcel {
    pub(crate) fn from_guest_value(value: i32) -> Self {
        Self(value)
    }

    pub fn value(self) -> i32 {
        self.0
    }

    pub fn to_bytes(self) -> [u8; 5] {
        let [a, b, c, d] = self.0.to_le_bytes();
        [I32_TAG, a, b, c, d]
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BinderError> {
        check_cap(bytes)?;
        read_i32(bytes).map(Self)
    }
}

/// Model-only wire: interface tag, one-byte UTF-8 byte count, exact token,
/// then an i32 tag and exactly four little-endian bytes.
pub fn encode_request(value: i32) -> [u8; REQUEST_BYTES] {
    let mut bytes = [0; REQUEST_BYTES];
    bytes[0] = INTERFACE_TAG;
    bytes[1] = INTERFACE_TOKEN.len() as u8;
    let end = 2 + INTERFACE_TOKEN.len();
    bytes[2..end].copy_from_slice(INTERFACE_TOKEN.as_bytes());
    bytes[end..].copy_from_slice(&ReplyParcel(value).to_bytes());
    bytes
}

/// Test bridge encoding of a caller-provided token. Empty means the token
/// tag was omitted entirely so a missing token traverses the actual parser.
pub fn encode_request_with_token(token: &str, value: i32) -> Result<Vec<u8>, BinderError> {
    let typed = ReplyParcel(value).to_bytes();
    if token.is_empty() {
        return Ok(typed.to_vec());
    }
    let len = 2usize
        .checked_add(token.len())
        .and_then(|len| len.checked_add(typed.len()))
        .filter(|&len| len <= MAX_PARCEL_BYTES)
        .ok_or(BinderError::ParcelTooLarge)?;
    let mut wire = Vec::with_capacity(len);
    wire.extend([INTERFACE_TAG, token.len() as u8]);
    wire.extend(token.as_bytes());
    wire.extend(typed);
    Ok(wire)
}

fn check_cap(bytes: &[u8]) -> Result<(), BinderError> {
    if bytes.len() > MAX_PARCEL_BYTES {
        return Err(BinderError::ParcelTooLarge);
    }
    Ok(())
}

fn read_i32(bytes: &[u8]) -> Result<i32, BinderError> {
    match *bytes {
        [] => Err(BinderError::MalformedParcel),
        [tag, ..] if tag != I32_TAG => Err(BinderError::WrongValueType),
        [_, a, b, c, d] => Ok(i32::from_le_bytes([a, b, c, d])),
        _ if bytes.len() > 5 => Err(BinderError::TrailingData),
        _ => Err(BinderError::MalformedParcel),
    }
}

fn decode_guest_values(
    bytes: &[u8],
) -> Result<crate::binder_guest_parcel::GuestRequest<'_>, BinderError> {
    use crate::binder_guest_parcel::GuestRequest;
    let (token, value) = if let Some((&INTERFACE_TAG, rest)) = bytes.split_first() {
        let (&size, contents) = rest.split_first().ok_or(BinderError::MalformedParcel)?;
        let (token, value) = contents
            .split_at_checked(usize::from(size))
            .ok_or(BinderError::MalformedParcel)?;
        let token = std::str::from_utf8(token).map_err(|_| BinderError::BadInterface)?;
        (Some(token), value)
    } else {
        (None, bytes)
    };
    let request = match value {
        [] => None,
        _ => Some(read_i32(value)?),
    };
    Ok(GuestRequest::Mix { token, request })
}

fn read_request(bytes: &[u8]) -> Result<i32, BinderError> {
    check_cap(bytes)?;
    let Some((&INTERFACE_TAG, rest)) = bytes.split_first() else {
        return Err(BinderError::MissingInterface);
    };
    let (&length, rest) = rest.split_first().ok_or(BinderError::MalformedParcel)?;
    let (token, value) = rest
        .split_at_checked(usize::from(length))
        .ok_or(BinderError::MalformedParcel)?;
    if std::str::from_utf8(token) != Ok(INTERFACE_TOKEN) {
        return Err(BinderError::BadInterface);
    }
    read_i32(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unreachable_dispatch(_: i32) -> Result<i32, &'static str> {
        panic!("request reached guest despite failing the modeled Binder contract");
    }

    #[test]
    fn exact_authority_and_session_not_a_matching_local_generation() {
        let mut denied = BinderSession::new(false).unwrap();
        assert_eq!(denied.bind(APP_PACKAGE), Err(BinderError::Unauthorized));
        let mut first = BinderSession::new(true).unwrap();
        let mut second = BinderSession::new(true).unwrap();
        assert_eq!(
            first.bind("com.example.other"),
            Err(BinderError::Unauthorized)
        );
        let first_handle = first.bind(APP_PACKAGE).unwrap();
        let second_handle = second.bind(APP_PACKAGE).unwrap();
        assert_eq!(first_handle.generation, second_handle.generation);
        assert_eq!(first.bind(APP_PACKAGE), Err(BinderError::AlreadyBound));
        assert_ne!(first_handle, second_handle);
        let request = encode_request(35);
        assert_eq!(
            second.transact(
                APP_PACKAGE,
                first_handle,
                TRANSACTION_MIX,
                &request,
                unreachable_dispatch
            ),
            Err(TransactionError::Contract(BinderError::InvalidHandle))
        );
        assert_eq!(
            first.transact(
                "com.example.binderactivity.evil",
                first_handle,
                TRANSACTION_MIX,
                &request,
                unreachable_dispatch
            ),
            Err(TransactionError::Contract(BinderError::Unauthorized))
        );
        assert_eq!(
            first.unbind("com.example.other", first_handle),
            Err(BinderError::Unauthorized)
        );
    }

    #[test]
    fn unbind_disconnect_and_the_next_generation_never_revive_old_handles() {
        let mut session = BinderSession::new(true).unwrap();
        let before_unbind = session.bind(APP_PACKAGE).unwrap();
        session.unbind(APP_PACKAGE, before_unbind).unwrap();
        let before_disconnect = session.bind(APP_PACKAGE).unwrap();
        assert_ne!(before_unbind, before_disconnect);
        assert_eq!(
            session.unbind(APP_PACKAGE, before_unbind),
            Err(BinderError::InvalidHandle)
        );
        session.disconnect();
        let fresh = session.bind(APP_PACKAGE).unwrap();
        assert_ne!(before_disconnect, fresh);
        for stale in [before_unbind, before_disconnect] {
            assert_eq!(
                session.transact(
                    APP_PACKAGE,
                    stale,
                    TRANSACTION_MIX,
                    &encode_request(35),
                    unreachable_dispatch,
                ),
                Err(TransactionError::Contract(BinderError::InvalidHandle))
            );
        }
        assert_eq!(
            session
                .transact(
                    APP_PACKAGE,
                    fresh,
                    TRANSACTION_MIX,
                    &encode_request(35),
                    |x| { Ok::<_, &'static str>(x + 7) }
                )
                .unwrap()
                .value(),
            42
        );
        session.disconnect();
        session.generation = u64::MAX;
        assert_eq!(
            session.bind(APP_PACKAGE),
            Err(BinderError::CounterExhausted)
        );
    }

    #[test]
    fn bridge_encodes_missing_and_wrong_token_for_actual_bounded_decoder() {
        let valid = encode_request_with_token(INTERFACE_TOKEN, -7).unwrap();
        assert_eq!(valid, encode_request(-7));
        assert_eq!(read_request(&valid), Ok(-7));
        assert_eq!(
            read_request(&encode_request_with_token("", 42).unwrap()),
            Err(BinderError::MissingInterface)
        );
        assert_eq!(
            read_request(&encode_request_with_token("com.example.wrong.IEcho", 42).unwrap()),
            Err(BinderError::BadInterface)
        );
        assert_eq!(
            encode_request_with_token(&"A".repeat(MAX_PARCEL_BYTES), 0),
            Err(BinderError::ParcelTooLarge)
        );
    }

    #[test]
    fn guest_broker_passes_typed_values_after_authority_and_ignores_untrusted_identity() {
        use crate::binder_guest_parcel::GuestRequest;
        let mut authorized = BinderSession::new(true).unwrap();
        let handle = authorized.bind(APP_PACKAGE).unwrap();
        let data = encode_request_with_token("wrong.example", -9).unwrap();
        assert_eq!(
            authorized.transact_guest("wrong.example", handle, TRANSACTION_MIX, &data, |_| {
                panic!("unauthorized caller must never invoke guest")
            }),
            Err::<(), _>(TransactionError::<()>::Contract(BinderError::Unauthorized))
        );
        let mut other = BinderSession::new(true).unwrap();
        let other_handle = other.bind(APP_PACKAGE).unwrap();
        assert_eq!(
            authorized.transact_guest(APP_PACKAGE, other_handle, TRANSACTION_MIX, &data, |_| {
                panic!("other session must never invoke guest")
            }),
            Err::<(), _>(TransactionError::<()>::Contract(BinderError::InvalidHandle))
        );
        assert!(
            authorized
                .transact_guest(APP_PACKAGE, handle, TRANSACTION_MIX, &data, |guest| {
                    assert_eq!(
                        guest,
                        GuestRequest::Mix {
                            token: Some("wrong.example"),
                            request: Some(-9)
                        }
                    );
                    Ok::<_, ()>(true)
                })
                .unwrap()
        );
        assert_eq!(
            authorized.transact_guest(
                APP_PACKAGE,
                handle,
                TRANSACTION_MIX,
                &[INTERFACE_TAG, 60],
                |_| { panic!("truncated typed data must not be forwarded") }
            ),
            Err::<(), _>(TransactionError::<()>::Contract(
                BinderError::MalformedParcel
            ))
        );
        let mut malformed = encode_request(42);
        malformed[2 + INTERFACE_TOKEN.len()] = INTERFACE_TAG;
        assert_eq!(
            authorized.transact_guest(APP_PACKAGE, handle, TRANSACTION_MIX, &malformed, |_| {
                panic!("request with wrong data type must not be forwarded")
            }),
            Err::<(), _>(TransactionError::<()>::Contract(
                BinderError::WrongValueType
            ))
        );
        authorized.disconnect();
        assert_eq!(
            authorized.transact_guest(APP_PACKAGE, handle, 0, &[], |_| {
                panic!("stale handle must never reach fallback")
            }),
            Err::<(), _>(TransactionError::<()>::Contract(BinderError::InvalidHandle))
        );
    }

    #[test]
    fn malformed_requests_never_invoke_dispatch() {
        let mut session = BinderSession::new(true).unwrap();
        let handle = session.bind(APP_PACKAGE).unwrap();
        let valid = encode_request(92);
        let dispatch = |code, bytes: &[u8], expected| {
            assert_eq!(
                session.transact(APP_PACKAGE, handle, code, bytes, unreachable_dispatch),
                Err(TransactionError::Contract(expected))
            );
        };
        dispatch(0, &valid, BinderError::WrongTransaction);
        dispatch(TRANSACTION_MIX, &[], BinderError::MissingInterface);
        dispatch(
            TRANSACTION_MIX,
            &[0; MAX_PARCEL_BYTES + 1],
            BinderError::ParcelTooLarge,
        );
        let mut invalid = valid;
        invalid[0] = I32_TAG;
        dispatch(TRANSACTION_MIX, &invalid, BinderError::MissingInterface);
        invalid = valid;
        invalid[1] = u8::MAX;
        dispatch(TRANSACTION_MIX, &invalid, BinderError::MalformedParcel);
        for replacement in [b'X', 0xff] {
            invalid = valid;
            invalid[2] = replacement;
            dispatch(TRANSACTION_MIX, &invalid, BinderError::BadInterface);
        }
        invalid = valid;
        invalid[2 + INTERFACE_TOKEN.len()] = INTERFACE_TAG;
        dispatch(TRANSACTION_MIX, &invalid, BinderError::WrongValueType);
        dispatch(
            TRANSACTION_MIX,
            &valid[..2 + INTERFACE_TOKEN.len()],
            BinderError::MalformedParcel,
        );
        dispatch(
            TRANSACTION_MIX,
            &valid[..valid.len() - 1],
            BinderError::MalformedParcel,
        );
        let mut trailing = [0; REQUEST_BYTES + 1];
        trailing[..valid.len()].copy_from_slice(&valid);
        dispatch(TRANSACTION_MIX, &trailing, BinderError::TrailingData);
    }

    #[test]
    fn signed_values_get_one_call_and_typed_reply_or_dispatch_error() {
        let mut session = BinderSession::new(true).unwrap();
        let handle = session.bind(APP_PACKAGE).unwrap();
        for input in [35, 92, -123, i32::MIN, i32::MAX] {
            let mut calls = 0;
            let reply = session
                .transact(
                    APP_PACKAGE,
                    handle,
                    TRANSACTION_MIX,
                    &encode_request(input),
                    |value| {
                        calls += 1;
                        assert_eq!(value, input);
                        Ok::<_, &'static str>(value.wrapping_add(7))
                    },
                )
                .unwrap();
            assert_eq!(calls, 1);
            assert_eq!(reply.value(), input.wrapping_add(7));
            assert_eq!(ReplyParcel::from_bytes(&reply.to_bytes()), Ok(reply));
        }
        assert_eq!(
            session.transact(
                APP_PACKAGE,
                handle,
                TRANSACTION_MIX,
                &encode_request(35),
                |_| Err("guest fuel")
            ),
            Err(TransactionError::Invoke("guest fuel"))
        );
        assert_eq!(
            ReplyParcel::from_bytes(&[INTERFACE_TAG, 0, 0, 0, 0]),
            Err(BinderError::WrongValueType)
        );
        assert_eq!(
            ReplyParcel::from_bytes(&[I32_TAG, 0, 0, 0, 0, 0]),
            Err(BinderError::TrailingData)
        );
    }
}
