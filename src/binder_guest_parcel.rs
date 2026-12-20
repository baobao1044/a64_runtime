//! The owned EchoBinder's typed, scratch Parcel state, not Android's wire
//! format. The host broker supplies a decoded request after checking authority;
//! the guest VM must verify the call opcode, receiver, operands and return.
//! No reply leaves this state machine unless the guest handles the transaction.

use crate::binder_parcel::INTERFACE_TOKEN;
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuestRequest<'a> {
    Mix {
        token: Option<&'a str>,
        request: Option<i32>,
    },
    Descriptor,
    Unknown,
}

#[derive(Debug, PartialEq, Eq)]
pub enum GuestReply {
    Mix(i32),
    Descriptor(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuestParcelError {
    BadGuestDescriptor,
    MissingInterface,
    BadInterface,
    MissingRequest,
    InvalidPhase,
    IncompleteReply,
    UnsupportedTransaction,
}

impl fmt::Display for GuestParcelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::BadGuestDescriptor => "unexpected guest interface descriptor",
            Self::MissingInterface => "request has no interface token",
            Self::BadInterface => "request interface token mismatch",
            Self::MissingRequest => "request has no signed integer",
            Self::InvalidPhase => "operation is out of order or uses the wrong Parcel shape",
            Self::IncompleteReply => "guest reported success without a complete reply",
            Self::UnsupportedTransaction => "unknown transaction cannot publish a reply",
        };
        write!(f, "guest Parcel: {text}")
    }
}

impl std::error::Error for GuestParcelError {}

enum Phase<'a> {
    NeedInterface {
        token: Option<&'a str>,
        request: Option<i32>,
    },
    NeedInt(Option<i32>),
    NeedNoException,
    NeedIntReply,
    MixReady(i32),
    NeedDescriptor,
    DescriptorReady(String),
    Unknown,
    Failed(GuestParcelError),
}

/// One request cursor plus one non-publishable scratch reply. It cannot be
/// cloned, reset, read back while in progress or reused for another call.
pub struct GuestParcel<'a> {
    phase: Phase<'a>,
}

impl<'a> GuestParcel<'a> {
    pub fn new(request: GuestRequest<'a>) -> Self {
        let phase = match request {
            GuestRequest::Mix { token, request } => Phase::NeedInterface { token, request },
            GuestRequest::Descriptor => Phase::NeedDescriptor,
            GuestRequest::Unknown => Phase::Unknown,
        };
        Self { phase }
    }

    fn step<T>(
        &mut self,
        op: impl FnOnce(Phase<'a>) -> Result<(Phase<'a>, T), GuestParcelError>,
    ) -> Result<T, GuestParcelError> {
        // Keep the first error, and drop any staged reply on a failing call.
        let phase = std::mem::replace(
            &mut self.phase,
            Phase::Failed(GuestParcelError::InvalidPhase),
        );
        let result = match phase {
            Phase::Failed(err) => Err(err),
            other => op(other),
        };
        match result {
            Ok((next, result)) => {
                self.phase = next;
                Ok(result)
            }
            Err(err) => {
                self.phase = Phase::Failed(err);
                Err(err)
            }
        }
    }

    pub fn enforce_interface(&mut self, guest_descriptor: &str) -> Result<(), GuestParcelError> {
        self.step(|phase| {
            let Phase::NeedInterface { token, request } = phase else {
                return Err(GuestParcelError::InvalidPhase);
            };
            if guest_descriptor != INTERFACE_TOKEN {
                return Err(GuestParcelError::BadGuestDescriptor);
            }
            let token = token.ok_or(GuestParcelError::MissingInterface)?;
            if token != guest_descriptor {
                return Err(GuestParcelError::BadInterface);
            }
            Ok((Phase::NeedInt(request), ()))
        })
    }

    pub fn read_int(&mut self) -> Result<i32, GuestParcelError> {
        self.step(|phase| {
            let Phase::NeedInt(request) = phase else {
                return Err(GuestParcelError::InvalidPhase);
            };
            let request = request.ok_or(GuestParcelError::MissingRequest)?;
            Ok((Phase::NeedNoException, request))
        })
    }

    pub fn write_no_exception(&mut self) -> Result<(), GuestParcelError> {
        self.step(|phase| match phase {
            Phase::NeedNoException => Ok((Phase::NeedIntReply, ())),
            _ => Err(GuestParcelError::InvalidPhase),
        })
    }

    pub fn write_int(&mut self, value: i32) -> Result<(), GuestParcelError> {
        self.step(|phase| match phase {
            Phase::NeedIntReply => Ok((Phase::MixReady(value), ())),
            _ => Err(GuestParcelError::InvalidPhase),
        })
    }

    pub fn write_string(&mut self, guest_descriptor: &str) -> Result<(), GuestParcelError> {
        self.step(|phase| {
            if !matches!(phase, Phase::NeedDescriptor) {
                return Err(GuestParcelError::InvalidPhase);
            }
            if guest_descriptor != INTERFACE_TOKEN {
                return Err(GuestParcelError::BadGuestDescriptor);
            }
            Ok((Phase::DescriptorReady(guest_descriptor.into()), ()))
        })
    }

    /// Consume the entire transaction. A false guest return discards even a
    /// complete scratch reply. A true guest return cannot hide an invalid
    /// phase, a partial reply or an unsupported transaction.
    pub fn finish(self, handled: bool) -> Result<Option<GuestReply>, GuestParcelError> {
        match self.phase {
            Phase::Failed(err) => Err(err),
            _ if !handled => Ok(None),
            Phase::MixReady(value) => Ok(Some(GuestReply::Mix(value))),
            Phase::DescriptorReady(value) => Ok(Some(GuestReply::Descriptor(value))),
            Phase::Unknown => Err(GuestParcelError::UnsupportedTransaction),
            _ => Err(GuestParcelError::IncompleteReply),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use GuestParcelError::*;

    fn new_mix() -> GuestParcel<'static> {
        GuestParcel::new(GuestRequest::Mix {
            token: Some(INTERFACE_TOKEN),
            request: Some(i32::MIN),
        })
    }

    #[test]
    fn commit_signed_reply_only_after_handled_true() {
        for (handled, reply) in [(true, Some(GuestReply::Mix(-7))), (false, None)] {
            let mut parcel = new_mix();
            parcel.enforce_interface(INTERFACE_TOKEN).unwrap();
            assert_eq!(parcel.read_int(), Ok(i32::MIN));
            parcel.write_no_exception().unwrap();
            parcel.write_int(-7).unwrap();
            assert_eq!(parcel.finish(handled), Ok(reply));
        }
    }

    #[test]
    fn token_strictness_and_terminal_failures() {
        for (token, descriptor, err) in [
            (None, INTERFACE_TOKEN, MissingInterface),
            (Some(""), INTERFACE_TOKEN, BadInterface),
            (Some("similar"), INTERFACE_TOKEN, BadInterface),
            (Some("colluding"), "colluding", BadGuestDescriptor),
            (Some(INTERFACE_TOKEN), "different", BadGuestDescriptor),
        ] {
            let mut parcel = GuestParcel::new(GuestRequest::Mix {
                token,
                request: Some(0),
            });
            assert_eq!(parcel.enforce_interface(descriptor), Err(err));
            assert_eq!(parcel.enforce_interface(INTERFACE_TOKEN), Err(err));
            assert_eq!(parcel.read_int(), Err(err));
            assert_eq!(parcel.finish(true), Err(err));
        }
    }

    #[test]
    fn missing_integer_and_incomplete_success_denied() {
        let mut missing = GuestParcel::new(GuestRequest::Mix {
            token: Some(INTERFACE_TOKEN),
            request: None,
        });
        missing.enforce_interface(INTERFACE_TOKEN).unwrap();
        assert_eq!(missing.read_int(), Err(MissingRequest));
        assert_eq!(missing.finish(true), Err(MissingRequest));

        for phase in 0..4 {
            let mut parcel = new_mix();
            if phase >= 1 {
                parcel.enforce_interface(INTERFACE_TOKEN).unwrap();
            }
            if phase >= 2 {
                parcel.read_int().unwrap();
            }
            if phase >= 3 {
                parcel.write_no_exception().unwrap();
            }
            assert_eq!(parcel.finish(true), Err(IncompleteReply), "phase {phase}");
        }
        assert_eq!(new_mix().finish(false), Ok(None));
    }

    #[test]
    fn duplicate_and_out_of_order_mix_operations_poison_scratch() {
        type Op = fn(&mut GuestParcel<'static>) -> Result<(), GuestParcelError>;
        let enforce: Op = |p| p.enforce_interface(INTERFACE_TOKEN);
        let read: Op = |p| p.read_int().map(|_| ());
        let no_exception: Op = GuestParcel::write_no_exception;
        let int: Op = |p| p.write_int(42);
        let string: Op = |p| p.write_string(INTERFACE_TOKEN);
        let normal = [enforce, read, no_exception, int];
        // Every operation at every stage, excluding the single legal one.
        // Includes duplicate final writes after a valid staging.
        for stage in 0..=normal.len() {
            for (index, wrong) in [enforce, read, no_exception, int, string]
                .into_iter()
                .enumerate()
            {
                if stage == index && index < normal.len() {
                    continue;
                }
                let mut parcel = new_mix();
                for op in &normal[..stage] {
                    op(&mut parcel).unwrap();
                }
                assert_eq!(
                    wrong(&mut parcel),
                    Err(InvalidPhase),
                    "stage {stage}, op {index}"
                );
                assert_eq!(parcel.finish(true), Err(InvalidPhase));
            }
        }
    }

    #[test]
    fn descriptor_only_has_exact_single_guest_string_and_no_int_path() {
        let new = || GuestParcel::new(GuestRequest::Descriptor);
        assert_eq!(new().finish(true), Err(IncompleteReply));
        for (handled, reply) in [
            (true, Some(GuestReply::Descriptor(INTERFACE_TOKEN.into()))),
            (false, None),
        ] {
            let mut parcel = new();
            parcel.write_string(INTERFACE_TOKEN).unwrap();
            assert_eq!(parcel.finish(handled), Ok(reply));
        }
        let mut other = new();
        assert_eq!(other.write_string("unexpected"), Err(BadGuestDescriptor));
        assert_eq!(other.finish(true), Err(BadGuestDescriptor));

        let mut duplicate = new();
        duplicate.write_string(INTERFACE_TOKEN).unwrap();
        assert_eq!(duplicate.write_string(INTERFACE_TOKEN), Err(InvalidPhase));
        assert_eq!(duplicate.finish(true), Err(InvalidPhase));

        let mut wrong_type = new();
        assert_eq!(wrong_type.write_int(42), Err(InvalidPhase));
        assert_eq!(wrong_type.finish(true), Err(InvalidPhase));
    }

    #[test]
    fn unknown_transaction_cannot_write_or_claim_success() {
        let new = || GuestParcel::new(GuestRequest::Unknown);
        assert_eq!(new().finish(false), Ok(None));
        assert_eq!(new().finish(true), Err(UnsupportedTransaction));

        let mut unknown = new();
        assert_eq!(unknown.write_string(INTERFACE_TOKEN), Err(InvalidPhase));
        assert_eq!(unknown.finish(true), Err(InvalidPhase));
    }
}
