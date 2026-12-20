//! An owned APK drives virtual or opt-in private OS loopback only. No DNS,
//! route to another app, TLS, account service, or Android permission grant.
use crate::{apk, dex, loopback_broker::VirtualLoopback, loopback_vm, manifest, verified_splits};
use std::{error::Error, fmt};

const PACKAGE: &str = "com.example.netfixture";
// Equality guard used only inside this fixture, not a credential.
const FIXTURE_CONTROL: u64 = 0xB04D;

#[derive(Debug, PartialEq, Eq)]
pub struct SignedLoopback {
    pub returned_byte: i32,
    pub request: [u8; 1],
    pub guest_steps: u64,
    pub replied_at_ms: u64,
    pub exchanges: u16,
}

#[derive(Debug)]
pub enum SignedLoopbackError {
    Input(String),
    Execution { detail: String, exchanges: u16 },
    ControlMismatch,
}
impl Error for SignedLoopbackError {}
impl fmt::Display for SignedLoopbackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input(value) => f.write_str(value),
            Self::Execution { detail, exchanges } => {
                write!(f, "virtual APK loopback ({exchanges} exchanges): {detail}")
            }
            Self::ControlMismatch => {
                f.write_str("guest request did not match the virtual peer observation")
            }
        }
    }
}

/// `peer` is a test-owned response value and readiness time relative to
/// request. `fixture_grant` is independent from the APK manifest declaration.
pub fn run(
    apk_bytes: &[u8],
    fixture_grant: bool,
    peer: Option<(u8, u64)>,
    timeout_ms: u64,
    budget: u64,
) -> Result<SignedLoopback, SignedLoopbackError> {
    use SignedLoopbackError as E;
    let (refs, internet) = prepare(apk_bytes)?;
    let peer_data = peer.map(|(byte, delay)| ([byte], delay));
    let response = peer_data
        .as_ref()
        .map(|(bytes, delay)| (bytes.as_slice(), *delay));
    let mut broker = VirtualLoopback::new(fixture_grant && internet, FIXTURE_CONTROL, response)
        .map_err(|e| E::Input(format!("virtual fixture broker: {e:?}")))?;
    let run = loopback_vm::run_loopback(
        &refs,
        &mut broker,
        FIXTURE_CONTROL,
        budget,
        timeout_ms,
        timeout_ms,
    )
    .map_err(|e| E::Execution {
        detail: format!("{e:?}"),
        exchanges: broker.accepted_exchanges(),
    })?;
    if broker.last_request() != Some(&run.request) || broker.accepted_exchanges() != 1 {
        return Err(E::ControlMismatch);
    }
    Ok(SignedLoopback {
        returned_byte: run.value,
        request: run.request,
        guest_steps: run.guest_steps,
        replied_at_ms: run.replied_at_ms,
        exchanges: broker.accepted_exchanges(),
    })
}

fn prepare(apk_bytes: &[u8]) -> Result<(dex::LoopbackReferences, bool), SignedLoopbackError> {
    use SignedLoopbackError as E;
    let verified = verified_splits::inspect_verified_set(&[apk_bytes])
        .map_err(|e| E::Input(format!("verified APK: {e}")))?;
    if verified.metadata.package != PACKAGE {
        return Err(E::Input(
            "wrong package for the signed virtual loopback fixture".into(),
        ));
    }
    let xml =
        apk::read_manifest(apk_bytes).map_err(|e| E::Input(format!("manifest archive: {e:?}")))?;
    let internet = manifest::declares_internet_permission(&xml)
        .map_err(|e| E::Input(format!("manifest permissions: {e:?}")))?;
    let dex =
        apk::read_classes_dex(apk_bytes).map_err(|e| E::Input(format!("DEX archive: {e:?}")))?;
    let refs = dex::find_loopback_references(&dex)
        .map_err(|e| E::Input(format!("loopback DEX: {e:?}")))?;
    Ok((refs, internet))
}

#[derive(Debug, PartialEq, Eq)]
pub struct SignedOsLoopback {
    pub returned_byte: i32,
    pub request: [u8; 1],
    pub guest_steps: u64,
    pub private_port: u16,
}

/// Optional owned local transport test. Guest literal maps only to a fresh
/// listener opened by this test on the host loopback address; no external host.
pub fn run_os(
    apk_bytes: &[u8],
    explicit_local_grant: bool,
    peer_reply: u8,
    budget: u64,
) -> Result<SignedOsLoopback, SignedLoopbackError> {
    let (refs, internet) = prepare(apk_bytes)?;
    let exchanged =
        loopback_vm::run_os_loopback(&refs, explicit_local_grant && internet, peer_reply, budget)
            .map_err(|e| SignedLoopbackError::Input(format!("owned TCP loopback: {e:?}")))?;
    Ok(SignedOsLoopback {
        returned_byte: exchanged.value,
        request: exchanged.request,
        guest_steps: exchanged.guest_steps,
        private_port: exchanged.port,
    })
}
