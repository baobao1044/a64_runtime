//! A signer-pinned owned Activity forwards its staged DEX count into a fixed
//! ARM64 provider. No synthetic argument, host JNI handles, or Android OS.
use crate::{
    activity_session::{ActivitySession, ClickOutcome},
    apk,
    click_generic_vm::{ClickArgJniProgram, ClickState},
    dex, function_import_exec, lifecycle_vm,
    signed_click_jni::verified_click_dex,
};
use std::borrow::Cow;

const SIGNER_HASH: &str = "d4bf03b9d61ebe58da45857a98d2b5c45d4578a06e96dc92744f5794c5875ac1";
const CTOR_STEPS: u64 = 2;
const CONSUMER_BASE: u64 = 0x4000_0000;
const PROVIDER_BASE: u64 = 0x4010_0000;

#[derive(Debug)]
pub struct SignedClickArgJni<'a> {
    program: ClickArgJniProgram,
    session: ActivitySession<ClickState>,
    consumer: Cow<'a, [u8]>,
    provider: Cow<'a, [u8]>,
    view: u32,
    startup_steps: u64,
    committed_arguments: u64,
    last_argument: Option<i32>,
}

impl<'a> SignedClickArgJni<'a> {
    pub fn launch(apk_bytes: &'a [u8], budget: u64) -> Result<Self, String> {
        let dex = verified_click_dex(apk_bytes, SIGNER_HASH)?;
        let refs = dex::find_click_arg_jni_references(&dex)
            .map_err(|e| format!("DEX click argument refs: {e:?}"))?;
        let program = ClickArgJniProgram::verify(&refs)
            .map_err(|e| format!("verify click argument: {e:?}"))?;
        let (consumer, provider) = apk::read_jni_plt_libraries(apk_bytes)
            .map_err(|e| format!("library archive: {e:?}"))?;
        lifecycle_vm::run(
            lifecycle_vm::Phase::Constructor,
            refs.click.activity.constructor.registers,
            refs.click.activity.constructor.incoming,
            &refs.click.activity.constructor.code,
            refs.click.activity.super_ctor,
            budget,
        )
        .map_err(|e| format!("constructor: {e:?}"))?;
        let remaining = budget
            .checked_sub(CTOR_STEPS)
            .ok_or("constructor fuel exhausted")?;
        let (state, used) = program
            .start(remaining)
            .map_err(|e| format!("start click argument: {e:?}"))?;
        let view = state.registered_view();
        let label = state.label();
        let session =
            ActivitySession::start(state, view, label).map_err(|e| format!("session: {e:?}"))?;
        let startup_steps = CTOR_STEPS
            .checked_add(used)
            .ok_or("startup fuel overflow")?;
        Ok(Self {
            program,
            session,
            consumer,
            provider,
            view,
            startup_steps,
            committed_arguments: 0,
            last_argument: None,
        })
    }

    pub fn view(&self) -> u32 {
        self.view
    }
    pub fn label(&self) -> &str {
        self.session.label()
    }
    pub fn startup_steps(&self) -> u64 {
        self.startup_steps
    }
    pub fn committed_arguments(&self) -> u64 {
        self.committed_arguments
    }
    pub fn last_argument(&self) -> Option<i32> {
        self.last_argument
    }
    pub fn pause(&mut self) {
        self.session.pause();
    }
    pub fn resume(&mut self) {
        self.session.resume();
    }

    pub fn click(&mut self, view: u32, budget: u64) -> Result<ClickOutcome, String> {
        let program = &self.program;
        let consumer = &self.consumer;
        let provider = &self.provider;
        let next_calls = self
            .committed_arguments
            .checked_add(1)
            .ok_or("call counter overflow")?;
        let mut observed = None;
        let outcome = self
            .session
            .click(view, budget, |state, view, available| {
                let result = program
                    .on_click(state, view, available, |argument, nested| {
                        if observed.is_some() {
                            return Err("more than one native argument in click".into());
                        }
                        let result = call_owned_argument(consumer, provider, argument, nested)?;
                        observed = Some(argument);
                        Ok(result)
                    })
                    .map_err(|e| format!("click JNI argument: {e:?}"))?;
                if observed.is_none() {
                    return Err("published click did not forward its native argument".into());
                }
                Ok(result)
            })
            .map_err(|e: crate::activity_session::SessionError<String>| format!("{e}"))?;
        if matches!(outcome, ClickOutcome::Published { .. }) {
            self.committed_arguments = next_calls;
            self.last_argument = observed;
        }
        Ok(outcome)
    }
}

// Shared by the signed launcher and the portable boundary regression. Package
// admission remains in launch; this only executes the exact owned JNI profile.
pub(crate) fn call_owned_argument(
    consumer: &[u8],
    provider: &[u8],
    argument: i32,
    nested: u64,
) -> Result<(i32, u64), String> {
    let native_budget = nested
        .checked_sub(dex::CLICK_ARG_JNI_DEX_STEPS)
        .ok_or("nested DEX fuel exhausted")?;
    let run = function_import_exec::run_jni_argument_import(
        consumer,
        CONSUMER_BASE,
        provider,
        PROVIDER_BASE,
        argument,
        native_budget,
    )
    .map_err(|e| format!("guest JNI PLT argument: {e:?}"))?;
    let steps = run
        .guest_steps
        .checked_add(dex::CLICK_ARG_JNI_DEX_STEPS)
        .ok_or("native fuel overflow")?;
    // JNI jint and the guest W0 return share the same 32 bits.
    Ok((i32::from_ne_bytes(run.value.to_ne_bytes()), steps))
}
