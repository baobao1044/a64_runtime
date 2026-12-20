//! One owned, signer-pinned D8 Button Activity with a real JNI PLT callback.
//! Supported framework operations are explicitly modeled, not an Android OS.
use crate::{
    activity_session::{ActivitySession, ClickOutcome, Life},
    apk, apk_inventory,
    click_generic_vm::{ClickJniProgram, ClickState},
    dex, function_import_exec, jni_smoke, lifecycle_vm, manifest, verified_splits,
};
use std::borrow::Cow;

const PACKAGE: &str = "com.example.clickfixture";
const LAUNCHER: &str = "com.example.clickfixture.MainActivity";
const SIGNER_HASH: &str = "b93299e979ac4f0c2b7d650c37b17132661d6c87f125b07997156edb4e06819c";
const CTOR_STEPS: u64 = 2;
const SMOKE_STEPS: u64 = 4;
const CONSUMER_BASE: u64 = 0x4000_0000;
const PROVIDER_BASE: u64 = 0x4010_0000;

#[derive(Debug)]
pub struct SignedClickJni<'a> {
    program: ClickJniProgram,
    session: ActivitySession<ClickState>,
    consumer: Cow<'a, [u8]>,
    provider: Cow<'a, [u8]>,
    argument: i32,
    view: u32,
    startup_steps: u64,
    committed_native_calls: u64,
}

fn signer_hex(value: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut output = String::with_capacity(64);
    for b in value {
        write!(&mut output, "{b:02x}").expect("writing to memory");
    }
    output
}

pub(crate) fn verified_click_dex<'a>(
    apk_bytes: &'a [u8],
    signer: &str,
) -> Result<Cow<'a, [u8]>, String> {
    let verified = verified_splits::inspect_verified_set(&[apk_bytes])
        .map_err(|e| format!("verified APK: {e}"))?;
    if signer_hex(&verified.signer_sha256) != signer {
        return Err("signer not pinned for combined click JNI fixture".into());
    }
    if verified.metadata.package != PACKAGE || verified.metadata.version_code != Some(42) {
        return Err("wrong package for combined click JNI fixture".into());
    }
    let xml = apk::read_manifest(apk_bytes).map_err(|e| format!("manifest archive: {e:?}"))?;
    let info = manifest::inspect_manifest(&xml).map_err(|e| format!("manifest: {e:?}"))?;
    if info.package != PACKAGE || info.launcher.as_deref() != Some(LAUNCHER) {
        return Err("wrong combined click JNI launcher".into());
    }
    let inv =
        apk_inventory::inspect_inventory(apk_bytes).map_err(|e| format!("APK inventory: {e:?}"))?;
    if inv.dex_names != ["classes.dex"]
        || !inv.has_manifest
        || inv.entry_count != 4
        || inv.native_abis != ["arm64-v8a"]
        || inv.native_library_count != 2
    {
        return Err("unexpected archive contents for combined click JNI fixture".into());
    }
    apk::read_classes_dex(apk_bytes).map_err(|e| format!("DEX archive: {e:?}"))
}

impl<'a> SignedClickJni<'a> {
    pub fn launch(apk_bytes: &'a [u8], budget: u64) -> Result<Self, String> {
        let dex = verified_click_dex(apk_bytes, SIGNER_HASH)?;
        let refs = dex::find_click_jni_references(&dex)
            .map_err(|e| format!("DEX click JNI refs: {e:?}"))?;
        let argument = jni_smoke::decode_caller(&dex)?;
        let program =
            ClickJniProgram::verify(&refs).map_err(|e| format!("verify click JNI: {e:?}"))?;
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
            .map_err(|e| format!("start click JNI: {e:?}"))?;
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
            argument,
            view,
            startup_steps,
            committed_native_calls: 0,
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
    pub fn life(&self) -> Life {
        self.session.life()
    }
    pub fn committed_native_calls(&self) -> u64 {
        self.committed_native_calls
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
        let argument = self.argument;
        let next_count = self
            .committed_native_calls
            .checked_add(1)
            .ok_or("call counter overflow")?;
        let result = self
            .session
            .click(view, budget, |state, view, remaining| {
                let mut called = false;
                let answer = program
                    .on_click(state, view, remaining, |available| {
                        if called {
                            return Err("more than one native call in click".into());
                        }
                        let native_budget = available
                            .checked_sub(SMOKE_STEPS)
                            .ok_or("nested DEX fuel exhausted")?;
                        let run = function_import_exec::run_jni_function_import(
                            consumer,
                            CONSUMER_BASE,
                            provider,
                            PROVIDER_BASE,
                            argument,
                            native_budget,
                        )
                        .map_err(|e| format!("guest JNI PLT: {e:?}"))?;
                        called = true;
                        let steps = run
                            .guest_steps
                            .checked_add(SMOKE_STEPS)
                            .ok_or("native fuel overflow")?;
                        Ok((run.value as i32, steps))
                    })
                    .map_err(|e| format!("click JNI: {e:?}"))?;
                if !called {
                    return Err("published click did not run its native command".into());
                }
                Ok(answer)
            })
            .map_err(|e: crate::activity_session::SessionError<String>| format!("{e}"))?;
        if matches!(result, ClickOutcome::Published { .. }) {
            self.committed_native_calls = next_count;
        }
        Ok(result)
    }
}
