//! Bounded owned APK click-session fixture, not a native Android window.
use crate::{
    activity_session::{ActivitySession, ClickOutcome, Life},
    apk,
    click_vm::{ClickProgram, ClickState},
    dex, lifecycle_vm, manifest, verified_splits,
};

const PACKAGE: &str = "com.example.clickfixture";
const LAUNCHER: &str = "com.example.clickfixture.MainActivity";
const CLASS: &str = "Lcom/example/clickfixture/MainActivity;";
const CTOR_STEPS: u64 = 2;

pub(crate) fn open_click_refs(apk_bytes: &[u8]) -> Result<dex::ClickReferences, String> {
    let verified = verified_splits::inspect_verified_set(&[apk_bytes])
        .map_err(|e| format!("verified APK: {e}"))?;
    if verified.metadata.package != PACKAGE {
        return Err("wrong click fixture package".into());
    }
    let xml = apk::read_manifest(apk_bytes).map_err(|e| format!("manifest archive: {e:?}"))?;
    let info = manifest::inspect_manifest(&xml).map_err(|e| format!("manifest: {e:?}"))?;
    if info.package != PACKAGE || info.launcher.as_deref() != Some(LAUNCHER) {
        return Err("wrong click fixture launcher".into());
    }
    let dex = apk::read_classes_dex(apk_bytes).map_err(|e| format!("DEX archive: {e:?}"))?;
    let refs =
        dex::find_click_references(&dex, CLASS).map_err(|e| format!("DEX click refs: {e:?}"))?;
    Ok(refs)
}

#[derive(Debug)]
pub struct SignedClick {
    program: ClickProgram,
    session: ActivitySession<ClickState>,
    startup_steps: u64,
    view: u32,
}

impl SignedClick {
    pub fn launch(apk_bytes: &[u8], budget: u64) -> Result<Self, String> {
        let refs = open_click_refs(apk_bytes)?;
        let program = ClickProgram::verify(&refs).map_err(|e| format!("verify click: {e:?}"))?;
        lifecycle_vm::run(
            lifecycle_vm::Phase::Constructor,
            refs.activity.constructor.registers,
            refs.activity.constructor.incoming,
            &refs.activity.constructor.code,
            refs.activity.super_ctor,
            budget,
        )
        .map_err(|e| format!("constructor: {e:?}"))?;
        let remaining = budget
            .checked_sub(CTOR_STEPS)
            .ok_or("constructor fuel exhausted")?;
        let (state, used) = program
            .start(remaining)
            .map_err(|e| format!("start click: {e:?}"))?;
        let view = state.registered_view();
        let label = state.label();
        let session =
            ActivitySession::start(state, view, label).map_err(|e| format!("session: {e:?}"))?;
        Ok(Self {
            program,
            session,
            startup_steps: CTOR_STEPS + used,
            view,
        })
    }

    pub fn view(&self) -> u32 {
        self.view
    }
    pub fn startup_steps(&self) -> u64 {
        self.startup_steps
    }
    pub fn label(&self) -> &str {
        self.session.label()
    }
    pub fn life(&self) -> Life {
        self.session.life()
    }
    pub fn pause(&mut self) {
        self.session.pause();
    }
    pub fn resume(&mut self) {
        self.session.resume();
    }
    pub fn click(&mut self, view: u32, budget: u64) -> Result<ClickOutcome, String> {
        let program = &self.program;
        self.session
            .click(view, budget, |state, view, fuel| {
                program.on_click(state, view, fuel)
            })
            .map_err(|e| format!("click: {e:?}"))
    }
}
