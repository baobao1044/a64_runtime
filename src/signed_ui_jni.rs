//! Own signed D8 Activity renders the value produced by its actual JNI call.
//! The host emits an SVG, not an Android graphics surface.
use crate::{
    apk, dex, function_import_exec, jni_smoke, lifecycle_vm, manifest, text_frame, ui_vm,
    verified_splits,
};

const PACKAGE: &str = "com.example.nativefixture";
const LAUNCHER: &str = "com.example.nativefixture.MainActivity";
const CLASS: &str = "Lcom/example/nativefixture/MainActivity;";
const CTOR_STEPS: u64 = 2;
const SMOKE_DEX_STEPS: u64 = 4;
const CONSUMER_BASE: u64 = 0x4000_0000;
const PROVIDER_BASE: u64 = 0x4010_0000;

#[derive(Debug, PartialEq, Eq)]
pub struct SignedJniPreview {
    pub activity: String,
    pub text: String,
    pub svg: String,
    pub guest_steps: u64,
}

pub fn render(apk_bytes: &[u8], budget: u64) -> Result<SignedJniPreview, String> {
    let verified = verified_splits::inspect_verified_set(&[apk_bytes])
        .map_err(|e| format!("verified APK: {e}"))?;
    if verified.metadata.package != PACKAGE {
        return Err("wrong package for the signed UI JNI profile".into());
    }
    let xml = apk::read_manifest(apk_bytes).map_err(|e| format!("manifest archive: {e:?}"))?;
    let manifest = manifest::inspect_manifest(&xml).map_err(|e| format!("manifest: {e:?}"))?;
    if manifest.package != PACKAGE || manifest.launcher.as_deref() != Some(LAUNCHER) {
        return Err("unexpected verified launcher".into());
    }
    let dex = apk::read_classes_dex(apk_bytes).map_err(|e| format!("DEX archive: {e:?}"))?;
    let methods =
        dex::find_activity_lifecycle(&dex, CLASS).map_err(|e| format!("lifecycle: {e:?}"))?;
    let refs =
        dex::find_native_ui_references(&dex, CLASS).map_err(|e| format!("UI refs: {e:?}"))?;
    let argument = jni_smoke::decode_caller(&dex)?;
    let (consumer, provider) =
        apk::read_jni_plt_libraries(apk_bytes).map_err(|e| format!("library archive: {e:?}"))?;

    lifecycle_vm::run(
        lifecycle_vm::Phase::Constructor,
        methods.constructor.registers,
        methods.constructor.incoming,
        &methods.constructor.code,
        methods.super_ctor,
        budget,
    )
    .map_err(|e| format!("constructor: {e:?}"))?;
    let mut remaining = budget
        .checked_sub(CTOR_STEPS)
        .ok_or("constructor fuel exhausted")?;
    let text = ui_vm::run_jni_text(
        &methods.on_create,
        &refs,
        methods.super_on_create,
        &mut remaining,
        |available| -> Result<(i32, u64), String> {
            let native_budget = available
                .checked_sub(SMOKE_DEX_STEPS)
                .ok_or("nested DEX fuel exhausted")?;
            let native = function_import_exec::run_jni_function_import(
                &consumer,
                CONSUMER_BASE,
                &provider,
                PROVIDER_BASE,
                argument,
                native_budget,
            )
            .map_err(|e| format!("guest JNI PLT: {e:?}"))?;
            let spent = native
                .guest_steps
                .checked_add(SMOKE_DEX_STEPS)
                .ok_or("fuel overflow")?;
            Ok((native.value as i32, spent))
        },
    )
    .map_err(|e| format!("native Activity: {e:?}"))?;
    let svg = text_frame::render_text_frame(PACKAGE, &text).map_err(|e| format!("frame: {e:?}"))?;
    Ok(SignedJniPreview {
        activity: String::from(LAUNCHER),
        text,
        svg,
        guest_steps: budget
            .checked_sub(remaining)
            .ok_or("invalid reported fuel")?,
    })
}
