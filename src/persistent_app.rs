//! Owned persistence fixture: prepare an isolated app state, then save only on success.
use crate::{apk, dex, lifecycle_vm, manifest, preferences, preferences_vm, text_frame};
use std::path::Path;

#[derive(Debug, PartialEq, Eq)]
pub struct SessionFrame {
    pub package: String,
    pub activity: String,
    pub text: String,
    pub generation: u64,
    pub svg: String,
}

pub fn run(
    apk_bytes: &[u8],
    storage_root: &Path,
    session_id: &str,
    budget: u64,
) -> Result<SessionFrame, String> {
    let xml = apk::read_manifest(apk_bytes).map_err(|e| format!("manifest archive: {e:?}"))?;
    let info = manifest::inspect_manifest(xml.as_ref()).map_err(|e| format!("manifest: {e:?}"))?;
    let activity = info.launcher.ok_or("no launcher Activity")?;
    let descriptor = format!("L{};", activity.replace('.', "/"));
    let bytes = apk::read_classes_dex(apk_bytes).map_err(|e| format!("DEX archive: {e:?}"))?;
    let methods = dex::find_activity_lifecycle(bytes.as_ref(), &descriptor)
        .map_err(|e| format!("lifecycle DEX: {e:?}"))?;
    let refs = dex::find_preferences_references(bytes.as_ref())
        .map_err(|e| format!("preferences DEX: {e:?}"))?;
    let before = preferences::Preferences::load(storage_root, &info.package, session_id)
        .map_err(|e| format!("read state: {e:?}"))?;
    lifecycle_vm::run(
        lifecycle_vm::Phase::Constructor,
        methods.constructor.registers,
        methods.constructor.incoming,
        &methods.constructor.code,
        methods.super_ctor,
        budget,
    )
    .map_err(|e| format!("constructor: {e:?}"))?;
    let mut result = preferences_vm::run(
        &methods.on_create,
        &refs,
        methods.super_on_create,
        &before,
        budget,
    )
    .map_err(|e| format!("onCreate: {e:?}"))?;
    let svg = text_frame::render_text_frame(&info.package, &result.text)
        .map_err(|e| format!("frame: {e:?}"))?;
    let generation = result
        .preferences
        .save(storage_root)
        .map_err(|e| format!("save state: {e:?}"))?;
    Ok(SessionFrame {
        package: info.package,
        activity,
        text: result.text,
        generation,
        svg,
    })
}
