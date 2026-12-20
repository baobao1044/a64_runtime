//! Headless harness for one first-party Activity fixture. Not the Android framework.
use crate::{apk, dex, lifecycle_vm, manifest};

#[derive(Debug, PartialEq, Eq)]
pub struct LaunchReport {
    pub package: String,
    pub activity: String,
}

#[derive(Debug)]
pub enum LaunchError {
    ManifestArchive(apk::ApkError),
    Manifest(manifest::ManifestError),
    NoLauncher,
    DexArchive(apk::ApkError),
    Dex(dex::DexError),
    Constructor(lifecycle_vm::LifecycleVmError),
    OnCreate(lifecycle_vm::LifecycleVmError),
}

pub fn launch(apk: &[u8], budget_per_method: u64) -> Result<LaunchReport, LaunchError> {
    let xml = apk::read_manifest(apk).map_err(LaunchError::ManifestArchive)?;
    let info = manifest::inspect_manifest(xml.as_ref()).map_err(LaunchError::Manifest)?;
    let activity = info.launcher.ok_or(LaunchError::NoLauncher)?;
    let class = format!("L{};", activity.replace('.', "/"));
    let data = apk::read_classes_dex(apk).map_err(LaunchError::DexArchive)?;
    let methods = dex::find_activity_lifecycle(data.as_ref(), &class).map_err(LaunchError::Dex)?;
    use lifecycle_vm::Phase;
    lifecycle_vm::run(
        Phase::Constructor,
        methods.constructor.registers,
        methods.constructor.incoming,
        &methods.constructor.code,
        methods.super_ctor,
        budget_per_method,
    )
    .map_err(LaunchError::Constructor)?;
    lifecycle_vm::run(
        Phase::OnCreate,
        methods.on_create.registers,
        methods.on_create.incoming,
        &methods.on_create.code,
        methods.super_on_create,
        budget_per_method,
    )
    .map_err(LaunchError::OnCreate)?;
    Ok(LaunchReport {
        package: info.package,
        activity,
    })
}
