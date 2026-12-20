//! Owned APK proof: verified APK -> bounded DEX native call -> ARM64 JNI export
//! -> eager PLT -> second ARM64 library. No real Android JNI environment.
use crate::{apk, function_import_exec, jni_smoke, verified_splits};

const PACKAGE: &str = "com.example.nativefixture";
const CONSUMER_BASE: u64 = 0x4000_0000;
const PROVIDER_BASE: u64 = 0x4010_0000;

pub fn run(apk_bytes: &[u8], native_budget: u64) -> Result<jni_smoke::JniSmoke, String> {
    let set = verified_splits::inspect_verified_set(&[apk_bytes])
        .map_err(|e| format!("verified APK: {e}"))?;
    if set.metadata.package != PACKAGE {
        return Err("unauthorized package for owned signed JNI fixture profile".into());
    }
    let dex = apk::read_classes_dex(apk_bytes).map_err(|e| format!("DEX archive: {e:?}"))?;
    let argument = jni_smoke::decode_caller(dex.as_ref())?;
    let (consumer, provider) =
        apk::read_jni_plt_libraries(apk_bytes).map_err(|e| format!("library archive: {e:?}"))?;
    let run = function_import_exec::run_jni_function_import(
        consumer.as_ref(),
        CONSUMER_BASE,
        provider.as_ref(),
        PROVIDER_BASE,
        argument,
        native_budget,
    )
    .map_err(|e| format!("guest JNI PLT: {e:?}"))?;
    Ok(jni_smoke::JniSmoke {
        argument,
        result: run.value as i32,
        native_instructions: run.guest_steps,
    })
}
