//! Exercises the real, checked-in APK through the public Rust runtime.
//! Calling a static DEX method is not Android installation or UI launch.
use a64_runtime::{apk, dex, dex_vm};
use std::{fs, path::Path};

const CLASS: &str = "Lcom/example/smoke/Smoke;";

fn fixture() -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/smoke/smoke.apk");
    fs::read(&path).unwrap_or_else(|e| panic!("read example APK {}: {e}", path.display()))
}

#[test]
fn answer_from_packaged_bytecode_is_42() {
    let package = fixture();
    let bytes = apk::extract_classes_dex(&package).expect("extract stored classes.dex");
    let method = dex::find_static_i32_method(bytes, CLASS, "answer").expect("find answer()I");
    assert_eq!(
        dex_vm::run(method.registers, &method.code, 1024).unwrap(),
        42
    );
}

#[test]
fn absent_method_and_class_are_not_substituted() {
    let package = fixture();
    let bytes = apk::extract_classes_dex(&package).unwrap();
    assert!(dex::find_static_i32_method(bytes, CLASS, "absent").is_err());
    assert!(dex::find_static_i32_method(bytes, "Lcom/example/smoke/Missing;", "answer").is_err());
}

#[test]
fn incomplete_download_is_rejected_as_an_archive() {
    let package = fixture();
    assert!(!package.is_empty());
    assert!(apk::extract_classes_dex(&package[..package.len() / 2]).is_err());
}

#[test]
fn too_small_a_fuel_budget_does_not_return_a_result() {
    let package = fixture();
    let bytes = apk::extract_classes_dex(&package).unwrap();
    let method = dex::find_static_i32_method(bytes, CLASS, "answer").unwrap();
    // This fixture computes 6 * 7 before returning; one instruction is insufficient.
    assert!(matches!(
        dex_vm::run(method.registers, &method.code, 1),
        Err(dex_vm::DexVmError::BudgetExhausted { .. })
    ));
    // A previous out-of-fuel call must not leave behind guest state.
    assert_eq!(
        dex_vm::run(method.registers, &method.code, 1024).unwrap(),
        42
    );
}
