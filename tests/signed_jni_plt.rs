#![cfg(windows)]
use a64_runtime::{signed_jni_plt, verified_splits};
use std::{path::Path, process::Command};

const A: &[u8] = include_bytes!("../fixtures/signed_jni_plt/jni-plt-42.apk");
const B: &[u8] = include_bytes!("../fixtures/signed_jni_plt/jni-plt-99.apk");
const WRONG: &[u8] = include_bytes!("../fixtures/signed_jni_plt/jni-plt-wrong-symbol.apk");

#[test]
fn signed_d8_native_call_crosses_real_plt_into_packaged_provider() {
    for (apk, expected) in [(A, 42), (B, 99)] {
        let run = signed_jni_plt::run(apk, 12).unwrap();
        assert_eq!(run.argument, 37);
        assert_eq!(run.result, expected);
        assert_eq!(run.native_instructions, 12);
    }
}

#[test]
fn signed_non_jni_symbol_and_a_short_native_budget_do_not_return() {
    assert!(verified_splits::inspect_verified_set(&[WRONG]).is_ok());
    let error = signed_jni_plt::run(WRONG, 12).unwrap_err();
    assert!(error.starts_with("guest JNI PLT:"), "{error}");
    let budget = signed_jni_plt::run(A, 11).unwrap_err();
    assert!(budget.contains("Budget"), "{budget}");
}

#[test]
fn windows_cli_verifies_and_executes_the_owned_apk() {
    let apk = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/signed_jni_plt/jni-plt-99.apk");
    let run = Command::new(env!("CARGO_BIN_EXE_a64_runtime"))
        .arg("jni-plt-verified")
        .arg(apk)
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(String::from_utf8_lossy(&run.stdout).contains("argument=37 result=99 guest_steps=12"));
}
