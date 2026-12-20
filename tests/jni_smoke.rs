use a64_runtime::jni_smoke;

const APK: &[u8] = include_bytes!("../fixtures/jni_apk/jni-smoke.apk");

#[test]
fn apk_dex_native_leaf_returns_42() {
    let report = jni_smoke::run(APK, 2).unwrap();
    assert_eq!((report.argument, report.result), (37, 42));
    if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        assert_eq!(report.native_instructions, 1);
    }
}

#[test]
fn insufficient_guest_budget_fails_before_return() {
    assert!(jni_smoke::run(APK, 1).is_err());
    assert!(jni_smoke::run(APK, 0).is_err());
}

#[test]
fn another_owned_apk_does_not_bind_to_native_fixture() {
    let other = include_bytes!("../fixtures/smoke/smoke.apk");
    assert!(jni_smoke::run(other, 2).is_err());
}
