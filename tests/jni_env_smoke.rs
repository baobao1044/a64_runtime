// End-to-end through the public facade, using independently assembled ELF inputs.
use a64_runtime::jni_env_smoke::run_fixture;

const JNI_ENV_ELF: &[u8] = include_bytes!("../fixtures/jni_env/libjnienv.so");
const OTHER_ELF: &[u8] = include_bytes!("../fixtures/jni/libnativefixture.so");

#[test]
fn owned_elf_calls_get_version_once_and_returns_after_exactly_eight_guest_ops() {
    for budget in [8, 64] {
        let report = run_fixture(JNI_ENV_ELF, budget).expect("real GetVersion fixture must return");
        let version: u32 = report.version;
        assert_eq!(version, 0x0001_0006);
        assert_eq!(report.retired, 8);
        assert_eq!(report.callbacks, 1);
    }
}

#[test]
fn insufficient_guest_budget_never_completes_the_round_trip() {
    for budget in 0..8 {
        assert!(
            run_fixture(JNI_ENV_ELF, budget).is_err(),
            "completed early at {budget}"
        );
    }
}

#[test]
fn a_valid_but_different_owned_elf_without_required_export_is_rejected() {
    assert!(
        run_fixture(OTHER_ELF, 64).is_err(),
        "silently accepted the wrong ELF export"
    );
}
