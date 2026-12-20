use a64_runtime::{
    classpath::find_unit,
    dex::find_static_i32_method,
    dex_scalar_cfg::{ScalarError, ScalarProgram, ScalarRun},
};
use std::{path::Path, process::Command};

const APC: &[u8] = include_bytes!("../fixtures/dex_shared/decoder-variants.apk");
const CLASS: &str = "Lcom/example/dexshared/Branches;";

#[test]
fn ordinary_d8_branches_use_one_verified_runner() {
    let unit = find_unit(APC, CLASS).unwrap();
    for (method, expected, steps) in [
        ("countUp", 42, 35),
        ("countDown", 42, 43),
        ("control", -17, 20),
    ] {
        let dex = find_static_i32_method(&unit.bytes, CLASS, method).unwrap();
        let program = ScalarProgram::build(dex.registers, &dex.code).unwrap();
        assert_eq!(
            program.run(steps),
            Ok(ScalarRun {
                value: expected,
                guest_steps: steps
            }),
            "{method}"
        );
        assert!(
            matches!(program.run(steps - 1), Err(ScalarError::Fuel { .. })),
            "{method}"
        );
    }
}

#[test]
fn cli_executes_another_d8_control_flow_shape() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/dex_shared/decoder-variants.apk");
    let result = Command::new(env!("CARGO_BIN_EXE_a64_runtime"))
        .arg("apk-dex-cfg")
        .arg(path)
        .args([CLASS, "countDown"])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(String::from_utf8_lossy(&result.stdout).contains("result=42 guest_steps=43"));
}
