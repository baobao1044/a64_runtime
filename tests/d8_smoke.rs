//! Regression gate for the checked-in, unmodified D8 output. No JDK/SDK needed to run it.
use std::{path::Path, process::Command};

const CLASS: &str = "Lcom/example/standard/Smoke;";

fn apk_dex(method: &str) -> std::process::Output {
    let apk = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/standard/standard-smoke.apk");
    Command::new(env!("CARGO_BIN_EXE_a64_runtime"))
        .arg("apk-dex")
        .arg(apk)
        .args([CLASS, method])
        .output()
        .expect("start the runtime binary built by Cargo")
}

#[test]
fn d8_generated_methods_match_the_jvm_oracle() {
    for (method, expected) in [("answer", 42), ("control", -17)] {
        let run = apk_dex(method);
        assert!(
            run.status.success(),
            "{}",
            String::from_utf8_lossy(&run.stderr)
        );
        let output = String::from_utf8(run.stdout).unwrap();
        for field in [
            "ordinal=1".to_owned(),
            format!("method={CLASS}->{method}()I"),
            format!("result={expected}"),
        ] {
            assert!(
                output.split_whitespace().any(|token| token == field),
                "{output}"
            );
        }
    }
}

#[test]
fn unknown_d8_method_does_not_return_an_answer() {
    let run = apk_dex("absent");
    assert!(!run.status.success());
    assert!(!String::from_utf8_lossy(&run.stdout).contains("result="));
}
