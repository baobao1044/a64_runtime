use a64_runtime::apk_exec_probe::run_apk_probe;
use std::{env, fs};

const PACKAGE: &str = "org.a64runtime.wideresult";
const CLASS: &str = "Lorg/a64runtime/wideresult/WideActivity;";
const EXPECTED: &str = "14119469778|-11650333998|-14|3:1234567890|-3:1234567890|-12";

#[test]
#[ignore = "requires the separately frozen owned D8 component test fixture"]
fn compiled_owned_wide_result() {
    let path = env::var_os("A64_WAVE67_DALVIK_COMPONENT").expect("run the pinned component driver");
    assert!(fs::metadata(&path).unwrap().len() <= 100 * 1024);
    let code = fs::read(path).unwrap();
    let return_pc: usize = env::var("A64_WAVE67_RELAY_PC").unwrap().parse().unwrap();

    // No injected result: the existing development probe runs the compiler
    // output through guest reading(II)J and relay(II)J to the modeled TextView.
    let run = run_apk_probe(&code, 256).unwrap();
    assert_eq!(run.package, PACKAGE);
    assert_eq!(run.launcher, "org.a64runtime.wideresult.WideActivity");
    assert!(run.stop.is_none(), "{:?}", run.stop);
    assert_eq!(run.ui_text.as_deref(), Some(EXPECTED));
    println!("WAVE67_DALVIK text={} steps={}", run.ui_text.unwrap(), run.executed_steps);

    // Use the real disassembled return-wide offset, not a guessed opcode/PC.
    // All runs start a fresh probe VM; this proves no publication before the
    // stopped instruction, not rollback of a persistent Activity session.
    let mut observed = None;
    for fuel in 1..run.executed_steps {
        let bounded = run_apk_probe(&code, fuel).unwrap();
        if bounded.stop.as_ref().is_some_and(|stop| {
            stop.class == CLASS && stop.method == "relay(II)J" && stop.pc == return_pc
                && stop.reason == "instruction budget exhausted"
        }) {
            assert_eq!(bounded.executed_steps, fuel);
            assert!(bounded.ui_text.is_none());
            observed = Some(fuel);
            break;
        }
    }
    let fuel = observed.expect("fixture did not reach the precise return-wide fuel stop");
    let fresh = run_apk_probe(&code, 256).unwrap();
    assert!(fresh.stop.is_none());
    assert_eq!(fresh.ui_text.as_deref(), Some(EXPECTED));
    println!("WAVE67_FUEL no output before return-wide, fresh same-byte replay passed; budget={fuel} pc={return_pc}");
}
