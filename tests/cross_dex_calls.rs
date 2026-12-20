//! Exercise the public apk-dex command with real D8-compiled multidex APKs.
use a64_runtime::{apk::read_dex_member, dex::defines_class};
use std::{
    path::Path,
    process::{Command, Output},
};

const ENTRY: &str = "Lcom/example/cross/Entry;";
const HELPER: &str = "Lcom/example/cross/Helper;";
const APK_42: &[u8] = include_bytes!("../fixtures/cross-dex/cross-42.apk");
const APK_99: &[u8] = include_bytes!("../fixtures/cross-dex/cross-99.apk");
const REVERSED: &[u8] = include_bytes!("../fixtures/cross-dex/cross-reverse.apk");

fn apk_dex(apk: &str, class: &str, method: &str) -> Output {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures/cross-dex")
        .join(apk);
    Command::new(env!("CARGO_BIN_EXE_a64_runtime"))
        .arg("apk-dex")
        .arg(path)
        .args([class, method])
        .output()
        .expect("start the runtime binary built by Cargo")
}

fn assert_answer(apk: &str, ordinal: u32, class: &str, method: &str, expected: i32) {
    let run = apk_dex(apk, class, method);
    assert!(
        run.status.success(),
        "{apk}: {}",
        String::from_utf8_lossy(&run.stderr),
    );
    let output = String::from_utf8(run.stdout).unwrap();
    for field in [
        format!("ordinal={ordinal}"),
        format!("method={class}->{method}()I"),
        format!("result={expected}"),
    ] {
        assert!(
            output.split_whitespace().any(|token| token == field),
            "{apk}: missing {field:?} in {output:?}",
        );
    }
}

// These generated fixtures are canonical, comment-free ZIPs with a local
// header at byte zero. Inspect the order independently of our APK parser.
fn first_local_and_central_names(apk: &[u8]) -> (&[u8], &[u8]) {
    assert_eq!(&apk[..4], b"PK\x03\x04");
    let local_len = u16::from_le_bytes(apk[26..28].try_into().unwrap()) as usize;
    let end = &apk[apk.len() - 22..];
    assert_eq!(&end[..4], b"PK\x05\x06");
    let central_offset = u32::from_le_bytes(end[16..20].try_into().unwrap()) as usize;
    let central = &apk[central_offset..];
    assert_eq!(&central[..4], b"PK\x01\x02");
    let central_len = u16::from_le_bytes(central[28..30].try_into().unwrap()) as usize;
    (&apk[30..30 + local_len], &central[46..46 + central_len])
}

#[test]
fn call_target_is_defined_only_in_secondary_dex() {
    let primary = read_dex_member(APK_42, 1).unwrap();
    let secondary = read_dex_member(APK_42, 2).unwrap();
    assert!(defines_class(primary.as_ref(), ENTRY).unwrap());
    assert!(!defines_class(primary.as_ref(), HELPER).unwrap());
    assert!(defines_class(secondary.as_ref(), HELPER).unwrap());
    assert!(!defines_class(secondary.as_ref(), ENTRY).unwrap());
    assert_eq!(read_dex_member(APK_99, 1).unwrap(), primary);
    assert_ne!(read_dex_member(APK_99, 2).unwrap(), secondary);
    assert_eq!(read_dex_member(REVERSED, 1).unwrap(), primary);
    assert_eq!(read_dex_member(REVERSED, 2).unwrap(), secondary);
    let manifest: &[u8] = b"AndroidManifest.xml";
    let secondary_name: &[u8] = b"classes2.dex";
    assert_eq!(first_local_and_central_names(APK_42), (manifest, manifest));
    assert_eq!(
        first_local_and_central_names(REVERSED),
        (secondary_name, secondary_name),
    );
}

#[test]
fn changing_only_secondary_dex_changes_the_callers_result() {
    assert_answer("cross-42.apk", 1, ENTRY, "answer", 42);
    assert_answer("cross-99.apk", 1, ENTRY, "answer", 99);
}

#[test]
fn reversed_zip_order_does_not_change_cross_dex_resolution() {
    assert_answer("cross-reverse.apk", 1, ENTRY, "answer", 42);
}

#[test]
fn direct_secondary_method_uses_its_own_dex_tables() {
    assert_answer("cross-99.apk", 2, HELPER, "value", 99);
}
