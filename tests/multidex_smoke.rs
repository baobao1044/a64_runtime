use a64_runtime::{
    apk::read_dex_member,
    classpath::{ClassPathError, find_unit},
    dex::defines_class,
    ui_preview::{PreviewError, render_apk},
    ui_vm::UiError,
};

const MULTIDEX: &[u8] = include_bytes!("../fixtures/multidex/multidex-textview.apk");
const DUPLICATE: &[u8] = include_bytes!("../fixtures/multidex/duplicate-class.apk");
const MAIN: &str = "Lcom/example/textview/MainActivity;";
const SMOKE: &str = "Lcom/example/smoke/Smoke;";

#[test]
fn classpath_selects_the_dex_that_defines_the_class() {
    let primary = read_dex_member(MULTIDEX, 1).unwrap();
    let secondary = read_dex_member(MULTIDEX, 2).unwrap();
    assert!(!defines_class(&primary, MAIN).unwrap());
    assert!(defines_class(&secondary, MAIN).unwrap());
    assert!(defines_class(&primary, SMOKE).unwrap());
    assert!(!defines_class(&secondary, SMOKE).unwrap());

    let main = find_unit(MULTIDEX, MAIN).unwrap();
    assert_eq!((main.ordinal, main.bytes.as_ref()), (2, secondary.as_ref()));
    let smoke = find_unit(MULTIDEX, SMOKE).unwrap();
    assert_eq!((smoke.ordinal, smoke.bytes.as_ref()), (1, primary.as_ref()));
}

#[test]
fn render_executes_secondary_launcher_with_guest_budget() {
    assert!(matches!(
        render_apk(MULTIDEX, 6),
        Err(PreviewError::Ui(UiError::Budget { .. }))
    ));
    let frame = render_apk(MULTIDEX, 7).unwrap();
    assert_eq!(frame.dex_ordinal, 2);
    assert_eq!(frame.package, "com.example.textview");
    assert_eq!(frame.activity, "com.example.textview.MainActivity");
    assert_eq!(frame.text, "Hello from APK");
    assert!(frame.svg.contains(">Hello from APK</text>"));
}

#[test]
fn unknown_class_is_not_satisfied_by_an_arbitrary_dex() {
    assert_eq!(
        find_unit(MULTIDEX, "Lcom/example/textview/NotHere;"),
        Err(ClassPathError::ClassNotFound)
    );
}

#[test]
fn duplicated_launcher_produces_neither_winner_nor_frame() {
    assert_eq!(
        find_unit(DUPLICATE, MAIN),
        Err(ClassPathError::DuplicateClass)
    );
    assert!(matches!(
        render_apk(DUPLICATE, 7),
        Err(PreviewError::ClassPath(ClassPathError::DuplicateClass))
    ));
}
