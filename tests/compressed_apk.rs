use a64_runtime::{apk, apk_inventory, ui_preview};
use std::borrow::Cow;

const STORE: &[u8] = include_bytes!("../fixtures/textview/textview.apk");
const DEFLATE: &[u8] = include_bytes!("../fixtures/compressed/textview-deflate.apk");

#[test]
fn compressed_apk_renders_the_same_guest_frame() {
    let inventory = apk_inventory::inspect_inventory(DEFLATE).unwrap();
    assert_eq!(inventory.compressed_entry_count, 2);
    let stored = ui_preview::render_apk(STORE, 7).unwrap();
    let compressed = ui_preview::render_apk(DEFLATE, 7).unwrap();
    assert_eq!(compressed, stored);
    assert_eq!(compressed.text, "Hello from APK");
}

#[test]
fn checked_members_match_without_copying_stored_entries() {
    let one = apk::read_manifest(STORE).unwrap();
    let two = apk::read_manifest(DEFLATE).unwrap();
    assert!(matches!(one, Cow::Borrowed(_)));
    assert!(matches!(two, Cow::Owned(_)));
    assert_eq!(one, two);
    assert_eq!(
        apk::read_classes_dex(STORE).unwrap(),
        apk::read_classes_dex(DEFLATE).unwrap()
    );
    assert!(apk::extract_classes_dex(DEFLATE).is_err());
}
