//! End-to-end portable text checks with normal SDK/D8 owned APKs.
use a64_runtime::{
    apk, apk_label, apk_v2_digest,
    portable_dex_worker::{PortableTextFrame, render_manifest_text},
};

const LITERAL: &[u8] =
    include_bytes!("../fixtures/portable_android_view/portable-view-literal-v2.apk");
const A: &[u8] =
    include_bytes!("../fixtures/portable_android_view/portable-view-resource-a-v2.apk");
const B: &[u8] =
    include_bytes!("../fixtures/portable_android_view/portable-view-resource-b-v2.apk");
const WRONG: &[u8] =
    include_bytes!("../fixtures/portable_android_view/portable-view-wrong-resource-v2.apk");
const UNATTACHED: &[u8] =
    include_bytes!("../fixtures/portable_android_view/portable-view-nonattached-v2.apk");

fn frame(archive: &[u8], fuel: u64) -> Result<PortableTextFrame, String> {
    render_manifest_text(archive, &apk_v2_digest::sha256(archive).unwrap(), fuel)
}

#[test]
fn ordinary_dex_string_flows_to_the_attached_text_node_and_is_escaped() {
    let svg = frame(LITERAL, 1024).unwrap();
    assert!(
        svg.svg
            .contains("Ch\u{e0}o th\u{1ebf} gi\u{1edb}i \u{2600} &lt;tag&gt;&amp; &quot;7R&quot;")
    );
    assert!(!svg.svg.contains("<tag>"));
    assert_eq!(svg.svg.matches("<text ").count(), 2);
    assert!(svg.steps > 0);
    assert_eq!(frame(LITERAL, svg.steps).unwrap(), svg);
    assert!(frame(LITERAL, svg.steps - 1).unwrap_err().contains("Fuel"));
}

#[test]
fn same_guest_code_uses_the_packages_own_default_resource_not_the_manifest_label() {
    assert_eq!(
        apk::read_classes_dex(A).unwrap(),
        apk::read_classes_dex(B).unwrap()
    );
    assert_eq!(
        apk::read_manifest(A).unwrap(),
        apk::read_manifest(B).unwrap()
    );
    assert_ne!(
        apk::read_resource_table(A).unwrap(),
        apk::read_resource_table(B).unwrap()
    );
    let (decoy_id, decoy) = apk_label::read_application_label(A).unwrap();
    assert_eq!(
        apk_label::read_application_label(B).unwrap(),
        (decoy_id, decoy.clone())
    );
    let a = frame(A, 1024).unwrap();
    let b = frame(B, 1024).unwrap();
    assert_eq!(a.steps, b.steps);
    assert_eq!(a.launcher_unit, b.launcher_unit);
    assert!(a.svg.contains("Caf\u{e9} 58 \u{2600} &lt;a&gt;&amp; A"));
    assert!(b.svg.contains("Ch\u{e0}o 73 \u{2602} &lt;b&gt;&amp; B"));
    assert!(!a.svg.contains(&decoy));
    assert!(!b.svg.contains(&decoy));
    assert_eq!(frame(A, a.steps).unwrap(), a);
    assert_eq!(frame(B, b.steps).unwrap(), b);
    for (archive, steps) in [(A, a.steps), (B, b.steps)] {
        assert!(frame(archive, steps - 1).unwrap_err().contains("Fuel"));
    }
}

#[test]
fn signed_missing_resource_and_detached_text_never_produce_a_frame() {
    assert!(frame(WRONG, 1024).unwrap_err().contains("InvalidResource"));
    assert!(
        frame(UNATTACHED, 1024)
            .unwrap_err()
            .contains("MissingAttachment")
    );
}

#[test]
fn a_different_valid_archive_pin_is_not_authorization_to_render() {
    let pin = apk_v2_digest::sha256(A).unwrap();
    assert!(
        render_manifest_text(B, &pin, 1024)
            .unwrap_err()
            .contains("authorized byte pin")
    );
}

#[test]
fn authentic_resource_activity_remains_the_launcher_in_secondary_dex() {
    const MA: &[u8] = include_bytes!(
        "../fixtures/portable_android_view/portable-view-resource-a-multidex-v2.apk"
    );
    const MB: &[u8] = include_bytes!(
        "../fixtures/portable_android_view/portable-view-resource-b-multidex-v2.apk"
    );
    assert_eq!(
        apk::read_classes_dex(MA).unwrap(),
        apk::read_classes_dex(MB).unwrap()
    );
    assert_ne!(
        apk::read_classes_dex(MA).unwrap(),
        apk::read_classes_dex(A).unwrap()
    );
    for (single, multi) in [(A, MA), (B, MB)] {
        assert_eq!(
            apk::read_classes_dex(single).unwrap(),
            apk::read_dex_member(multi, 2).unwrap()
        );
        let one = frame(single, 1024).unwrap();
        let two = frame(multi, 1024).unwrap();
        assert_eq!((one.launcher_unit, one.dex_units), (1, 1));
        assert_eq!((two.launcher_unit, two.dex_units), (2, 2));
        assert_eq!(one.steps, two.steps);
        assert_eq!(one.svg, two.svg);
    }
}
