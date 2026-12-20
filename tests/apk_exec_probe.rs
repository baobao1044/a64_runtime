use a64_runtime::apk_exec_probe::run_apk_probe;

#[test]
fn executes_owned_textview_and_multidex_resource_apks() {
    let literal = include_bytes!("../fixtures/portable_android_view/portable-view-literal-v2.apk");
    let r = run_apk_probe(literal, 4096).unwrap();
    assert!(r.stop.is_none(), "unexpected stop: {:?}", r.stop);
    assert_eq!(r.dex_units, 1);
    assert_eq!(r.launcher_unit, 1);
    assert!(r.executed_steps > 0);
    assert_eq!(r.ui_text.as_deref(), Some("Chào thế giới ☀ <tag>& \"7R\""));
    let svg = r.render_svg().unwrap().unwrap();
    assert!(svg.contains("&lt;tag&gt;&amp;"));

    let multi = include_bytes!(
        "../fixtures/portable_android_view/portable-view-resource-a-multidex-v2.apk"
    );
    let r2 = run_apk_probe(multi, 4096).unwrap();
    assert!(r2.stop.is_none(), "unexpected stop: {:?}", r2.stop);
    assert_eq!(r2.dex_units, 2);
    assert_eq!(r2.launcher_unit, 2);
    assert_eq!(r2.ui_text.as_deref(), Some("Café 58 ☀ <a>& A"));

    let btn = include_bytes!("../fixtures/portable_button/portable-button-taps-v2.apk");
    let r3 = run_apk_probe(btn, 4096).unwrap();
    assert_eq!(r3.ui_text.as_deref(), Some("0 · Chờ <tap>&"));
}

#[test]
fn fuel_limit_stops_without_ui_output() {
    let literal = include_bytes!("../fixtures/portable_android_view/portable-view-literal-v2.apk");
    let r = run_apk_probe(literal, 1).unwrap();
    assert_eq!(r.executed_steps, 1);
    assert!(r.ui_text.is_none());
    assert!(r.stop.unwrap().reason.contains("budget"));
}
