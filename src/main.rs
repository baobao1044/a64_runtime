use a64_runtime::{apk, decode, dex, dex_vm, native, reference};
use std::error::Error;
use std::io::Read;

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args_os().skip(1);
    let first = args.next();
    if first.as_deref() == Some(std::ffi::OsStr::new("apk-splits")) {
        return inspect_split_paths(args, false);
    }
    if first.as_deref() == Some(std::ffi::OsStr::new("apk-splits-verified")) {
        return inspect_split_paths(args, true);
    }
    if first.as_deref() == Some(std::ffi::OsStr::new("apk-split-dex-verified")) {
        return run_signed_dex_paths(args);
    }
    if first.as_deref() == Some(std::ffi::OsStr::new("apk-split-asset-verified")) {
        return read_signed_asset_paths(args);
    }
    if first.as_deref() == Some(std::ffi::OsStr::new("apk-shader-source-verified")) {
        return read_signed_shader_paths(args);
    }
    if first.as_deref() == Some(std::ffi::OsStr::new("apk-run-ui")) {
        return run_apk_ui_cmd(args);
    }
    if args.len() > 3 {
        return Err("too many arguments".into());
    }
    match (first, args.next(), args.next(), args.next()) {
        (None, None, None, None) => arm_smoke(),
        (Some(cmd), Some(path), Some(input), fuel)
            if cmd == "apk-run-dex-portable-verified"
                || cmd == "apk-portable-unsupported-verified"
                || cmd == "apk-run-dex-fields-verified" =>
        {
            use a64_runtime::portable_dex_worker::Task;
            let task = if cmd == "apk-run-dex-portable-verified" { Task::Run }
                else if cmd == "apk-run-dex-fields-verified" { Task::Fields }
                else { Task::UnsupportedControl };
            run_portable_fixture(std::path::Path::new(&path), &input, fuel.as_deref(), task)
        }
        (Some(cmd), Some(path), fuel, None) if cmd == "apk-run-dex-activity-verified" => {
            run_portable_activity_fixture(std::path::Path::new(&path), fuel.as_deref())
        }
        (Some(cmd), Some(path), fuel, None) if cmd == "apk-run-dex-multidex-verified" => {
            run_portable_multidex_fixture(std::path::Path::new(&path), fuel.as_deref())
        }
        (Some(cmd), Some(path), Some(pin), fuel) if cmd == "apk-portable-text-verified" => {
            run_portable_text_fixture(std::path::Path::new(&path), &pin, fuel.as_deref())
        }
        (Some(cmd), Some(path), Some(pin), fuel) if cmd == "apk-portable-input-verified" => {
            let pin = parse_portable_text_sha(&pin)?;
            let fuel = portable_fuel(fuel.as_deref())?;
            let archive = read_portable_archive(std::path::Path::new(&path))?;
            a64_runtime::portable_input_worker::serve(
                &archive,
                &pin,
                fuel,
                std::io::stdin().lock(),
                std::io::stdout().lock(),
            )
            .map_err(Into::into)
        }
        (Some(cmd), Some(path), None, None) if cmd == "apk-run-probe" => {
            run_apk_probe_cmd(std::path::Path::new(&path), None, None)
        }
        (Some(cmd), Some(path), Some(arg2), None) if cmd == "apk-run-probe" => {
            if let Ok(fuel) = arg2.to_str().unwrap_or("").parse::<u64>() {
                run_apk_probe_cmd(std::path::Path::new(&path), None, Some(fuel))
            } else {
                run_apk_probe_cmd(
                    std::path::Path::new(&path),
                    Some(std::path::Path::new(&arg2)),
                    None,
                )
            }
        }
        (Some(cmd), Some(path), Some(svg), Some(fuel)) if cmd == "apk-run-probe" => {
            let fuel = fuel
                .to_str()
                .ok_or("invalid probe fuel")?
                .parse::<u64>()?;
            run_apk_probe_cmd(
                std::path::Path::new(&path),
                Some(std::path::Path::new(&svg)),
                Some(fuel),
            )
        }
        (Some(cmd), Some(path), Some(sdk), None) if cmd == "apk-verify-v3" => {
            let sdk = sdk.to_str().ok_or("invalid modeled Android SDK")?.parse::<u32>()?;
            verify_v3_apk(std::path::Path::new(&path), sdk)
        }
        (Some(cmd), Some(path), None, None) if cmd == "apk-smoke" => {
            run_apk_smoke(std::path::Path::new(&path))
        }
        (Some(cmd), Some(path), None, None) if cmd == "elf-smoke" => {
            elf_smoke(std::path::Path::new(&path))
        }
        (Some(cmd), Some(path), None, None) if cmd == "apk-binder-activity-verified" => {
            run_binder_activity_worker(std::path::Path::new(&path), BinderMode::Server)
        }
        (Some(cmd), Some(path), None, None) if cmd == "apk-binder-activity-trace-verified" => {
            run_binder_activity_worker(std::path::Path::new(&path), BinderMode::ServerTrace)
        }
        (Some(cmd), Some(path), None, None) if cmd == "apk-binder-client-verified" => {
            run_binder_activity_worker(std::path::Path::new(&path), BinderMode::Client)
        }
        (Some(cmd), Some(path), None, None) if cmd == "apk-binder-ui-verified" => {
            run_binder_activity_worker(std::path::Path::new(&path), BinderMode::Ui)
        }
        (Some(cmd), Some(path), None, None) if cmd == "apk-service-worker-verified" => {
            run_private_service_worker(std::path::Path::new(&path))
        }
        (Some(cmd), Some(path), None, None) if cmd == "apk-resource-label" => {
            inspect_resource_label(std::path::Path::new(&path))
        }
        (Some(cmd), Some(path), None, None) if cmd == "apk-manifest" => {
            inspect_apk_manifest(std::path::Path::new(&path))
        }
        (Some(cmd), Some(path), None, None) if cmd == "apk-lifecycle" => {
            launch_smoke(std::path::Path::new(&path))
        }
        (Some(cmd), Some(path), Some(output), None) if cmd == "apk-preview" => {
            preview_apk(std::path::Path::new(&path), std::path::Path::new(&output), false)
        }
        (Some(cmd), Some(path), Some(output), None) if cmd == "apk-preview-verified" => {
            preview_apk(std::path::Path::new(&path), std::path::Path::new(&output), true)
        }
        (Some(cmd), Some(path), None, None) if cmd == "elf-state" => {
            elf_state_smoke(std::path::Path::new(&path))
        }
        (Some(cmd), Some(path), fuel, None) if cmd == "elf-dbt" => {
            elf_dbt_smoke(std::path::Path::new(&path), fuel.as_deref())
        }
        (Some(cmd), Some(path), None, None) if cmd == "apk-inventory" => {
            apk_inventory_smoke(std::path::Path::new(&path))
        }
        (Some(cmd), Some(path), None, None) if cmd == "jni-smoke" => {
            jni_fixture(std::path::Path::new(&path))
        }
        (Some(cmd), Some(path), Some(peer), None) if cmd == "apk-loopback-tcp-verified" => {
            let peer = peer.to_str().ok_or("invalid fixture reply")?.parse::<u8>()?;
            signed_loopback_tcp_apk(std::path::Path::new(&path), peer)
        }
        (Some(cmd), Some(path), Some(peer), None) if cmd == "apk-loopback-verified" => {
            let peer = peer.to_str().ok_or("invalid fixture reply")?.parse::<u8>()?;
            signed_loopback_apk(std::path::Path::new(&path), peer)
        }
        (Some(cmd), Some(path), None, None) if cmd == "apk-click-session-verified" => {
            click_session_apk(std::path::Path::new(&path))
        }
        (Some(cmd), Some(path), None, None) if cmd == "apk-click-arg-jni-verified" => {
            click_arg_jni_apk(std::path::Path::new(&path))
        }
        (Some(cmd), Some(path), None, None) if cmd == "apk-click-jni-verified" => {
            click_jni_apk(std::path::Path::new(&path))
        }
        (Some(cmd), Some(path), None, None) if cmd == "apk-click-cfg-verified" => {
            generic_click_apk(std::path::Path::new(&path))
        }
        (Some(cmd), Some(path), None, None) if cmd == "apk-click-verified" => {
            click_apk(std::path::Path::new(&path))
        }
        (Some(cmd), Some(apk), Some(frame), None) if cmd == "apk-ui-jni-verified" => {
            signed_ui_jni_apk(std::path::Path::new(&apk), std::path::Path::new(&frame))
        }
        (Some(cmd), Some(path), None, None) if cmd == "elf-tls-smoke" => {
            elf_tls_smoke(std::path::Path::new(&path))
        }
        (Some(cmd), Some(path), None, None) if cmd == "jni-plt-verified" => {
            jni_plt_apk(std::path::Path::new(&path))
        }
        (Some(cmd), Some(path), None, None) if cmd == "jni-env-smoke" => {
            jni_env_fixture(std::path::Path::new(&path))
        }
        (Some(cmd), Some(path), Some(root), Some(output)) if cmd == "apk-session" => {
            session_fixture(std::path::Path::new(&path), std::path::Path::new(&root), std::path::Path::new(&output))
        }
        (Some(cmd), Some(path), None, None) if cmd == "apk-heartbeat" => {
            heartbeat_apk(std::path::Path::new(&path))
        }
        (Some(cmd), Some(path), Some(class), Some(method)) if cmd == "apk-dex-cfg" => {
            run_dex_cfg(
                std::path::Path::new(&path),
                class.to_str().ok_or("invalid class")?,
                method.to_str().ok_or("invalid method name")?,
            )
        }
        (Some(cmd), Some(path), Some(class), Some(method)) if cmd == "apk-dex" => {
            run_dex_method(std::path::Path::new(&path), class.to_str().ok_or("invalid class")?, method.to_str().ok_or("invalid method name")?)
        }
        _ => Err("usage: a64_runtime [apk-run-ui <file.apk> [out.bmp] [fuel] [--headless] | apk-run-probe <file.apk> [out.svg] [fuel] | apk-verify-v3 <fixture.apk> <sdk> | apk-smoke <fixture.apk> | elf-tls-smoke <fixture.elf> | elf-smoke <fixture.elf> | apk-manifest <fixture.apk> | apk-resource-label <fixture.apk> | apk-service-worker-verified <owned-service.apk> | apk-binder-activity-verified <owned-binder.apk> | apk-binder-activity-trace-verified <owned-binder.apk> | apk-binder-client-verified <owned-binder.apk> | apk-binder-ui-verified <owned-binder-ui.apk> | apk-run-dex-portable-verified <owned.apk> <i32> [fuel] | apk-portable-unsupported-verified <owned-alpha.apk> <i32> [fuel] | apk-run-dex-fields-verified <owned-fields.apk> <i32> [fuel] | apk-run-dex-activity-verified <owned-activity.apk> [fuel] | apk-run-dex-multidex-verified <owned-multidex.apk> [fuel] | apk-portable-text-verified <owned.apk> <sha256> [fuel] | apk-portable-input-verified <owned.apk> <sha256> [boot-fuel] | apk-lifecycle <fixture.apk> | apk-preview <fixture.apk> <frame.svg> | apk-preview-verified <signed-owned.apk> <frame.svg> | elf-state <fixture.elf> | elf-dbt <fixture.elf> [fuel] | apk-inventory <fixture.apk> | jni-smoke <fixture.apk> | apk-loopback-tcp-verified <fixture.apk> <42-or-99> | apk-loopback-verified <fixture.apk> <42-or-99> | apk-click-arg-jni-verified <fixture.apk> | apk-click-jni-verified <fixture.apk> | apk-click-cfg-verified <fixture.apk> | apk-click-verified <fixture.apk> | apk-click-session-verified <fixture.apk> | apk-ui-jni-verified <fixture.apk> <frame.svg> | jni-plt-verified <fixture.apk> | jni-env-smoke <fixture.so> | apk-session <fixture.apk> <state-root> <frame.svg> | apk-splits <base.apk> [split.apk ...] | apk-splits-verified <base.apk> [split.apk ...] | apk-split-dex-verified <class> <method> <base.apk> <feature.apk> | apk-shader-source-verified <leaf> <base.apk> <feature.apk> | apk-split-asset-verified <leaf> <base.apk> [split.apk ...] | apk-heartbeat <fixture.apk> | apk-dex-cfg <fixture.apk> <class> <method> | apk-dex <fixture.apk> <class-descriptor> <method>]".into()),
    }
}

fn run_apk_probe_cmd(
    path: &std::path::Path,
    svg_out: Option<&std::path::Path>,
    fuel: Option<u64>,
) -> Result<(), Box<dyn Error>> {
    use std::io::Write;
    const MAX_APK: u64 = 512 * 1024 * 1024;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_APK + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_APK {
        return Err("probe APK exceeds 512 MiB".into());
    }
    if let Some(out) = svg_out
        && out.extension().and_then(std::ffi::OsStr::to_str) != Some("svg")
    {
        return Err("probe UI output must have .svg extension".into());
    }
    let report = a64_runtime::apk_exec_probe::run_apk_probe(&bytes, fuel.unwrap_or(4096))?;
    println!(
        "package={} launcher={} dex_units={} launcher_unit={} executed_steps={}",
        report.package,
        report.launcher,
        report.dex_units,
        report.launcher_unit,
        report.executed_steps
    );
    println!("super_chain={}", report.super_chain.join(" -> "));
    for call in &report.calls {
        println!("call: {call}");
    }
    if let Some(layout) = report.layout_id {
        println!("ui_layout={layout:#010x}");
    }
    if let Some(tree) = &report.ui_tree {
        println!("ui_tree_root={}", tree.tag);
    }
    if let Some(text) = &report.ui_text {
        println!("ui_text={text:?}");
    }
    if let Some(out) = svg_out {
        if let Some(svg) = report.render_svg()? {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(out)?;
            f.write_all(svg.as_bytes())?;
            println!("svg_written={} (host SVG, not Android UI)", out.display());
        } else {
            println!("svg_skipped=no guest TextView/Button text attached");
        }
    }
    if let Some(stop) = &report.stop {
        println!(
            "status=STOPPED class={} method={} pc={} reason={}",
            stop.class, stop.method, stop.pc, stop.reason
        );
    } else {
        println!("status=COMPLETED");
    }
    Ok(())
}

fn truncate_ascii(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i >= max_chars {
            break;
        }
        out.push(if ch.is_ascii() && !ch.is_ascii_control() {
            ch
        } else {
            ' '
        });
    }
    out
}

fn push_inflated_ui_boxes(
    node: &a64_runtime::axml_layout::InflatedNode,
    id_names: &std::collections::HashMap<u32, String>,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    depth: usize,
    out: &mut Vec<a64_runtime::guest_gles_bridge::UiBox>,
    spinner_anchor: &mut Option<(i32, i32, f32)>,
) {
    use a64_runtime::guest_gles_bridge::UiBox;
    if out.len() >= 32 || depth > 10 || w < 8 || h < 12 {
        return;
    }
    let short_tag = node.tag.rsplit('.').next().unwrap_or(&node.tag);
    let is_button = short_tag.contains("Button");
    let is_input = short_tag.contains("EditText") || short_tag.contains("UrlBar");
    let is_text = short_tag.contains("TextView") || is_input;
    let is_progress = short_tag.contains("ProgressBar");
    let is_image = short_tag.contains("ImageView");
    let is_linear = short_tag.contains("LinearLayout");
    let is_frame_or_rel = short_tag.contains("FrameLayout")
        || short_tag.contains("RelativeLayout")
        || short_tag.contains("ConstraintLayout")
        || short_tag.contains("CoordinatorLayout");

    let is_stub = |c: &a64_runtime::axml_layout::InflatedNode| {
        let st = c.tag.rsplit('.').next().unwrap_or(&c.tag);
        c.children.is_empty()
            && (st.ends_with("ViewStub")
                || st.ends_with("ViewStubCompat")
                || st.ends_with("AsyncViewStub")
                || st == "Barrier"
                || st == "Guideline"
                || st == "Space")
    };
    let is_zero_scrim = |c: &a64_runtime::axml_layout::InflatedNode| {
        let st = c.tag.rsplit('.').next().unwrap_or(&c.tag);
        c.children.is_empty()
            && c.text.as_deref().is_none_or(str::is_empty)
            && (st == "View" || st == "Space")
            && c.layout_height.as_deref().is_some_and(|lh| {
                lh.starts_with("0.0") || lh == "0px" || lh == "0dp" || lh == "0dip"
            })
    };
    let has_non_stub = node
        .children
        .iter()
        .any(|c| !is_stub(c) && !is_zero_scrim(c));
    let visible_children: Vec<&a64_runtime::axml_layout::InflatedNode> = node
        .children
        .iter()
        .filter(|c| !has_non_stub || (!is_stub(c) && !is_zero_scrim(c)))
        .take(6)
        .collect();

    let has_own_text = node.text.as_deref().is_some_and(|t| !t.is_empty());
    let is_leaf_widget = is_button || is_text || is_progress || is_image || has_own_text;
    // Unwrap redundant single-child pure wrapper containers below depth 0 so deeply
    // nested AppCompat / EdgeToEdge / CoordinatorLayout hierarchies reach leaf views.
    if depth >= 1 && !is_leaf_widget && visible_children.len() == 1 {
        push_inflated_ui_boxes(
            visible_children[0],
            id_names,
            x,
            y,
            w,
            h,
            depth,
            out,
            spinner_anchor,
        );
        return;
    }

    let (bg_rgba, border_rgba) = if is_button {
        ([34, 132, 74, 255], [160, 255, 190, 255])
    } else if is_input {
        ([28, 52, 86, 255], [136, 214, 255, 255])
    } else if is_text {
        ([34, 62, 108, 255], [110, 195, 255, 255])
    } else if is_progress {
        ([24, 42, 68, 255], [96, 210, 255, 255])
    } else if is_image {
        ([26, 54, 64, 255], [92, 200, 196, 255])
    } else if is_frame_or_rel {
        ([18, 26, 44, 255], [64, 96, 142, 255])
    } else {
        ([24, 34, 54, 255], [70, 108, 156, 255])
    };

    let pad = 5;
    let inner_x = x + pad;
    let inner_y = y + pad;
    let inner_w = w - pad * 2;
    let inner_h = h - pad * 2;
    let will_render_children =
        !visible_children.is_empty() && h >= 28 && inner_w >= 8 && inner_h >= 12;

    let max_label_chars = ((w - 8).max(6) / 6) as usize;
    let label = if will_render_children {
        // Never draw a centered label behind child boxes where child gaps clip glyphs.
        String::new()
    } else if let Some(text) = node.text.as_deref().filter(|t| !t.is_empty()) {
        truncate_ascii(text, max_label_chars)
    } else if is_progress {
        if spinner_anchor.is_none() {
            let r = ((w.min(h) as f32) * 0.28).clamp(6.0, 22.0);
            *spinner_anchor = Some((x + w / 2, y + h / 2, r));
        }
        String::new()
    } else if let Some(id) = node.id {
        if let Some(name) = id_names.get(&id) {
            truncate_ascii(name, max_label_chars)
        } else {
            truncate_ascii(&format!("{short_tag} {id:#x}"), max_label_chars)
        }
    } else {
        truncate_ascii(short_tag, max_label_chars)
    };
    out.push(UiBox {
        x,
        y,
        w,
        h,
        bg_rgba,
        border_rgba,
        label,
        text_rgba: [240, 246, 255, 255],
    });
    if !will_render_children {
        return;
    }

    let horizontal = (is_linear
        && node
            .orientation
            .as_deref()
            .is_some_and(|o| o.eq_ignore_ascii_case("horizontal")))
        || short_tag.contains("Toolbar")
        || short_tag.contains("LocationBar");
    let child_count = visible_children.len() as i32;
    if horizontal {
        let is_flex = |c: &a64_runtime::axml_layout::InflatedNode| {
            let st = c.tag.rsplit('.').next().unwrap_or(&c.tag);
            st.contains("LocationBar")
                || st.contains("UrlBar")
                || st.contains("EditText")
                || c.layout_width.as_deref() == Some("match_parent")
        };
        let flex_count = visible_children.iter().filter(|c| is_flex(c)).count() as i32;
        let gap = 4;
        let total_gaps = gap * (child_count - 1).max(0);
        let avail_w = (inner_w - total_gaps).max(8);
        let compact_w = (avail_w / (child_count + flex_count).max(1)).clamp(24, 96);
        let fixed_count = child_count - flex_count;
        let flex_w = if flex_count > 0 && avail_w > fixed_count * compact_w + flex_count * 24 {
            (avail_w - fixed_count * compact_w) / flex_count
        } else {
            avail_w / child_count.max(1)
        };
        let non_flex_w = if flex_count > 0 && avail_w > fixed_count * compact_w + flex_count * 24 {
            compact_w
        } else {
            avail_w / child_count.max(1)
        };
        let mut cur_x = inner_x;
        for (idx, child) in visible_children.iter().enumerate() {
            let rem = inner_x + inner_w - cur_x;
            if rem < 8 {
                break;
            }
            let target_w = if idx + 1 == visible_children.len() {
                rem
            } else if is_flex(child) {
                flex_w
            } else {
                non_flex_w
            };
            let cw = target_w.min(rem);
            push_inflated_ui_boxes(
                child,
                id_names,
                cur_x,
                inner_y,
                cw,
                inner_h,
                depth + 1,
                out,
                spinner_anchor,
            );
            cur_x += cw + gap;
        }
    } else {
        let is_compact_bar = |c: &a64_runtime::axml_layout::InflatedNode| {
            let st = c.tag.rsplit('.').next().unwrap_or(&c.tag);
            st.contains("Toolbar")
                || st.contains("ControlContainer")
                || st.contains("LoadingBar")
                || st.contains("ProgressBar")
                || st.contains("TabStrip")
                || c.layout_height.as_deref() == Some("wrap_content")
        };
        let compact_count = visible_children
            .iter()
            .filter(|c| is_compact_bar(c))
            .count() as i32;
        let expand_count = child_count - compact_count;
        let gap = 4;
        let total_gaps = gap * (child_count - 1).max(0);
        let avail_h = (inner_h - total_gaps).max(12);
        let bar_h = (avail_h / (child_count + expand_count).max(1)).clamp(24, 58);
        let use_weighted = compact_count > 0
            && expand_count > 0
            && avail_h > compact_count * bar_h + expand_count * 28;
        let expand_h = if use_weighted {
            (avail_h - compact_count * bar_h) / expand_count
        } else {
            avail_h / child_count.max(1)
        };
        // In CoordinatorLayout / FrameLayout, place compact Toolbar / ControlContainer bars
        // before full-bleed CompositorViewHolder so the top toolbar sits at the top.
        let mut ordered = visible_children;
        if short_tag.contains("CoordinatorLayout") && ordered.len() >= 2 {
            ordered.sort_by_key(|c| {
                let st = c.tag.rsplit('.').next().unwrap_or(&c.tag);
                i32::from(!(st.contains("Toolbar") || st.contains("ControlContainer")))
            });
        }
        let mut cur_y = inner_y;
        for (idx, child) in ordered.iter().enumerate() {
            let rem = inner_y + inner_h - cur_y;
            if rem < 12 {
                break;
            }
            let target_h = if idx + 1 == ordered.len() {
                rem
            } else if use_weighted && is_compact_bar(child) {
                bar_h
            } else {
                expand_h
            };
            let ch = target_h.min(rem);
            push_inflated_ui_boxes(
                child,
                id_names,
                inner_x,
                cur_y,
                inner_w,
                ch,
                depth + 1,
                out,
                spinner_anchor,
            );
            cur_y += ch + gap;
        }
    }
}

fn build_probe_ui_boxes(
    report: &a64_runtime::apk_exec_probe::ProbeReport,
    width: u32,
    height: u32,
) -> (Vec<a64_runtime::guest_gles_bridge::UiBox>, (i32, i32, f32)) {
    use a64_runtime::guest_gles_bridge::UiBox;
    let w = width as i32;
    let h = height as i32;
    let max_cols = ((w - 44).max(12) / 6) as usize;
    let mut boxes = Vec::new();
    let mut spinner_anchor = None;
    let (hdr_bg, hdr_border, hdr_status) = if report.stop.is_none() {
        ([22, 56, 48, 255], [86, 214, 156, 255], "OK")
    } else {
        ([26, 56, 98, 255], [92, 200, 255, 255], "STOPPED")
    };
    boxes.push(UiBox {
        x: 8,
        y: 8,
        w: w - 16,
        h: 26,
        bg_rgba: hdr_bg,
        border_rgba: hdr_border,
        label: truncate_ascii(
            &format!(
                "{} | {} STEPS | {}",
                report.package, report.executed_steps, hdr_status
            ),
            max_cols,
        ),
        text_rgba: [255, 255, 255, 255],
    });
    if let Some(tree) = &report.ui_tree {
        push_inflated_ui_boxes(
            tree,
            &report.id_names,
            8,
            42,
            w - 16,
            (h - 76).max(24),
            0,
            &mut boxes,
            &mut spinner_anchor,
        );
    } else {
        let mut y = 42;
        let step = 28;
        let add_row = |boxes: &mut Vec<UiBox>, y: &mut i32, bg, border, text: String| {
            if *y + 22 > h - 30 {
                return;
            }
            boxes.push(UiBox {
                x: 8,
                y: *y,
                w: w - 16,
                h: 22,
                bg_rgba: bg,
                border_rgba: border,
                label: truncate_ascii(&text, max_cols),
                text_rgba: [236, 244, 255, 255],
            });
            *y += step;
        };
        add_row(
            &mut boxes,
            &mut y,
            [28, 38, 58, 255],
            [78, 120, 172, 255],
            format!("ACTIVITY: {}", report.launcher),
        );
        let (status_bg, status_border, status_line) = match &report.stop {
            Some(s) => (
                [62, 36, 36, 255],
                [220, 110, 96, 255],
                format!("STOP: {} @ PC {}", s.method, s.pc),
            ),
            None => (
                [22, 58, 42, 255],
                [86, 210, 148, 255],
                "STATUS: COMPLETED".to_owned(),
            ),
        };
        add_row(&mut boxes, &mut y, status_bg, status_border, status_line);
        if let Some(s) = &report.stop {
            add_row(
                &mut boxes,
                &mut y,
                [46, 30, 36, 255],
                [168, 92, 96, 255],
                s.reason.clone(),
            );
        }
        if let Some(text) = &report.ui_text {
            for line in text.lines().take(6) {
                add_row(
                    &mut boxes,
                    &mut y,
                    [32, 54, 88, 255],
                    [110, 195, 255, 255],
                    format!("UI: {line}"),
                );
            }
        }
        let logs: Vec<&String> = report
            .calls
            .iter()
            .filter(|c| c.contains("Log.") || c.contains("[native-stub]"))
            .collect();
        for line in logs.iter().rev().take(6).rev() {
            add_row(
                &mut boxes,
                &mut y,
                [22, 32, 46, 255],
                [56, 86, 122, 255],
                (*line).clone(),
            );
        }
    }
    boxes.push(UiBox {
        x: 8,
        y: h - 28,
        w: w - 16,
        h: 20,
        bg_rgba: [20, 26, 38, 255],
        border_rgba: [64, 84, 112, 255],
        label: truncate_ascii("A64_RUNTIME SANDBOXED UI", max_cols),
        text_rgba: [170, 192, 220, 255],
    });
    let spinner = spinner_anchor.unwrap_or((w - 22, 21, 6.0));
    (boxes, spinner)
}

fn run_apk_ui_cmd(args: impl Iterator<Item = std::ffi::OsString>) -> Result<(), Box<dyn Error>> {
    use a64_runtime::guest_gles_bridge::{
        GuestGlesContext, InputEvent, InputEventQueue, KeyAction, MAX_SURFACE_DIM, TouchAction,
        draw_spinner_rgba8, render_ui_boxes_rgba8,
    };
    const MAX_APK: u64 = 512 * 1024 * 1024;
    const DEFAULT_FUEL: u64 = 100_000;
    const MAX_FUEL: u64 = 500_000;

    let mut apk_path: Option<std::path::PathBuf> = None;
    let mut bmp_out: Option<std::path::PathBuf> = None;
    let mut fuel: Option<u64> = None;
    let mut headless = false;

    for arg in args {
        let s = arg.to_str().ok_or("invalid UTF-8 argument")?;
        if s == "--headless" {
            headless = true;
        } else if apk_path.is_none() {
            apk_path = Some(std::path::PathBuf::from(arg));
        } else if let Ok(parsed) = s.parse::<u64>() {
            if fuel.is_some() {
                return Err("duplicate fuel argument".into());
            }
            fuel = Some(parsed);
        } else if bmp_out.is_none() {
            bmp_out = Some(std::path::PathBuf::from(arg));
        } else {
            return Err(format!("unexpected apk-run-ui argument: {s}").into());
        }
    }
    let path =
        apk_path.ok_or("usage: a64_runtime apk-run-ui <file.apk> [out.bmp] [fuel] [--headless]")?;
    let fuel = fuel.unwrap_or(DEFAULT_FUEL);
    if fuel == 0 || fuel > MAX_FUEL {
        return Err(format!("fuel must be within 1..={MAX_FUEL}").into());
    }
    if let Some(out) = &bmp_out
        && out.extension().and_then(std::ffi::OsStr::to_str) != Some("bmp")
    {
        return Err("apk-run-ui output must have .bmp extension".into());
    }

    let mut bytes = Vec::new();
    std::fs::File::open(&path)?
        .take(MAX_APK + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_APK {
        return Err("probe APK exceeds 512 MiB".into());
    }
    let report = a64_runtime::apk_exec_probe::run_apk_probe(&bytes, fuel)?;
    println!(
        "package={} launcher={} executed_steps={} ui_layout={:?}",
        report.package, report.launcher, report.executed_steps, report.layout_id
    );
    if let Some(stop) = &report.stop {
        println!(
            "status=STOPPED class={} method={} pc={} reason={}",
            stop.class, stop.method, stop.pc, stop.reason
        );
    }

    let (mut w, mut h) = (512u32.min(MAX_SURFACE_DIM), 384u32.min(MAX_SURFACE_DIM));
    let clear = [14u8, 18, 28, 255];
    let (mut boxes, mut spinner) = build_probe_ui_boxes(&report, w, h);
    let mut base_canvas = vec![0u8; (w * h * 4) as usize];
    render_ui_boxes_rgba8(&mut base_canvas, w, h, clear, &boxes);
    let mut canvas = base_canvas.clone();
    draw_spinner_rgba8(
        &mut canvas,
        w,
        h,
        spinner.0,
        spinner.1,
        spinner.2,
        2.5,
        0.0,
        [44, 62, 92, 255],
        [96, 220, 255, 255],
    );

    let mut gl = GuestGlesContext::new();
    if headless {
        let angle_ok =
            gl.try_enable_angle().is_ok() && gl.create_hidden_window_surface(w, h).is_ok();
        if !angle_ok {
            let _ = gl.detach_angle();
            gl.create_surface(w, h)?;
        }
        gl.render_rgba8_frame(&canvas, w, h)?;
        if let Some(out) = &bmp_out {
            gl.write_framebuffer_bmp(out, w, h)?;
            println!("bmp_written={}", out.display());
        }
        println!(
            "backend={:?} ui_boxes={} size={}x{} headless=true",
            gl.backend_kind(),
            boxes.len(),
            w,
            h
        );
        return Ok(());
    }

    gl.try_enable_angle()?;
    let title = format!("a64_runtime - {}", report.package);
    gl.create_visible_window_surface(&title, w, h)?;
    if let Some((sw, sh)) = gl.surface_dimensions()
        && (sw, sh) != (w, h)
    {
        w = sw;
        h = sh;
        let (nb, ns) = build_probe_ui_boxes(&report, w, h);
        boxes = nb;
        spinner = ns;
        base_canvas = vec![0u8; (w * h * 4) as usize];
        render_ui_boxes_rgba8(&mut base_canvas, w, h, clear, &boxes);
        canvas = base_canvas.clone();
        draw_spinner_rgba8(
            &mut canvas,
            w,
            h,
            spinner.0,
            spinner.1,
            spinner.2,
            2.5,
            0.0,
            [44, 62, 92, 255],
            [96, 220, 255, 255],
        );
    }
    let _ = gl.egl_swap_interval(1);
    gl.render_rgba8_frame(&canvas, w, h)?;
    if let Some(out) = &bmp_out {
        gl.write_framebuffer_bmp(out, w, h)?;
        println!("bmp_written={}", out.display());
    }
    gl.present_rgba8_frame(&canvas, w, h)?;

    let mut queue = InputEventQueue::new(64)?;
    let mut selected: Option<(usize, String)> = None;
    let mut frame_idx: u64 = 1;
    let rebuild_scene = |boxes: &[a64_runtime::guest_gles_bridge::UiBox],
                         sel: Option<&(usize, String)>,
                         w: u32,
                         h: u32,
                         out: &mut [u8]| {
        if let Some((idx, _)) = sel.filter(|&&(i, _)| i > 0 && i + 1 < boxes.len()) {
            let mut active = boxes.to_vec();
            let picked = active[*idx].label.clone();
            active[*idx].border_rgba = [255, 214, 74, 255];
            let max_cols = ((w as i32 - 44).max(12) / 6) as usize;
            if let Some(footer) = active.last_mut() {
                footer.label = truncate_ascii(&format!("SELECTED: {picked}"), max_cols);
                footer.text_rgba = [255, 224, 120, 255];
            }
            render_ui_boxes_rgba8(out, w, h, clear, &active);
        } else {
            render_ui_boxes_rgba8(out, w, h, clear, boxes);
        }
    };
    loop {
        let _ = gl.pump_window_events(&mut queue)?;
        let mut scene_dirty = false;
        while let Some(ev) = queue.poll() {
            match ev {
                InputEvent::Key {
                    action: KeyAction::Down,
                    key_code: 0x1B,
                    ..
                } => return Ok(()),
                InputEvent::Touch {
                    action: TouchAction::Down,
                    x,
                    y,
                    ..
                } => {
                    let (px, py) = (x as i32, y as i32);
                    let hit = boxes
                        .iter()
                        .enumerate()
                        .skip(1)
                        .take(boxes.len().saturating_sub(2))
                        .rev()
                        .find(|(_, b)| {
                            !b.label.is_empty()
                                && px >= b.x
                                && px < b.x + b.w
                                && py >= b.y
                                && py < b.y + b.h
                        })
                        .map(|(i, b)| (i, b.label.clone()));
                    if hit != selected {
                        selected = hit;
                        scene_dirty = true;
                    }
                }
                _ => {}
            }
        }
        if gl.close_requested() {
            break;
        }
        if let Some((nw, nh)) = gl.handle_window_resize()? {
            w = nw;
            h = nh;
            let (nb, ns) = build_probe_ui_boxes(&report, w, h);
            boxes = nb;
            spinner = ns;
            selected = selected.and_then(|(old_idx, old_lbl)| {
                if old_idx > 0 && old_idx + 1 < boxes.len() && boxes[old_idx].label == old_lbl {
                    Some((old_idx, old_lbl))
                } else {
                    boxes
                        .iter()
                        .enumerate()
                        .skip(1)
                        .take(boxes.len().saturating_sub(2))
                        .find(|(_, b)| !b.label.is_empty() && b.label == old_lbl)
                        .map(|(i, b)| (i, b.label.clone()))
                }
            });
            base_canvas = vec![0u8; (w * h * 4) as usize];
            rebuild_scene(&boxes, selected.as_ref(), w, h, &mut base_canvas);
            canvas.resize(base_canvas.len(), 0);
            scene_dirty = false;
        }
        if scene_dirty {
            rebuild_scene(&boxes, selected.as_ref(), w, h, &mut base_canvas);
        }
        canvas.copy_from_slice(&base_canvas);
        let phase = (frame_idx as f32) * 0.14;
        draw_spinner_rgba8(
            &mut canvas,
            w,
            h,
            spinner.0,
            spinner.1,
            spinner.2,
            2.5,
            phase,
            [44, 62, 92, 255],
            [96, 220, 255, 255],
        );
        gl.present_rgba8_frame(&canvas, w, h)?;
        frame_idx = frame_idx.wrapping_add(1);
        std::thread::sleep(std::time::Duration::from_millis(16));
    }
    Ok(())
}

fn verify_v3_apk(path: &std::path::Path, sdk: u32) -> Result<(), Box<dyn Error>> {
    const MAX_APK: u64 = 512 * 1024 * 1024;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_APK + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_APK {
        return Err("verification input exceeds 512 MiB".into());
    }
    let receipt = a64_runtime::verified_v3::verify_apk_v3(&bytes, sdk)
        .map_err(|err| format!("APK v3 verification failed: {err:?}"))?;
    let hex = |values: &[u8; 32]| {
        values
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join("")
    };
    println!(
        "APK v3 verified sdk={sdk} signed_range={}..={} v2_companion={} signer_sha256={} content_sha256={}",
        receipt.min_sdk,
        receipt.max_sdk,
        receipt.verified_v2_companion,
        hex(&receipt.signer_sha256),
        hex(&receipt.content_sha256)
    );
    println!("Package integrity only; publisher trust and Android execution were not tested.");
    Ok(())
}

fn run_apk_smoke(path: &std::path::Path) -> Result<(), Box<dyn Error>> {
    const MAX_APK: u64 = 512 * 1024 * 1024;
    let file = std::fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(MAX_APK + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_APK {
        return Err("smoke-test APK exceeds 512 MiB".into());
    }
    let dex = apk::read_classes_dex(&bytes).map_err(|e| format!("APK: {e:?}"))?;
    let method = dex::find_static_i32_method(dex.as_ref(), "Lcom/example/smoke/Smoke;", "answer")
        .map_err(|e| format!("DEX: {e:?}"))?;
    let result = dex_vm::run(method.registers, &method.code, 1000)
        .map_err(|e| format!("DEX execution: {e:?}"))?;
    if result != 42 {
        return Err(format!("smoke test expected 42, got {result}").into());
    }
    println!("APK smoke: classes.dex => Smoke.answer()I = {result}");
    println!("Executed DEX in the Rust interpreter; Android installation/UI not implemented.");
    Ok(())
}

fn arm_smoke() -> Result<(), Box<dyn Error>> {
    // MOVZ X0,#5; SUB X0,X0,#1; CBNZ X0,-4; RET.
    let words = [0xd28000a0, 0xd1000400, 0xb5ffffe0, 0xd65f03c0];
    let ops = decode::decode(&words).map_err(|err| format!("decode error: {err:?}"))?;
    let budget = 12;
    let interpreted = reference::run(&ops, 0, budget)?;
    let translated = native::run(&ops, 0, budget)?;
    if interpreted != 0 || translated != interpreted {
        return Err(
            format!("unexpected result: interpreter={interpreted}, native={translated}").into(),
        );
    }
    if reference::run(&ops, 0, budget - 1) != Err(a64_runtime::RunError::Budget)
        || native::run(&ops, 0, budget - 1) != Err(a64_runtime::RunError::Budget)
    {
        return Err("unexpected result for a short instruction budget".into());
    }
    println!(
        "AArch64 countdown: interpreter={interpreted}; native Win64={translated}; budget {budget} exact."
    );
    Ok(())
}

fn elf_smoke(path: &std::path::Path) -> Result<(), Box<dyn Error>> {
    use a64_runtime::elf_exec::{self, Backend};
    const MAX_ELF: u64 = 16 * 1024 * 1024;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_ELF + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_ELF {
        return Err("smoke-test ELF exceeds 16 MiB".into());
    }
    let expected = elf_exec::run_entry(&bytes, 0, 13, Backend::Reference)
        .map_err(|e| format!("ELF reference: {e:?}"))?;
    let native = elf_exec::run_entry(&bytes, 0, 13, Backend::Native)
        .map_err(|e| format!("ELF native: {e:?}"))?;
    if native != 42 || native != expected {
        return Err(format!("ELF smoke mismatch: interpreter={expected}, native={native}").into());
    }
    if !matches!(
        elf_exec::run_entry(&bytes, 0, 12, Backend::Native),
        Err(elf_exec::ElfRunError::Run(a64_runtime::RunError::Budget))
    ) {
        return Err("ELF countdown did not honor its exact budget".into());
    }
    println!("ARM64 ELF entry: interpreter={expected}; native Win64={native}; budget 13 exact.");
    Ok(())
}
enum BinderMode {
    Server,
    ServerTrace,
    Client,
    Ui,
}

fn run_portable_fixture(
    path: &std::path::Path,
    raw: &std::ffi::OsStr,
    fuel: Option<&std::ffi::OsStr>,
    task: a64_runtime::portable_dex_worker::Task,
) -> Result<(), Box<dyn Error>> {
    use a64_runtime::portable_dex_worker::{evidence, run_owned};
    use std::io::Write;
    let text = raw.to_str().ok_or("invalid signed i32 input")?;
    let input = text.parse::<i32>()?;
    if text != input.to_string() {
        return Err("noncanonical signed i32 input".into());
    }
    let archive = read_portable_archive(path)?;
    let run = run_owned(&archive, task, input, portable_fuel(fuel)?)?;
    std::io::stdout()
        .lock()
        .write_all(evidence(&run).as_bytes())?;
    Ok(())
}

fn run_portable_activity_fixture(
    path: &std::path::Path,
    fuel: Option<&std::ffi::OsStr>,
) -> Result<(), Box<dyn Error>> {
    use a64_runtime::portable_dex_worker::{evidence, run_owned_lifecycle};
    use std::io::Write;
    let archive = read_portable_archive(path)?;
    let run = run_owned_lifecycle(&archive, portable_fuel(fuel)?)?;
    std::io::stdout()
        .lock()
        .write_all(evidence(&run).as_bytes())?;
    Ok(())
}

fn run_portable_multidex_fixture(
    path: &std::path::Path,
    fuel: Option<&std::ffi::OsStr>,
) -> Result<(), Box<dyn Error>> {
    use a64_runtime::portable_dex_worker::{evidence_multidex, run_owned_multidex_lifecycle};
    use std::io::Write;
    let archive = read_portable_archive(path)?;
    let run = run_owned_multidex_lifecycle(&archive, portable_fuel(fuel)?)?;
    std::io::stdout()
        .lock()
        .write_all(evidence_multidex(&run).as_bytes())?;
    Ok(())
}

fn run_portable_text_fixture(
    path: &std::path::Path,
    pin: &std::ffi::OsStr,
    fuel: Option<&std::ffi::OsStr>,
) -> Result<(), Box<dyn Error>> {
    use std::io::Write;
    let pin = parse_portable_text_sha(pin)?;
    let fuel = portable_fuel(fuel)?;
    let archive = read_portable_archive(path)?;
    let frame = a64_runtime::portable_dex_worker::render_manifest_text(&archive, &pin, fuel)?;
    writeln!(
        std::io::stderr().lock(),
        "portable-text steps={} launcher_unit={} dex_units={}",
        frame.steps,
        frame.launcher_unit,
        frame.dex_units
    )?;
    std::io::stdout().lock().write_all(frame.svg.as_bytes())?;
    Ok(())
}

fn parse_portable_text_sha(pin: &std::ffi::OsStr) -> Result<[u8; 32], &'static str> {
    fn nibble(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }
    const FORMAT: &str = "authorized SHA-256 pin must be exactly 64 hexadecimal digits";
    let hex = pin.to_str().ok_or(FORMAT)?.as_bytes();
    if hex.len() != 64 {
        return Err(FORMAT);
    }
    let mut result = [0; 32];
    let (pairs, _) = hex.as_chunks::<2>();
    for (slot, offset) in result.iter_mut().zip(pairs) {
        *slot = (nibble(offset[0]).ok_or(FORMAT)? << 4) | nibble(offset[1]).ok_or(FORMAT)?;
    }
    Ok(result)
}

fn portable_fuel(raw: Option<&std::ffi::OsStr>) -> Result<u64, Box<dyn Error>> {
    let Some(raw) = raw else { return Ok(1024) };
    let text = raw.to_str().ok_or("invalid fuel")?;
    let limit = text.parse::<u64>()?;
    if text != limit.to_string() || !(1..=4096).contains(&limit) {
        return Err("fuel must be canonical 1..=4096".into());
    }
    Ok(limit)
}

fn read_portable_archive(path: &std::path::Path) -> Result<Vec<u8>, Box<dyn Error>> {
    const CAP: u64 = 2 * 1024 * 1024;
    let mut archive = Vec::new();
    std::fs::File::open(path)?
        .take(CAP + 1)
        .read_to_end(&mut archive)?;
    if archive.len() as u64 > CAP {
        return Err("portable fixture exceeds 2 MiB".into());
    }
    Ok(archive)
}

fn run_binder_activity_worker(
    path: &std::path::Path,
    mode: BinderMode,
) -> Result<(), Box<dyn Error>> {
    const CAP: u64 = 1024 * 1024;
    let mut archive = Vec::new();
    std::fs::File::open(path)?
        .take(CAP + 1)
        .read_to_end(&mut archive)?;
    if archive.len() as u64 > CAP {
        return Err("binder fixture exceeds 1 MiB".into());
    }
    let stdin = std::io::stdin().lock();
    let stdout = std::io::stdout().lock();
    match mode {
        BinderMode::Server => a64_runtime::binder_activity_worker::serve(&archive, stdin, stdout)?,
        BinderMode::ServerTrace => {
            a64_runtime::binder_activity_worker::serve_trace(&archive, stdin, stdout)?
        }
        BinderMode::Client => a64_runtime::binder_callback_worker::serve(&archive, stdin, stdout)?,
        BinderMode::Ui => a64_runtime::binder_ui_worker::serve(&archive, stdin, stdout)?,
    }
    Ok(())
}

fn run_private_service_worker(path: &std::path::Path) -> Result<(), Box<dyn Error>> {
    // Test-only worker. No OS service manager, external socket or trusted Android UID.
    const CAP: u64 = 1024 * 1024;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(CAP + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > CAP {
        return Err("private service fixture exceeds 1 MiB".into());
    }
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    a64_runtime::private_service_worker::serve(&bytes, stdin.lock(), stdout.lock())?;
    Ok(())
}

fn inspect_resource_label(path: &std::path::Path) -> Result<(), Box<dyn Error>> {
    const LIMIT: u64 = 512 * 1024 * 1024;
    let mut data = Vec::new();
    std::fs::File::open(path)?
        .take(LIMIT + 1)
        .read_to_end(&mut data)?;
    if data.len() as u64 > LIMIT {
        return Err("resource inspection limited to 512 MiB APKs".into());
    }
    let (id, label) = a64_runtime::apk_label::read_application_label(&data)?;
    if label.chars().any(char::is_control) {
        return Err(
            "the line-oriented inspector cannot display labels with control characters".into(),
        );
    }
    println!("resource_id={id:#010x}");
    println!("label={label}");
    Ok(())
}

fn inspect_apk_manifest(path: &std::path::Path) -> Result<(), Box<dyn Error>> {
    const MAX_APK: u64 = 512 * 1024 * 1024;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_APK + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_APK {
        return Err("manifest-test APK exceeds 512 MiB".into());
    }
    let data = apk::read_manifest(&bytes).map_err(|e| format!("APK: {e:?}"))?;
    let info = a64_runtime::manifest::inspect_manifest(data.as_ref())
        .map_err(|e| format!("manifest: {e:?}"))?;
    println!(
        "package={}, launcher={}",
        info.package,
        info.launcher.as_deref().unwrap_or("<none>")
    );
    println!("Manifest inspected only; no Activity launched.");
    Ok(())
}

fn launch_smoke(path: &std::path::Path) -> Result<(), Box<dyn Error>> {
    const MAX_APK: u64 = 16 * 1024 * 1024;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_APK + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_APK {
        return Err("lifecycle-test APK exceeds 16 MiB".into());
    }
    let result =
        a64_runtime::lifecycle::launch(&bytes, 2).map_err(|e| format!("lifecycle: {e:?}"))?;
    println!("package={}, activity={}", result.package, result.activity);
    println!(
        "Executed guest constructor + onCreate; superclass calls are local stubs, no Android UI."
    );
    Ok(())
}

fn preview_apk(
    path: &std::path::Path,
    output: &std::path::Path,
    require_signed: bool,
) -> Result<(), Box<dyn Error>> {
    use std::io::Write;
    const MAX_APK: u64 = 16 * 1024 * 1024;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_APK + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_APK {
        return Err("preview APK exceeds 16 MiB".into());
    }
    if output.extension().and_then(std::ffi::OsStr::to_str) != Some("svg") {
        return Err("preview output must have .svg extension".into());
    }
    if require_signed {
        a64_runtime::verified_splits::inspect_verified_set(&[&bytes])
            .map_err(|e| format!("APK signature verification: {e:?}"))?;
    }
    let result =
        a64_runtime::ui_preview::render_apk(&bytes, 100).map_err(|e| format!("preview: {e:?}"))?;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)?;
    f.write_all(result.svg.as_bytes())?;
    println!(
        "package={}, activity={}, guest text={:?}",
        result.package, result.activity, result.text
    );
    println!(
        "Preview written: {} (Rust-rendered, not Android OS UI)",
        output.display()
    );
    Ok(())
}

fn elf_state_smoke(path: &std::path::Path) -> Result<(), Box<dyn Error>> {
    use a64_runtime::guest_cpu::{CpuState, Reg, Reg31Role, Width};
    use a64_runtime::{guest_loader, guest_machine};
    const MAX_ELF: u64 = 16 * 1024 * 1024;
    const RETURN_SENTINEL: u64 = 0x30000;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_ELF + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_ELF {
        return Err("state-test ELF exceeds 16 MiB".into());
    }
    let mut mapped =
        guest_loader::map_static_exec(&bytes).map_err(|e| format!("guest loader: {e:?}"))?;
    let mut state = CpuState::default();
    state
        .set_pc(mapped.entry)
        .map_err(|e| format!("entry PC: {e:?}"))?;
    let lr = Reg::new(30, Reg31Role::Zero).map_err(|e| format!("LR: {e:?}"))?;
    state.write(lr, Width::X64, RETURN_SENTINEL);
    let outcome = guest_machine::run(&mut state, &mut mapped.memory, RETURN_SENTINEL, 13)
        .map_err(|e| format!("guest machine: {e:?}"))?;
    if outcome.x0 != 42 || outcome.instructions != 13 {
        return Err(format!("wrong guest result: {outcome:?}").into());
    }
    println!(
        "Mapped ARM64 ELF segment and ran via reference: X0={}, instructions={}.",
        outcome.x0, outcome.instructions
    );
    Ok(())
}

fn elf_dbt_smoke(
    path: &std::path::Path,
    fuel: Option<&std::ffi::OsStr>,
) -> Result<(), Box<dyn Error>> {
    use a64_runtime::guest_cpu::{CpuState, Reg, Reg31Role, Width};
    use a64_runtime::{guest_dbt, guest_loader, guest_machine};
    const MAX_ELF: u64 = 16 * 1024 * 1024;
    const RETURN_SENTINEL: u64 = 0x30000;
    const DEFAULT_FUEL: u64 = 4096;
    let limit = match fuel {
        None => DEFAULT_FUEL,
        Some(raw) => {
            let text = raw.to_str().ok_or("invalid fuel")?;
            let parsed = text.parse::<u64>()?;
            if text != parsed.to_string() || parsed > guest_machine::MAX_STEPS {
                return Err(
                    format!("fuel must be canonical 0..={}", guest_machine::MAX_STEPS).into(),
                );
            }
            parsed
        }
    };
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_ELF + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_ELF {
        return Err("DBT-test ELF exceeds 16 MiB".into());
    }
    let mut mapped =
        guest_loader::map_static_exec(&bytes).map_err(|e| format!("guest loader: {e:?}"))?;
    let mut state = CpuState::default();
    state
        .set_pc(mapped.entry)
        .map_err(|e| format!("entry PC: {e:?}"))?;
    let lr = Reg::new(30, Reg31Role::Zero).map_err(|e| format!("LR: {e:?}"))?;
    state.write(lr, Width::X64, RETURN_SENTINEL);
    let mut engine = guest_dbt::DbtEngine::new();
    let outcome = engine
        .run(&mut state, &mut mapped.memory, RETURN_SENTINEL, limit)
        .map_err(|e| format!("guest dbt: {e:?}"))?;
    println!(
        "Mapped ARM64 ELF segment and ran via DBT: X0={}, instructions={}, compiled_blocks={}, native_entries={}, chained_links={}, interpreter_steps={}.",
        outcome.x0,
        outcome.instructions,
        outcome.compiled_blocks,
        outcome.native_entries,
        outcome.chained_links,
        outcome.interpreter_steps
    );
    Ok(())
}

fn apk_inventory_smoke(path: &std::path::Path) -> Result<(), Box<dyn Error>> {
    const MAX_APK: u64 = 512 * 1024 * 1024;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_APK + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_APK {
        return Err("APK exceeds the 512 MiB CLI inventory limit".into());
    }
    let meta = a64_runtime::apk_inventory::inspect_inventory(&bytes)
        .map_err(|e| format!("inventory: {e:?}"))?;
    println!(
        "manifest={}, dex={:?}, abi={:?}, compressed_entries={}, entries={}",
        meta.has_manifest,
        meta.dex_names,
        meta.native_abis,
        meta.compressed_entry_count,
        meta.entry_count
    );
    println!("Metadata only; no APK installed or executed.");
    Ok(())
}

fn jni_fixture(path: &std::path::Path) -> Result<(), Box<dyn Error>> {
    const CAP: u64 = 16 * 1024 * 1024;
    let mut data = Vec::new();
    std::fs::File::open(path)?
        .take(CAP + 1)
        .read_to_end(&mut data)?;
    if data.len() as u64 > CAP {
        return Err("APK exceeds JNI fixture limit".into());
    }
    let out = a64_runtime::jni_smoke::run(&data, 2)?;
    if out.argument != 37 || out.result != 42 {
        return Err(format!("unexpected JNI result {out:?}").into());
    }
    println!(
        "DEX -> JNI ARM64 ELF -> DEX int: input={}, output={}, translated x86-64 guest instructions={}",
        out.argument, out.result, out.native_instructions
    );
    println!("Authorized fixture only; no Android JNI environment or OS installed.");
    Ok(())
}
fn signed_loopback_tcp_apk(path: &std::path::Path, peer: u8) -> Result<(), Box<dyn Error>> {
    if peer != 42 && peer != 99 {
        return Err("fixture reply must be 42 or 99".into());
    }
    const CAP: u64 = 16 * 1024 * 1024;
    let mut apk = Vec::new();
    std::fs::File::open(path)?
        .take(CAP + 1)
        .read_to_end(&mut apk)?;
    if apk.len() as u64 > CAP {
        return Err("APK above bounded signed TCP loopback fixture limit".into());
    }
    let reply = a64_runtime::signed_loopback::run_os(&apk, true, peer, 1000)?;
    println!(
        "private TCP loopback request={} response={} guest_steps={} endpoint=127.0.0.1:{}",
        reply.request[0], reply.returned_byte, reply.guest_steps, reply.private_port
    );
    Ok(())
}
fn signed_loopback_apk(path: &std::path::Path, peer: u8) -> Result<(), Box<dyn Error>> {
    if peer != 42 && peer != 99 {
        return Err("fixture reply must be 42 or 99".into());
    }
    const CAP: u64 = 16 * 1024 * 1024;
    let mut apk = Vec::new();
    std::fs::File::open(path)?
        .take(CAP + 1)
        .read_to_end(&mut apk)?;
    if apk.len() as u64 > CAP {
        return Err("APK above bounded signed loopback fixture limit".into());
    }
    let reply = a64_runtime::signed_loopback::run(&apk, true, Some((peer, 7)), 7, 1000)?;
    println!(
        "virtual loopback request={} response={} guest_steps={} (no OS socket)",
        reply.request[0], reply.returned_byte, reply.guest_steps
    );
    Ok(())
}
fn click_session_apk(path: &std::path::Path) -> Result<(), Box<dyn Error>> {
    use a64_runtime::activity_session::ClickOutcome;
    use std::io::{BufRead, Write};
    const CAP: u64 = 16 * 1024 * 1024;
    let mut apk = Vec::new();
    std::fs::File::open(path)?
        .take(CAP + 1)
        .read_to_end(&mut apk)?;
    if apk.len() as u64 > CAP {
        return Err("APK above bounded click fixture limit".into());
    }
    let mut session = a64_runtime::signed_click::SignedClick::launch(&apk, 1000)?;
    let id = session.view();
    let mut reader = std::io::stdin().lock();
    let mut writer = std::io::stdout().lock();
    writeln!(writer, "label={} outcome=initial", session.label())?;
    writer.flush()?;
    for _ in 0..32 {
        let mut line = Vec::with_capacity(17);
        if (&mut reader).take(17).read_until(b'\n', &mut line)? == 0 {
            return Ok(());
        }
        let line = line
            .strip_suffix(b"\n")
            .ok_or("fixture input command too long or unterminated")?;
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let result = match line {
            b"click" | b"other" => {
                let view = if line == b"click" {
                    id
                } else {
                    id.checked_add(1).ok_or("view id overflow")?
                };
                match session.click(view, 1000)? {
                    ClickOutcome::Published { .. } => "published",
                    ClickOutcome::DroppedPaused => "dropped_paused",
                    ClickOutcome::WrongView => "wrong_view",
                }
            }
            b"pause" => {
                session.pause();
                "paused"
            }
            b"resume" => {
                session.resume();
                "resumed"
            }
            b"quit" => return Ok(()),
            _ => return Err("unrecognized owned click fixture command".into()),
        };
        writeln!(writer, "label={} outcome={result}", session.label())?;
        writer.flush()?;
    }
    Err("fixture command count exceeded".into())
}
fn click_arg_jni_apk(path: &std::path::Path) -> Result<(), Box<dyn Error>> {
    const CAP: u64 = 16 * 1024 * 1024;
    let mut apk = Vec::new();
    std::fs::File::open(path)?
        .take(CAP + 1)
        .read_to_end(&mut apk)?;
    if apk.len() as u64 > CAP {
        return Err("APK above bounded click argument JNI fixture limit".into());
    }
    let mut app = a64_runtime::signed_click_arg_jni::SignedClickArgJni::launch(&apk, 1000)?;
    let view = app.view();
    let mut labels = vec![app.label().to_owned()];
    app.click(view.checked_add(1).ok_or("view id overflow")?, 1000)?;
    labels.push(app.label().to_owned());
    app.click(view, 1000)?;
    let first = app.last_argument().ok_or("missing first guest argument")?;
    labels.push(app.label().to_owned());
    app.pause();
    app.click(view, 1000)?;
    labels.push(app.label().to_owned());
    app.resume();
    app.click(view, 1000)?;
    let second = app.last_argument().ok_or("missing second guest argument")?;
    labels.push(app.label().to_owned());
    println!(
        "signed click JNI arguments labels={} arguments={first},{second}",
        labels.join(",")
    );
    Ok(())
}
fn click_jni_apk(path: &std::path::Path) -> Result<(), Box<dyn Error>> {
    const CAP: u64 = 16 * 1024 * 1024;
    let mut apk = Vec::new();
    std::fs::File::open(path)?
        .take(CAP + 1)
        .read_to_end(&mut apk)?;
    if apk.len() as u64 > CAP {
        return Err("APK above bounded click JNI fixture limit".into());
    }
    let mut app = a64_runtime::signed_click_jni::SignedClickJni::launch(&apk, 1000)?;
    let view = app.view();
    let mut labels = vec![app.label().to_owned()];
    app.click(view.checked_add(1).ok_or("view id overflow")?, 1000)?;
    labels.push(app.label().to_owned());
    app.click(view, 1000)?;
    labels.push(app.label().to_owned());
    app.pause();
    app.click(view, 1000)?;
    labels.push(app.label().to_owned());
    app.resume();
    app.click(view, 1000)?;
    labels.push(app.label().to_owned());
    println!(
        "signed click JNI labels={} native_calls={}",
        labels.join(","),
        app.committed_native_calls()
    );
    Ok(())
}
fn generic_click_apk(path: &std::path::Path) -> Result<(), Box<dyn Error>> {
    const CAP: u64 = 16 * 1024 * 1024;
    let mut apk = Vec::new();
    std::fs::File::open(path)?
        .take(CAP + 1)
        .read_to_end(&mut apk)?;
    if apk.len() as u64 > CAP {
        return Err("APK above bounded click fixture limit".into());
    }
    let mut app = a64_runtime::signed_click_general::SignedClickGeneral::launch(&apk, 1000)?;
    let view = app.view();
    let mut labels = vec![app.label().to_owned()];
    app.click(view.checked_add(1).ok_or("view id overflow")?, 1000)?;
    labels.push(app.label().to_owned());
    app.click(view, 1000)?;
    labels.push(app.label().to_owned());
    app.pause();
    app.click(view, 1000)?;
    labels.push(app.label().to_owned());
    app.resume();
    app.click(view, 1000)?;
    labels.push(app.label().to_owned());
    println!(
        "shared DEX signed click labels={} (owned fixture input; no Android window)",
        labels.join(",")
    );
    Ok(())
}
fn click_apk(path: &std::path::Path) -> Result<(), Box<dyn Error>> {
    const CAP: u64 = 16 * 1024 * 1024;
    let mut apk = Vec::new();
    std::fs::File::open(path)?
        .take(CAP + 1)
        .read_to_end(&mut apk)?;
    if apk.len() as u64 > CAP {
        return Err("APK above bounded click fixture limit".into());
    }
    let mut session = a64_runtime::signed_click::SignedClick::launch(&apk, 1000)?;
    let view = session.view();
    let mut trace = vec![session.label().to_owned()];
    session.click(view.checked_add(1).ok_or("view id overflow")?, 1000)?;
    trace.push(session.label().to_owned());
    session.click(view, 1000)?;
    trace.push(session.label().to_owned());
    session.pause();
    session.click(view, 1000)?;
    trace.push(session.label().to_owned());
    session.resume();
    session.click(view, 1000)?;
    trace.push(session.label().to_owned());
    println!(
        "signed click session labels={} (owned fixture input; no Android window)",
        trace.join(",")
    );
    Ok(())
}
fn signed_ui_jni_apk(
    path: &std::path::Path,
    frame: &std::path::Path,
) -> Result<(), Box<dyn Error>> {
    use std::io::Write;
    const CAP: u64 = 16 * 1024 * 1024;
    let mut apk = Vec::new();
    std::fs::File::open(path)?
        .take(CAP + 1)
        .read_to_end(&mut apk)?;
    if apk.len() as u64 > CAP {
        return Err("APK above bounded signed UI JNI fixture limit".into());
    }
    let preview = a64_runtime::signed_ui_jni::render(&apk, 1000)?;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(frame)?
        .write_all(preview.svg.as_bytes())?;
    println!(
        "signed UI JNI: activity={} text={:?} guest_steps={}",
        preview.activity, preview.text, preview.guest_steps
    );
    Ok(())
}
fn elf_tls_smoke(path: &std::path::Path) -> Result<(), Box<dyn Error>> {
    use a64_runtime::tls_exec::{TlsLeaf, run_static_tls};
    const CAP: u64 = 1024 * 1024;
    const TP: u64 = 0x1_5000_0040;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(CAP + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > CAP {
        return Err("ELF above bounded TLS smoke limit".into());
    }
    let initial = run_static_tls(&bytes, TP, TlsLeaf::Initialized, 5)?;
    let zero = run_static_tls(&bytes, TP, TlsLeaf::ZeroFill, 5)?;
    println!(
        "static ELF TLS initialized={} zero_fill={} guest_steps={}/{}",
        initial.value, zero.value, initial.guest_steps, zero.guest_steps
    );
    Ok(())
}
fn jni_plt_apk(path: &std::path::Path) -> Result<(), Box<dyn Error>> {
    const CAP: u64 = 16 * 1024 * 1024;
    let mut apk = Vec::new();
    std::fs::File::open(path)?
        .take(CAP + 1)
        .read_to_end(&mut apk)?;
    if apk.len() as u64 > CAP {
        return Err("APK above bounded signed JNI fixture limit".into());
    }
    let summary = a64_runtime::signed_jni_plt::run(&apk, 1000)?;
    println!(
        "signed JNI PLT: argument={} result={} guest_steps={}",
        summary.argument, summary.result, summary.native_instructions
    );
    Ok(())
}
fn jni_env_fixture(path: &std::path::Path) -> Result<(), Box<dyn Error>> {
    const CAP: u64 = 16 * 1024 * 1024;
    let mut data = Vec::new();
    std::fs::File::open(path)?
        .take(CAP + 1)
        .read_to_end(&mut data)?;
    if data.len() as u64 > CAP {
        return Err("ELF exceeds JNI environment fixture limit".into());
    }
    let out = a64_runtime::jni_env_smoke::run_fixture(&data, 8)?;
    if (out.version, out.retired, out.callbacks) != (0x10006, 8, 1)
        || a64_runtime::jni_env_smoke::run_fixture(&data, 7).is_ok()
    {
        return Err(format!("unexpected JNI environment result {out:?}").into());
    }
    println!(
        "Guest ARM64 -> JNIEnv.GetVersion -> guest: {:#010x}; {} instructions; {} callback.",
        out.version, out.retired, out.callbacks
    );
    println!("Single fixture JNI slot; no Android platform environment.");
    Ok(())
}

fn session_fixture(
    path: &std::path::Path,
    root: &std::path::Path,
    output: &std::path::Path,
) -> Result<(), Box<dyn Error>> {
    use std::io::Write;
    const CAP: u64 = 16 * 1024 * 1024;
    if !root.is_absolute() || !root.is_dir() {
        return Err("state root must be an existing absolute directory".into());
    }
    if output.extension().and_then(std::ffi::OsStr::to_str) != Some("svg") {
        return Err("preview output must have .svg extension".into());
    }
    if output.exists() {
        return Err("preview output already exists".into());
    }
    let mut data = Vec::new();
    std::fs::File::open(path)?
        .take(CAP + 1)
        .read_to_end(&mut data)?;
    if data.len() as u64 > CAP {
        return Err("APK exceeds session fixture limit".into());
    }
    let out = a64_runtime::persistent_app::run(&data, root, "demo", 22)?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)?;
    file.write_all(out.svg.as_bytes())?;
    println!(
        "package={}, generation={}, guest text={}",
        out.package, out.generation, out.text
    );
    Ok(())
}

fn read_split_paths(
    args: impl Iterator<Item = std::ffi::OsString>,
) -> Result<Vec<Vec<u8>>, Box<dyn Error>> {
    let paths: Vec<_> = args.take(33).collect();
    if paths.is_empty() || paths.len() > 32 {
        return Err("provide 1..32 APK paths for metadata comparison".into());
    }
    const TOTAL: u64 = 512 * 1024 * 1024;
    let mut remaining = TOTAL;
    let mut packages = Vec::new();
    for path in paths {
        let mut bytes = Vec::new();
        std::fs::File::open(path)?
            .take(remaining + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > remaining {
            return Err("combined APK set exceeds CLI inventory limit".into());
        }
        remaining -= bytes.len() as u64;
        packages.push(bytes);
    }
    Ok(packages)
}

fn read_signed_shader_paths(
    mut args: impl Iterator<Item = std::ffi::OsString>,
) -> Result<(), Box<dyn Error>> {
    let name = args
        .next()
        .and_then(|a| a.into_string().ok())
        .ok_or("provide a shader fixture leaf")?;
    if name != "vertex.glsl" && name != "fragment.glsl" {
        return Err("unexpected shader fixture leaf".into());
    }
    let packages = read_split_paths(args)?;
    let refs: Vec<_> = packages.iter().map(Vec::as_slice).collect();
    let result = a64_runtime::signed_assets::read_signed_asset(&refs, &name)?;
    if result.bytes.is_empty()
        || result.bytes.len() > 4096
        || !result
            .bytes
            .iter()
            .all(|&b| matches!(b, b'\n' | b'\r' | b'\t' | 0x20..=0x7e))
    {
        return Err("shader fixture source is not bounded ASCII".into());
    }
    print!("source_hex=");
    for &byte in result.bytes.iter() {
        print!("{byte:02x}");
    }
    println!();
    Ok(())
}
fn read_signed_asset_paths(
    mut args: impl Iterator<Item = std::ffi::OsString>,
) -> Result<(), Box<dyn Error>> {
    let asset = args
        .next()
        .and_then(|a| a.into_string().ok())
        .ok_or("provide an asset leaf name")?;
    let packages = read_split_paths(args)?;
    let refs: Vec<_> = packages.iter().map(Vec::as_slice).collect();
    let result = a64_runtime::signed_assets::read_signed_asset(&refs, &asset)?;
    let text = std::str::from_utf8(&result.bytes)?;
    println!(
        "verified APK asset package={} part={} text={text:?}",
        result.package, result.owner_index
    );
    Ok(())
}
fn run_signed_dex_paths(
    mut args: impl Iterator<Item = std::ffi::OsString>,
) -> Result<(), Box<dyn Error>> {
    let class = args
        .next()
        .and_then(|a| a.into_string().ok())
        .ok_or("provide class descriptor")?;
    let method = args
        .next()
        .and_then(|a| a.into_string().ok())
        .ok_or("provide method name")?;
    let packages = read_split_paths(args)?;
    let refs: Vec<_> = packages.iter().map(Vec::as_slice).collect();
    let out = a64_runtime::signed_code::run_signed_code(&refs, &class, &method, 1000)?;
    println!(
        "verified APK split DEX package={} result={}",
        out.package, out.result
    );
    Ok(())
}

fn inspect_split_paths(
    args: impl Iterator<Item = std::ffi::OsString>,
    verify_signatures: bool,
) -> Result<(), Box<dyn Error>> {
    let packages = read_split_paths(args)?;
    let refs: Vec<_> = packages.iter().map(Vec::as_slice).collect();
    let (meta, signer) = if verify_signatures {
        let set = a64_runtime::verified_splits::inspect_verified_set(&refs)?;
        (set.metadata, Some(set.signer_sha256))
    } else {
        (
            a64_runtime::split_set::inspect_set(&refs)
                .map_err(|e| format!("split identity: {e:?}"))?,
            None,
        )
    };
    println!(
        "package={} version={:?} base={} splits={:?}",
        meta.package, meta.version_code, meta.base_index, meta.splits
    );
    if let Some(digest) = signer {
        print!("verified_v2_signer_sha256=");
        for byte in digest {
            print!("{byte:02x}");
        }
        println!();
        println!(
            "APK integrity and common signer verified; publisher trust, installation and runtime compatibility not verified."
        );
    } else {
        println!(
            "Manifest identity only; signatures, installation and runtime compatibility not verified."
        );
    }
    Ok(())
}

fn heartbeat_apk(path: &std::path::Path) -> Result<(), Box<dyn Error>> {
    const MAX_APK: u64 = 16 * 1024 * 1024;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_APK + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_APK {
        return Err("APK above heartbeat fixture limit".into());
    }
    let mut run = a64_runtime::app_heartbeat::HeartbeatFixture::from_apk(&bytes, 64)?;
    let at_999 = run.poll(999, 4)?;
    let at_3500 = run.poll(3500, 4)?;
    if !at_999.is_empty()
        || at_3500
            .iter()
            .map(|e| (e.due_ms, e.counter))
            .collect::<Vec<_>>()
            != [(1000, 1), (2000, 2), (3000, 3)]
    {
        return Err(format!("unexpected guest callbacks: {at_3500:?}").into());
    }
    println!(
        "package={}, activity={}; virtual-time guest callbacks={at_3500:?}",
        run.package, run.activity
    );
    println!("APK Dalvik onCreate + Runnable.run executed through controlled Handler model.");
    Ok(())
}

fn run_dex_cfg(path: &std::path::Path, class: &str, method: &str) -> Result<(), Box<dyn Error>> {
    const CAP: u64 = 16 * 1024 * 1024;
    let mut apk = Vec::new();
    std::fs::File::open(path)?
        .take(CAP + 1)
        .read_to_end(&mut apk)?;
    if apk.len() as u64 > CAP {
        return Err("APK above bounded DEX CFG fixture limit".into());
    }
    let unit =
        a64_runtime::classpath::find_unit(&apk, class).map_err(|e| format!("classpath: {e:?}"))?;
    let body = dex::find_static_i32_method(&unit.bytes, class, method)
        .map_err(|e| format!("method: {e:?}"))?;
    let run =
        a64_runtime::dex_scalar_cfg::ScalarProgram::build(body.registers, &body.code)?.run(1000)?;
    println!(
        "verified DEX CFG result={} guest_steps={}",
        run.value, run.guest_steps
    );
    Ok(())
}
fn run_dex_method(path: &std::path::Path, class: &str, method: &str) -> Result<(), Box<dyn Error>> {
    const MAX_APK: u64 = 16 * 1024 * 1024;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_APK + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_APK {
        return Err("APK above bounded DEX experiment limit".into());
    }
    let set =
        a64_runtime::classpath::DexSet::load(&bytes).map_err(|e| format!("classpath: {e:?}"))?;
    let unit = set
        .resolve(class)
        .map_err(|e| format!("classpath: {e:?}"))?;
    let body = dex::find_static_i32_method(&unit.bytes, class, method)
        .map_err(|e| format!("method: {e:?}"))?;
    let result = match dex_vm::run(body.registers, &body.code, 1000) {
        Ok(result) => result,
        Err(dex_vm::DexVmError::Unsupported { .. }) => {
            a64_runtime::linked_dex::run_linked_static_i32(&set, class, method, 1000)
                .map_err(|e| format!("linked DEX: {e:?}"))?
        }
        Err(e) => return Err(format!("integer DEX: {e:?}").into()),
    };
    println!(
        "DEX member ordinal={} method={class}->{method}()I result={result}",
        unit.ordinal
    );
    Ok(())
}
