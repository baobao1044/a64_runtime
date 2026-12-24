#!/bin/sh
set -eu
export LC_ALL=C
umask 077

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

[ "$#" -eq 1 ] || fail "Usage: sh tools/software-renderer/check.sh /absolute/path/to/installed/rustc"
rustc=$1
case $rustc in
    /*) ;;
    *) fail "Give the absolute path to the installed rustc binary, not a rustup shim." ;;
esac
[ -f "$rustc" ] && [ -x "$rustc" ] || fail "Compiler is not an executable file: $rustc"
[ "$(uname -s)" = Linux ] && [ "$(uname -m)" = x86_64 ] ||
    fail "These checks are supported only on Linux x86-64."

info=$("$rustc" -vV) || fail "Could not query the installed compiler: $rustc"
printf '%s\n' "$info" | grep -F -x -q 'release: 1.100.1' ||
    fail "These checks require installed Rust 1.100.1."
printf '%s\n' "$info" | grep -F -x -q 'host: x86_64-unknown-linux-gnu' ||
    fail "These checks require the x86_64-unknown-linux-gnu Rust toolchain."

source_dir=$(CDPATH= cd -P "$(dirname "$0")" && pwd -P)
temp_root=${TMPDIR:-/tmp}
case $temp_root in
    /*) ;;
    *) fail "TMPDIR must be absolute." ;;
esac
work=$(mktemp -d "$temp_root/a64-software-renderer.XXXXXXXX") ||
    fail "Could not make a fresh working directory in $temp_root"
printf 'Software renderer work directory: %s\n' "$work"
export TMPDIR="$work"
binary=$work/software-renderer-tests
compile_log=$work/compile.log
if ! "$rustc" --edition=2024 --test "$source_dir/check.rs" -o "$binary" >"$compile_log" 2>&1; then
    cat "$compile_log" >&2
    fail "Compilation failed. Compiler diagnostics: $compile_log"
fi
printf 'Compiler diagnostics (including any warnings): %s\n' "$compile_log"
"$binary" --list --format terse --color never >"$work/tests.txt" ||
    fail "Could not list the compiled tests."

# Keep this list explicit: other compiled tests must never be run by this tool.
set -- \
    guest_gles_bridge::tests::resize_waits_for_post_then_delivers_the_next_frame_at_the_new_size \
    guest_gles_bridge::tests::destroyed_surface_consumes_resize_and_existing_drop_counter_is_unchanged \
    guest_gles_bridge::tests::software_rgba8_frame_preserves_subsequent_triangle_draw \
    guest_gles_bridge::tests::software_rgba8_frame_preserves_captured_layout_and_ignores_caller_divisors \
    guest_gles_bridge::tests::stroke_rect_and_ui_box_composite_each_outline_pixel_once \
    guest_gles_bridge::tests::stroke_rect_clips_and_covers_thick_and_single_pixel_outlines_once \
    guest_gles_bridge::tests::ui_boxes_clear_replaces_reused_and_fresh_pixels \
    guest_gles_bridge::tests::ui_boxes_clear_respects_short_storage_and_layer_blending \
    guest_gles_bridge::tests::scaled_nearest_blit_honors_scissor_and_keeps_original_coordinates \
    guest_gles_bridge::tests::scaled_linear_blit_honors_scissor_without_remapping_source \
    guest_gles_bridge::tests::software_typed_read_pixels_uses_read_binding_when_sizes_match \
    guest_gles_bridge::tests::software_typed_read_pixels_validates_read_dimensions_before_writing \
    pipeline_sequence::scissored_two_pass_renderbuffer_readback \
    guest_gles_bridge::tests::legacy_textured_draw_applies_stencil_fail_op_and_rejects_pixels \
    guest_gles_bridge::tests::legacy_textured_draw_applies_stencil_pass_op_only_when_enabled \
    guest_gles_bridge::tests::software_rgba8_frame_preserves_split_read_and_draw_bindings \
    guest_gles_bridge::tests::software_draw_buffers_are_per_framebuffer_for_clear_and_draw \
    guest_gles_bridge::tests::software_overlay_restores_default_draw_buffer_selection \
    guest_gles_bridge::tests::software_draw_buffers_preserve_default_and_fresh_fbo_state_on_delete \
    guest_gles_bridge::tests::software_color_blit_obeys_destination_draw_buffer_selection

for qualified do
    matches=$(grep -F -x -c "$qualified: test" "$work/tests.txt" || :)
    [ "$matches" = 1 ] || fail "Expected exactly one compiled test named $qualified; no tests were run."
done

for qualified do
    log=$work/${qualified##*::}.log
    if ! "$binary" --exact "$qualified" --color never --test-threads 1 >"$log" 2>&1; then
        cat "$log" >&2
        fail "Failed: $qualified"
    fi
    grep -F -x -q "test $qualified ... ok" "$log" &&
        grep -F -q '1 passed; 0 failed; 0 ignored;' "$log" ||
        fail "Expected the exact test to run and pass (not filtered or ignored): $qualified"
    printf 'PASS %s\n' "$qualified"
done

printf 'All %s reviewed software-renderer tests passed. Logs: %s\n' "$#" "$work"
