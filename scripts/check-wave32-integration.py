"""Audit the exact integration and compare paired full Release library inventories."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess

BASE = "d0ff443aca5dd0dfb3db957442b21a4983b87ed4"
SCOPE_SOURCE = "e83bb3644c2a776a712cf94e05314d4da380a9c9"
SCOPED = set("""
binder_activity_worker::tests::independent_compiled_trace_for_actual_guest_success_and_descriptor
binder_activity_worker::tests::malformed_framing_is_terminal_and_no_further_command_runs
binder_activity_worker::tests::signed_bind_transaction_and_disconnect_sequence
binder_callback_worker::tests::genuine_callback_writes_field_and_lifecycle_connections_stay_scoped
binder_callback_worker::tests::guest_finally_and_callback_catch_never_publish_a_partial_field
binder_callback_worker::tests::unverified_apk_and_invalid_sequence_fail_without_guest_result
binder_connection_vm::tests::authoritative_request_comes_from_executed_dex_literal_not_host_default
binder_connection_vm::tests::malformed_resolved_references_handlers_and_registers_rejected
binder_connection_vm::tests::real_remote_exception_handler_throws_without_field_publication
binder_connection_vm::tests::signed_guest_callback_calls_real_guest_endpoint_and_resets_same_field
binder_connection_vm::tests::unbound_foreign_stale_and_fuel_limited_callbacks_do_not_publish
binder_ui_worker::tests::no_arbitrary_host_widget_target_or_unexpected_sequence
binder_ui_worker::tests::signed_guest_lifecycle_and_button_frame_are_one_app
portable_dex_worker::tests::independent_owned_packages_show_virtual_override_inheritance_and_integer_flow
portable_dex_worker::tests::lifecycle_launcher_is_validated_after_signature_and_caller_pin
portable_dex_worker::tests::multidef_and_integrity_errors_do_not_produce_a_lifecycle_result
portable_dex_worker::tests::real_signed_manifest_launcher_runs_and_report_reads_same_owned_receiver
portable_dex_worker::tests::same_signed_manifest_launch_runs_when_owned_dex_units_swap
portable_dex_worker::tests::typed_fields_keep_inherited_slots_and_two_live_objects_separate
portable_dex_worker::tests::unsupported_external_call_and_low_fuel_do_not_complete
private_service_worker::tests::stops_after_32_calls_and_never_publishes_result_on_error
signed_http_guest::tests::fails_before_transport_without_manifest_and_explicit_grant
signed_http_guest::tests::identical_signed_guest_reads_two_real_http_responses
""".split())
PORTABLE_ADDITIONS = {
    "binder_callback_worker::tests::unsigned_archive_is_rejected_without_guest_output",
    "signed_http_guest::tests::missing_loopback_grant_is_rejected_before_package_admission",
}
NON_WINDOWS_ADDITIONS = {
    "binder_activity_worker::tests::owned_signed_binder_activity_stays_closed_without_cng",
    "binder_ui_worker::tests::owned_signed_binder_ui_stays_closed_without_cng",
    "portable_dex_worker::tests::owned_signed_dex_launch_fails_closed_without_cng",
    "private_service_worker::tests::owned_signed_service_stays_closed_without_cng",
    "signed_http_guest::tests::owned_http_is_refused_before_transport_without_cng",
}
# Exact staged Git blobs from the seven scoped paths of Wave 25. The historical
# Wave 25 verifier, documentation and branch-only workflow are not transplanted.
SOURCE_BLOBS = {
    "src/binder_activity_worker.rs": "9879924678385944d5b26bf7ca970565db1876ae",
    "src/binder_callback_worker.rs": "9cbcb89f1e98be4fd61534d7b6ce2ccc7387289a",
    "src/binder_connection_vm.rs": "5aa4029e0a0e38d2372226c31ef47120e8aa7817",
    "src/binder_ui_worker.rs": "e64ee9cefe0ceae63190e10ac8d1a533883b6829",
    "src/portable_dex_worker.rs": "6ec479e49aedf280b425708d07459cff7b9eec26",
    "src/private_service_worker.rs": "ade8801c7ffd30bc5b9ad0d5a8ee3c088b4ae812",
    "src/signed_http_guest.rs": "ee0845f6e9de46facb1de79cb5cd90effa95c901",
}
OTHER = {
    ".github/workflows/a64-wave-32-integrated-regressions.yml",
    "docs/WAVE-32-INTEGRATED-REGRESSIONS.md",
    "scripts/check-wave32-integration.py",
}
EXISTING_FIXTURE_GATES = {
    "portable_input_worker::tests::portable_forward_navigation_pinned_target_fuel_rolls_back",
    "portable_input_worker::tests::portable_linear_scene_pinned_summary_reports_exact_inherited_stop",
}
GRAPHICS_COMPILER_GATES = {
    "bionic_jni_bridge::owned_clear_color::clang_guest_clear_color_uses_explicit_aapcs64_opt_in",
    "bionic_jni_bridge::owned_tex_parameter_f::clang_guest_tex_parameter_f_uses_separate_register_banks",
    "bionic_jni_bridge::owned_tex_redefine::owned_software_tex_redefinition",
}
TEST_MODULE = b"#[cfg(test)]\nmod tests {"
SCAN = re.compile(r"(?m)^test (\S+) \.\.\. (ok|FAILED|ignored)(?:, ([^\n]+))?$")
SUMMARY = re.compile(r"(?m)^test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;")
REASON_SUFFIX = "requires Windows CNG"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def git(path, *args):
    return subprocess.check_output(("git", *args), cwd=path, timeout=20)


def git_str(path, *args):
    return git(path, *args).decode("utf-8").strip()


def clean(path):
    return not git(path, "status", "--porcelain", "--untracked-files=no").strip()


def audit(candidate):
    rev = git_str(candidate, "rev-parse", "HEAD")
    require(git_str(candidate, "rev-list", "--parents", "-n", "1", rev).split() == [rev, BASE],
            "candidate must have the exact Wave 31 parent only")
    require(os.environ.get("GITHUB_SHA", rev) == rev, "workflow is not testing its exact commit")
    require(set(git_str(candidate, "diff", "--name-only", BASE, rev).splitlines())
            == SOURCE_BLOBS.keys() | OTHER, "unexpected paths outside the scoped test/CI integration")
    for path, digest in SOURCE_BLOBS.items():
        before = git(candidate, "show", f"{BASE}:{path}")
        after = git(candidate, "show", f"{rev}:{path}")
        require(git_str(candidate, "rev-parse", f"{rev}:{path}") == digest,
                f"not the exact prior Wave 25 test blob: {path}")
        require(before.count(TEST_MODULE) == after.count(TEST_MODULE) == 1
                and before.split(TEST_MODULE)[0] == after.split(TEST_MODULE)[0],
                f"production bytes outside test boundary changed: {path}")
    require(clean(candidate), "candidate tracked checkout is dirty")
    return {
        "baseline": BASE, "candidate": rev, "scope_source": SCOPE_SOURCE,
        "exact_wave25_source_blobs": SOURCE_BLOBS, "production_bytes_unchanged": True,
    }


def suite(path, triple):
    cargo = ("cargo", f"+1.100.1-{triple}", "test", "--offline", "--locked", "--release",
             "--lib", "-j", "2", "--", "--test-threads=2", "--color", "never")
    env = {**os.environ, "CARGO_TERM_COLOR": "never", "RUST_BACKTRACE": "0"}
    completed = subprocess.run(cargo, cwd=path, env=env, text=True, encoding="utf-8",
                               errors="replace", stdout=subprocess.PIPE, timeout=650)
    rows = SCAN.findall(completed.stdout)
    totals = SUMMARY.findall(completed.stdout)
    status = {name: outcome for name, outcome, _ in rows}
    reasons = {name: reason for name, outcome, reason in rows if outcome == "ignored"}
    require(len(rows) == len(status) and len(totals) == 1 and sum(map(int, totals[0])) == len(status),
            f"missing or duplicate library observations (Cargo exit {completed.returncode})")
    counts = dict(zip(("passed", "failed", "ignored"), map(int, totals[0])))
    require(list(counts.values()) == [list(status.values()).count(s)
                                     for s in ("ok", "FAILED", "ignored")],
            "Cargo summary does not match named observations")
    return status, reasons, {
        "counts": counts, "cargo_exit": completed.returncode,
        "failures": sorted(n for n, state in status.items() if state == "FAILED"),
        "ignored": dict(sorted(reasons.items())),
    }


def verify(windows, before, after, before_reasons, after_reasons, baseline_result, result):
    new = PORTABLE_ADDITIONS if windows else PORTABLE_ADDITIONS | NON_WINDOWS_ADDITIONS
    preceding = EXISTING_FIXTURE_GATES | GRAPHICS_COMPILER_GATES
    expected_ignored = preceding if windows else preceding | SCOPED
    require(baseline_result["cargo_exit"] == (0 if windows else 101) and result["cargo_exit"] == 0,
            "unexpected full baseline or candidate test exit")
    require(set(before_reasons) == preceding, "unexpected ignored tests in exact Wave 31 baseline")
    require(set(after_reasons) == expected_ignored, "unexpected candidate ignored or un-ignored tests")
    require(all(before_reasons[n] == after_reasons[n] for n in preceding), "an existing skip reason changed")
    require(set(after) - set(before) == new and not (set(before) - set(after)),
            "unexpected test additions or removals")
    require(all(after[n] == "ok" for n in new), "new runnable platform controls did not pass")
    if windows:
        require(not baseline_result["failures"] and before == {n: after[n] for n in before},
                "a previously present Windows test changed status")
        require(all(after[n] == "ok" for n in SCOPED), "one or more scoped tests did not run on Windows")
    else:
        require(set(baseline_result["failures"]) == SCOPED, "fresh Wave 31 Linux failure identities differ")
        require(all(before[n] == after[n] for n in before.keys() - SCOPED),
                "a Linux test outside the established platform scope changed status")
        require(all(after[n] == "ignored" and after_reasons[n].endswith(REASON_SUFFIX) for n in SCOPED),
                "Linux coverage was skipped without its explicit Windows CNG prerequisite")
    require(not result["failures"], "candidate still has a failing library test")
    return sorted(new)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--candidate", type=Path, required=True)
    p.add_argument("--baseline", type=Path)
    p.add_argument("--triple", choices=("x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu"))
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args()
    candidate = a.candidate.resolve()
    result = audit(candidate)
    ok = True
    if a.baseline or a.triple:
        require(a.baseline is not None and a.triple is not None, "paired baseline and host triple required")
        baseline = a.baseline.resolve()
        require(git_str(baseline, "rev-parse", "HEAD") == BASE and clean(baseline),
                "exact unchanged Wave 31 baseline required")
        rust = subprocess.check_output(("rustc", f"+1.100.1-{a.triple}", "-Vv"), text=True)
        require(f"host: {a.triple}" in rust.splitlines(), "unexpected Rust host")
        windows = a.triple.endswith("windows-msvc")
        result["host"] = a.triple
        result["scoped_names"] = sorted(SCOPED)
        result["unchanged_external_fixture_gates"] = sorted(EXISTING_FIXTURE_GATES)
        result["unchanged_graphics_compiler_gates"] = sorted(GRAPHICS_COMPILER_GATES)
        before, before_ignores, result["before"] = suite(baseline, a.triple)
        after, after_ignores, result["after"] = suite(candidate, a.triple)
        try:
            result["new_runnable_controls"] = verify(
                windows, before, after, before_ignores, after_ignores, result["before"], result["after"])
            result["scoped_status"] = "passed_on_windows" if windows else "ignored_requires_windows_cng"
            require(clean(baseline) and clean(candidate), "tracked source changed during tests")
        except ValueError as e:
            ok = False
            result["verification_error"] = str(e)
        result["pass"] = ok
    a.out.parent.mkdir(parents=True, exist_ok=True)
    with a.out.open("x", encoding="utf-8") as handle:
        json.dump(result, handle, indent=2)
        handle.write("\n")
    print("WAVE32_RELEASE " + json.dumps(result, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
