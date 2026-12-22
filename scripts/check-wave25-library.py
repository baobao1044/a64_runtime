"""Compare full, named Release library results on exact Wave 23 and Wave 25 checkouts."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess

BASE = "f2d132d315034b1065d145135126adac650500cf"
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
EXISTING_IGNORED = {
    "portable_input_worker::tests::portable_forward_navigation_pinned_target_fuel_rolls_back",
    "portable_input_worker::tests::portable_linear_scene_pinned_summary_reports_exact_inherited_stop",
}

SOURCE = {f"src/{name.split('::')[0]}.rs" for name in SCOPED}
OTHER = {
    ".github/workflows/a64-wave-25-library-platform-scope.yml",
    "docs/WAVE-25-LINUX-RELEASE-TEST-SCOPE.md",
    "scripts/check-wave25-library.py",
}
TEST_MODULE = b"#[cfg(test)]\nmod tests {"
SCAN = re.compile(r"(?m)^test (\S+) \.\.\. (ok|FAILED|ignored)(?:, ([^\n]+))?$")
SUMMARY = re.compile(r"(?m)^test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;")
CNG_REASON_SUFFIX = "requires Windows CNG"


def require(ok, explanation):
    if not ok:
        raise SystemExit(explanation)


def git(path, *args):
    return subprocess.check_output(["git", *args], cwd=path)


def clean(path):
    return not git(path, "status", "--porcelain", "--untracked-files=no").strip()


def audit(baseline, candidate):
    require(git(baseline, "rev-parse", "HEAD").decode().strip() == BASE, "wrong original source")
    require(git(candidate, "rev-parse", "HEAD^").decode().strip() == BASE, "wrong candidate parent")
    revision = git(candidate, "rev-parse", "HEAD").decode().strip()
    require(os.environ.get("GITHUB_SHA", revision) == revision, "wrong workflow checkout")
    changes = set(git(candidate, "diff", "--name-only", BASE, revision).decode().splitlines())
    require(changes == SOURCE | OTHER, "changed files are outside the exact scoped test and CI set")
    for p in SOURCE:
        before = git(baseline, "show", f"HEAD:{p}")
        after = git(candidate, "show", f"HEAD:{p}")
        require(before.count(TEST_MODULE) == after.count(TEST_MODULE) == 1, f"missing test boundary: {p}")
        require(before.split(TEST_MODULE)[0] == after.split(TEST_MODULE)[0], f"production code differs: {p}")
    require(clean(baseline) and clean(candidate), "tracked checkout is dirty")
    return revision


def suite(path, triple, expected_code):
    cargo = ["cargo", f"+1.100.1-{triple}", "test", "--offline", "--locked", "--release",
             "--lib", "-j", "2", "--", "--test-threads=2", "--color", "never"]
    env = {**os.environ, "CARGO_TERM_COLOR": "never", "RUST_BACKTRACE": "0"}
    completed = subprocess.run(cargo, cwd=path, env=env, text=True, encoding="utf-8",
                               errors="replace", stdout=subprocess.PIPE, timeout=500)
    output = completed.stdout
    print(output, end="")
    require(completed.returncode == expected_code, f"unexpected Release suite exit {completed.returncode}")
    rows = SCAN.findall(output)
    counts = SUMMARY.findall(output)
    status = {name: outcome for name, outcome, _ in rows}
    reasons = {name: reason for name, outcome, reason in rows if outcome == "ignored"}
    require(len(rows) == len(status) and len(counts) == 1 and sum(map(int, counts[0])) == len(status),
            "missing or duplicate named test observations")
    passed, failed, ignored = map(int, counts[0])
    require((passed, failed, ignored) == tuple(list(status.values()).count(label)
            for label in ("ok", "FAILED", "ignored")), "summary and observed statuses differ")
    return status, reasons, {"passed": passed, "failed": failed, "ignored": ignored}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--baseline", type=Path, required=True)
    p.add_argument("--candidate", type=Path, required=True)
    p.add_argument("--triple", choices=["x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu"], required=True)
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args()
    baseline, candidate = a.baseline.resolve(), a.candidate.resolve()
    revision = audit(baseline, candidate)
    host_report = subprocess.check_output(["rustc", f"+1.100.1-{a.triple}", "-Vv"], text=True)
    require(f"host: {a.triple}" in host_report.splitlines(), "unexpected Rust host")
    windows = a.triple == "x86_64-pc-windows-msvc"
    before, _, before_count = suite(baseline, a.triple, 0 if windows else 101)
    after, after_reasons, after_count = suite(candidate, a.triple, 0)

    new = PORTABLE_ADDITIONS if windows else PORTABLE_ADDITIONS | NON_WINDOWS_ADDITIONS
    require(set(after) - set(before) == new and not set(before) - set(after), "unexpected test additions or removals")
    if windows:
        require({n for n, s in before.items() if s == "FAILED"} == set(), "baseline Windows is not green")
        require(all(before[name] == after[name] for name in before), "a Windows test changed status")
        require(SCOPED <= {n for n, s in after.items() if s == "ok"}, "scoped tests did not run on Windows")
    else:
        require({n for n, s in before.items() if s == "FAILED"} == SCOPED, "baseline failure identities differ")
        require(all(s == after[name] for name, s in before.items() if name not in SCOPED),
                "a Linux test outside the established 23 changed status")
        require(all(after[name] == "ignored" and after_reasons[name].endswith(CNG_REASON_SUFFIX)
                    for name in SCOPED), "scope changed without explicit Windows CNG prerequisite")
    ignored = {n for n, s in after.items() if s == "ignored"}
    require(ignored == EXISTING_IGNORED | (set() if windows else SCOPED),
            "candidate skipped one or more unexpected tests")
    require(all(after[n] == "ok" for n in new), "new portable checks did not pass")
    require(clean(baseline) and clean(candidate), "tracked files changed during CI")

    report = {
        "baseline": BASE, "candidate": revision, "host": a.triple,
        "production_code_unchanged": True, "before": before_count, "after": after_count,
        "tests_scoped": sorted(SCOPED),
        "scoped_status": "passed_on_windows" if windows else "ignored_requires_windows_cng",
        "new_tests_executed": sorted(new), "existing_fixture_gated_tests": sorted(EXISTING_IGNORED),
        "existing_other_tests_unchanged": True,
    }
    a.out.parent.mkdir(parents=True, exist_ok=True)
    with a.out.open("x", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
        handle.write("\n")
    print("WAVE25_SUITE " + json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
