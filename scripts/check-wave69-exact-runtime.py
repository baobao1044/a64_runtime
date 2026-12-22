"""Measure four distinct proof scopes on a separate immutable Wave68 checkout."""
import argparse
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re
import runpy
import struct
import subprocess
import sys
import tempfile

RUNTIME = "53591696a40c588cbf7dddcb3b4fafc377e5f5a1"
TREE = "649f0d84624095ad441908095e2e9f4aa8582bd2"
DRIVER = Path(__file__).resolve().parents[1]
TRIPLES = ("x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu")
JPIN = "98ba7eded7dbbd33cf36dfd526954db458bb70bed8c47b8a964b4dc5258079dc"
SETTINGS = "0aaed041ef79486c8eb000faa1540dcb685ac2dc7012af878cbc4190ec415dd9"
CONTROLS = [
    ("garden", "garden-tally.apk", 28198, 50995929153, 17521135330,
     "318c1676de905f9330d3c27368bef230c40b6601dff1a34a8a484d0caf8de0f6",
     'portable text link: UnsupportedDexType { ordinal: 2, type_id: 0, primitive: Some("F") }'),
    ("pocket", "pocket-rally.apk", 11880, 50954473371, 17502978579,
     "f1e6dd65956df19ff5ed930ff3a861e5b3be23d25dbe2b09de7450e353d1e836",
     'portable text link: Dex(DexError("unsupported portable owned object-plus-int void prototype"))'),
    ("daymark", "daymark.apk", 12317, 50999176132, 17521941780,
     "a704dcbb8d060a23ff6eb26ff6f61ff74ada8c1ae22595a28ad252228f82f8fc",
     'portable text link: Dex(DexError("unsupported portable class flags"))'),
]
SUMMARY = re.compile(r"^test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;"
                     r" (\d+) measured; (\d+) filtered out;", re.M)


def check(ok, why):
    if not ok:
        raise RuntimeError(why)


def git(cwd, *args):
    return subprocess.check_output(("git", "-C", str(cwd), *args), text=True,
                                   encoding="utf-8", timeout=30).strip()


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def write(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


class Run:
    def __init__(self, args):
        self.root, self.out, self.inputs = (p.resolve() for p in (args.runtime, args.out, args.inputs))
        self.pin = "+1.100.1-" + args.triple
        self.triple = args.triple
        self.windows = self.triple.endswith("-msvc")
        self.bin = self.root / "target/release" / ("a64_runtime.exe" if self.windows else "a64_runtime")
        self.cargo = ("cargo", self.pin, "test", "--offline", "--locked", "--release")
        check(platform.system() == ("Windows" if self.windows else "Linux"), "wrong runner host")
        check(self.root != DRIVER and self.root not in self.out.parents
              and git(DRIVER, "merge-base", RUNTIME, "HEAD") == RUNTIME
              and not git(DRIVER, "diff", "--name-only", RUNTIME, "HEAD", "--",
                          "src", "tests", "fixtures", "runtime_frontend", "Cargo.toml", "Cargo.lock"),
              "expected a separate driver-only checkout")
        self.verify_source()
        self.out.mkdir(parents=True, exist_ok=True)
        rust = self.run("rustc", self.pin, "-Vv")
        check("host: " + self.triple in rust.splitlines(), "unexpected toolchain or host")
        write(self.out / "provenance.json", {"runtime": RUNTIME, "tree": TREE,
              "driver": git(DRIVER, "rev-parse", "HEAD"), "triple": self.triple,
              "rustc": rust.strip(), "cargo_lock_sha256": digest(self.root / "Cargo.lock"),
              "old_demo_rebuilt": False, "android_device": False})

    def verify_source(self):
        check(git(self.root, "rev-parse", "HEAD") == RUNTIME
              and git(self.root, "rev-parse", "HEAD^{tree}") == TREE
              and not git(self.root, "status", "--porcelain", "--untracked-files=no"),
              "expected exact clean public Wave68 runtime")

    def run(self, *argv, env=None, log=None, timeout=700):
        merged = dict(os.environ, CARGO_TERM_COLOR="never")
        if env:
            merged.update(env)
        proc = subprocess.run(argv, cwd=self.root, env=merged, text=True, encoding="utf-8",
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
        if log:
            (self.out / log).write_text(proc.stdout, encoding="utf-8")
        if proc.returncode:
            print(proc.stdout, end="", flush=True)
            raise RuntimeError(f"measured command failed: {argv[0]}, exit {proc.returncode}")
        return proc.stdout

    def full(self):
        text = self.run(*self.cargo, "--lib", "--", "--format", "pretty", log="full-release-library.txt")
        rows = SUMMARY.findall(text)
        check(len(rows) == 1, "expected one complete Release libtest summary")
        p, f, i, m, filtered = map(int, rows[0])
        ignored = [{"test": n, "reason": why or "no reason printed by libtest"}
                   for n, why in re.findall(r"^test (\S+) \.\.\. ignored(?:, (.*))?$", text, re.M)]
        check(p > 600 and f == m == filtered == 0 and len(ignored) == i, "invalid full library coverage")
        write(self.out / "full-release-library.json", {"runtime": RUNTIME, "triple": self.triple,
              "passed": p, "failed": f, "ignored": i, "filtered": filtered,
              "ignore_reasons": dict(Counter(x["reason"] for x in ignored)), "ignored_tests": ignored})
        print(f"WAVE69_FULL_RELEASE {self.triple} {p} passed, {f} failed, {i} ignored")

    def backend(self, retired, jit, fallback, all_native=False):
        check(retired > 0 and ((jit > 0 and (fallback == 0 if all_native else fallback < retired))
              if self.windows else jit == 0 and fallback == retired), "native/fallback accounting mismatch")

    def native(self):
        with tempfile.TemporaryDirectory(prefix="wave69-owned-guests-") as scratch:
            work = Path(scratch)
            def build(name):
                folder = work / name
                folder.mkdir()
                helper = runpy.run_path(str(self.root / "fixtures" / name / "probe.py"))
                elf, compiled = helper["build"](folder, self.pin, self.triple)
                pin = compiled.get("elf_sha256") or compiled.get("guest_elf_sha256")
                check(digest(elf) == pin, "owned compiled ELF receipt mismatch")
                return helper, elf, compiled, pin

            h, elf, compilation, pin = build("arm_pthread_tls_tsd")
            raw = self.run(*self.cargo, "--lib", h["TEST"], "--", "--exact", "--ignored", "--nocapture",
                           env={"A64_OWNED_TLS_TSD_ELF": str(elf)}, log="tls-tsd.txt")
            rows = [json.loads(line.removeprefix(h["PREFIX"])) for line in raw.splitlines()
                    if line.startswith(h["PREFIX"])]
            check(len(rows) == 1 and digest(elf) == pin, "missing unchanged combined TLS/TSD proof")
            row = rows[0]
            check(row["distinct_tids"] == row["distinct_tps"] == 6
                  and row["aborted"] == [[65, 0, 0], [85, 101, 5]]
                  and row["recovered"] == [[81, 97, 1], [65, 0, 0], [86, 102, 6], [81, 97, 1]]
                  and row["child_maps_reclaimed"] and row["aborted_join_esrch"] and row["tsd_key_cleaned"],
                  "combined synchronous TLS/TSD differs")
            self.backend(*(row[k] for k in ("story_retired", "story_native_entries", "story_interpreter_steps")))
            write(self.out / "tls-tsd.json", {"runtime": RUNTIME, "synchronous_only": True,
                                              "compiled": compilation, "measured": row})

            clear_path = self.out / "software-fp-pixels.json"
            self.run(sys.executable, "-B", "fixtures/arm_egl_clear_color/probe.py", "--triple",
                     self.triple, "--out", str(clear_path), log="software-fp-pixels.txt")
            clear = json.loads(clear_path.read_text(encoding="utf-8"))
            check(clear["tested_commit"] == RUNTIME and clear["wave27_legacy_oracle_passed"]
                  and clear["observed"]["aapcs64_asymmetric"] == [64, 191, 255, 0]
                  and not clear["angle_tested"] and not clear["visible_surface_tested"],
                  "current software pixel/FP scope differs")

            arithmetic = {}
            for ext, retired, expected in [
                ("uxtw", 14, [0x123456789ABCDEF0, 0x123456789ABCDEF8, 0x400000000, 0x7FFFFFFF8, 0, 0x5566]),
                ("sxtw", 24, [0x123456789ABCDEF0, 0x123456789ABCDEE8, 0xFFFFFFFC00000000,
                               0x3FFFFFFF8, 0xFFFFFFFFFFFFFFFB, 0, 0x1122, 0x5566, 0x99AA]),
            ]:
                h, elf, compilation, pin = build("arm_add_" + ext)
                row = h["witness"](self.root, self.pin, elf, pin, "after")
                check(row["results"] == expected and row["retired"] == retired and not row["rejected_words"]
                      and (ext != "sxtw" or row["changed_slots"] == [0, 2, 4]) and digest(elf) == pin,
                      f"current {ext} arithmetic/address oracle differs")
                self.backend(*(row[k] for k in ("retired", "native_entries", "interpreter_steps")), all_native=True)
                arithmetic[ext] = {"elf": compilation, "measured": row}
            self.run(*self.cargo, "--test", "wave50_add_uxtw", "--test", "wave52_add_sxtw",
                     log="add-architecture.txt")
            write(self.out / "add-word.json", {"runtime": RUNTIME, "observations": arithmetic})

            h, elf, compilation, pin = build("arm_owned_dup")
            check(pin == h["PINNED_ELF_SHA"][self.triple], "direct dup compiler bytes changed")
            row = h["witness"](self.root, self.pin, elf, pin, "current-public", "present")
            check(digest(elf) == pin and row["direct_name"] == "dup" and row["guest_traps"] == 30
                  and row["scalars_after_fds"][-6:] == [1, 0, -1, 9, -1, 9] and row["raw_invalid"] == -9
                  and row["no_leaks"] and row["seed_unchanged"] and row["eof_canaries_unchanged"],
                  "modeled direct dup description/errno oracle differs")
            self.backend(*(row[k] for k in ("retired", "native_entries", "interpreter_steps")))
            write(self.out / "direct-dup.json", {"runtime": RUNTIME, "in_memory_vfs_only": True,
                                                 "compiled": compilation, "measured": row})
        print(f"WAVE69_OWNED_NATIVE {self.triple} passed selected TLS/TSD, GLES FP/pixels, ADD and direct dup")

    def ordinary(self):
        self.run("cargo", self.pin, "build", "--offline", "--locked", "--release", "--bin", "a64_runtime",
                 log="normal-bin-build.txt")
        exe_pin = digest(self.bin)
        control = self.inputs / "jlong" / "owned-jlong-dex.zip"
        check(control.stat().st_size == 3618 and digest(control) == JPIN, "frozen D8 control differs")
        raw = self.bin.read_bytes()
        markers = ("owned JNI instruction budget exhausted", "WAVE68_DEFAULT", "A64_WAVE68_TEST_ARCHIVE_HEX")
        absent = {marker: marker.encode() not in raw for marker in markers}
        p = subprocess.run((str(self.bin), "apk-run-probe", str(control), "256"), cwd=self.root,
                           capture_output=True, text=True, timeout=15)
        stop = ("status=STOPPED class=Lorg/a64runtime/gardentally/HarvestActivity; method=relay(II)J pc=0 "
                "reason=native method Lorg/a64runtime/gardentally/HarvestActivity;->estimate(II)J")
        passed = (p.returncode == 0 and not p.stderr and stop in p.stdout.splitlines()
                  and not any(line.startswith("ui_text=") for line in p.stdout.splitlines())
                  and all(absent.values()) and digest(control) == JPIN and digest(self.bin) == exe_pin)
        write(self.out / "ordinary-jlong-refusal.json", {"runtime": RUNTIME, "triple": self.triple,
              "exe_sha256": exe_pin, "d8_artifact": 17527534354, "d8_sha256": JPIN,
              "test_only_markers_absent": absent, "diagnostic": stop if passed else None,
              "release_default_still_refused": passed, "jni_or_preview_observed": False})
        check(passed, "ordinary Release build unexpectedly failed to refuse the known D8 native call")

    def windows_owned(self):
        import tkinter as tk

        check(self.windows and sys.version_info[:3] == (3, 15, 3) and struct.calcsize("P") == 8,
              "expected pinned Windows x64 Python/Tk")
        exact_worker = digest(self.bin)
        apk = self.inputs / "settings/settings-summary.apk"
        check(apk.stat().st_size == 10359 and digest(apk) == SETTINGS, "exact signed Settings APK required")
        root = tk.Tk()
        try:
            root.withdraw()
            root.update()
            check(not root.winfo_viewable(), "must not create a visible window")
            versions = {"tcl": root.tk.call("info", "patchlevel"), "tk": root.getvar("tk_patchLevel")}
        finally:
            root.destroy()
        ad, tw = self.out / "settings-adapter.json", self.out / "settings-withdrawn-tk.json"
        self.run(sys.executable, "-B", "-m", "runtime_frontend.probe_settings_input",
                 "--runtime", str(self.bin), "--apk", str(apk), "--out", str(ad))
        self.run(sys.executable, "-B", "runtime_frontend/smoke_settings_input_widgets.py",
                 "--apk", str(apk), "--out", str(tw))
        adapter, tk_result = (json.loads(x.read_text(encoding="utf-8")) for x in (ad, tw))
        rows = lambda i: ["Settings", str(i), "Increment", "Show summary"]
        order = [rows(0), rows(1), rows(2), ["Summary: 2"], rows(2), rows(3), ["Summary: 3"], rows(0)]
        check(adapter["status"] == "PASS" and adapter["apk_sha256_before"] == adapter["apk_sha256_after"] == SETTINGS
              and "stale_callback_rejected_locally" in adapter["checks"] and adapter["visible_window"] is False
              and len(adapter["children"]) == 2 and all(c["reaped"] and c["returncode"] == 0 for c in adapter["children"])
              and tk_result["outcome"] == "passed" and not tk_result["visible_window"] and tk_result["labels"] == order,
              "signed real withdrawn Tk or stale/cold oracle differs")
        check(digest(self.bin) == exact_worker and digest(apk) == SETTINGS, "original Settings/worker bytes changed")
        write(self.out / "signed-settings.json", {"runtime": RUNTIME, "exe_sha256": exact_worker,
              "apk_artifact": 17462832469, "apk_sha256": SETTINGS, "python": sys.version.split()[0],
              "tk": versions, "labels": order, "checks": adapter["checks"], "visible_window": False})

        refusal = {}
        for key, name, size, run_id, artifact, pin, expected in CONTROLS:
            image = self.inputs / key / name
            check(image.stat().st_size == size and digest(image) == pin, "expected unchanged signed " + key)
            p = subprocess.run((str(self.bin), "apk-portable-input-verified", str(image), pin, "1024"),
                               cwd=self.root, stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
            error = p.stderr.decode("utf-8", "replace").strip()
            normalized = None
            if error.startswith("Error: ") and len(error) <= 512:
                try:
                    normalized = json.loads(error.removeprefix("Error: "))
                except ValueError:
                    pass
            unchanged = digest(image) == pin and digest(self.bin) == exact_worker
            good = p.returncode == 1 and not p.stdout and unchanged and normalized == expected
            refusal[key] = {"artifact": artifact, "run": run_id, "sha256": pin, "exit": p.returncode,
                            "stdout_bytes": len(p.stdout), "expected_stop_observed": good,
                            "diagnostic": expected if good else None, "apk_unchanged": unchanged,
                            "activity_launch_verified": False}
        write(self.out / "signed-stops.json", {"runtime": RUNTIME, "exe_sha256": exact_worker,
              "same_worker_as_settings": True, "signed_controls": refusal})
        check(all(row["expected_stop_observed"] for row in refusal.values()),
              "one of the exact original owned signed admission-to-DEX controls differed")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("scope", choices=("full", "native", "ordinary", "windows_owned"))
    ap.add_argument("--triple", choices=TRIPLES, required=True)
    for k in ("runtime", "inputs", "out"):
        ap.add_argument("--" + k, type=Path, required=True)
    args = ap.parse_args()
    run = Run(args)
    getattr(run, args.scope)()
    run.verify_source()


if __name__ == "__main__":
    main()
