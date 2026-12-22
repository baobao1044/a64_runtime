"""Execute owned proof on the immutable public Wave54 checkout, not this driver."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import runpy
import subprocess
import sys
import tempfile

SOURCE = "cc5757580b562af9785b82ac7fd7a0374420b680"
TREE = "046da103d82e05b10a3110993b1843e125af9ede"
TRIPLES = ("x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu")
DRIVER = Path(__file__).resolve().parents[1]
SUMMARY = re.compile(r"^test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;"
                     r" (\d+) measured; (\d+) filtered out;", re.M)


def check(value, message):
    if not value:
        raise RuntimeError(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git(work, *args):
    return subprocess.check_output(("git", "-C", str(work), *args),
                                   text=True, encoding="utf-8", timeout=30).strip()


def write(path, obj):
    with path.open("x", encoding="utf-8") as f:
        json.dump(obj, f, indent=2)
        f.write("\n")


class Run:
    def __init__(self, runtime, triple, out):
        self.root = runtime.resolve()
        self.out = out.resolve()
        self.triple = triple
        self.pin = "+1.100.1-" + triple
        self.windows = triple.endswith("-msvc")
        self.cargo = ("cargo", self.pin, "test", "--offline", "--locked", "--release")
        check(platform.system() == ("Windows" if self.windows else "Linux"), "wrong runner")
        check(self.root != DRIVER and self.root not in self.out.parents,
              "runtime must be a separate checkout, proof must be written outside it")
        self.out.mkdir(parents=True, exist_ok=True)
        self.check_source()
        check(not git(DRIVER, "diff", "--name-only", SOURCE, "HEAD", "--",
                      "src", "tests", "fixtures", "runtime_frontend", "Cargo.toml", "Cargo.lock"),
              "publication driver may not change runtime or fixture sources")
        version = self.command("rustc", self.pin, "-Vv")
        check("host: " + triple in version.splitlines(), "wrong host compiler")
        out = {"tested_runtime": SOURCE, "tested_tree": TREE, "driver": git(DRIVER, "rev-parse", "HEAD"),
               "triple": triple, "rustc": version.strip(), "cargo_lock_sha256": sha(self.root / "Cargo.lock"),
               "signed_frontend_in_this_job": False, "android_device": False}
        write(self.out / "runtime-provenance.json", out)

    def check_source(self):
        check(git(self.root, "rev-parse", "HEAD") == SOURCE
              and git(self.root, "rev-parse", "HEAD^{tree}") == TREE
              and not git(self.root, "status", "--porcelain", "--untracked-files=no"),
              "expected exact clean public runtime source")

    def command(self, *argv, env=None, log=None, timeout=650):
        merged = dict(os.environ, CARGO_TERM_COLOR="never")
        if env:
            merged.update(env)
        p = subprocess.run(argv, cwd=self.root, env=merged, text=True, encoding="utf-8",
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
        if log:
            (self.out / log).write_text(p.stdout, encoding="utf-8")
        if p.returncode:
            print(p.stdout, end="", flush=True)
            raise RuntimeError(f"current runtime probe failed ({argv[0]}, exit {p.returncode})")
        return p.stdout

    def release(self):
        out = self.command(*self.cargo, "--lib", "--", "--format", "pretty",
                           log="full-release-library.txt")
        rows = SUMMARY.findall(out)
        check(len(rows) == 1, "expected exactly one full Release library summary")
        passed, failed, ignored, measured, filtered = map(int, rows[0])
        details = [{"test": name, "reason": reason or "no reason printed by libtest"}
                   for name, reason in re.findall(r"^test (\S+) \.\.\. ignored(?:, (.*))?$", out, re.M)]
        check(passed > 600 and failed == filtered == measured == 0 and len(details) == ignored,
              "Release is incomplete or ignore reasons could not be counted")
        counts = Counter(row["reason"] for row in details)
        row = {"runtime": SOURCE, "host": self.triple, "passed": passed, "failed": failed,
               "ignored": ignored, "filtered_out": filtered, "ignore_reason_counts": dict(counts),
               "ignored_tests": details}
        print("WAVE55_FULL_RELEASE " + json.dumps({k: v for k, v in row.items() if k != "ignored_tests"}))
        write(self.out / "full-release-library.json", row)

    def helper(self, fixture):
        return runpy.run_path(str(self.root / "fixtures" / fixture / "probe.py"))

    def exact(self, target, selector, env, tag):
        out = self.command(*self.cargo, *target, selector, "--", "--ignored", "--exact",
                           "--nocapture", env=env)
        rows = [json.loads(line.removeprefix(tag)) for line in out.splitlines() if line.startswith(tag)]
        check(len(rows) == 1 and "test result: ok. 1 passed; 0 failed" in out,
              f"missing genuine current guest observation for {selector}")
        return rows[0]

    def backend(self, i, n, f, all_native=False):
        check(i > 0 and ((n > 0 and (f == 0 if all_native else f < i)) if self.windows
                         else n == 0 and f == i), "unexpected current backend counters")

    def native(self):
        with tempfile.TemporaryDirectory(prefix="wave55-current-owned-") as folder:
            work = Path(folder)
            def build(fixture, fn="build"):
                path = work / fixture
                path.mkdir()
                helper = self.helper(fixture)
                elf, compiled = helper[fn](path, self.pin, self.triple)
                digest = compiled.get("elf_sha256") or compiled.get("guest_elf_sha256")
                check(sha(elf) == digest, f"unexpected compiler receipt for {fixture}")
                return helper, elf, compiled, digest

            tls_out = self.out / "original-elf-pt-tls.json"
            self.command(sys.executable, "-B", "fixtures/arm_pthread_tls/probe.py",
                         "--triple", self.triple, "--out", str(tls_out), log="original-elf-pt-tls.txt")
            tls = json.loads(tls_out.read_text(encoding="utf-8"))
            check(tls["commit"] == SOURCE, "PT_TLS script ran a different revision")
            self.backend(*(tls["backend_check"][k] for k in ("retired", "native_entries", "interpreter_steps")),
                         all_native=True)
            helper, elf, compiled, digest = build("arm_pthread_tls_tsd")
            combined = self.exact(("--lib",), helper["TEST"], {"A64_OWNED_TLS_TSD_ELF": str(elf)}, helper["PREFIX"])
            check(sha(elf) == digest and combined["distinct_tids"] == combined["distinct_tps"] == 6
                  and combined["aborted"] == [[65, 0, 0], [85, 101, 5]]
                  and combined["recovered"] == [[81, 97, 1], [65, 0, 0], [86, 102, 6], [81, 97, 1]]
                  and combined["aborted_join_esrch"] and combined["child_maps_reclaimed"],
                  "current combined ELF TLS and key TSD state differs")
            self.backend(*(combined[k] for k in ("story_retired", "story_native_entries", "story_interpreter_steps")))
            helper, elf, tsd_compiled, digest = build("arm_pthread_tsd")
            tsd = helper["witness"](self.root, self.pin, elf, digest, True)
            check(tsd["initial_markers"] == [0] * 8 and tsd["after_budget_marker"] == 1,
                  "key TSD isolation differs")
            self.backend(*(tsd[k] for k in ("retired", "native_entries", "interpreter_steps")))
            original = self.root / "fixtures" / "arm_pthread_once_original" / "replay.py"
            once_helper = runpy.run_path(str(original))
            once_dir = work / "original-once"
            once_dir.mkdir()
            once_elf, once_compiled = once_helper["build_once"](once_dir, "20.1.8" if self.windows else "18.1.3")
            once_result = once_helper["witness"](self.root, self.pin, once_elf, once_compiled["elf_sha256"])
            check(once_result["returncode"] == 0 and not once_result["decode_stops"]
                  and len(once_result["proofs"]) == 1, "unchanged original pthread caller did not complete")
            once = once_result["proofs"][0]
            check(once["init_counts"] == [1, 1] and once["distinct_story_tids"] == 4
                  and once["retry_before"] == [0, 1, 0x9abc, 0]
                  and once["retry_after"] == [2, 2, 0x9abc, 0xdef0], "original pthread once oracle differs")
            self.backend(*(once[k] for k in ("retired", "native_entries", "interpreter_steps")), all_native=True)
            write(self.out / "pthread-current.json", {"runtime": SOURCE,
                  "combined_elf": compiled, "combined": combined, "tsd_elf": tsd_compiled,
                  "tsd": tsd, "original_once_elf": once_compiled, "original_once": once})

            clear_out = self.out / "software-egl-clear-color.json"
            self.command(sys.executable, "-B", "fixtures/arm_egl_clear_color/probe.py",
                         "--triple", self.triple, "--out", str(clear_out), log="software-egl-clear-color.txt")
            clear = json.loads(clear_out.read_text(encoding="utf-8"))
            check(clear["tested_commit"] == SOURCE and clear["wave27_legacy_oracle_passed"]
                  and not clear["angle_tested"] and not clear["visible_surface_tested"],
                  "software pixel proof scope differs")
            helper, elf, compilation, digest = build("arm_egl_tex_redefine")
            texture = helper["measure"](self.root, self.pin, elf, "fixed", self.windows)
            check(sha(elf) == digest and texture["old_id"] == texture["new_id"]
                  and texture["new_lod"] == [-2.5, 6.25] and texture["second_fbo_pixels"] == "GGBGGB"
                  and texture["padded_fbo_pixels"] == "BBGBBG"
                  and texture["mip1_after_redefine"] == [255, 0, 0, 255]
                  and texture["mip1_after_generate"] == [0, 255, 0, 255]
                  and not texture["angle_tested"] and not texture["mip_sampling_tested"],
                  "exact software texture and pixel oracle differs")
            helper, elf, uniform_build, digest = build("arm_egl_uniform_1f")
            uniform = self.exact(("--lib",), helper["TEST"], {"A64_OWNED_UNIFORM_1F_ELF": str(elf)}, helper["TAG"])
            check(sha(elf) == digest and uniform["backend"] == "software" and not uniform["pixel_tested"]
                  and uniform["initial_scalar_bits"] == 0x3e800000 and uniform["second_program_bits"] == 0x80000000
                  and uniform["relinked_scalar_bits"] == 0xc0200000 and uniform["invalid_calls_unchanged"],
                  "current typed uniform software state oracle differs")
            self.backend(*(uniform[k] for k in ("retired", "native_entries", "interpreter_steps")))
            helper, elf, sinf_build, digest = build("arm_libm_sinf")
            sinf = helper["witness"](self.root, self.pin, elf, digest, True)
            check(sinf["sinf_opt_in"] and sinf["plt_traps"] == 8
                  and sinf["legacy_gl_clear_color_pixel"] == [255, 0, 0, 255], "current sinf ABI oracle differs")
            self.backend(*(sinf[k] for k in ("retired", "native_entries", "interpreter_steps")))
            write(self.out / "software-gles-current.json", {"runtime": SOURCE,
                  "texture_elf": compilation, "texture": texture, "uniform_elf": uniform_build,
                  "uniform_state_only": uniform, "sinf_elf": sinf_build, "sinf": sinf})

            arithmetic = {}
            for ext, count, answers in [
                ("uxtw", 14, [0x123456789ABCDEF0, 0x123456789ABCDEF8, 0x400000000, 0x7FFFFFFF8, 0, 0x5566]),
                ("sxtw", 24, [0x123456789ABCDEF0, 0x123456789ABCDEE8, 0xFFFFFFFC00000000,
                              0x3FFFFFFF8, 0xFFFFFFFFFFFFFFFB, 0, 0x1122, 0x5566, 0x99AA]),
            ]:
                helper, elf, compiled, digest = build("arm_add_" + ext)
                row = helper["witness"](self.root, self.pin, elf, digest, "after")
                check(row["results"] == answers and row["retired"] == count and not row["rejected_words"],
                      f"current owned {ext} numeric/address oracle differs")
                if ext == "sxtw":
                    check(row["changed_slots"] == [0, 2, 4], "signed array write touched another slot")
                self.backend(*(row[k] for k in ("retired", "native_entries", "interpreter_steps")), all_native=True)
                arithmetic[ext] = {"elf": compiled, "observed": row}
            self.command(*self.cargo, "--test", "wave50_add_uxtw", "--test", "wave52_add_sxtw",
                         log="add-word-architecture-tests.txt")
            write(self.out / "add-word-current.json", {"runtime": SOURCE, "observations": arithmetic})

            helper, elf, dup_compiled, digest = build("arm_owned_dup")
            check(digest == helper["PINNED_ELF_SHA"][self.triple], "new direct dup ELF bytes")
            dup = helper["witness"](self.root, self.pin, elf, digest, "current-public", "present")
            check(dup["direct_name"] == "dup" and dup["guest_traps"] == 30
                  and dup["scalars_after_fds"][-6:] == [1, 0, -1, 9, -1, 9]
                  and dup["raw_invalid"] == -9 and dup["no_leaks"] and dup["seed_unchanged"]
                  and dup["eof_canaries_unchanged"], "current direct dup oracle differs")
            self.backend(*(dup[k] for k in ("retired", "native_entries", "interpreter_steps")))
            helper, elf, routed_compiled, digest = build("arm_owned_vfs")
            routed = helper["witness"](self.root, self.pin, elf, digest, "current-public")
            check(routed["uses_sys_dup_plt"] and routed["open_descriptions_cleaned"]
                  and routed["read_bytes"] == dup["read_bytes"], "current raw VFS control differs")
            for i, n, f, t in routed["backend_per_round"]:
                check(t == 24, "unexpected routed trap count")
                self.backend(i, n, f)
            write(self.out / "dup-current.json", {"runtime": SOURCE, "direct_elf": dup_compiled,
                  "direct": dup, "routed_elf": routed_compiled, "routed": routed})


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--runtime", required=True, type=Path)
    p.add_argument("--triple", required=True, choices=TRIPLES)
    p.add_argument("--out", required=True, type=Path)
    a = p.parse_args()
    current = Run(a.runtime, a.triple, a.out)
    current.release()
    current.native()
    current.check_source()
    print("WAVE55_CURRENT_NATIVE_PROOF_OK", flush=True)


if __name__ == "__main__":
    main()
