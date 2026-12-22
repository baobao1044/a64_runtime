"""Compare independently scoped checks on one exact public Windows Release build."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import runpy
import struct
import subprocess
import sys
import tempfile
from unittest.mock import patch
from zipfile import ZipFile

RUNTIME = "3b6b24817a955250041a21715e68508b8876d1dc"
TREE = "40eb38a8e5df89aededa579a282e26bb0c01b051"
DRIVER = Path(__file__).resolve().parents[1]
TRIPLE = "x86_64-pc-windows-msvc"
TOOLCHAIN = "+1.100.1-" + TRIPLE
SETTINGS = "0aaed041ef79486c8eb000faa1540dcb685ac2dc7012af878cbc4190ec415dd9"
JNI = "318f5e14ea35953cf045f59ae73b65d2fbdab84e07b32d1da054cceff15f5f61"
JL = "98ba7eded7dbbd33cf36dfd526954db458bb70bed8c47b8a964b4dc5258079dc"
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


def require(ok, why):
    if not ok:
        raise RuntimeError(why)


def git(cwd, *args):
    return subprocess.check_output(("git", "-C", str(cwd), *args), text=True,
                                   encoding="utf-8", timeout=30).strip()


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def pinned(path, expected_size, expected_sha):
    return path.stat().st_size == expected_size and digest(path) == expected_sha


def write(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


class Run:
    def __init__(self, args):
        self.root, self.out, self.inputs = (p.resolve() for p in (args.runtime, args.out, args.inputs))
        self.bin = self.root / "target/release/a64_runtime.exe"
        require(platform.system() == "Windows" and struct.calcsize("P") == 8
                and sys.version_info[:3] == (3, 15, 3), "expected Windows x64 Python 3.15.3")
        require(self.root != DRIVER and self.root not in self.out.parents and DRIVER not in self.out.parents
                and git(DRIVER, "merge-base", RUNTIME, "HEAD") == RUNTIME
                and set(git(DRIVER, "diff", "--name-only", RUNTIME, "HEAD").splitlines())
                == {".github/workflows/a64-wave-74-exact-windows-smoke.yml",
                    "scripts/check-wave74-windows-smoke.py"}, "expected only two driver paths")
        self.verify_source()
        self.out.mkdir(parents=True, exist_ok=True)
        self.provenance = self.out / "provenance.json"

    def verify_source(self):
        require(git(self.root, "rev-parse", "HEAD") == RUNTIME
                and git(self.root, "rev-parse", "HEAD^{tree}") == TREE
                and not git(self.root, "status", "--porcelain", "--untracked-files=no"),
                "expected clean exact public Wave73 runtime")

    def run(self, *argv, timeout=700, log=None):
        env = dict(os.environ, CARGO_TERM_COLOR="never", PYTHONDONTWRITEBYTECODE="1")
        p = subprocess.run(argv, cwd=self.root, env=env, text=True, encoding="utf-8",
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
        if log:
            (self.out / log).write_text(p.stdout, encoding="utf-8")
        if p.returncode:
            print(p.stdout, end="", flush=True)
            raise RuntimeError("measured command failed: " + str(p.returncode))
        return p.stdout

    def build(self):
        rust = self.run("rustc", TOOLCHAIN, "-Vv")
        require("host: " + TRIPLE in rust.splitlines(), "unexpected Rust host")
        lock = self.root / "Cargo.lock"
        require(git(self.root, "rev-parse", "HEAD:Cargo.lock") == "643657d294abaccc1a95b84df0e8d708b52dbe20",
                "expected immutable Cargo.lock blob")
        self.run("cargo", TOOLCHAIN, "build", "--offline", "--locked", "--release", "--bin", "a64_runtime",
                 log="locked-release-build.txt")
        write(self.provenance, {"runtime": RUNTIME, "tree": TREE, "driver": git(DRIVER, "rev-parse", "HEAD"),
              "triplet": TRIPLE, "rustc": rust.strip(), "exe_sha256": digest(self.bin),
              "exe_bytes": self.bin.stat().st_size, "checkout_lock_sha256": digest(lock),
              "android_or_visible_desktop": False, "demo_rebuilt_or_distributed": False})

    def executable(self):
        rec = json.loads(self.provenance.read_text(encoding="utf-8"))
        require(rec["runtime"] == RUNTIME and pinned(self.bin, rec["exe_bytes"], rec["exe_sha256"]),
                "not the original checked Release executable")
        return rec["exe_sha256"]

    def child(self, *argv, timeout=30):
        return subprocess.run((str(self.bin), *argv), cwd=self.root, stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=timeout)

    def settings(self):
        import tkinter as tk

        exe_pin = self.executable()
        apk = self.inputs / "settings/settings-summary.apk"
        require(pinned(apk, 10359, SETTINGS), "original signed Settings APK mismatch")
        root = tk.Tk()
        try:
            root.withdraw()
            root.update()
            require(not root.winfo_viewable(), "must remain withdrawn")
            versions = {"tcl": root.tk.call("info", "patchlevel"), "tk": root.getvar("tk_patchLevel")}
        finally:
            root.destroy()
        ap = self.out / "settings-adapter.json"
        self.run(sys.executable, "-B", "-m", "runtime_frontend.probe_settings_input",
                 "--runtime", str(self.bin), "--apk", str(apk), "--out", str(ap), timeout=100)
        adapter = json.loads(ap.read_text(encoding="utf-8"))

        # Observe the actual OS child launches; only delegate, no process double.
        sys.path.insert(0, str(self.root / "runtime_frontend"))
        import portable_input
        import smoke_settings_input_widgets

        require(Path(portable_input.__file__).parent == self.root / "runtime_frontend"
                and Path(smoke_settings_input_widgets.__file__).parent == self.root / "runtime_frontend",
                "imported modules do not come from exact runtime checkout")
        smoke = {"outcome": "failed", "visible_window": False, "labels": []}
        real_popen = subprocess.Popen
        real_workers = []
        def observe(argv, *args, **kwargs):
            observed = len(argv) > 1 and argv[1] == "apk-portable-input-verified"
            if observed:
                require(Path(argv[0]).resolve() == self.bin and len(argv) == 4
                        and Path(argv[2]).resolve() == apk and argv[3] == SETTINGS
                        and Path(kwargs["cwd"]).resolve() == self.root and self.executable() == exe_pin,
                        "withdrawn Tk spawned a different worker or signed input")
            worker = real_popen(argv, *args, **kwargs)
            if observed:
                real_workers.append(worker)
            return worker

        with patch.object(portable_input.subprocess, "Popen", side_effect=observe):
            smoke_settings_input_widgets.smoke(apk, smoke)
        leaves = lambda i: ["Settings", str(i), "Increment", "Show summary"]
        expected = [leaves(0), leaves(1), leaves(2), ["Summary: 2"], leaves(2),
                    leaves(3), ["Summary: 3"], leaves(0)]
        require(adapter["status"] == "PASS" and adapter["apk_sha256_before"] == adapter["apk_sha256_after"] == SETTINGS
                and not adapter["visible_window"] and "stale_callback_rejected_locally" in adapter["checks"]
                and len(adapter["children"]) == 2 and all(c["reaped"] and c["returncode"] == 0
                    for c in adapter["children"]), "signed exact adapter checks disagree")
        require(smoke["outcome"] == "passed" and not smoke["visible_window"] and smoke["labels"] == expected
                and len(real_workers) == 2 and all(x.poll() == 0 for x in real_workers),
                "withdrawn real window callbacks or worker cleanup differed")
        require(pinned(apk, 10359, SETTINGS) and self.executable() == exe_pin, "worker/input bytes changed")
        write(self.out / "settings-withdrawn-tk.json", {"runtime": RUNTIME, "exe_sha256": exe_pin,
              "settings_artifact": 17462832469, "settings_run": 50858470631, "apk_sha256": SETTINGS,
              "python": sys.version.split()[0], "tk": versions, **smoke, "actual_worker_spawns": len(real_workers),
              "workers_reaped_cleanly": True, "adapter_checks": adapter["checks"]})
        print("WAVE74_SETTINGS real worker and withdrawn Tk 0→1→2→Summary: 2→Back/2→3→Summary: 3; cold 0")

    def jni(self):
        exe_pin = self.executable()
        apk = self.root / "fixtures/signed_click_arg_jni/click-arg-jni.apk"
        require(pinned(apk, 12580, JNI) and git(self.root, "rev-parse",
                "HEAD:fixtures/signed_click_arg_jni/click-arg-jni.apk") == "79a26407e8c6a4946fe1e20a27a69058689e6436",
                "immutable originally signed JNI test fixture mismatch")
        prov = json.loads(apk.with_name("provenance.json").read_text(encoding="utf-8-sig"))["archives"][apk.name]
        with ZipFile(apk) as z:
            require({name: sha256(z.read(name)).hexdigest() for name in z.namelist()} == prov["payload_sha256"],
                    "expected original signed DEX and ELF consumer/provider pair")
        line = "signed click JNI arguments labels=0,0,8,8,9 arguments=1,2"
        for _ in range(2):
            p = self.child("apk-click-arg-jni-verified", str(apk))
            require(p.returncode == 0 and not p.stderr and p.stdout.decode("utf-8").splitlines() == [line],
                    "original signed DEX click→owned ARM64→W0 oracle differed")
        require(pinned(apk, 12580, JNI) and self.executable() == exe_pin, "JNI input or binary changed")
        write(self.out / "signed-click-jni.json", {"runtime": RUNTIME, "exe_sha256": exe_pin,
              "original_apk_sha256": JNI, "reply": line, "independent_cold_processes": 2,
              "guest_reference_interpreter": "checked ARM64 PLT path, not Win64 JIT measurement",
              "no_jni_references_dereferenced": True, "real_android": False})
        print("WAVE74_SIGNED_JNI " + line)

    def ordinary(self):
        exe_pin = self.executable()
        control = self.inputs / "jlong" / "owned-jlong-dex.zip"
        require(pinned(control, 3618, JL), "frozen private-test D8 control mismatch")
        markers = ("owned JNI instruction budget exhausted", "WAVE68_DEFAULT", "A64_WAVE68_TEST_ARCHIVE_HEX")
        raw = self.bin.read_bytes()
        absent = {m: m.encode() not in raw for m in markers}
        p = self.child("apk-run-probe", str(control), "256")
        stop = ("status=STOPPED class=Lorg/a64runtime/gardentally/HarvestActivity; method=relay(II)J pc=0 "
                "reason=native method Lorg/a64runtime/gardentally/HarvestActivity;->estimate(II)J")
        lines = p.stdout.decode("utf-8").splitlines()
        require(p.returncode == 0 and not p.stderr and stop in lines
                and not any(line.startswith("ui_text=") for line in lines) and all(absent.values())
                and pinned(control, 3618, JL) and self.executable() == exe_pin,
                "ordinary Release did not reproduce the exact private-test native refusal")
        write(self.out / "ordinary-jlong-refusal.json", {"runtime": RUNTIME, "exe_sha256": exe_pin,
              "artifact": 17527534354, "archive_sha256": JL, "stop": stop, "marker_absence": absent,
              "jni_or_preview_observed": False})
        print("WAVE74_ORDINARY " + stop)

    def stops(self):
        exe_pin = self.executable()
        outcomes = {}
        for key, name, size, run, artifact, pin, expected in CONTROLS:
            apk = self.inputs / key / name
            require(pinned(apk, size, pin), "expected unchanged signed " + key)
            p = self.child("apk-portable-input-verified", str(apk), pin, "1024")
            err = p.stderr.decode("utf-8", "replace").strip()
            normal = None
            if err.startswith("Error: ") and len(err) <= 512:
                try:
                    normal = json.loads(err.removeprefix("Error: "))
                except ValueError:
                    pass
            okay = p.returncode == 1 and not p.stdout and pinned(apk, size, pin) and normal == expected
            outcomes[key] = {"run": run, "artifact": artifact, "apk_sha256": pin, "exit": p.returncode,
                             "stdout_bytes": len(p.stdout), "exact_stop": expected if okay else None,
                             "activity_launch_verified": False}
        write(self.out / "signed-current-stops.json", {"runtime": RUNTIME, "exe_sha256": exe_pin,
                                                     "original_signed_inputs": outcomes})
        require(all(rec["exact_stop"] for rec in outcomes.values()) and self.executable() == exe_pin,
                "one exact pinned package stopped differently or executable changed")
        print("WAVE74_STOPS unchanged first diagnostics; no frames")

    def dup(self):
        product_pin = self.executable()
        helper = runpy.run_path(str(self.root / "fixtures/arm_owned_dup/probe.py"))
        with tempfile.TemporaryDirectory(prefix="wave74-owned-direct-dup-") as tmp:
            elf, compilation = helper["build"](Path(tmp), TOOLCHAIN, TRIPLE)
            pin = compilation["elf_sha256"]
            require(pin == helper["PINNED_ELF_SHA"][TRIPLE] and digest(elf) == pin,
                    "Windows compiler did not reproduce established public owned dup ELF")
            row = helper["witness"](self.root, TOOLCHAIN, elf, pin, "current-public", "present")
            require(digest(elf) == pin and row["direct_name"] == "dup" and row["guest_traps"] == 30
                    and row["read_bytes"] == ["abc", "ab", "de", "cde", "ghij", "", "", "abcd"]
                    and row["scalars_after_fds"][-6:] == [1, 0, -1, 9, -1, 9]
                    and row["raw_invalid"] == -9 and row["no_leaks"] and row["seed_unchanged"]
                    and row["eof_canaries_unchanged"] and row["native_entries"] > 0
                    and row["interpreter_steps"] == 0 and self.executable() == product_pin,
                    "owned in-memory POSIX dup smoke differed")
            write(self.out / "direct-dup-component.json", {"runtime": RUNTIME,
                  "separate_libtest_executable": True, "in_memory_vfs_only": True,
                  "compilation": compilation, "measured": row})
        print("WAVE74_DUP separate exact-source native component passed")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("scope", choices=("build", "settings", "jni", "ordinary", "stops", "dup"))
    for k in ("runtime", "inputs", "out"):
        ap.add_argument("--" + k, type=Path, required=True)
    args = ap.parse_args()
    run = Run(args)
    getattr(run, args.scope)()
    run.verify_source()


if __name__ == "__main__":
    main()
