"""Exact owned split APK parity, with Win64 guest handoff and Linux metadata only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
PUBLIC = "1c0fd87a0bf639eec38c3ccd8b1413e39d389b32"
PINS = {
    "signed_code_splits/base.apk": (8336, "1cb0df27a0776a306a4c0f97b251c35897ed4ad64da15c1bc2edee54d7177c6a"),
    "signed_code_splits/feature-42.apk": (8336, "4a7aa9872b4477d58b382c51d6491f1202eeb091f85339437ed313c951ffd793"),
    "signed_code_splits/feature-99.apk": (8336, "cfffdc1bc1b485ae32311713e82a3973e6923e223e0b5b776bb049a192fad823"),
    "signed_asset_splits/base.apk": (8340, "e6e1372bf749f803c797077b051bd2fce41243bc739d985b16fff0c85f929b93"),
    "signed_asset_splits/feature-A.apk": (8341, "134366d0496c066b8bba9bf2c835207970e9c8fe37c70d55ca69680bea2c30f2"),
    "signed_asset_splits/feature-B.apk": (8341, "af3414464a1c6ec43af2f1b95f115ee1e454cec33ae129eb26483f21b99ffe3a"),
}
CODE = (("42", False), ("99", True), ("42", True), ("99", False), ("42", False))
ASSETS = (("A", False), ("B", True), ("A", True), ("B", False), ("A", False))
TEXT = {"base": "Hello from verified base", "A": "Hello from verified split A",
        "B": "Hello from verified split B"}
TOOLS = runpy.run_path(str(HERE.parent / "arm_egl_clear_color" / "probe.py"))
llvm = TOOLS["llvm"]


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(buf):
    return hashlib.sha256(buf).hexdigest()


def child(cwd, *argv, timeout=30):
    return subprocess.run(argv, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True,
                          timeout=timeout, check=False)


def command(cwd, *argv, timeout=30):
    r = child(cwd, *argv, timeout=timeout)
    if r.returncode:
        raise ValueError(f"{Path(argv[0]).name} exited {r.returncode}: "
                         f"{r.stderr.decode('utf-8', 'replace')[:400].strip()}")
    return r.stdout.decode("utf-8")


def snapshot(runtime):
    result = {}
    for name, (size, expected) in PINS.items():
        path = runtime / "fixtures" / name
        require(path.is_file() and not path.is_symlink() and path.stat().st_size == size,
                "owned fixture file changed")
        actual = sha(path.read_bytes())
        require(actual == expected, f"invalid exact owned fixture SHA: {name}")
        result[name] = {"bytes": size, "sha256": actual}
    return result


def paths(runtime, cohort, selected, split_first):
    folder = runtime / "fixtures" / cohort
    base, feature = folder / "base.apk", folder / f"feature-{selected}.apk"
    return (feature, base) if split_first else (base, feature)


def inspect_members(runtime):
    observed = {}
    for name in PINS:
        with zipfile.ZipFile(runtime / "fixtures" / name) as z:
            require(z.testzip() is None, "ordinary owned ZIP payload CRC")
            members = set(z.namelist())
            if name.startswith("signed_code_splits"):
                require(members == {"AndroidManifest.xml", "classes.dex"}, "unexpected code cohort members")
                out = {"dex_sha256": sha(z.read("classes.dex"))}
            else:
                base = name.endswith("/base.apk")
                leaf = "base.txt" if base else "hello.txt"
                role = "base" if base else name[-5]
                member = f"assets/{leaf}"
                require(members == {"AndroidManifest.xml", member}, "unexpected asset cohort members")
                buf = z.read(member)
                require(buf == TEXT[role].encode("ascii") and z.getinfo(member).compress_type == (0 if base else 8),
                        "independent asset or compression-mode oracle mismatch")
                out = {"leaf": leaf, "asset_bytes": len(buf), "compression": "stored" if base else "deflate",
                       "ordinary_byte_total": sum(buf), "asset_sha256": sha(buf)}
            observed[name] = {"manifest_sha256": sha(z.read("AndroidManifest.xml")), **out}
    for cohort, a, b in (("signed_code_splits", "42", "99"), ("signed_asset_splits", "A", "B")):
        x, y = (observed[f"{cohort}/feature-{v}.apk"] for v in (a, b))
        require(x["manifest_sha256"] == y["manifest_sha256"], "alternative manifest bytes changed")
    return observed


def metadata(runtime, exe):
    rows = []
    for cohort, sequence, package, split in (
        ("signed_code_splits", CODE, "com.example.cross", "feature_extra"),
        ("signed_asset_splits", ASSETS, "com.example.assetsplit", "feature_assets"),
    ):
        for variant, split_first in sequence:
            files = paths(runtime, cohort, variant, split_first)
            result = child(runtime, str(exe), "apk-splits", *(str(p) for p in files))
            base, feature = (1, 0) if split_first else (0, 1)
            expected = [f'package={package} version=Some(42) base={base} splits=[("{split}", {feature})]',
                        "Manifest identity only; signatures, installation and runtime compatibility not verified."]
            require(result.returncode == 0 and not result.stderr
                    and result.stdout.decode("utf-8").splitlines() == expected,
                    "expected ordinary two-part manifest identity")
            rows.append({"package": package, "variant": variant, "base_index": base, "feature_index": feature})
    return rows


def jvm_reference(runtime):
    # Compile exactly the checked-in owned Java sources, not the signed APKs.
    jdk = Path(os.environ.get("JAVA_HOME_17_X64", "missing-hosted-jdk")) / "bin"
    javac, java = jdk / "javac.exe", jdk / "java.exe"
    require(javac.is_file() and java.is_file(), "official hosted JDK 17 is required")
    sources = runtime / "fixtures/cross-dex/src"
    expected = {}
    with tempfile.TemporaryDirectory(prefix="owned-split-jvm-oracle-") as folder:
        root = Path(folder)
        for target in (42, 99):
            output = root / str(target)
            output.mkdir()
            helper = output / "Helper.java"
            template = (sources / "Helper.java.in").read_text(encoding="ascii")
            require(template.count("@VALUE@") == 1, "public Java provider template changed")
            helper.write_text(template.replace("@VALUE@", str(target)), encoding="ascii")
            command(runtime, str(javac), "--release", "8", "-g:none", "-d", str(output),
                    str(sources / "Entry.java"), str(helper), str(sources / "Oracle.java"))
            result = command(runtime, str(java), "-cp", str(output), "Oracle").strip()
            require(result == str(target), "independent JVM oracle differs from published source behavior")
            expected[str(target)] = int(result)
    return expected


def signed_cli(runtime, exe):
    oracle = jvm_reference(runtime)
    result = {"code": [], "assets": [], "ordinary_jvm_oracle": oracle}
    for variant, split_first in CODE:
        files = paths(runtime, "signed_code_splits", variant, split_first)
        out = child(runtime, str(exe), "apk-split-dex-verified", "Lcom/example/cross/Entry;", "answer",
                    *(str(p) for p in files))
        expected = f"verified APK split DEX package=com.example.cross result={oracle[variant]}"
        require(out.returncode == 0 and not out.stderr and out.stdout.decode().splitlines() == [expected],
                "fresh signed code CLI result does not match the independent D8/JVM fixture oracle")
        result["code"].append({"feature": variant, "split_first": split_first, "guest_result": int(variant)})
    for variant, split_first in ASSETS:
        files = paths(runtime, "signed_asset_splits", variant, split_first)
        values = {"feature": variant, "split_first": split_first}
        for label, leaf, role, index in (
            ("base", "base.txt", "base", int(split_first)),
            ("feature_asset", "hello.txt", variant, int(not split_first)),
        ):
            out = child(runtime, str(exe), "apk-split-asset-verified", leaf, *(str(p) for p in files))
            expected = f"verified APK asset package=com.example.assetsplit part={index} text={json.dumps(TEXT[role])}"
            require(out.returncode == 0 and not out.stderr and out.stdout.decode().splitlines() == [expected],
                    "fresh signed CLI asset's text or owner changed")
            values[label] = {"text": TEXT[role], "input_owner_index": index}
        result["assets"].append(values)
    # The unchanged signed code base is valid, but lacks its required feature.
    base = runtime / "fixtures/signed_code_splits/base.apk"
    missing = child(runtime, str(exe), "apk-split-dex-verified", "Lcom/example/cross/Entry;", "answer", str(base))
    require(missing.returncode != 0 and not missing.stdout
            and (b"MissingFeature" in missing.stderr or b"requires at least one feature APK" in missing.stderr),
            "missing normal code feature did not stop as modeled")
    result["required_code_feature_absence"] = "missing feature; no guest result"
    return result


def build_guest(runtime, tmp):
    pin = "+1.100.1-x86_64-pc-windows-msvc"
    clang, objdump = llvm("clang"), llvm("llvm-objdump")
    require(clang and objdump, "official Clang and llvm-objdump required for the AArch64 guest")
    if lld := llvm("ld.lld"):
        ld = (lld,)
    else:
        sysroot = Path(command(runtime, "rustc", pin, "--print", "sysroot").strip())
        lld = sysroot / "lib/rustlib/x86_64-pc-windows-msvc/bin/rust-lld.exe"
        require(lld.is_file(), "LLD or pinned Rust LLD required")
        ld = (str(lld), "-flavor", "gnu")
    source = HERE / "guest_count.c"
    obj, elf = (tmp / name for name in ("count.o", "libasset_observer.so"))
    command(runtime, clang, "--target=aarch64-unknown-linux-gnu", "-O2", "-ffreestanding",
            "-fPIC", "-fno-builtin", "-fno-unroll-loops", "-fno-stack-protector", "-fno-ident",
            "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-fno-addrsig",
            "-Wall", "-Wextra", "-Werror", "-c", str(source), "-o", str(obj))
    command(runtime, *ld, "-m", "aarch64linux", "-shared", "--build-id=none", "--hash-style=sysv",
            "--no-relax", "-z", "noexecstack", "-z", "relro", "-z", "now", "-soname", elf.name,
            str(obj), "-o", str(elf))
    raw = elf.read_bytes()
    require(raw[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HH", raw, 16) == (3, 183),
            "expected a genuine AArch64 ELF64 DSO")
    dis = command(runtime, objdump, "--disassemble", "--no-show-raw-insn", str(elf))
    require("<asset_byte_totals>:" in dis and len(re.findall(r"\bldrb\b", dis)) >= 2,
            "compiled owned guest must read both data buffers")
    observer = tmp / "verified-asset-observer.exe"
    command(runtime, "rustc", pin, "--edition", "2024", "-C", "opt-level=3", "--extern",
            "a64_runtime=target/release/liba64_runtime.rlib", "-L", "dependency=target/release/deps",
            str(HERE / "asset_guest.rs"), "-o", str(observer), timeout=180)
    return observer, elf, {"sha256": sha(raw), "bytes": len(raw),
                           "source_sha256": sha(source.read_bytes()),
                           "clang": command(runtime, clang, "--version").splitlines()[0]}


def witnessed_guest(runtime):
    runs = []
    with tempfile.TemporaryDirectory(prefix="owned-split-byte-guest-") as folder:
        exe, elf, compiled = build_guest(runtime, Path(folder))
        asset_dir = runtime / "fixtures/signed_asset_splits"
        for _ in range(2):
            out = command(runtime, str(exe), str(asset_dir), str(elf), timeout=80)
            rows = [json.loads(line.removeprefix("SPLIT_GUEST_ROW ")) for line in out.splitlines()
                    if line.startswith("SPLIT_GUEST_ROW ")]
            totals = [json.loads(line.removeprefix("SPLIT_GUEST_TOTAL ")) for line in out.splitlines()
                      if line.startswith("SPLIT_GUEST_TOTAL ")]
            require(len(rows) == len(ASSETS) and len(totals) == 1, "missing independent guest measurements")
            for i, ((variant, split_first), row) in enumerate(zip(ASSETS, rows)):
                require(all(row.get(k) == v for k, v in {
                    "index": i, "variant": variant, "split_first": split_first,
                    "base_bytes": len(TEXT["base"]), "feature_bytes": len(TEXT[variant]),
                    "base_total": sum(TEXT["base"].encode()), "feature_total": sum(TEXT[variant].encode()),
                }.items()), "actual guest byte sums do not match separate Python oracle")
                require(row["retired"] > 50 and row["native_entries"] > 0
                        and 0 <= row["interpreter_steps"] < row["retired"], "unexpected Windows DBT counters")
            require(totals[0] == {key: sum(row[key] for row in rows)
                                  for key in ("retired", "native_entries", "interpreter_steps")},
                    "inconsistent aggregate native counters")
            runs.append({"samples": rows, "totals": totals[0]})
            require(sha(elf.read_bytes()) == compiled["sha256"], "compiled owned ELF changed")
    # Only compare functional observations across fresh host process lifetimes.
    semantic = ("variant", "split_first", "base_bytes", "feature_bytes", "base_total", "feature_total")
    require([[row[k] for k in semantic] for row in runs[0]["samples"]]
            == [[row[k] for k in semantic] for row in runs[1]["samples"]], "fresh process output changed")
    return {"input_handoff": "signed_assets API -> harness buffers -> owned AArch64 ELF",
            "restart_count": 2, "runs": runs, "compiled": compiled}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--runtime", required=True, type=Path)
    p.add_argument("--mode", required=True, choices=("windows", "metadata"))
    p.add_argument("--out", required=True, type=Path)
    a = p.parse_args()
    runtime = a.runtime.resolve(strict=True)
    revision = command(runtime, "git", "rev-parse", "HEAD").strip()
    require(revision == PUBLIC and not command(runtime, "git", "status", "--porcelain", "--untracked-files=no").strip(),
            "expected the exact clean public Wave44 runtime")
    windows = a.mode == "windows"
    require((os.name == "nt") == windows, "mode does not match actual runner OS")
    exe = runtime / "target/release" / ("a64_runtime.exe" if windows else "a64_runtime")
    before = snapshot(runtime)
    manifest = metadata(runtime, exe)
    report = {"revision": revision, "mode": a.mode, "archive_pins": before, "positive_manifest_rows": manifest,
              "independent_zip_members": inspect_members(runtime),
              "android_installation": False, "cross_cohort_sets": False, "signed_execution": windows}
    if windows:
        report.update(cli=signed_cli(runtime, exe), asset_guest=witnessed_guest(runtime))
    require(snapshot(runtime) == before, "original owned APK bytes changed")
    report["input_sha256_rechecked"] = True
    a.out.parent.mkdir(parents=True, exist_ok=True)
    with a.out.open("x", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
        f.write("\n")
    print(json.dumps(report))


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        raise SystemExit(str(error)) from None
