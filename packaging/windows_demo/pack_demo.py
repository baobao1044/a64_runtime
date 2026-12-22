"""Pack and validate the one Windows Settings demo bundle."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import zipfile

SOURCE = "855f1635e6dfe4f0f1d2b6f3bde434d68b85e232"
REPO = "baobao1044/a64_runtime"
APKRUN = 50858470631
APKARTIFACT = 17462832469
APKPIN = "0aaed041ef79486c8eb000faa1540dcb685ac2dc7012af878cbc4190ec415dd9"
APKLEN = 10359
WTRIPLE = "x86_64-pc-windows-msvc"
RUST = "1.100.1"
ZIPNAME = "a64-runtime-wave37-windows-x64-demo.zip"
EXE = "target/release/a64_runtime.exe"
SOURCE_FILES = tuple("runtime_frontend/" + name for name in (
    "controller.py", "portable_input.py", "portable_input_panel.py", "window.py",
    "probe_settings_input.py", "smoke_settings_input_widgets.py",
))
PAYLOAD = frozenset((*SOURCE_FILES, EXE, "START-HERE.txt"))
MANIFEST = "PROVENANCE.json"
SUMS = "SHA256SUMS.txt"
ALL_FILES = PAYLOAD | {MANIFEST, SUMS}
ZIP_LIMIT = 32 * 1024 * 1024
BODY_LIMIT = 64 * 1024 * 1024
SCRIPT = Path(__file__).resolve()
REQUIRE = {"os": "Windows x64", "python": "Python 3.10+ x64 with Tkinter", "pip_packages": []}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def command(argv, cwd, *, timeout=90, decode=True):
    p = subprocess.run(argv, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
    require(p.returncode == 0, f"{Path(argv[0]).name} did not complete successfully: {p.returncode}")
    return p.stdout.decode("utf-8", errors="strict") if decode else p.stdout


def git(source, *args, decode=True):
    return command(["git", *args], source, decode=decode)


def source_check(source):
    require(git(source, "rev-parse", "HEAD").strip() == SOURCE, "incorrect Wave 37 checkout")
    require(not git(source, "status", "--porcelain", "--untracked-files=no").strip(), "dirty tracked source checkout")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def manifest_bytes(manifest):
    return (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")


def sums_bytes(files):
    return "".join(f"{digest(data)}  {name}\n" for name, data in sorted(files.items())).encode("ascii")


def write_archive(dest, files, metadata):
    require(frozenset(files) == PAYLOAD, "unexpected payload members")
    require(sum(map(len, files.values())) <= BODY_LIMIT - 65536, "payload size cap")
    desc = dict(metadata, payload={
        name: {"bytes": len(data), "sha256": digest(data)} for name, data in sorted(files.items())
    })
    bundled = dict(files)
    bundled[MANIFEST] = manifest_bytes(desc)
    bundled[SUMS] = sums_bytes(bundled)
    with zipfile.ZipFile(dest, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name, data in sorted(bundled.items()):
            member = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            member.create_system = 3
            member.external_attr = (stat.S_IFREG | 0o644) << 16
            z.writestr(member, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)


def read_archive(path, expected_digest):
    require(path.is_file() and not path.is_symlink(), "ZIP is not a regular file")
    require(0 < path.stat().st_size <= ZIP_LIMIT, "ZIP size cap")
    if expected_digest is not None:
        require(re.fullmatch(r"[0-9a-f]{64}", expected_digest) is not None and
                digest(path.read_bytes()) == expected_digest, "downloaded ZIP does not match build SHA-256")
    with zipfile.ZipFile(path) as z:
        rows = z.infolist()
        names = [i.filename for i in rows]
        require(len(names) == len(ALL_FILES) and set(names) == ALL_FILES, "unexpected ZIP file set")
        require(all(not i.is_dir() and i.orig_filename == i.filename and
                    stat.S_IFMT(i.external_attr >> 16) == stat.S_IFREG and
                    i.compress_type in (zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED) and
                    not (i.flag_bits & 1) for i in rows), "unexpected ZIP member type")
        require(all(i.file_size > 0 for i in rows) and sum(i.file_size for i in rows) <= BODY_LIMIT,
                "expanded size cap")
        files = {i.filename: z.read(i) for i in rows}
    sums = files.pop(SUMS)
    require(sums == sums_bytes(files), "member checksum file mismatch")
    raw_manifest = files.pop(MANIFEST)
    manifest = json.loads(raw_manifest)
    require(raw_manifest == manifest_bytes(manifest), "unexpected manifest encoding")
    require(manifest["source_commit"] == SOURCE and set(manifest["payload"]) == PAYLOAD,
            "wrong manifest source or member set")
    for name, data in files.items():
        require(manifest["payload"][name] == {"bytes": len(data), "sha256": digest(data)},
                f"payload verification failed: {name}")
    return dict(files, **{MANIFEST: raw_manifest, SUMS: sums}), manifest


def check_zip_against_source(files, source):
    for name in SOURCE_FILES:
        require(files[name] == git(source, "show", f"HEAD:{name}", decode=False),
                f"bundle source differs from Wave 37: {name}")
    require(files["START-HERE.txt"] == git(SCRIPT.parent, "show",
            "HEAD:packaging/windows_demo/START-HERE.txt", decode=False), "bundle instructions differ")


def dependency_scan(exe, cwd):
    reader = shutil.which("llvm-readobj")
    if reader is None:
        reader = str(Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "LLVM/bin/llvm-readobj.exe")
        require(Path(reader).is_file(), "hosted LLVM Windows import inspector unavailable")
    found = command([reader, "--file-headers", "--coff-imports", str(exe)], cwd)
    require("IMAGE_FILE_MACHINE_AMD64" in found, "package executable is not Windows x64")
    dlls = sorted(set(re.findall(r"(?mi)^\s*Name:\s*([a-z0-9_.-]+\.dll)\s*$", found)), key=str.lower)
    require(0 < len(dlls) <= 64, "missing Windows DLL import report")
    return dlls


def build(args):
    require(platform.system() == "Windows" and platform.machine().upper() in ("AMD64", "X86_64"),
            "this package requires a native Windows x64 runner")
    source = args.source.resolve(strict=True)
    source_check(source)
    tool = command(["rustc", f"+{RUST}-{WTRIPLE}", "-Vv"], source)
    require(f"host: {WTRIPLE}" in tool.splitlines(), "wrong Rust compiler host")
    rust_lines = dict(line.split(": ", 1) for line in tool.splitlines()[1:] if ": " in line)
    require(rust_lines.get("release") == RUST, "wrong Rust version")
    binary = source / EXE
    require(binary.is_file() and not binary.is_symlink(), "missing exact release executable")
    require(0 < binary.stat().st_size <= ZIP_LIMIT, "executable size cap")
    files = {name: git(source, "show", f"HEAD:{name}", decode=False) for name in SOURCE_FILES}
    files[EXE] = binary.read_bytes()
    files["START-HERE.txt"] = git(SCRIPT.parent, "show", "HEAD:packaging/windows_demo/START-HERE.txt", decode=False)
    packager = git(SCRIPT.parent, "rev-parse", "HEAD").strip()
    run = os.environ.get("GITHUB_RUN_ID", "")
    require(re.fullmatch(r"[0-9]+", run) is not None, "this demo is a CI-only deliverable")
    require(os.environ.get("GITHUB_SHA") == packager, "packager checkout is not the run commit")
    metadata = {
        "source_commit": SOURCE, "source_url": f"https://github.com/{REPO}/tree/{SOURCE}",
        "packager_commit": packager, "ci_run": f"https://github.com/{REPO}/actions/runs/{run}",
        "rust": {key: rust_lines[key] for key in ("release", "commit-hash", "host", "LLVM version")},
        "build_profile": "cargo build --offline --locked --release --bin a64_runtime",
        "windows_import_libraries": dependency_scan(binary, source),
        "requirements": REQUIRE,
        "settings_apk": {"bundled": False, "bytes": APKLEN, "sha256": APKPIN,
                         "artifact_id": APKARTIFACT, "artifact_run": APKRUN,
                         "url": f"https://github.com/{REPO}/actions/runs/{APKRUN}/artifacts/{APKARTIFACT}"},
    }
    dest = args.out.resolve()
    require(dest.name == ZIPNAME, "unexpected package filename")
    dest.parent.mkdir(parents=True, exist_ok=True)
    write_archive(dest, files, metadata)
    sha = digest(dest.read_bytes())
    checked, manifest = read_archive(dest, sha)
    check_zip_against_source(checked, source)
    require(manifest["windows_import_libraries"] == metadata["windows_import_libraries"], "DLL manifest mismatch")
    print(json.dumps({"zip": ZIPNAME, "bytes": dest.stat().st_size, "sha256": sha,
                      "exe_sha256": digest(files[EXE]),
                      "source_commit": SOURCE, "members": len(checked),
                      "settings_apk_bundled": False, "windows_import_libraries": metadata["windows_import_libraries"]}))
    require("GITHUB_OUTPUT" in os.environ, "CI output channel missing")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
        f.write(f"zip_sha256={sha}\n")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    build(p.parse_args())


if __name__ == "__main__":
    try:
        main()
    except ValueError as e:
        sys.exit(str(e))
