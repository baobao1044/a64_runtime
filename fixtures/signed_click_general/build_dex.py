"""Compile two owned Java click variants with the same Android compile-only test doubles."""

import argparse
import os
from pathlib import Path
import runpy
import shutil
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parent
CLICK = ROOT.parent / "signed_click"
ORIGINAL = runpy.run_path(str(CLICK / "build_dex.py"))
run, sha, require, check_dex = (ORIGINAL[k] for k in ("run", "sha", "require", "check_dex"))
STD = ORIGINAL["STD"]
EVENTS = ORIGINAL["EVENT_ORACLE"]
PIN_A = "5ee1097539d555a57605409f9a126437e72a25819b35e0ec3ae81739cbdf3c09"


def compile_variants(javac, java, d8, tmp):
    d8 = d8.resolve()
    require(sha(d8.read_bytes()) == STD["D8_SHA"], "unexpected D8 pin")
    stubs = tmp / "stubs"
    stubs.mkdir(parents=True)
    shared = [p for p in sorted(ORIGINAL["SHARED_STUBS"].rglob("*.java")) if p.name != "View.java"]
    private = sorted((CLICK / "stubs").rglob("*.java"))
    javac8 = [javac, "--release", "8", "-g:none"]
    run([*javac8, "-d", stubs, *shared, *private])
    lib = tmp / "compile-only.jar"
    with zipfile.ZipFile(lib, "w") as archive:
        for path in sorted(stubs.rglob("*.class")):
            archive.write(path, path.relative_to(stubs).as_posix())
    results = {}
    d8_tool = [java, "-cp", d8, "com.android.tools.r8.D8", "--release", "--min-api", "21", "--lib", lib]
    for tag, source in [("A", CLICK / "MainActivity.java"), ("B", ROOT / "src-b/MainActivity.java")]:
        classes, dexout = tmp / tag / "classes", tmp / tag / "dex"
        classes.mkdir(parents=True)
        dexout.mkdir()
        run([*javac8, "-classpath", stubs, "-d", classes, source, CLICK / "Oracle.java"])
        labels = run([java, "-cp", f"{classes}{os.pathsep}{stubs}", "Oracle"]).splitlines()
        require(labels == EVENTS, f"JVM event trace differed for {tag}")
        run([*d8_tool, "--output", dexout, classes / "com/example/clickfixture/MainActivity.class"])
        dex = (dexout / "classes.dex").read_bytes()
        check_dex(dex)
        results[tag] = (dex, labels)
    require(sha(results["A"][0]) == PIN_A and results["A"][0] != results["B"][0],
            "A must be original D8; B must have distinct real compiler bytes")
    return results


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--jdk", type=Path, required=True)
    ap.add_argument("--d8", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=ROOT)
    a = ap.parse_args()
    java, javac = (shutil.which(t, path=str(a.jdk.resolve() / "bin")) for t in ("java", "javac"))
    require(java and javac, "JDK tools unavailable")
    a.out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="owned-click-variants-d8-") as td:
        records = compile_variants(javac, java, a.d8, Path(td) / "work")
        for tag, (dex, observed) in records.items():
            path = a.out / f"classes-{tag}.dex"
            if path.exists():
                require(dex == path.read_bytes(), "refusing to overwrite different DEX bytes")
            else:
                path.write_bytes(dex)
            print(f"{path.name}: SHA-256 {sha(dex)}; JVM {','.join(observed)}")
