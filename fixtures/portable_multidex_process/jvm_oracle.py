"""Recompile the owned sources under local OpenJDK with test-only Activity/Bundle."""
from pathlib import Path
import runpy
import tempfile

from dex_oracle import FIX, HERE, checked, need, sha

HOST = runpy.run_path(str(HERE.parent/"portable_dex_process/jvm_oracle.py"))
JDK = HOST["JDK"]
JDK_PINS = HOST["JDK_PINS"]
run = HOST["run"]
SOURCE = {
    "src/CounterBook.java":"f9c9bd043fec8321079bd4640cb3f36879592eeca420b932c2af99298bec4794",
    "src/ReportScreen.java":"239759a82111eef35edff2d29c19de012a0214548735ca49612b258a4a324999",
    "oracle/android/app/Activity.java":"5711483e01f50575d014e99f8a8b2c023bd3a7e419f2e6e518f3e59c390d3d20",
    "oracle/android/os/Bundle.java":"a791e3952f665809f7e587277282111ccb7b3c3bbcb3bd63791513d9e187214a",
}


def oracle():
    java=JDK/"bin/java.exe"
    javac=JDK/"bin/javac.exe"
    for name,expected in JDK_PINS.items():
        HOST["checked"](JDK/name,expected)
    for name,expected in SOURCE.items():
        checked(FIX/name,expected)
    runner=HERE/"MultidexProbeOracle.java"
    with tempfile.TemporaryDirectory(prefix="jvm-proof-",dir=HERE) as temp:
        root=Path(temp)
        need(root.resolve(strict=True).parent==HERE,"temporary JVM dir not probe-owned")
        p=run([javac,"--release","8","-Xlint:-options","-proc:none","-g:none","-encoding","UTF-8",
               "-d",root,*[FIX/n for n in SOURCE],runner],root)
        need(p.returncode==0 and not p.stdout and not p.stderr,f"failed independent javac build: {p.stderr!r}")
        p=run([java,"-Xint","-cp",root,"MultidexProbeOracle"],root)
        need(p.returncode==0 and not p.stderr,f"failed stub JVM run: {p.stderr!r}")
        stdout=p.stdout.decode("ascii").strip()
        expected={"before":0,"after":59,"untouched":0,"fresh_after":59}
        need(stdout==" ".join(f"{k}={v}" for k,v in expected.items()),"JVM stub values changed")
        version=run([java,"-version"],root)
        compiler=run([javac,"-version"],root)
        need(version.returncode==compiler.returncode==0,"missing known JDK metadata")
    return {
        "scope":"Separately recompiled exact owned source under local JVM with minimal test stubs, not Android",
        "java_mode":"-Xint","java_version":(version.stdout+version.stderr).decode("utf-8").strip(),
        "javac_version":(compiler.stdout+compiler.stderr).decode("utf-8").strip(),
        "verified_jdk_sha256":JDK_PINS,"recompiled_source_sha256":SOURCE,
        "harness_sha256":sha(runner.read_bytes()),"stdout":stdout,"reference":expected,
    }


if __name__=="__main__":
    import json
    print(json.dumps(oracle(),indent=2))
