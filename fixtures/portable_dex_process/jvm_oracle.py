"""Independent Java oracle for the pure-Java 7O APK fixture source."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
FIX = HERE.parent / "portable_dex"
JDK = Path.home() / ".gradle/jdks/eclipse_adoptium-25-amd64-windows.2"
JDK_PINS = {
    "bin/java.exe": "f961fb8db73c7c546821bc6d30fdaa8ce2458da460a5e75e2c39189cd107e6ba",
    "bin/javac.exe": "02160baa324a6a778e01962f14c748155c3172c37821df201bb201df110985c0",
    "bin/server/jvm.dll": "3db3f5cf8ea1a5798783731fb9ad36d8b425b9d69d676ef07d0b40d709cbde1c",
}
SOURCE = {
    "alpha/src/Entry.java": "05ca15d6719dafb0792527f5194f0b1abac5704b962d97231121ec0d537616bf",
    "beta/src/Launch.java": "a6cb07b5c93fef64569d05230b34008ff316d0552ce37e642448cc421aac5167",
}
INPUTS = (
    -2147483648, -2147483647, -1073741825, -715827883, -715827882, -5, -1, 0, 1, 2,
    3, 5, 1073741823, 1073741824, 2147483640, 2147483641, 2147483647,
)


def need(ok, message):
    if not ok:
        raise AssertionError(message)


def digest(path):
    with path.open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()


def checked(path, pin):
    need(path.resolve(strict=True) == path and path.is_file() and digest(path) == pin,
         f"pinned input absent or differs: {path.name}")
    return path


def run(argv, work):
    env = dict(os.environ)
    for key in ("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "CLASSPATH", "JDK_JAVAC_OPTIONS"):
        env.pop(key, None)
    result = subprocess.run([str(x) for x in argv], cwd=work, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15, check=False,
                            creationflags=subprocess.CREATE_NO_WINDOW, shell=False, env=env)
    need(len(result.stdout) <= 65536 and len(result.stderr) <= 65536, "unexpected process output cap")
    return result


def execute_jvm():
    need(sys.platform == "win32", "requires configured Windows JDK")
    pinned = {name: checked(JDK / name, pin) for name, pin in JDK_PINS.items()}
    sources = [checked(FIX / name, expected) for name, expected in SOURCE.items()]
    java, javac = pinned["bin/java.exe"], pinned["bin/javac.exe"]
    harness = HERE / "PortableProbeOracle.java"
    need(harness.resolve(strict=True) == harness and harness.is_file(), "missing oracle source")
    with tempfile.TemporaryDirectory(prefix="jvm-classes-", dir=HERE) as temp:
        isolated = Path(temp)
        need(isolated.resolve(strict=True).parent == HERE, "temp workspace escaped probe")
        build = run([javac, "--release", "8", "-Xlint:-options", "-proc:none", "-encoding", "UTF-8",
                     "-g:none", "-d", ".", *sources, harness], isolated)
        need(build.returncode == 0 and not build.stdout and not build.stderr,
             f"independent javac failed: {build.stderr!r}")
        jvm = run([java, "-Dfile.encoding=UTF-8", "-Xint", "-cp", ".", "PortableProbeOracle", *INPUTS], isolated)
        need(jvm.returncode == 0 and not jvm.stderr, f"independent JVM oracle failed: {jvm.stderr!r}")
        v = run([java, "-version"], isolated)
        c = run([javac, "-version"], isolated)
        need(v.returncode == c.returncode == 0, "JDK version check failed")
    rows = {}
    for line in jvm.stdout.decode("ascii").splitlines():
        need(re.fullmatch(r"-?\d+ -?\d+ -?\d+ -?\d+", line) is not None,
             f"malformed oracle row: {line}")
        x, a, b, absolute = (int(part) for part in line.split(" "))
        need(x not in rows and all(-2**31 <= y < 2**31 for y in (a, b, absolute)),
             "duplicate input or answer outside JVM int")
        rows[x] = {"alpha": a, "beta": b, "external_math_abs": absolute}
    need(tuple(rows) == INPUTS, "missing or reordered JVM case")
    need(rows[-2147483648] == {"alpha": -2147483648, "beta": 11, "external_math_abs": -2147483648}
         and rows[2147483647]["alpha"] == -2147483642, "boundary JVM oracle changed")
    return rows, {
        "java_version": (v.stdout + v.stderr).decode("utf-8").strip(),
        "javac_version": (c.stdout + c.stderr).decode("utf-8").strip(),
        "java_mode": "-Xint", "verified_jdk_sha256": JDK_PINS,
        "recompiled_source_sha256": SOURCE, "oracle_harness_sha256": digest(harness),
    }


if __name__ == "__main__":
    import json
    cases, provenance = execute_jvm()
    print(json.dumps({"reference_outputs": cases, "jvm": provenance}, indent=2))
