"""Check live private host frames and input for the original signed settings APK."""
import argparse
import json
import queue
import re
import runpy
import subprocess
import threading
import xml.etree.ElementTree as ET
from pathlib import Path

BASELINE = "d40177fe2384e90a23f11324dace877aae8c1a8f"
BASELINE_ERROR = "LinearLayout root rendering is not supported"
SVG = "http://www.w3.org/2000/svg"
TOKEN = re.compile(r"[0-9a-f]{72}")
HEADER = re.compile(rb"FRAME (boot|state|click|back) ([0-9a-f]{72}) ([0-9]+) ([0-9]+)\n")
TOOLS = runpy.run_path(str(Path(__file__).with_name("compare-portable-static.py")))
PIN, SIZE, FUEL = TOOLS["APK_PIN"], TOOLS["APK_LEN"], TOOLS["BOOT_FUEL"]
require_apk, sha256 = TOOLS["require_apk"], TOOLS["sha256"]


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def read_worker(stream, events):
    try:
        while line := stream.readline(257):
            check(len(line) <= 256 and line.endswith(b"\n"), "Invalid worker response line.")
            header = HEADER.fullmatch(line)
            body = None
            if header:
                n = int(header[4])
                check(0 < n <= 128 * 1024, "Invalid worker frame size.")
                body = stream.read(n)
                check(len(body) == n, "Truncated worker frame.")
            events.put((line, body))
        events.put((None, None))
    except (OSError, ValueError) as error:
        events.put(error)


class Worker:
    def __init__(self, exe, apk, cwd):
        self.apk = apk
        require_apk(apk)
        self.proc = subprocess.Popen(
            [str(exe), "apk-portable-input-verified", str(apk), PIN, str(FUEL)],
            cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        self.events = queue.Queue(maxsize=32)
        threading.Thread(target=read_worker, args=(self.proc.stdout, self.events), daemon=True).start()

    def send(self, command):
        self.proc.stdin.write(command.encode("ascii") + b"\n")
        self.proc.stdin.flush()

    def receive(self):
        try:
            packet = self.events.get(timeout=30)
        except queue.Empty as error:
            raise ValueError("Timed out waiting for the signed input worker.") from error
        if isinstance(packet, Exception):
            raise packet
        return packet

    def frame(self, kind, count):
        line, body = self.receive()
        header = HEADER.fullmatch(line or b"") if body is not None else None
        check(header and header[1].decode() == kind, f"Expected a {kind} FRAME.")
        root = ET.fromstring(body)
        check(root.tag == f"{{{SVG}}}svg", "Frame is not host SVG.")
        expected = [("label", "Settings"), ("label", count), ("button", "Increment"), ("button", "Show summary")]
        actual, positions, tokens = [], [], []
        for row in root.findall(f".//{{{SVG}}}g[@data-kind]"):
            text = row.findall(f"./{{{SVG}}}text")
            check(len(text) == 1, "Expected one text line per fixture row.")
            actual.append((row.get("data-kind"), text[0].text))
            positions.append(int(text[0].get("y")))
            token = row.get("data-action")
            if row.get("data-kind") == "button":
                check(token and TOKEN.fullmatch(token), "Attached Button has no action identity.")
                tokens.append(token)
            else:
                check(token is None, "A label unexpectedly became clickable.")
        check(actual == expected, "Host SVG rows did not match guest settings state.")
        check(all(a < b for a, b in zip(positions, positions[1:])), "Guest rows not vertically ordered.")
        check(len(tokens) == 2 and len(set(tokens)) == 2, "Button identities are not distinct.")
        marker = header[2].decode("ascii")
        check(marker not in tokens, "Layout frame marker unexpectedly addresses a Button.")
        return root, tokens, marker, int(header[3])

    def response(self, expected):
        check(self.receive() == (expected, None), f"Expected {expected.decode().strip()}.")

    def close(self):
        self.send("CLOSE")
        self.response(b"CLOSED\n")
        self.proc.stdin.close()
        check(self.receive() == (None, None), "Worker wrote data after CLOSE.")
        check(self.proc.wait(timeout=30) == 0, "Worker did not exit cleanly on CLOSE.")
        check(not self.proc.stderr.read(), "Worker wrote unexpected stderr.")

    def finish(self):
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=30)
        for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            stream.close()
        require_apk(self.apk)


def measure(exe, apk, checkout, out, proof):
    checks = proof["verified"]
    first = Worker(exe, apk, checkout)
    try:
        root, tokens, marker, steps = first.frame("boot", "0")
        check(steps > 0, "Boot did not execute guest instructions.")
        checks.append("guest boot SVG has vertically ordered Settings, 0, Increment, Show summary")
        checks.append("two distinct Button action identities; labels and frame marker are not actions")
        for element in root.iter():
            element.attrib.pop("data-action", None)
        ET.register_namespace("", SVG)
        svg = ET.tostring(root, encoding="utf-8")
        check(all(token.encode() not in svg for token in [marker, *tokens]), "Routing value escaped sanitization.")
        out.joinpath("boot-host-frame.svg").write_bytes(svg)
        proof["boot_guest_steps"] = steps

        first.send(f"CLICK {marker} 256")
        first.response(b"REJECT handle\n")
        first.send(f"CLICK {tokens[0]} 1")
        first.response(b"REJECT fuel\n")
        first.send("STATE")
        check(first.frame("state", "0")[1] == tokens, "Rejected input changed live Button identities.")
        checks.append("neutral marker rejected and fuel-failed Increment preserved state 0")

        for count in ("1", "2"):
            first.send(f"CLICK {tokens[0]} 256")
            _, again, next_marker, steps = first.frame("click", count)
            check(again == tokens and next_marker == marker and steps > 0, "Increment unexpectedly changed routing.")
        checks.append("real Increment callback committed 0 to 1 to 2")

        first.send(f"CLICK {tokens[1]} 256")
        first.response(b"REJECT runtime\n")
        first.send("STATE")
        check(first.frame("state", "2")[1] == tokens, "Rejected Show summary changed the live scene.")
        checks.append("distinct Show summary target rejected without transition; state remained 2")
        first.close()
    finally:
        first.finish()

    second = Worker(exe, apk, checkout)
    try:
        _, fresh, _, _ = second.frame("boot", "0")
        check(set(fresh).isdisjoint(tokens), "Cold launch reused a prior Button identity.")
        for stale in tokens:
            second.send(f"CLICK {stale} 256")
            second.response(b"REJECT handle\n")
        second.send("STATE")
        check(second.frame("state", "0")[1] == fresh, "Stale input changed the cold scene.")
        second.close()
        checks.append("cold launch reset to 0; both stale action identities rejected")
    finally:
        second.finish()


def main():
    parser = argparse.ArgumentParser()
    for flag in ("before", "after", "fixture", "out"):
        parser.add_argument("--" + flag, type=Path, required=True)
    parser.add_argument("--after-commit", required=True)
    args = parser.parse_args()
    fixture = args.fixture.resolve(strict=True)
    apk = fixture / "settings-summary.apk"
    require_apk(apk)
    check([p.name for p in fixture.glob("*.apk")] == [apk.name], "Exactly one pinned APK required.")
    check((fixture / "SHA256SUMS").read_text(encoding="utf-8").splitlines() == [f"{PIN}  {apk.name}"],
          "Artifact manifest does not match its pin.")
    checkout = args.after.resolve(strict=True)
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=checkout, text=True).strip()
    check(re.fullmatch(r"[0-9a-f]{40}", args.after_commit) and commit == args.after_commit and commit != BASELINE,
          "Unexpected candidate commit.")
    subprocess.run(["git", "diff", "--quiet", "HEAD", "--"], cwd=checkout, check=True)
    exe = checkout / "target/release/a64_runtime.exe"
    args.out.mkdir(parents=True, exist_ok=False)
    proof = {
        "artifact": {"run_id": 50858470631, "artifact_id": 17462832469},
        "apk_sha256": PIN, "apk_bytes": SIZE, "boot_fuel": FUEL,
        "baseline": None, "candidate": commit, "candidate_exe_sha256": sha256(exe),
        "verified": [], "outcome": "incomplete", "android_device_run": False,
        "host_preview_only": True, "summary_navigation_verified": False,
    }
    try:
        baseline = TOOLS["observed"](args.before, BASELINE, apk, BASELINE_ERROR)
        proof["baseline"] = baseline
        # The shared observer marks boot errors as ordinary stops. Here boot
        # (not DEX linking) is exactly the previously measured baseline.
        check(baseline["exit_code"] == 1 and not baseline["stdout"]
              and "portable input boot:" in baseline["stderr"]
              and BASELINE_ERROR in baseline["stderr"],
              "Original no-frame LinearLayout boot stop was not reproduced.")
        baseline["outcome"] = "original-compatibility-stop"
        measure(exe, apk, checkout, args.out, proof)
        proof["outcome"] = "verified-host-settings-and-increment"
    except (ValueError, ET.ParseError, OSError, subprocess.SubprocessError) as error:
        proof["failure"] = TOKEN.sub("[redacted]", str(error))
        raise SystemExit(proof["failure"]) from None
    finally:
        require_apk(apk)
        proof["apk_sha256_verified_before_after_each_run"] = True
        rendered = json.dumps(proof, indent=2, ensure_ascii=False) + "\n"
        args.out.joinpath("comparison.json").write_text(rendered, encoding="utf-8")
        print(rendered, end="")


if __name__ == "__main__":
    main()
