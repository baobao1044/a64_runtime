"""Owned APK -> Rust DEX VM -> typed word -> host GLES3 -> pixel proof."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / "target/release/a64_runtime.exe"
GPU_PROBE = ROOT / "fixtures/gles3/probe.py"
FIXTURES = ROOT / "fixtures/gles_control"
CLASS = "Lcom/example/glesfixture/Control;"
METHOD = "frameWord"
W = 32
STOCK = ((255, 0, 0, 255), (0, 255, 0, 255), (0, 0, 255, 255), (255, 255, 0, 255))


def guest_word(apk):
    out = subprocess.run(
        [str(RUNTIME), "apk-dex", str(apk), CLASS, METHOD],
        cwd=ROOT, check=True, capture_output=True, timeout=15, encoding="utf-8"
    ).stdout.strip()
    match = re.fullmatch(
        rf"DEX member ordinal=1 method={re.escape(CLASS)}->{METHOD}\(\)I result=(-?[0-9]{{1,11}})",
        out,
    )
    if match is None:
        raise RuntimeError("missing exact DEX control diagnostic")
    return int(match[1])


def allowed_controls(word):
    if not 0 <= word <= 3:
        raise ValueError("unsupported frame word; renderer was not invoked")
    return word


def cpu_expected_hash(word):
    colors = tuple((b, g, r, a) for r, g, b, a in STOCK) if word & 1 else STOCK
    cut = 8 if word & 2 else 16
    pixels = bytes(
        channel
        for y in range(W)
        for x in range(W)
        for channel in colors[(y >= 16) * 2 + (x >= cut)]
    )
    return hashlib.sha256(pixels).hexdigest()


def draw(word):
    word = allowed_controls(word)
    reply = subprocess.run(
        [sys.executable, str(GPU_PROBE), "--word", str(word)],
        cwd=ROOT, check=True, capture_output=True, timeout=30, encoding="utf-8"
    )
    proof = json.loads(reply.stdout)
    if (
        proof.get("frame_word") != word
        or proof.get("pbuffer") != [W, W]
        or proof.get("verified_pixels") != W * W
        or proof.get("rgba_sha256") != cpu_expected_hash(word)
    ):
        raise RuntimeError("GPU readback did not match independent CPU reference")
    return proof["rgba_sha256"]


def main():
    hashes = {}
    for expected in range(5):
        word = guest_word(FIXTURES / f"frame-{expected}.apk")
        if word != expected:
            raise RuntimeError(f"guest control mismatch: expected {expected}, got {word}")
        if expected == 4:
            try:
                allowed_controls(word)
            except ValueError:
                continue
            raise RuntimeError("invalid word passed validation")
        hashes[str(word)] = draw(word)
    if len(set(hashes.values())) != 4:
        raise RuntimeError("different guest controls did not produce distinct pixels")
    print(json.dumps({"source": "owned APK DEX controls", "host_shader": True,
                      "rgba_sha256": hashes, "invalid_rejected_before_gpu": True}, indent=2))


if __name__ == "__main__":
    main()
