"""Offscreen host readback of observed numeric Button labels, not Android rendering."""
import ctypes as ct
import os
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
MASK_SHA256 = {
    "0": "888d9113bd522e71ab9c2b4d2abae73b30081482736ce8243a6933d935499ec9",
    "43": "3a2e7d59a6d3ed4723e9e276123fa5e3790e86f313cce2e43447d6f9631ce594",
    "44": "c92c100eec3a51a43443e4d0069a2c710647590cb43f43ad166efd5d13525e76",
}


def capture_observed(observations):
    """Each item is (independent label, actual label from real child, source PID, frame id)."""
    check = runpy.run_path(str(HERE.parent / "resource_text_gles" / "probe.py"))
    need, sha = check["need"], check["sha"]
    checked_file, FONT, FONT_PIN = check["checked_file"], check["FONT"], check["FONT_PIN"]
    ImageFont, layout = check["ImageFont"], check["layout"]
    n = check["N"]
    need(sys.platform == "win32" and ct.sizeof(ct.c_void_p) == 8, "Windows x64 only")
    need(tuple(ref for ref, *_ in observations) == ("0", "43", "44") and
         len({pid for _, _, pid, _ in observations}) == 1 and
         len({seq for _, _, _, seq in observations}) == 3,
         "pixel evidence must span one real worker's boot and two distinct clicks")
    need(sha(checked_file(FONT, 4 * 1024 * 1024)) == FONT_PIN, "installed font differs")
    font = ImageFont.truetype(str(FONT), 22, layout_engine=ImageFont.Layout.BASIC)
    prepared, negatives = {}, {}
    for expected, observed, pid, seq in observations:
        need(observed == expected, "frame label is not the independent DEX expectation")
        reference = layout(expected, font)
        actual = layout(observed, font)
        pinned = MASK_SHA256[expected]
        need(sha(reference.tobytes()) == sha(actual.tobytes()) == pinned, "reference mask mismatch")
        for alt in ("", "42", "44" if expected != "44" else "43"):
            digest = sha(layout(alt, font).tobytes())
            need(digest != pinned, f"substitute glyph unexpectedly matched {expected}")
            negatives[f"{expected} vs {alt or 'blank'}"] = digest
        prepared[seq] = (expected, actual, reference, pid)

    ctx = check["egl_helpers"]()
    host = ctx.host
    kernel = ct.WinDLL("kernel32.dll", winmode=host.SYSTEM32)
    need(host.bind(kernel, "SetDefaultDllDirectories", ct.c_int, host.U)(host.USER_DIRS | host.SYSTEM32),
         "could not restrict loader search")
    libraries = [host.trusted_dll(name) for name in host.PINNED]
    capture, rgba = check["capture"], check["rgba"]
    saved, proof = {}, {}
    with os.add_dll_directory(str(host.ANGLE)):
        egl, gl = [ct.WinDLL(str(p), winmode=host.DLL_LOAD_DIR | host.SYSTEM32) for p in libraries]
        for dll, path in zip((egl, gl), libraries):
            host.angle_paths(kernel, dll, path)
        with ctx.pbuffer(egl, gl) as hardware:
            for seq, (text, actual, expected, pid) in prepared.items():
                image = capture(ctx, gl, actual)
                gpu = image.tobytes()
                need(gpu == rgba(expected), f"full RGBA8 mismatch for label {text}")
                need(sha(image.getchannel("R").tobytes()) == MASK_SHA256[text],
                     f"readback red mask mismatch for label {text}")
                file = f"readback-{text}.png"
                proof[file] = {
                    "observed_frame_id": seq, "source_pid": pid, "label": text,
                    "rgba_sha256": sha(gpu), "glyph_mask_sha256": MASK_SHA256[text],
                    "nonzero_coverage_pixels": n - actual.histogram()[0],
                    "verified_pixels": n,
                }
                saved[file] = image
    need(len({row["rgba_sha256"] for row in proof.values()}) == 3,
         "three distinct sampled frame images required")
    report = {
        "scope": "Host Segoe UI Symbol rasterization uploaded unchanged to the offscreen GLES "
                 "pbuffer from observed guest text. Not Android Button layout or Android composition.",
        "visible_window": False, "surface": "128x128 RGBA8 offscreen EGL pbuffer",
        "font_sha256": FONT_PIN, "font": FONT.name, "angle_sha256": host.PINNED,
        "renderer": hardware, "pillow": check["pil_version"],
        "freetype": check["features"].version_module("freetype2"),
        "substitution_mask_checks": negatives, "frames": proof,
    }
    return saved, report
