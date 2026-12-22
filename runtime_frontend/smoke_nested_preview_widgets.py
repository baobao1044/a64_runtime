"""Withdrawn Windows Tk materialization from the real pinned Wave 60 host SVG."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

from .nested_preview import DAYMARK_SVG_SHA256, VERSION, PreviewError, StaticPreview, owned_daymark_svg
from .portable_input import ProtocolError, _parse_svg

RUNTIME = "fededc1a9caaad083283dfea8a5d615cd1af0e1a"
TREE = "86443977cc845010cb28acd59b91c9d3c2bab5d1"
DAYMARK_PIN = "a704dcbb8d060a23ff6eb26ff6f61ff74ada8c1ae22595a28ad252228f82f8fc"
NO_BOOT = r'Error: "portable text link: Dex(DexError(\"unsupported portable class flags\"))"'


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def hash_path(path):
    return sha256(path.read_bytes()).hexdigest()


def git(root, *a):
    return subprocess.check_output(("git", "-C", str(root), *a), text=True, timeout=20).strip()


def get_rows(frame):
    from tkinter import ttk

    def grid(widget):
        info = widget.grid_info()
        return (int(info["row"]), int(info["column"]))

    child = frame.winfo_children()
    require(len(child) == 4 and [grid(w) for w in child] == [(0, 0), (1, 0), (2, 0), (3, 0)],
            "original orientation is not materially present in the Tk hierarchy")
    title, row, status, clear = child
    require(type(row) is ttk.Frame, "the horizontal group was flattened")
    siblings = row.winfo_children()
    require(len(siblings) == 2 and [grid(w) for w in siblings] == [(0, 0), (0, 1)],
            "the two real Tk siblings must have the same row and distinct columns")
    early, late = siblings
    require(early is not late and early.winfo_parent() == late.winfo_parent() == str(row)
            and early.winfo_name() != late.winfo_name(), "horizontal Tk view identity did not remain distinct")
    parts = (title, early, late, status, clear)
    require(all(type(w) is ttk.Label and str(w.cget("takefocus")) in ("0", "False") for w in parts),
            "some nested preview element inadvertently exposes a control")
    caption = [str(w.cget("text")) for w in parts]
    require(caption == ["Daymark", "Early", "Late", "No time picked", "Clear choice"],
            "materialized Tk text differs from the independent Daymark oracle")
    require(all(w.winfo_reqwidth() > 1 for w in parts), "Tk never computed real label sizing")
    return {"captions": caption, "horizontal_sibling_grid": [list(grid(early)), list(grid(late))],
            "ordered_vertical_grid": [list(grid(w)) for w in child], "real_distinct_tk_siblings": True,
            "label_widgets": len(parts), "action_widgets": 0}


def smoke(data, report):
    try:
        import tkinter as tk
        from tkinter import ttk
    except ImportError:
        report["outcome"] = "tkinter-unavailable"
        return
    try:
        root = tk.Tk()
    except tk.TclError:
        report["outcome"] = "tk-could-not-create-window"
        return

    root.withdraw()
    try:
        view = StaticPreview(root)
        view.frame.pack()
        first = view.show_static(data, version=VERSION)
        root.update_idletasks()
        require(not root.winfo_viewable() and not first.winfo_viewable(), "unexpected visible Tk window")
        report["tk"] = {"tcl": str(root.tk.call("info", "patchlevel")), "tk": str(root.getvar("tk_patchLevel"))}
        report["first_materialization"] = get_rows(first)

        for changed in (data.replace(b'data-flow="horizontal"', b'data-flow="horizontal" data-action="unrouteable"'),
                        data.replace(b'data-flow="horizontal"', b'data-flow="unsupported"')):
            try:
                view.show_static(changed, version=VERSION)
            except PreviewError:
                pass
            else:
                raise AssertionError("an unrouteable or unsupported group did not fail closed")
            require(view.snapshot is first and list(view.frame.winfo_children()) == [first],
                    "rejected model replaced or leaked a real widget")
        report["unrouteable_group_rollback"] = True

        # Fail while staging the second real label, not before building any
        # widgets. The preexisting root's four children must remain untouched.
        real_label = ttk.Label
        built = 0

        def intermittent(*args, **kwargs):
            nonlocal built
            built += 1
            if built == 2:
                raise tk.TclError("test-only materialization fault")
            return real_label(*args, **kwargs)

        with patch.object(ttk, "Label", side_effect=intermittent):
            try:
                view.show_static(data, version=VERSION)
            except tk.TclError:
                pass
            else:
                raise AssertionError("staged widget failure did not abort the replacement")
        require(built == 2 and view.snapshot is first and list(view.frame.winfo_children()) == [first],
                "partially staged widgets survived")
        require(get_rows(first) == report["first_materialization"], "staging fault modified the old view")
        report["partial_materialization_rollback"] = True

        fresh = view.show_static(data, version=VERSION)
        root.update_idletasks()
        require(fresh is not first and not first.winfo_exists() and get_rows(fresh) == get_rows(view.snapshot)
                and get_rows(fresh) == report["first_materialization"], "old static widgets survived or fresh layout drifted")
        report["fresh_replaces_old_widgets"] = True
        require(not root.winfo_viewable() and not fresh.winfo_viewable(), "preview became visible")
        report["outcome"] = "passed-withdrawn-tk"
    finally:
        root.destroy()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for label in ("bundle", "runtime", "apk", "out"):
        p.add_argument("--" + label, type=Path, required=True)
    a = p.parse_args()
    bundle, runtime, apk, out = [x.resolve() for x in (a.bundle, a.runtime, a.apk, a.out)]
    require(sys.platform == "win32" and git(runtime, "rev-parse", "HEAD") == RUNTIME
            and git(runtime, "rev-parse", "HEAD^{tree}") == TREE
            and not git(runtime, "status", "--porcelain", "--untracked-files=no"),
            "expected the unchanged Windows Wave 60 runtime")
    proof = json.loads((bundle / "new/measurement.json").read_text(encoding="utf-8"))
    require(proof["candidate"] == RUNTIME and proof["input_sha256"] == DAYMARK_PIN
            and proof["signed_attachment"] and proof["nested_interactive_frame_refused"]
            and not proof["original_android_app_rendered"], "inert SVG provenance differs from the controlled signed proof")
    require(apk.stat().st_size == 12317 and hash_path(apk) == DAYMARK_PIN, "wrong original Daymark bytes")
    data = owned_daymark_svg(bundle / "new/daymark-controlled-inert.svg")
    try:
        _parse_svg(data, b"0" * 72)
    except ProtocolError:
        legacy_refuses = True
    else:
        legacy_refuses = False
    require(legacy_refuses, "the inert preview was accepted by the flat input parser")
    report = {
        "static_format": VERSION, "source_runtime": RUNTIME, "svg_sha256": DAYMARK_SVG_SHA256,
        "source_svg_artifact": 17523225522, "source_svg_run": 51001080376,
        "visible_desktop": False, "android_device": False, "legacy_input_refuses_static_svg": legacy_refuses,
        "new_worker_for_static_preview": False,
    }
    try:
        smoke(data, report)
        exe = runtime / "target/release/a64_runtime.exe"
        run = subprocess.run([str(exe), "apk-portable-input-verified", str(apk), DAYMARK_PIN],
                             cwd=runtime, stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
        exact = run.stderr.decode("utf-8", "replace").strip() == NO_BOOT
        report["original_daymark_separate_worker"] = {
            "apk_sha256": DAYMARK_PIN, "runtime_sha256": hash_path(exe), "exit": run.returncode,
            "stdout_bytes": len(run.stdout), "exact_unchanged_error": NO_BOOT if exact else None,
        }
        report["same_original_apk_after"] = hash_path(apk) == DAYMARK_PIN
        require(exact and run.returncode == 1 and not run.stdout and report["same_original_apk_after"],
                "original Daymark stop no longer matches the documented worker result")
    finally:
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("x", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
            f.write("\n")
        print(json.dumps(report))
    require(report["outcome"] == "passed-withdrawn-tk", "verified hidden Tk materialization unavailable")


if __name__ == "__main__":
    main()
