"""Withdrawn, real Windows Tk and one pinned APK. Does not move the desktop pointer."""
import hashlib
import json
import sys
import time
import tkinter as tk
from pathlib import Path
from portable_input import APK, EXE, PIN
from window import Window


def wait(root, predicate, when, max_wait=15):
    until = time.monotonic() + max_wait
    while not predicate():
        if time.monotonic() > until:
            raise AssertionError("timed out waiting for " + when)
        root.update()
        time.sleep(0.005)


def smoke():
    digest = hashlib.sha256(EXE.read_bytes()).hexdigest()
    save = len(sys.argv) == 3 and sys.argv[2] == "--save"
    if (len(sys.argv) != 2 and not save) or sys.argv[1].lower() != digest:
        raise RuntimeError("Use the verified frozen Windows release SHA-256 as the only argument.")
    root = tk.Tk()
    root.withdraw()
    win = Window(root)
    history = []
    controls = []

    def open_owned():
        win.choice.set("APK tương tác")
        win.combo.event_generate("<<ComboboxSelected>>")
        root.update()
        assert win.selected == APK
        assert win.open_input.instate(["!disabled"])
        win.open_input.invoke()
        ctrl = win.input_ctrl
        assert ctrl is not None
        controls.append(ctrl)
        wait(root, lambda: win.input_frame is not None or win.input_failed or win.input_ctrl is None, "signed boot")
        assert not win.input_failed and win.input_frame is not None, win.log.get("1.0", "end")
        assert win.guest_button.instate(["!disabled"])
        assert win.value.get() == "0 · Chờ <tap>&" and win.input_frame.steps == 13
        return ctrl

    def read():
        frame = win.input_frame
        assert frame is not None and win.value.get() == frame.label
        history.append([frame.kind, frame.steps, frame.label])
        return frame.token

    try:
        first = open_owned()
        first_token = read()
        for expected, steps in [("1 · Chạm ☀ <one>&", 13), ("2 · Xong ☂ <two>&", 12), ("2 · Xong ☂ <two>&", 8)]:
            win.guest_button.invoke()
            assert win.input_pending
            wait(root, lambda: not win.input_pending or win.input_failed, "click reply")
            assert not win.input_failed and win.value.get() == expected, win.log.get("1.0", "end")
            assert win.input_frame.steps == steps and read() == first_token
        assert win.stop.instate(["!disabled"])
        win.stop.invoke()
        wait(root, lambda: win.input_ctrl is None, "stop/reap")
        first.thread.join(1)
        assert first.exit_code == 0 and not first.thread.is_alive()
        second = open_owned()
        assert read() != first_token, "fresh worker reused routing token"
        # Invoke the same registered window-close handler as the title-bar button.
        root.tk.call(root.protocol("WM_DELETE_WINDOW"))
        wait(root, lambda: win.input_ctrl is None, "window-close/reap")
        second.thread.join(1)
        assert not second.thread.is_alive() and second.exit_code == 0
        assert hashlib.sha256(EXE.read_bytes()).hexdigest() == digest, "binary changed during smoke"
        result = json.dumps({"release_sha256": digest, "apk_sha256": PIN,
                          "frames": history, "exit_codes": [ctrl.exit_code for ctrl in controls],
                          "two_distinct_sessions": True, "actual_tk_widget_invoke": True,
                          "visible_window": False, "android_run": False}, ensure_ascii=True)
        if save:
            Path(__file__).with_name("portable-input-windows.json").write_text(result + "\n", encoding="utf-8")
        print(result)
    finally:
        for ctrl in controls:
            ctrl.close()
            ctrl.thread.join(9)
        try:
            if root.winfo_exists():
                win.close()
        except tk.TclError:
            pass


if __name__ == "__main__":
    smoke()
