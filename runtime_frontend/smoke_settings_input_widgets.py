"""Withdrawn Tk smoke for the original pinned Settings / Summary and release worker."""
import argparse
import json
import time
from pathlib import Path


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def wait(root, predicate, stage):
    deadline = time.monotonic() + 15
    while not predicate():
        check(time.monotonic() < deadline, "Timed out: " + stage)
        root.update()
        time.sleep(0.005)


def smoke(apk, report):
    try:
        import tkinter as tk
        from tkinter import ttk
    except ImportError:
        report["outcome"] = "tkinter-unavailable"
        return
    try:
        root = tk.Tk()
    except tk.TclError as error:
        detail = str(error).lower()
        if not any(marker in detail for marker in ("no display name", "couldn't connect to display",
                                                    "can't open display", "could not connect to display")):
            raise
        report["outcome"] = "tk-display-unavailable"
        return

    root.withdraw()
    win = None
    ctrl = None
    try:
        from window import Window

        win = Window(root, settings_apk=apk)
        root.update()
        check(not root.winfo_viewable(), "Tk window must stay withdrawn")

        def read(expected, can_back):
            root.update()
            check(not root.winfo_viewable(), "Tk window became visible")
            check(not win.input_failed and win.input_frame is not None, "Missing committed frame")
            widgets = win.layout_rows.winfo_children()
            shown = [(isinstance(widget, ttk.Button), str(widget.cget("text"))) for widget in widgets]
            check(shown == expected, "Wrong ordered Tk rows")
            indices = {i for i, (button, _) in enumerate(expected) if button}
            check(win.layout_buttons == {i: widgets[i] for i in indices}, "Wrong button index map")
            check(all(widgets[i].instate(["!disabled"]) for i in indices), "Current button disabled")
            check(bool(win.back_button.winfo_manager()) == can_back, "Wrong Back visibility")
            check(win.back_button.instate(["!disabled"]) == can_back, "Wrong Back eligibility")
            report["labels"].append([label for _, label in shown])

        def settings(count):
            read([(False, "Settings"), (False, str(count)), (True, "Increment"),
                  (True, "Show summary")], False)

        def invoke(widget, stage):
            previous = win.input_frame
            widget.invoke()
            check(win.input_pending, "Widget did not arm: " + stage)
            wait(root, lambda: win.input_failed or not win.input_pending, stage)
            check(not win.input_failed and win.input_frame is not previous, "No committed reply: " + stage)

        def open_owned():
            win.choice.set("Settings / Summary")
            win.combo.event_generate("<<ComboboxSelected>>")
            root.update()
            check(win.selected == apk.absolute(), "Configured selection not armed")
            check(win.open_input.instate(["!disabled"]), "Configured session button disabled")
            win.open_input.invoke()
            worker = win.input_ctrl
            check(worker is not None, "No Settings worker")
            wait(root, lambda: win.input_failed or win.input_frame is not None, "signed Settings boot")
            return worker

        def stop_owned(worker):
            win.stop.invoke()
            wait(root, lambda: win.input_ctrl is None, "worker close")
            worker.thread.join(1)
            check(not worker.thread.is_alive() and worker.exit_code == 0, "Worker did not close cleanly")

        ctrl = open_owned()
        settings(0)
        invoke(win.layout_buttons[2], "first Increment")
        settings(1)
        invoke(win.layout_buttons[2], "second Increment")
        settings(2)
        stale_frame = win.input_frame
        old_widgets = tuple(win.layout_buttons.values())
        invoke(win.layout_buttons[3], "Show summary")
        read([(False, "Summary: 2")], True)
        check(all(not widget.winfo_exists() for widget in old_widgets), "Old action widgets survived")
        summary_frame = win.input_frame
        invoke(win.back_button, "Back")
        settings(2)
        resumed = win.input_frame
        win.click_input(stale_frame, 2)
        win.back_input(summary_frame)
        check(not win.input_pending and win.input_frame is resumed, "Stale callback armed a command")
        check(all(not widget.winfo_exists() for widget in old_widgets), "Back revived old action widgets")
        invoke(win.layout_buttons[2], "retained-state Increment")
        settings(3)
        invoke(win.layout_buttons[3], "second Show summary")
        read([(False, "Summary: 3")], True)
        stop_owned(ctrl)
        ctrl = open_owned()
        settings(0)
        stop_owned(ctrl)
        report["outcome"] = "passed"
    finally:
        worker = win.input_ctrl if win is not None else ctrl
        if worker is not None:
            worker.close()
            worker.thread.join(9)
        root.destroy()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    apk, out = args.apk.resolve(), args.out.resolve()
    if out == apk or out.exists():
        parser.error("--out must be a new file separate from the APK")
    report = {"outcome": "failed", "visible_window": False, "labels": []}
    try:
        smoke(apk, report)
    finally:
        with out.open("x", encoding="utf-8") as stream:
            stream.write(json.dumps(report, ensure_ascii=True) + "\n")


if __name__ == "__main__":
    main()
