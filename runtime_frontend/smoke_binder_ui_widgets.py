import tkinter as tk, time
import runtime_frontend.binder_ui_viewer as v
original=tk.Tk
def build():
    root=original()
    root.withdraw()
    def widgets(w):
        for c in w.winfo_children():
            yield c
            yield from widgets(c)
    def smoke():
        guest=next(w for w in widgets(root) if w.winfo_class()=="Button")
        toggle=next(w for w in widgets(root) if w.winfo_class()=="TButton" and w.cget("text")!="Read state")
        def wait(check):
            limit=time.monotonic()+5
            while time.monotonic()<limit:
                root.update()
                if check(): return
                time.sleep(.01)
            raise AssertionError("withdrawn GUI did not reach expected guest state")
        def check_label(expected):
            wait(lambda: guest.cget("state")=="normal" and str(guest.getvar(guest.cget("textvariable")))==str(expected))
        check_label(0)
        for n in (43,44):
            guest.invoke()
            check_label(n)
        toggle.invoke()
        wait(lambda: toggle.cget("text")=="Reconnect" and not toggle.instate(["disabled"]))
        check_label(44)
        guest.invoke()
        check_label(3)
        toggle.invoke()
        wait(lambda: toggle.cget("text")=="Disconnect" and not toggle.instate(["disabled"]))
        check_label(3)
        guest.invoke()
        check_label(46)
        handler=root.protocol("WM_DELETE_WINDOW")
        root.tk.call(handler)
        until=time.monotonic()+5
        while time.monotonic()<until:
            try:
                root.update()
                if not root.winfo_exists(): break
            except tk.TclError:
                break
            time.sleep(.01)
        else:
            raise AssertionError("GUI did not close normally")
        print("Withdrawn Tk GUI: actual Button handler painted 0,43,44,3,46; Disconnect and Reconnect delivered; clean close.")
    root.mainloop=smoke
    return root
tk.Tk=build
v.launch()

