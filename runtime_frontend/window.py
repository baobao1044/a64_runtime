"""Launch with: py -3 runtime_frontend/window.py"""
import argparse
from pathlib import Path
import queue
import threading
import tkinter as tk
from tkinter import filedialog, ttk

from controller import DEMOS, LABELS, ROOT, perform
from portable_input_panel import INPUT_APK, PortableInputPanel


class Window(PortableInputPanel):
    def __init__(self, root, settings_apk=None):
        self.root = root
        self.settings_apk = Path(settings_apk).absolute() if settings_apk is not None else None
        root.title("A64 Runtime | Bảng điều khiển")
        root.geometry("780x580")
        root.minsize(620, 520)
        self.results = queue.Queue()
        self.worker = None
        self.cancel = None
        self.closing = False
        self.input_ctrl = None
        self.input_frame = None
        self.input_pending = False
        self.input_failed = False
        self.poll_id = None
        self.selected = LABELS[0]
        self.files = {
            "APK tương tác": INPUT_APK,
            "Nhãn A": LABELS[0], "Nhãn B": LABELS[1],
            **{f"JNI · {p.stem}": p for p in DEMOS},
        }
        if self.settings_apk is not None:
            self.files["Settings / Summary"] = self.settings_apk
        self.choice = tk.StringVar(value="Nhãn A")
        self.path = tk.StringVar()
        self.heading = tk.StringVar()
        self.value = tk.StringVar()
        self.state = tk.StringVar()
        f = ttk.Frame(root, padding=18)
        f.pack(fill="both", expand=True)
        f.columnconfigure(0, weight=1)
        f.rowconfigure(9, weight=1)
        ttk.Label(f, text="A64 Runtime", font=("Segoe UI", 20, "bold")).grid(row=0, sticky="w")
        ttk.Label(f, text="Cửa sổ Windows cho công cụ Rust. Đây không phải thiết bị Android.").grid(row=1, sticky="w", pady=(0, 14))
        bar = ttk.Frame(f)
        bar.grid(row=2, sticky="ew")
        ttk.Label(bar, text="APK mẫu").pack(side="left")
        self.combo = ttk.Combobox(bar, state="readonly", values=list(self.files), textvariable=self.choice, width=21)
        self.combo.pack(side="left", padx=8)
        self.combo.bind("<<ComboboxSelected>>", lambda _: self.select(self.files[self.choice.get()]))
        self.browse = ttk.Button(bar, text="Chọn tệp APK…", command=self.pick)
        self.browse.pack(side="left")
        ttk.Label(f, textvariable=self.path, wraplength=540).grid(row=3, sticky="w", pady=(7, 12))
        actions = ttk.Frame(f)
        actions.grid(row=4, sticky="ew")
        self.inspect = ttk.Button(actions, text="Đọc nhãn APK", command=lambda: self.start("inspect"))
        self.demo = ttk.Button(actions, text="Chạy mẫu JNI đã ký", command=lambda: self.start("demo"))
        self.stop = ttk.Button(actions, text="Hủy", command=self.stop_job)
        self.install_input(actions, f)
        for button in (self.inspect, self.demo, self.open_input, self.stop):
            button.pack(side="left", padx=(0, 6))
        ttk.Label(f, textvariable=self.state, wraplength=560).grid(row=5, sticky="w", pady=(8, 10))
        ttk.Separator(f).grid(row=6, sticky="ew")
        ttk.Label(f, textvariable=self.heading).grid(row=7, sticky="w", pady=(12, 0))
        self.result_label = ttk.Label(f, textvariable=self.value, font=("Segoe UI", 18, "bold"), wraplength=550)
        self.result_label.grid(row=8, sticky="w", pady=(2, 8))
        log = ttk.LabelFrame(f, text="Đầu ra từ công cụ")
        log.grid(row=9, sticky="nsew")
        self.log = tk.Text(log, wrap="word", height=4, width=24, state="disabled", padx=8, pady=6, font=("Consolas", 10))
        scroll = ttk.Scrollbar(log, orient="vertical", command=self.log.yview)
        self.log.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.log.pack(fill="both", expand=True)
        self.select(LABELS[0])
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.poll_id = root.after(50, self.poll)

    def write(self, text):
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.insert("1.0", text)
        self.log.configure(state="disabled")

    def controls(self, busy):
        busy = busy or self.input_ctrl is not None or self.closing
        self.input_controls(busy)
        self.combo.configure(state="disabled" if busy else "readonly")
        self.browse.configure(state="disabled" if busy else "normal")
        self.inspect.configure(state="disabled" if busy else "normal")
        self.demo.configure(state="normal" if not busy and self.selected in DEMOS else "disabled")
        stopping = self.closing or (self.input_ctrl is not None and self.input_ctrl.stopping.is_set())
        self.stop.configure(text="Đóng phiên" if self.input_ctrl is not None else "Hủy",
                            state="normal" if busy and not stopping else "disabled")

    def select(self, path):
        if self.worker or self.input_ctrl is not None or self.closing:
            return
        self.clear_input_widgets()
        self.result_label.grid()
        self.selected = path
        self.path.set(str(path))
        self.heading.set("Kết quả")
        self.value.set("Chưa chạy")
        self.write("")
        hint = ("Mẫu JNI: lệnh chạy kiểm tra chữ ký và hiển thị giá trị do mã khách trả về."
                if path in DEMOS else "Đọc nhãn chỉ phân tích tài nguyên; không cài hoặc chạy APK.")
        if path == INPUT_APK:
            hint = "Chọn Mở phiên để chạy APK mẫu đã ký. Khi nút xuất hiện, bấm trực tiếp lên chữ của ứng dụng."
        if path == self.settings_apk:
            hint = "Chọn Mở phiên để xác minh và chạy APK Settings / Summary đã cấu hình."
        self.state.set(hint)
        self.controls(False)

    def pick(self):
        name = filedialog.askopenfilename(parent=self.root, title="Chọn APK để kiểm tra", initialdir=ROOT / "fixtures", filetypes=[("Android package", "*.apk")])
        if name:
            p = Path(name).absolute()
            self.choice.set(next((k for k, v in self.files.items() if v == p), "Tệp đã chọn"))
            self.select(p)

    def start(self, mode):
        if self.worker or self.input_ctrl is not None or self.closing:
            return
        self.cancel = threading.Event()
        self.controls(True)
        self.state.set("Đang đọc tài nguyên APK…" if mode == "inspect" else "Đang chạy mã của mẫu JNI đã ký…")
        self.value.set("")
        self.heading.set("Kết quả")
        self.write("")
        # Worker never calls Tk; widgets are only changed on Tk's main thread.
        def work(path, cancel):
            try:
                self.results.put((perform(mode, path, cancel), None))
            except Exception as exc:
                self.results.put((None, str(exc)))
        self.worker = threading.Thread(target=work, args=(self.selected, self.cancel))
        self.worker.start()

    def stop_job(self):
        if self.input_ctrl is not None:
            self.input_ctrl.close()
            self.input_pending = True
            self.controls(True)
            self.state.set("Đang đóng phiên APK…")
        elif self.cancel:
            self.cancel.set()
            self.state.set("Đang hủy…")
            self.stop.configure(state="disabled")

    def poll(self):
        self.poll_id = None
        self.poll_input()
        if self.worker and not self.worker.is_alive():
            result, error = self.results.get_nowait()
            cancelled = self.cancel.is_set()
            self.worker = self.cancel = None
            if not self.closing:
                self.controls(False)
                if cancelled or error:
                    self.value.set("Đã hủy" if cancelled else "Không thành công")
                    self.state.set("Chưa xác nhận kết quả.")
                    self.write("Cancelled." if cancelled else error)
                else:
                    self.heading.set(result.kind)
                    # Keep untrusted, long labels from forcing the window layout.
                    short = " ".join(result.value.split())[:80]
                    self.value.set(short + ("…" if len(result.value) > 80 else ""))
                    self.write(result.details)
                    self.state.set("Đã đọc nhãn; APK không được chạy." if self.selected not in DEMOS or result.kind.startswith("APK") else "Đã chạy mẫu JNI. Giá trị lấy từ frame của runtime, không phải cửa sổ Android.")
        if self.closing and self.worker is None and self.input_ctrl is None:
            self.root.destroy()
        else:
            self.poll_id = self.root.after(50, self.poll)

    def close(self):
        if self.closing:
            return
        self.closing = True
        if self.worker or self.input_ctrl is not None:
            self.stop_job()
            self.root.withdraw()
        else:
            if self.poll_id is not None:
                self.root.after_cancel(self.poll_id)
                self.poll_id = None
            self.root.destroy()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--settings-apk", type=Path, help="Path to the original pinned Settings / Summary APK")
    args = parser.parse_args()
    app = tk.Tk()
    Window(app, settings_apk=args.settings_apk)
    app.mainloop()
