"""Interactive mode for the existing A64 Runtime Tk screen."""
import queue
from tkinter import ttk
from portable_input import APK as INPUT_APK, Controller as InputController


class PortableInputPanel:
    def install_input(self, actions, page):
        self.open_input = ttk.Button(actions, text="Mở phiên", command=self.start_input)
        style = ttk.Style(page)
        style.configure("PortableGuest.TButton", padding=(18, 10), font=("Segoe UI", 14, "bold"))
        self.guest_button = ttk.Button(page, textvariable=self.value, command=self.click_input, style="PortableGuest.TButton")
        self.guest_button.grid(row=8, sticky="w", pady=(2, 8))
        self.guest_button.grid_remove()

        self.layout_panel = ttk.Frame(page)
        self.layout_panel.grid(row=8, sticky="w", pady=(2, 8))
        self.layout_panel.grid_remove()
        self.layout_rows = ttk.Frame(self.layout_panel)
        self.layout_rows.pack(anchor="w")
        self.layout_buttons = {}
        self.back_button = ttk.Button(self.layout_panel, text="Back")

    def clear_input_widgets(self):
        self.guest_button.grid_remove()
        self.layout_panel.grid_remove()
        self.back_button.pack_forget()
        self.back_button.configure(command="", state="disabled")
        for widget in self.layout_rows.winfo_children():
            widget.destroy()
        self.layout_buttons.clear()

    def show_input_frame(self, frame):
        self.clear_input_widgets()
        self.result_label.grid_remove()
        self.value.set(frame.label)
        if not frame.rows:
            self.guest_button.grid()
            return
        for index, row in enumerate(frame.rows):
            if row.button:
                widget = ttk.Button(self.layout_rows, text=row.text,
                                    command=lambda current=frame, row_index=index: self.click_input(current, row_index))
                self.layout_buttons[index] = widget
            else:
                widget = ttk.Label(self.layout_rows, text=row.text, wraplength=550)
            widget.pack(anchor="w", pady=2)
        if frame.can_back:
            self.back_button.configure(command=lambda current=frame: self.back_input(current))
            self.back_button.pack(anchor="w", pady=(6, 0))
        self.layout_panel.grid()

    def input_ready(self, frame):
        ctrl = self.input_ctrl
        return (ctrl is not None and frame is not None and frame is self.input_frame
                and not self.input_pending and not self.closing and not ctrl.stopping.is_set())

    def input_controls(self, busy):
        frame = self.input_frame
        ready = self.input_ready(frame)
        armed = self.selected == INPUT_APK or self.selected == self.settings_apk
        self.open_input.configure(state="normal" if not busy and armed else "disabled")
        self.guest_button.configure(state="normal" if ready and not frame.rows else "disabled")
        for index, widget in self.layout_buttons.items():
            widget.configure(state="normal" if ready and bool(frame.rows[index].action) else "disabled")
        self.back_button.configure(state="normal" if ready and frame.can_back else "disabled")

    def start_input(self):
        if self.worker or self.input_ctrl is not None or self.closing:
            return
        settings = self.settings_apk if self.selected == self.settings_apk else None
        if settings is None and self.selected != INPUT_APK:
            return
        self.input_ctrl = InputController(settings_apk=settings) if settings is not None else InputController()
        self.input_pending, self.input_failed, self.input_frame = True, False, None
        self.clear_input_widgets()
        self.heading.set("Settings / Summary" if settings is not None else "Button của APK")
        self.value.set("")
        self.write("")
        self.state.set("Đang xác minh APK và khởi chạy Activity…")
        self.controls(True)
        self.input_ctrl.start()

    def click_input(self, frame=None, row=None):
        frame = self.input_frame if frame is None else frame
        if not self.input_ready(frame):
            return
        if row is None:
            accepted = not frame.rows and self.input_ctrl.click()
        else:
            accepted = (0 <= row < len(frame.rows) and frame.rows[row].button
                        and bool(frame.rows[row].action) and self.input_ctrl.click(frame, row))
        if accepted:
            self.input_pending = True
            self.controls(True)
            self.state.set("Đang chờ callback của APK…")

    def back_input(self, frame):
        if self.input_ready(frame) and frame.can_back and self.input_ctrl.back(frame):
            self.input_pending = True
            self.controls(True)
            self.state.set("Đang trở về màn hình trước…")

    def poll_input(self):
        ctrl = self.input_ctrl
        if ctrl is None:
            return
        while True:
            try:
                notice = ctrl.notices.get_nowait()
            except queue.Empty:
                return
            if notice.kind == "closed":
                self.input_ctrl, self.input_pending = None, False
                self.input_frame = None
                self.clear_input_widgets()
                self.result_label.grid()
                if not self.closing and not self.input_failed:
                    self.state.set("Phiên đã đóng. Chọn Mở phiên để chạy lại từ đầu.")
                self.controls(False)
                return
            if self.closing:
                continue
            if notice.kind == "frame":
                self.input_frame, self.input_pending = notice.frame, False
                self.show_input_frame(notice.frame)
                self.write(f"FRAME {notice.frame.kind}  |  {notice.frame.steps} lệnh DEX  |  PID {notice.child_pid}")
                self.state.set("Bấm nút của APK để gửi sự kiện tới cùng phiên. Đây là cửa sổ Windows.")
            elif notice.kind == "reject":
                self.input_pending = False
                self.state.set("Runtime từ chối lệnh; khung trước vẫn nguyên.")
                self.write("REJECT " + notice.detail)
            elif notice.kind == "error":
                self.input_failed, self.input_pending = True, True
                self.state.set("Không nhận được kết quả mới.")
                self.write(notice.detail)
            self.controls(True)
