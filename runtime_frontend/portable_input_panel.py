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

    def input_controls(self, busy):
        ctrl = self.input_ctrl
        self.open_input.configure(state="normal" if not busy and self.selected == INPUT_APK else "disabled")
        self.guest_button.configure(state="normal" if ctrl is not None and self.input_frame is not None
                                    and not self.input_pending and not self.closing
                                    and not ctrl.stopping.is_set() else "disabled")

    def start_input(self):
        if self.worker or self.input_ctrl is not None or self.closing or self.selected != INPUT_APK:
            return
        self.input_ctrl = InputController()
        self.input_pending, self.input_failed, self.input_frame = True, False, None
        self.heading.set("Button của APK")
        self.value.set("")
        self.write("")
        self.state.set("Đang xác minh APK và khởi chạy Activity…")
        self.controls(True)
        self.input_ctrl.start()

    def click_input(self):
        ctrl = self.input_ctrl
        if (ctrl is not None and self.input_frame is not None and not self.input_pending
                and not self.closing and ctrl.click()):
            self.input_pending = True
            self.controls(True)
            self.state.set("Đang chờ callback của APK…")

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
                self.guest_button.grid_remove()
                self.result_label.grid()
                if not self.closing and not self.input_failed:
                    self.state.set("Phiên đã đóng. Chọn Mở phiên để chạy lại từ đầu.")
                self.controls(False)
                return
            if self.closing:
                continue
            if notice.kind == "frame":
                self.input_frame, self.input_pending = notice.frame, False
                self.value.set(notice.frame.label)
                self.result_label.grid_remove()
                self.guest_button.grid()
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
