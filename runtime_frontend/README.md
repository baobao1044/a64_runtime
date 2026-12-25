# A64 Runtime Control (Windows)

Hai thao tác tách biệt:

- **Đọc nhãn APK:** chọn Nhãn A, Nhãn B hoặc một tệp APK trên máy. Cửa sổ gọi
  `a64_runtime.exe apk-resource-label <tệp>` để đọc resource ID và nhãn mặc
  định mà CLI hỗ trợ. APK không được cài hay thực thi. Lỗi từ CLI hiển thị
  trực tiếp, không suy đoán nhãn theo tên tệp.
- **Chạy mẫu JNI đã ký:** chỉ hoạt động với đúng hai tệp của dự án trong
  `fixtures/signed_ui_jni`. Kiểm tra vị trí và SHA-256; gửi chính các byte đã
  kiểm tra vào `apk-ui-jni-verified`. Lệnh kiểm tra chữ ký, chạy luồng DEX/JNI
  được hỗ trợ và tạo frame SVG trong thư mục tạm. Cửa sổ đọc giá trị TextView
  từ frame này và hiển thị đầu ra của CLI. Không mở SVG trong trình duyệt.

Không phải Android emulator, installer, launcher hay trình duyệt. Cửa sổ
không chạy Chrome Android, Roblox hoặc APK bất kỳ. Không có dịch vụ mạng,
tự tải APK, đăng nhập, hay giả lập kết quả thành công.

## Chạy

Từ thư mục gốc dự án, với Python 3.10+ có Tk và bản release của Rust CLI đã build:

```powershell
py -3 -B runtime_frontend/window.py
```

Cửa sổ không chạy lệnh khi khởi động/chọn tệp. Nhấn nút để bắt đầu. Có thể
hủy hoặc đóng cửa sổ trong khi child process chạy. Thời hạn mỗi lệnh là 15 giây,
giới hạn tổng đầu ra stdout/stderr là 32 KiB. Frame tạm không được lưu lại.
Không cần cài thêm gói Python.

## Kiểm tra không mở GUI

```powershell
py -3 -B runtime_frontend/test_controller.py -v
```

Tests dùng CLI release thật cho nhãn A/B, mẫu JNI 42/99, APK hỏng, tệp không
tồn tại và chặn mẫu ngoài danh sách; dùng tiến trình Python con riêng để kiểm
tra hủy, timeout và giới hạn đầu ra. Không phải kiểm thử click hay hiển thị cửa
sổ, và không xác nhận khả năng tương thích ứng dụng Android nói chung.

## Xem nhật ký trực tiếp (tùy chọn)

```powershell
py -3 -B runtime_frontend/live_log.py
```

Cửa sổ riêng mở phần gần đây của `D:\New Project\log-lam-viec.txt`, làm mới
mỗi 0,5 giây và giữ tối đa 1.000 dòng. Chỉ đọc, không thay đổi tệp hay Notepad.
Kiểm tra với tệp tạm: `py -3 -B runtime_frontend/test_live_log.py -v`.

## Integrated Android guest Button demo (7N)

From the project directory, after building the Rust release executable:

    py -3 -B runtime_frontend/binder_ui_viewer.py

This Windows viewer starts one pinned signed first-party APK process. The Button sends the real guest event and displays only the returned guest frame. It is not a generic APK launcher or an Android UI compositor. The owned fixture shows 0 initially, changes to 43 then 44 on clicks, and remains on the last frame when connection state changes until the next guest input.

Run the real headless worker tests with VMEM_BINDER_UI_REAL_TEST=1 and `py -3 -B -m unittest runtime_frontend.test_binder_ui_viewer -v`. The optional `py -3 -B -m runtime_frontend.smoke_binder_ui_widgets` test uses a withdrawn Tk window and invokes the real click and close handlers without moving the desktop mouse.


## APK tương tác trên cùng cửa sổ (7S)

Mở `py -3 -B runtime_frontend/window.py`, chọn **APK tương tác** rồi **Mở phiên**. Bấm trực tiếp nút có chữ của APK để gửi sự kiện tới cùng Activity. **Đóng phiên** thu hồi tiến trình; mở lại để bắt đầu với dữ liệu mới. Hai chế độ đọc nhãn và JNI cũ vẫn giữ nguyên.

Chỉ mẫu đã ký và có mã SHA-256 được ghim trong dự án mới được mở ở chế độ này. Chữ hiển thị được đọc từ các nút văn bản UTF-8 trong SVG do runtime trả về; Tk không mở trình duyệt hay thực thi mã SVG. Đây là giao diện Windows cho VM mô hình, không phải Android OS, không mở Roblox hoặc Chrome Android. Không gọi mạng.

Kiểm parser, timeout và thu hồi tiến trình (không GUI): `py -3 -B runtime_frontend/test_portable_input.py -v`. Với binary đã đóng băng, `py -3 -B runtime_frontend/smoke_portable_input_widgets.py <sha256-release>` kiểm tương tác trên một cửa sổ Tk ẩn và đóng cả hai phiên thử, không chiếm chuột.

## Settings / Summary trong cùng cửa sổ

Dùng APK Settings / Summary gốc từ
[artifact đã ghim](https://github.com/baobao1044/a64_runtime/actions/runs/50858470631/artifacts/17462832469)
với bản runtime có lệnh nhập của Wave 16. Chỉ định tệp đã giải nén rõ ràng:

    py -3 -B runtime_frontend/window.py --settings-apk C:\path\to\settings-summary.apk

Chọn **Settings / Summary** rồi **Mở phiên**. Cửa sổ chỉ cho phép tệp Settings
có đúng kích thước và SHA-256 gốc; worker vẫn tự xác minh chữ ký và byte pin.
Trình chọn tệp tùy ý vẫn không mở thêm APK để thực thi. Nút **Increment** và
**Show summary** theo đúng các hàng phản hồi hiện tại. **Back** chỉ xuất hiện
khi worker đã chuyển sang màn hình đích có thể quay lại. Nút của khung cũ
không gửi lệnh; khi từ chối lệnh, các hàng đã xác nhận vẫn được giữ nguyên.

Wave 18 tách kiểm thử adapter không GUI, thử adapter với worker Windows và
APK gốc, và thử callback Tk trong cửa sổ ẩn nếu Tk khả dụng. Cửa sổ ẩn không
chứng minh hiển thị thực trên desktop. Không mở SVG trong trình duyệt,
không ảnh chụp màn hình, không chạy trên thiết bị Android.

## Daymark: standalone static nested preview

The optional label-only Tk viewer accepts the exact
[Wave 60 inert SVG](https://github.com/baobao1044/a64_runtime/actions/runs/51001080376/artifacts/17523225522)
(`new/daymark-controlled-inert.svg` inside the download). From the repo root,
using a Python installation that has Tk:

```powershell
py -3 -B -m runtime_frontend.nested_preview --daymark-svg "C:\path with spaces\daymark-controlled-inert.svg"
```

This explicit `static-v1` path reads that fixed byte pin, decodes a small
whitelisted hierarchy, and creates Tk labels and frames. It does not open
or execute SVG, start an input worker, or add a mode to the old interactive
window. Early and Late are siblings in a horizontal group, not interactive
buttons. This is a host preview of the controlled signed model, **not**
Daymark boot, an Android layout compositor, or live guest input.

The synthetic model-decoding test does not need the downloaded SVG, Tk, or a
Rust build. From the repository root, run just the positive fixture:

```powershell
py -3 -B -m unittest runtime_frontend.test_nested_preview.StaticNestedFormatTest.test_nested_flow_and_caption_decode -v
```

On Linux, use `python3` instead of `py -3`. This checks the ordered nested
caption model and its coordinates, including escaped caption text. It does not
render a frame or launch an app; it is not an end-to-end viewer test.
