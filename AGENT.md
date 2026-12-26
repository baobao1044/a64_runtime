# a64_runtime — chỉ dẫn cho subagent

Runtime clean-room chạy APK/XAPK Android trên Windows x86-64, không kèm Android OS hay GMS. Rust 2024, không crate ngoài. DEX chạy trong VM; mã ARM64 chạy qua bộ dịch động (DBT) sang x86-64.

**Trước khi sửa:** xác định lệnh hoặc test tái hiện, kết quả mong đợi và phạm vi được giao. Theo nhánh lệnh trong `src/main.rs`; tra module ở `src/lib.rs`. Tìm theo tên hàm, không đọc hết file lớn. `README.md` và `docs/CLI-REFERENCE.md` để tra cứu; báo cáo `PHASE-*`, Wave và `evidence/` chỉ phản ánh lần chạy cũ. Nếu lệch, đối chiếu mã và test hiện tại.

## Điểm vào theo việc

Các file Rust dưới đây nằm trong `src/`.

| Việc | Đọc trước |
|---|---|
| APK, chữ ký, split | `apk.rs`, `apk_v2.rs`, `apk_v3.rs`, `split_set.rs`. XAPK: `load_xapk_bundle` trong `apk_exec_probe.rs`. |
| Manifest, nhãn, layout, ảnh | `manifest.rs`, `arsc_label.rs`, `axml_layout.rs`, `ui_assets.rs` |
| DEX, lifecycle, sự kiện | `dex.rs`, `dex_decode.rs`; với `apk-run-probe` và `apk-run-ui`, bắt đầu ở `apk_exec_probe.rs` (`ApkUiController`). Kiểm tra nơi gọi trước khi sửa `dex_vm.rs` hay `portable_dex_vm.rs`. |
| ELF, Bionic, JNI | `elf_dynlink.rs`, `bionic_jni_bridge.rs` |
| Lệnh ARM64, bộ nhớ, DBT | `guest_decode.rs`, `guest_mem.rs`, `guest_block.rs`, `guest_dbt.rs` |
| Đồ họa, cửa sổ | `guest_gles_bridge.rs` (GLES), `main.rs` (`run_apk_ui_cmd`, Win32). Giao diện Python/Tk riêng: `runtime_frontend/controller.py` ở gốc gọi bản Rust release. |

## Giới hạn

- Chỉ sửa phần được giao. Nếu cần đổi API chung hoặc file agent khác đang sửa, báo lead trước. Không thêm dependency hay sửa riêng theo tên APK để qua test.
- Ưu tiên fixture trong `fixtures/`. Không chạy trực tiếp mã guest trên host, bỏ kiểm tra chữ ký, nới giới hạn bộ nhớ/fuel hay tắt W^X. Không đưa APK bên thứ ba, `target/` hoặc đầu ra thử nghiệm vào commit.
- `stop == None`, `JNI_OnLoad` thành công hoặc có ảnh UI không chứng minh ứng dụng chạy đầy đủ. Phân biệt headless với cửa sổ thật, phần mềm với ANGLE.

## Kiểm tra từ gốc dự án (PowerShell, Windows x86-64)

Chọn lệnh đúng phạm vi. Khi sửa logic, thêm ca hồi quy nhỏ sát lỗi.

```powershell
cargo test --offline --locked --release --lib
cargo test --offline --locked --release --test apk_label_resource
cargo build --offline --locked --release --bin a64_runtime
pwsh -NoProfile -File scripts/check-runtime-targets.ps1
python -m unittest discover -s runtime_frontend
```

`--lib` không chạy `tests/`. Thay `apk_label_resource` bằng tên file test tích hợp bỏ `.rs`. Build trước khi kiểm tra CLI hoặc dùng frontend với binary mới. Script PowerShell chỉ kiểm tra nhãn tĩnh, không kiểm tra khởi chạy.

**Bàn giao:** file đã sửa, hành vi thay đổi, lệnh và kết quả thực chạy, phần chưa kiểm chứng hoặc điểm chặn. Không dùng số test cũ làm kết quả mới.
