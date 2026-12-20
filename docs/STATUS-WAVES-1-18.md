# Swarm Progression Log (Waves 1–18)

All verified waves passed `rustfmt --edition 2024 --check`, isolated `clippy-driver --edition 2024 --test -D warnings`, `cargo build --offline --locked --release` (0 warnings), serialized `cargo test --offline --locked --release` across `--lib` + 11 regressions + 4 stage suites, and `Cargo.toml` empty `[dependencies]`.

## Verified Waves

| Wave | Release Tests | Key Highlights |
| :---: | :---: | :--- |
| 1 | 672 | `UDIV`/`SDIV`/`ADR`/`UBFM`/`SBFM`/`CSEL`/`TBZ`; `DT_NEEDED`/`DlTable`/`pthread_{mutex,once,key}`; live Intel UHD 620 ANGLE D3D11 parity |
| 2 | 687 | Arrays/Strings/`WeakReference`; atomics/`LDUR`/`STUR`/barriers; bidirectional `JNIEnv`/`RegisterNatives`/`pthread_cond`; FBO render-to-texture |
| 3 | 699 | Collections/`Iterator`/`Thread` (queued); pre/post `LDP`/`STP`, `SMULL`/`UMULL`; sandboxed VFS & `__android_log_print`; hidden Win32 `HWND` swap |
| 4 | 712 | Concurrent collections, `java.io.File` (sandboxed); scalar FP32/FP64 `FpRegs`; cooperative `pthread_create`/`join` (`MAX_THREADS=8`); stencil + 60-frame loop |
| 5 | 723 | `Looper`/`Handler`, `SystemClock`, wide fields; FP ALU/FMA/`FRINT`; `sysconf`/`getauxval`/`rwlock`; instanced draw + `egl_swap_interval` (66x faster swap+readback) |
| 6 | 733 | `Bundle`/`Properties`/`FileInputStream`; 128-bit NEON `VecRegs`; `pipe2`/`eventfd2`/`sem_*`; mipmap/blit/`buffer_sub_data` |
| 7 | 744 | `packed-switch`/`sparse-switch`/`goto/32`/`instance-of`/`cmp*`; NEON `EXT`/`BSL`/compares/`FDIV`; `epoll`/`fcntl`; depth textures & sampler parity |
| 8 | 754 | `List`/`Set`/`Map` equality & synchronized wrappers; NEON shifts/`MUL`/`UMOV`/`INS`/`LD1`/`ST1`; refcounted FD + `dup`/`socketpair`; UBO `std140` & `glGetError` |
| 9 | 764 | Lazy `<clinit>` (3-state guard), head+tail trace; NEON `ZIP`/`UZP`/`TRN`/`FMLA`/`FCVT`/reductions; `memfd_create`/signals/barriers; PBOs |
| 10 | 772 | `WeakHashMap`, 18 exception ctors, outlined `try_framework_hook`; NEON `FCMEQ`/`FMAX`/`ADDP`/`CNT`/`LD1R`; `*_chk`/`posix_memalign`; fence sync & `tex_storage_2d` |
| 11 | 777 | `GuestMemory::MAX_MAPPED_BYTES` -> `256 MiB`; `APS2` `DT_ANDROID_RELA` decoder (`604,382/604,382` relocs on `libroblox.so`); `DT_VERSYM`/`DT_VERNEED`; `EglCommand` lifecycle |
| 12 | 781 | `deflate.rs` `MAX_COMPRESSED` `128 MiB` / `MAX_INFLATED` `256 MiB`; GLES 3.0 samplers (`80/91` `libroblox.so` EGL/GLES); `bionic_imports()` `244` (`215/585` `UNDEF_SYMS`); `LinkedBlockingQueue`/`Properties.remove`/`Class.getClassLoader()` |
| 13 | 785 | Priority pivoted to `Roblox-Silicate-2.750.2046-arm64.apk`. `DT_VERDEF`/`DT_VERDEFNUM`; `bionic_imports()` `364` (`335/585`, 100% `pthread`); EGL/GLES `91/91 (100%)`; `probe_libroblox` (`JNI_OnLoad` `759/765`); `Roblox-Silicate` `2,313 -> 16,125` steps |
| 14 | 790 | `JNI_OnLoad` **`765/765 (100%)`**; `DT_INIT_ARRAY[0..10]` `382/388 (98.5%)`; `TRAP_PAGE` -> `8 KiB`, all 91 EGL/GLES + 2 `AHardwareBuffer_*` wired (`428/585`, `73.2%`); visible Win32 window + event pump + BMP/PPM capture; `Roblox-Silicate` `17,672` steps (`rbx.AppManager.initialize()`, real guest `Log.*`) |
| 15 | 794 | ARMv8.3/8.5 HINT NOPs (`PACIASP`/`BTI`/`XPACLRI`) -> `DT_INIT_ARRAY[0..10]` **`388/388 (100%)`**, `[0..100]` `7,072/7,084 (99.83%)`; `bionic_imports()` `598` (`569/585`, `97.3%`, 100% `MediaNDK`/`bionic_chk`/`AImage`); `present_rgba8_frame` + 5x7 font; bounded `Pattern`/`Matcher` -> `Roblox-Silicate` `17,808` steps |
| 16 | 800 | **`libroblox.so` `UNDEF_SYMS` `585/585 (100.0%)`**, `unresolved_imports=[]` (`bionic_imports()` `614`); `DT_INIT_ARRAY[0..100]` **`7,084/7,084 (100%)`**, `[0..2376]` `169,965/170,166 (99.88%)`; `UiBox` + `handle_window_resize`; `Settings` (no device-ID spoofing) -> `Roblox-Silicate` `17,841` steps (first `libroblox.so` JNI call: `NativeSettingsInterface.nativeSetBaseUrl`) |
| 17 | **805** | **SHA-256 `b60deae990993443365c77a1d9e90efe7e62a020af56039a42634f91117e4481`**. **First live sandboxed `libroblox.so` ARM64 constructors executed in `DbtEngine`**: `DT_INIT_ARRAY[0]` **OK** (`17` insns, `1` trap) & `[2]` **OK** (`7,244` insns, `189` traps); `[0..2376]` static decode **`170,135/170,166 (99.98%)`**; `apk-run-ui --headless` verified on Intel UHD 620 ANGLE D3D11 (`512x384` BMP); `Roblox-Silicate` **`19,381` steps** (625.2x baseline 31), stopped at NPE before `setContentView(0x7f0c0022)` because `Application.onCreate()` is not yet run before launcher `Activity.onCreate` |

## Real-APK Probe Step Progression (`fuel = 100000`)

- `F-Droid.apk`: `30 -> 116 -> 169 -> 194 -> 264 -> 328 -> 439 -> 457 -> 478 -> 890 -> 4,096 -> 4,746 -> 4,772 -> 4,851`
- `com.termux_1002.apk`: `39 -> 64 -> 123 -> 151 -> 184 -> 237 -> 490 -> 663 -> 3,062 -> 3,063 -> 4,051 -> 6,011 -> 6,096 -> 6,740`
- `Roblox-Silicate-2.750.2046-arm64.apk` (third-party `com.roblox.client.silicate`, NOT official Roblox): `31 -> 1,992 -> 2,306 -> 2,313 -> 16,125 -> 17,672 -> 17,808 -> 17,841 -> 19,381`

## Paused Wave 18 Working-Tree Edits (UNVERIFIED)

The user paused the swarm before the Wave 18 release gate ran. The following changes exist on disk but have **not** been compiled or tested by `verifier`:

- `tests/stage2b_native_bionic.rs`: expanded live `libroblox.so` sandboxed probe to `DT_INIT_ARRAY[0..25]` (`100,000` steps/ctor, shared `BionicJniBridge`).
- `src/guest_gles_bridge.rs`, `src/main.rs`, `tests/stage4_gles_angle.rs`: nested Android layout boxes (`FrameLayout`/`LinearLayout`/`RelativeLayout`/`ConstraintLayout`/`ProgressBar`), `draw_spinner_rgba8`, and canvas resize fix.
- `src/guest_dbt.rs`, `tests/stage2b_dbt_isa.rs`: `SMULH`/`UMULH` (`0x9b497d08`) and `SSHL`/`USHL` (`0x6ee04440`) closing live `DT_INIT_ARRAY[1]` and `[4]` blockers.
- Next unimplemented blocker when resuming: `<application android:name="...">` `Application.onCreate()` lifecycle + in-memory `SharedPreferences` in `src/manifest.rs` / `src/apk_exec_probe.rs` to reach `setContentView(0x7f0c0022)` (`res/layout/activity_splash.xml`).
