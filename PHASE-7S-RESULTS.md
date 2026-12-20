# Phase 7S - Persistent SDK Button callback, >16 MiB static APK gates, and CLI-wired DBT

**Verified on Windows (`stable-x86_64-pc-windows-gnu`, `rustc 1.100.0`):** final frozen `target/release/a64_runtime.exe` has SHA-256 **`359d98dadf2e7dba3689dc053435379a4becd14e0831877c0ee3e10daa201ef2`**. Targeted release tests passed (39 tests across `--lib guest_dbt`, `--lib guest_block`, and 6 integration suites, 0 ignored), Python `test_portable_input.py` passed (8/8), withdrawn Tk widget smoke exited `0`, and direct `clippy-driver -D warnings` exited `0` on `src/main.rs`, `tests/guest_dbt.rs`, and the DBT/block/cache module wrapper (both lib and `--test` modes).

## 1. Phase 7S portable Button runtime and Tk smoke

- Owned fixtures in `fixtures/portable_button/`: `portable-button-taps-v2.apk` (`d8976156ac6bda4f1ba59e9fd341e4499b9e1e33db9489583ac3f63ac70e2031`), `portable-button-no-listener-v2.apk` (`d099784246fc755b5d3bc99906751ed729ca6fc2f3fc5b39e6a6a8453fb7386d`), and `portable-button-detached-v2.apk` (`bb7293acff9b061605d581c507682f0c375f49a95694bcad1dde1b8c1f7b20a4`). `provenance.json` records apksig v2-only RSA-2048 verification for API 24–27 with 0 warnings using an ephemeral test certificate (not publisher trust; apksig was not re-run in this closeout).
- Withdrawn Windows Tk widget smoke (`py -3 -B runtime_frontend/smoke_portable_input_widgets.py 359d98dadf2e7dba3689dc053435379a4becd14e0831877c0ee3e10daa201ef2`, without `--save`): **exit 0**.
  - `release_sha256`: `359d98dadf2e7dba3689dc053435379a4becd14e0831877c0ee3e10daa201ef2`
  - `apk_sha256`: `d8976156ac6bda4f1ba59e9fd341e4499b9e1e33db9489583ac3f63ac70e2031`
  - `frames`: `["boot", 13, "0 · Chờ <tap>&"]`, `["click", 13, "1 · Chạm ☀ <one>&"]`, `["click", 12, "2 · Xong ☂ <two>&"]`, `["click", 8, "2 · Xong ☂ <two>&"]`, `["boot", 13, "0 · Chờ <tap>&"]`
  - `exit_codes`: `[0, 0]`, `two_distinct_sessions`: `true`, `actual_tk_widget_invoke`: `true`, `visible_window`: `false`, `android_run`: `false`
- `py -3 -B -m unittest discover -s runtime_frontend -p "test_portable_input.py"`: **8/8 OK** (exit `0`, `0.438s`).
- `tests/portable_input.rs` (release): **3/3 passed**.

## 2. Closeout fixes (DBT safety and binary wiring)

- **`src/guest_dbt.rs` (`patch_links`)**: removed the `if !self.arena.is_slab_rx(slab)` guard so **any** `patch_slab` error (including `FlushInstructionCache` failure while the slab remains RX) calls `self.clear()` and returns `false` instead of leaving patched un-flushed code live.
- **`src/guest_dbt.rs` (`compile_block`)**: non-`RxArena limit` errors from `self.arena.alloc_and_seal(&em.code)` now also call `self.clear()` before returning `None`, preventing live `self.blocks` entries (and slab 0's trampoline) from remaining active after a failed `VirtualProtect RX` or `FlushInstructionCache`.
- **`src/guest_block.rs` (`RxArena`)**: removed now-unused `is_slab_rx`, and added `flush_offset.checked_add(flush_len)` bounds validation against `slab.cap` in `patch_slab` before changing page protection or invoking `patch`.
- **`src/main.rs` (`elf-dbt`)**: wired `DbtEngine` into `a64_runtime elf-dbt <fixture.elf> [fuel]` (16 MiB ELF cap, canonical fuel `0..=1_000_000`, default `4096`, `RETURN_SENTINEL = 0x30000`). Existing `elf-state` and `guest_hybrid` contracts are unchanged.
- Verified CLI outputs on `fixtures/native/countdown.elf`:
  - `elf-dbt`: `Mapped ARM64 ELF segment and ran via DBT: X0=42, instructions=13, compiled_blocks=3, native_entries=3, chained_links=4, interpreter_steps=0.`
  - `elf-state`: `Mapped ARM64 ELF segment and ran via reference: X0=42, instructions=13.`
- Verified unit & integration tests (release, 0 ignored):
  - `--lib guest_dbt`: **3/3 passed** (566 filtered out), including `guest_dbt::win64::tests::patch_links_error_clears_cache_and_returns_false` (exercising both invalid slab index `usize::MAX` and out-of-range span `(SLAB_BYTES, 0)` on live RX slab `0`).
  - `--lib guest_block`: **8/8 passed** (561 filtered out).
  - 6 integration suites (`elf_smoke`, `guest_dbt`, `guest_hybrid`, `guest_state`, `large_apk_static`, `portable_input`): **28/28 passed**. `cli_elf_dbt_matches_guest_machine_on_real_elf_fixtures` compares `countdown.elf`, a patched 9-iteration static ELF (`X0=100`, `instructions=21`), and a third static ELF with an RW `PT_LOAD` segment, `ADRP`, `STR`/`LDR`, and `BL`/`BR`/`RET` (`X0=130`, `instructions=11`) against `guest_machine::run`, checks DBT execution counters, and verifies rejection of `0`, `12`, `+13`, `013`, `abc`, `1000001`.

## 3. >16 MiB static APK inspection and DBT microbenchmark

- `tests/large_apk_static.rs` (release): included in the **28/28 passed** integration run above (4/4 in prior isolated run: `apk_reader_accepts_over_4096_members`, `static_readers_accept_over_16_mib_apk_and_cli_manifest`, `v2_content_digest_handles_over_16_mib_apk_layout`, `manifest_inspect_activities_on_owned_button_apk`). `src/main.rs` caps `apk-verify-v3`, `apk-smoke`, `apk-resource-label`, `apk-manifest`, and `apk-inventory` at 256 MiB (`read_split_paths` at 512 MiB combined; not individually re-tested beyond `large_apk_static.rs`).
- `target\release\examples\block_bench.exe` (unloaded release run after final edits):
  - `interpreter`: `9214.4 ns` per 64-instruction call (median over 7×500)
  - `compile_per_call`: `12118.8 ns` per 64-instruction call (median over 7×500)
  - `warm_cache`: `401.6 ns` per 64-instruction call (median over 7×500; `hits=3500, misses=1, evictions=0`)
  - `extended_512_cold`: `9446.9 ns/block` (`slabs=3, arena=192 KiB`)
  - `extended_512_warm`: `522.5 ns/block` (`hits=3584, misses=512, evictions=0`)
  - `dbt_loop_ref`: `259470.0 ns` (`1203` guest insts, median over 7×100)
  - `dbt_loop_warm_chained`: `1984.0 ns` (`warm_native_entries=1, cold_chained_links=4, slabs=1`)
- These are small synthetic microbenchmarks and static ZIP/manifest checks, not Android frame-rate or real-app measurements.

## 4. Formatting, Clippy, and toolchain caveats

- `rustfmt --edition 2024 --check src\guest_dbt.rs src\guest_block.rs src\main.rs tests\guest_dbt.rs`: **exit 0**.
- Direct `& (rustup which cargo) fmt --all -- --check` (without `rtk`): exited `0` once before the final edits, then exited `-1073741819` (`0xc0000005`) on two post-edit runs with no diff output (same intermittent access violation seen when run through `rtk`, while `rtk bypass cargo fmt --all -- --check` exited `0` prior to the final edits).
- Direct `clippy-driver -D warnings` (toolchain `1.100.0`, `stable-x86_64-pc-windows-gnu`):
  - `src/main.rs`: **exit 0**.
  - `tests/guest_dbt.rs`: **exit 0**.
  - Temporary module wrapper covering `guest_cpu`, `guest_mem`, `guest_decode`, `guest_machine`, `guest_block_emit`, `guest_block`, `guest_cache`, `guest_dbt` (lib): **exit 0**.
  - Same temporary module wrapper (`--test`): **exit 0**.
- Full-crate `cargo clippy` was **NOT re-run** in this review pass (prior attempt recorded crashes/hangs on `rustc 1.100.0` `stable-x86_64-pc-windows-gnu`). Confirmed zero stray `clippy-driver`, `cargo`, `rustc`, or `a64_runtime` processes remain.

## 5. Boundary and NOT RUN

- **Android device / emulator reference**: **NOT RUN**.
- **Official Chrome Android and Roblox**: **NOT RUN** and **not claimed**. Phase 7S, >16 MiB static APK inspection, and small synthetic DBT benchmarks do not establish compatibility with real vendor apps or games.
- **Visible desktop UI**: **NOT RUN** (Tk smoke ran withdrawn). `runtime_frontend/portable-input-windows.json` was not written (`--save` was omitted).
- **Full 42-group / 695-test release suite**: **NOT re-run** during this closeout; only the targeted suites above were run.
- **OS-level `FlushInstructionCache` / `VirtualProtect` fault injection**: **NOT RUN**; the `patch_links` unit test exercises invalid slab index `usize::MAX` and out-of-range span `(SLAB_BYTES, 0)` on live RX slab `0`, while static inspection confirms `patch_links` and `compile_block` clear on all patch/seal errors.
- **Pre-existing `guest_cache.rs` note**: `BlockCache::insert_and_run` (`src/guest_cache.rs:423`) still returns `Err(e)` without `self.clear()` on non-`RxArena limit` errors from `alloc_and_seal`; left untouched to keep this closeout diff minimal.
