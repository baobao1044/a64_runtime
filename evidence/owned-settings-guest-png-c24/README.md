# Original signed Settings APK: actual guest-driven frames

Captured in [GitHub Actions run 51647579389](https://github.com/baobao1044/a64_runtime/actions/runs/51647579389), on native Windows Server 2025 x64 with Rust 1.100.1 and CPython 3.12.10. These are PNGs of the **runtime's actual guest-driven host SVG frames**, rasterized with ImageMagick's internal MSVG renderer. They are not screenshots of an Android device, a visible Windows desktop, or the owner's PC.

- Exact runtime source: `e2e753b5d70d9dbc28e07041ceab5a9840acf59b`
- Built Release executable SHA-256: `2996eacb61ab219d89202b13fe92b1ed3ed566be635529e546762869f244243d`
- Original owned signed Settings APK (10,359 bytes), artifact 17462832469: `0aaed041ef79486c8eb000faa1540dcb685ac2dc7012af878cbc4190ec415dd9`; unchanged before and after.
- Actual verified worker: `apk-portable-input-verified`. Guest state: Settings 0 → 1 → 2 → Summary: 2 → Back (Settings 2) → 3 → Summary: 3; a fresh session returned to 0. Both workers exited cleanly.

| Original captured PNG | Observed state | Dimensions | SHA-256 |
| --- | --- | --- | --- |
| [settings_2.png](settings_2.png) | Settings 2, after 12 guest steps | 360 × 640 | `79d190273581d42771911e782c192c3a733063f82e8e2753174ba706f94f4984` |
| [summary_3.png](summary_3.png) | Summary: 3, after 35 guest steps | 360 × 640 | `bc52c5aa2e60c7339af6bb3bd82933453104e45339cd329766a0f90dc8dd4cd2` |

The [capture artifact](https://github.com/baobao1044/a64_runtime/actions/runs/51647579389/artifacts/17793226506) contains the two PNGs and the bounded machine receipt (archive SHA-256 `c94bca68514ce356f3822f280dd8136101c4c37de458d5cd724a9c8761bc5253`). No APK, executable, raw SVG, or live action identifiers are redistributed here.
