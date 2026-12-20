# Documentation Index

Core documentation for `a64_runtime` (clean-room Rust `edition = "2024"`, zero external crates, Windows x86-64).

## Primary Docs

| Document | Purpose |
| :--- | :--- |
| [`ARCHITECTURE.md`](./ARCHITECTURE.md) | Subsystem pipeline, key modules, memory/W^X layout, ANGLE D3D11/Win32 UI model, and security boundaries |
| [`CLI-REFERENCE.md`](./CLI-REFERENCE.md) | Verified `a64_runtime` subcommands, arguments, limits, and outputs |
| [`STATUS-WAVES-1-18.md`](./STATUS-WAVES-1-18.md) | Wave-by-wave verified progress (Waves 1–17) and paused Wave 18 edits |
| [`PRODUCTION-ROADMAP.md`](./PRODUCTION-ROADMAP.md) | Stages 0–5 production roadmap and acceptance criteria |

## Design & Readiness Notes

| Document | Purpose |
| :--- | :--- |
| [`OFFICIAL-APP-READINESS.md`](./OFFICIAL-APP-READINESS.md) | Gap analysis against unmodified official apps |
| [`LOCAL-TARGET-PREFLIGHT.md`](./LOCAL-TARGET-PREFLIGHT.md) | Local host preflight checks and APK target rules |
| [`OWNED-APK-QUALIFICATION-NEXT.md`](./OWNED-APK-QUALIFICATION-NEXT.md) | Owned fixture qualification plan |
| [`ANDROID-REFERENCE-7Q.md`](./ANDROID-REFERENCE-7Q.md) | Android reference comparison status |
| [`BINDER-CALLBACK-CHECKPOINT.md`](./BINDER-CALLBACK-CHECKPOINT.md) | Modeled Binder callback/Parcel checkpoint |
| [`PORTABLE-DEX-NEXT.md`](./PORTABLE-DEX-NEXT.md) | Portable DEX typed dispatch roadmap |
| [`PORTABLE-ANDROID-VIEW-NEXT.md`](./PORTABLE-ANDROID-VIEW-NEXT.md) | Portable Android View layer notes |
| [`PORTABLE-ANDROID-INPUT-NEXT.md`](./PORTABLE-ANDROID-INPUT-NEXT.md) | Portable input event queue notes |
| [`RUNTIME-UI-NEXT.md`](./RUNTIME-UI-NEXT.md) | Runtime UI and interactive frame plan |

## Root Planning & Historical Logs

- [`../PLAN.md`](../PLAN.md) — Original milestone plan
- [`../TARGET-ROBLOX.md`](../TARGET-ROBLOX.md) — Roblox compatibility & integrity constraints
- [`../DESIGN.md`](../DESIGN.md) — Initial runtime design
- [`../PROJECT-STATUS.md`](../PROJECT-STATUS.md) — Earlier Phase 1–7P checkpoint journal
- `../PHASE-*-RESULTS.md` — Per-phase evidence reports (`PHASE-1-RESULTS.md` through `PHASE-7S-RESULTS.md`)
