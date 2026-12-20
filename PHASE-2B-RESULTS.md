# ARM64 ELF and APK launcher metadata — verified on Windows
- Release gate: 73 tests passed, 0 failed; strict Clippy passed.
- cargo run --offline --locked --release -- elf-smoke fixtures/native/countdown.elf
  returns interpreter=42 and native Win64=42, both require 13 guest instructions including RET; 12 fails. Independently, LLVM confirms the input is a static AArch64 ELF with one 20-byte executable load segment and Unicorn confirms exact return and budget. No arbitrary ELF mapping, dynamic linking, Android JNI or general syscall support.
- cargo run --offline --locked --release -- apk-manifest fixtures/launcher/launcher.apk
  resolves package com.example.launch and Activity com.example.launch.MainActivity in the APK's binary manifest. Androguard independently reads the manifest and disassembles its Activity methods.
- No Activity callback or Android UI was executed in these two CLI commands. Launcher APK is an owned unsigned fixture. No OS image or Google services are bundled.

