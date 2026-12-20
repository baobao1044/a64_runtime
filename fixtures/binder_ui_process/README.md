# Phase 7N: one signed APK from guest callback to Button pixels

Windows x64, from the project root with the current release executable built:

    py -3 -B fixtures/binder_ui_process/oracle.py
    py -3 -B fixtures/binder_ui_process/probe.py --save

The oracle runs without an executable or SDK. The probe uses the existing pinned 7I Windows font, Pillow/FreeType and ANGLE setup for offscreen GPU readback. Run without --save to replay without replacing evidence, or use --no-pixels for subprocess-only testing (which explicitly supplies no GPU evidence). No downloaded dependencies, desktop windows or external commands are needed.

Two independent live processes load the same project-owned signed APK. The modeled Activity executes guest DEX to create an attached Button, connect its listener, bind its private service, and render the initial value 0 before the delivery of the modeled callback storing 42. The first two explicit clicks execute guest listener and render bytecode, producing 43 and 44; their reported PCs match complete code items independently located in the pinned DEX. State checks show that disconnect clears the callback field without repainting, the next click produces 3, reconnect restores 42 without repainting, and the next click produces 46. The other worker retains its own taps and values. Arbitrary targets and malformed input are refused; an unsigned archive, a signed different older APK, and a temporary one-byte tap-literal mutation are rejected before READY. The test reaps every process.

While the same source process remains live, the host rasterizes the labels captured verbatim from its boot, first-click and second-click frame lines. A pinned font and separately fixed masks give the three expected outputs. The proof compares every one of 16,384 readback pixels per frame (all four RGBA bytes). The saved PNGs come from the actual GLES pbuffer readbacks, not reference fixtures. The probe verifies textual output independently from the GPU, but the host owns font rasterization and GPU drawing. This is not Android Button layout, native Android input delivery, kernel Binder, app UID isolation, or evidence for Chrome or Roblox.
