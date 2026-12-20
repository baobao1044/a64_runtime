# Windows process acceptance: modeled bind and Parcel path

Run from the project root with the project's **release** executable already built (Python 3.11+):

    py -3 -B fixtures/binder_activity_process/probe.py
    py -3 -B fixtures/binder_activity_process/probe.py --save

The second form replaces this folder's windows-proof.json only after all assertions pass. No downloads, Android SDK, network, GUI, or third-party modules are required. Only the two pinned, project-owned APKs in fixtures/binder_activity are accepted. The release executable must be built from the trusted local project. Shared code from the neighboring 7J probe handles bounded pipes, timeouts, and process cleanup only. The expectations come from the 7K fixture Java sources and public CLI contract, not runtime internals.

The probe starts two hidden Windows children simultaneously. It compares READY with the actual Popen PID, interleaves calls on the separate pipes, and checks exact stdout. Inputs exercise positive/negative values, signed-int wraparound, missing/wrong interface tokens, unsupported code, disconnect, reconnect and sequence consumption. One child exits on an unexpected EOF without stopping the other. A new child starts at sequence 1. The unsigned control must fail before READY; malformed commands and a repeated rejected sequence must fail without a second response or a parent-induced EOF. Every child is reaped by handle on success or failure; only measured transcripts are written in a successful run.

This measures behavior of a Windows process hosting both modeled endpoints for one owned APK. It does not prove cross-process Android Binder transactions between the two children, ServiceConnection callback execution, a kernel Binder driver, app UID isolation, general APK compatibility, Chrome, or Roblox.
