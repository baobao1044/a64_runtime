# Phase 7M: Windows process proof of the owned Binder client

From the project root with the current release executable built (Windows and Python 3.11+; standard library only):

    py -3 -B fixtures/binder_callback_process/oracle.py
    py -3 -B fixtures/binder_callback_process/probe.py --save

The first command is static, needs no runtime or Android SDK, and reads only the pinned owned inputs. The second runs the real release CLI and writes windows-proof.json only after all checks pass. Omit --save for a replay without replacing evidence. --skip-fault is for an intermediate release without FAULT, and explicitly records that the false transaction path was not measured.

The oracle matches complete compiled methods from classes-dex.txt to unique instruction sequences in the pinned APK's actual classes.dex. It extracts the guest-supplied callback input and the disconnect field assignment from the instructions, reads packed DEX try ranges and encoded handler offsets, then derives method-local PCs. It also verifies that both compiled cleanup paths recycle reply v1, then request v0.

Two concurrent Windows processes must independently produce the callback result and its two traces before any host stdin. Explicit ROUND calls test different signed int operands, overflow, and no change to the callback field. DISCONNECT resets the field while another process continues; ROUND fails while disconnected; RECONNECT retains sequence and reruns the guest callback. FAULT deliberately makes an owned transaction return false using a scratch connection. The probe checks its guest throw/catch/finally receipt, both recycled modeled Parcels, and no change to the active connection state. The unsigned input and a temporary original-APK copy whose callback literal byte changed from 35 to 36 must fail signature checks before READY. All owned children are reaped.

The fixture's DEX paths and runtime-reported PCs are checked independently. This is a modeled Android client on Windows, not OS-level tracing, real Android framework callbacks, kernel Binder, app UID isolation, or support for Chrome or Roblox.
