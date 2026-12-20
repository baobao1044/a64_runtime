# Private service metadata → owned Windows worker process

Re-run locally on Windows with the built release runtime:

```powershell
python -B fixtures/private_service_process/probe.py
```

Use `--save` to refresh `windows-proof.json` after all checks pass. It records actual Windows PIDs, which change between independent runs. No extra packages are required.

The parent launches only `target/release/a64_runtime.exe apk-service-worker-verified`, with a fixed SHA-256 pin for each of the two APKs from `fixtures/private_service/` (one signed, one unsigned). It does not invoke a shell, open a window, use TCP, or accept arbitrary paths or commands. stdin/stdout are separate anonymous pipe pairs for each child, and stderr is captured independently. Reads, writes and process exits have deadlines; stdout and stderr have strict 1 KiB caps per child. Cleanup uses only handles created by this probe.

* Unsigned input does not emit `READY`; Rust reports `NoSigningBlock`.
* Two verified workers start from the **same** signed APK. Each advertises the service class and package-private process metadata; each advertised PID is compared to the OS-reported PID. Their requests are sequenced independently and the replies must match in order. A gets 42 from 35; B gets 99 from 92. Additional signed inputs and a follow-up on B check state independence.
* Closing A's input without `QUIT` yields nonzero exit without a reply; B remains live. A replacement starts with a new observed PID and a fresh sequence. The replacement and B both finish with `BYE` and exit zero. An idle read deadline also expires while the worker remains live.
* Separate fresh workers reject an out-of-range signed integer, an unknown command, the wrong sequence number, and an oversized line without a newline. Rejection must happen before input is closed and without a result, even if a valid second line was already in the pipe.

The workers are normal Windows processes under the same host token, not lower-privilege workloads. `android:process=":worker"` names a package-private Android process in fixture metadata; it is not `android:isolatedProcess`. The fixture's `onBind` returns null. The custom protocol exercises a static DEX helper, not Android Service lifecycle, PackageManager, App UID sandboxing, Binder, or Android OS IPC.
