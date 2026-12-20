# A single static pointer in an owned AArch64 shared object

This 1,968-byte ELF64 little-endian AArch64 shared object is a relocation fixture, not a runnable app. A local read-only marker holds the eight ASCII bytes `RelaMark`. An exported, 8-byte-aligned data pointer refers to that local marker. The linker emits exactly one dynamic relocation, R_AARCH64_RELATIVE (1027). There are no dynamic imports, DT_NEEDED, PLT, TLS, constructors or initializers; the entry point is zero. The null symbol at index zero is reserved, not an import. No guest code is run by the build or metadata check. A four-byte, never-called RET in an RX segment exists solely for the image reader's code-segment requirement.

## Trace, from linker bytes to the expected result

- `.rela.dyn`: file offset and ELF VA 0x200, length 24, one ELF64 explicit-addend record. DT_RELASZ = DT_RELAENT = 24, DT_RELACOUNT = 1.
- Record: `r_offset=0x20228, r_info=0x403, r_addend=+0x218`. The symbol index is zero. The eight destination bytes at file offset 0x228 are all zero before relocation. The addend comes from the RELA record, not these bytes.
- `guest_pointer_slot` is the only dynamic export, a defined object at VA 0x20228. Its RW/non-X PT_LOAD begins there, has file offset 0x228 and length 0xb8. The slot occupies its first eight bytes; PT_DYNAMIC follows it at VA 0x20230.
- The pointee `marker` is a local object in a separate R/non-W/non-X PT_LOAD at VA 0x218 (file offset 0x218). After relocation the pointer should dereference to `RelaMark`, not the pointer slot, RELA row, a host address, or the 0x228 file offset. All three PT_LOADs are 64-KiB aligned in the ELF congruence sense.
- No PT_GNU_RELRO is requested for this deliberately small fixture. The slot is ordinary mutable data and must not be executable. This does not test RELRO, shared symbol resolution, the full Android linker or guest execution.

| Load bias B | Runtime address of slot | Expected 64-bit word B + A | Eight little-endian bytes |
| --- | --- | --- | --- |
| 0x40000000 | 0x40020228 | 0x40000218 | 18 02 00 40 00 00 00 00 |
| 0x40100000 | 0x40120228 | 0x40100218 | 18 02 10 40 00 00 00 00 |

## Reproduce

Run from the project root:

    python fixtures/relative/verify.py
    python fixtures/relative/verify.py --rebuild

The first command checks the checked-in binary using Python's standard library, without the Rust loader. It checks the RELA arithmetic, pointer destination and target against their independent static symbols and the fixed expectations above. This computes expected results only; it is not evidence the project loader has applied the write.

The second command also rebuilds twice into fresh scratch directories and requires byte-for-byte equality with the checked-in file. It verifies the full captured section/program-header, dynamic, relocation, and symbol tables against [llvm-readelf.txt](llvm-readelf.txt). To create a separately named output use `python fixtures/relative/build.py <new-output-path>`. Source: [relative.S](relative.S). LLVM/LLD 23.1.3 (WinLibs), Python 3.12 on Windows. A different LLD can change its layout or .comment string. Verified SHA-256: `205ae4d0991fe61301a085d6a5d5a1e82b680fafbb53296fee6eea218e2040de`.
