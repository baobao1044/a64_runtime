import io
import pathlib
import struct
import zipfile

original=pathlib.Path("probe-v2.apk").read_bytes()
with zipfile.ZipFile(io.BytesIO(original)) as z:
    dex=z.getinfo("classes.dex")
    sig, a, b=struct.unpack_from("<I22xHH",original,dex.header_offset)
    start=dex.header_offset+30+a+b
    assert sig==0x04034b50 and original[start:start+8]==b"dex\n035\0"
    # One byte of already-owned archive payload, no signature rewrite.
    changed_offset=start+32
    changed=original[:changed_offset]+bytes([original[changed_offset]^1])+original[changed_offset+1:]
pathlib.Path("tamper.apk").write_bytes(changed)
pathlib.Path("tamper-offset.txt").write_text(str(changed_offset))
