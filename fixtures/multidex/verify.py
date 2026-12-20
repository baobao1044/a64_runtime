"""Independently check canonical ZIP, source bytes, DEX checksums and, optionally, classes."""
import argparse
import hashlib
from pathlib import Path
import struct
import zipfile
import zlib

from build_fixture import build

HERE = Path(__file__).resolve().parent
ACT = "Lcom/example/textview/MainActivity;"
SMOKE = "Lcom/example/smoke/Smoke;"
MEMBERS = ["AndroidManifest.xml", "classes.dex", "classes2.dex"]


def verify(external):
    with zipfile.ZipFile(HERE.parent / "textview" / "textview.apk") as src:
        manifest, activity = [src.read(k) for k in MEMBERS[:2]]
    with zipfile.ZipFile(HERE.parent / "smoke" / "smoke.apk") as src:
        smoke = src.read("classes.dex")
    assert smoke != activity
    for name, primary, want in [
        ("multidex-textview.apk", smoke, [[SMOKE], [ACT]]),
        ("duplicate-class.apk", activity, [[ACT], [ACT]]),
    ]:
        path = HERE / name
        assert path.read_bytes() == build(name)
        with zipfile.ZipFile(path) as z:
            assert z.namelist() == MEMBERS and not z.comment and z.testzip() is None
            contents = [z.read(k) for k in MEMBERS]
            assert contents == [manifest, primary, activity]
            for item, raw in zip(z.infolist(), contents):
                assert item.CRC == zlib.crc32(raw) & 0xffffffff
                assert item.date_time == (1980, 1, 1, 0, 0, 0)
                assert item.compress_type == zipfile.ZIP_STORED
                assert item.compress_size == item.file_size == len(raw)
            for dex in contents[1:]:
                assert dex[:8] == b"dex\n035\0"
                assert struct.unpack_from("<I", dex, 32)[0] == len(dex)
                assert hashlib.sha1(dex[32:]).digest() == dex[12:32]
                assert struct.unpack_from("<I", dex, 8)[0] == zlib.adler32(dex[12:]) & 0xffffffff
        print(f"{name}: PASS reproducibility, source bytes, ZIP CRCs, DEX header checks")
        if external:
            from androguard.core.bytecodes.apk import APK
            from androguard.core.bytecodes.dvm import DalvikVMFormat
            ag = APK(str(path))
            assert ag.get_package() == "com.example.textview"
            assert ag.get_main_activities() == {".MainActivity"}
            assert list(ag.get_all_dex()) == contents[1:]
            found = [[c.get_name() for c in DalvikVMFormat(d).get_classes()] for d in contents[1:]]
            assert found == want, found
            print(f"{name}: PASS Androguard primary={found[0]}, secondary={found[1]}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--androguard", action="store_true")
    verify(ap.parse_args().androguard)
