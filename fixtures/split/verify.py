"""Independent identities from the project's decoder, optionally also Androguard."""
import argparse
import hashlib
import logging
from pathlib import Path
import subprocess
import tempfile
from zipfile import ZipFile

from build_fixture import HERE, apk

EXPECTED = {
    "base.apk": (None, 42, "ce750bfaeae4a510eefb6ab080d7345423593a63e21391485971d7d6b28b2829"),
    "config.arm64_v8a.apk": ("config.arm64_v8a", 42, "a03b59938b7b0b9b7672b912716b73b91d2aa89c2d6e0521bf04004f077eb1ed"),
    "config.en.apk": ("config.en", 42, "4fecd856ef59cadfc58cf841ea36e4889b77cc7c71c11510637c282a30b5ed9f"),
    "config.en.v43.apk": ("config.en", 43, "3f431aebd875cbe9d1f2d63144172693f9075f871ac81446982543a27a095514"),
}
PKG = "com.example.splits"
URI = "http://schemas.android.com/apk/res/android"


def verify(external):
    with tempfile.TemporaryDirectory() as temp:
        temp = Path(temp)
        exe = temp / "read-identity.exe"
        subprocess.run(["rustc", "--edition=2024", "-A", "dead_code", str(HERE / "read_identity.rs"), "-o", str(exe)], check=True)
        if external:
            # Androguard 3.x on this project host; support its public 4.x import as well.
            try:
                from androguard.core.apk import APK
            except ImportError:
                from androguard.core.bytecodes.apk import APK
            logging.getLogger("androguard").setLevel(logging.CRITICAL)
        for name, (split, version, pin) in EXPECTED.items():
            file = HERE / name
            raw = file.read_bytes()
            assert raw == apk(split, version) and hashlib.sha256(raw).hexdigest() == pin
            with ZipFile(file) as z:
                assert z.namelist() == ["AndroidManifest.xml"] and z.testzip() is None
                assert z.infolist()[0].compress_type == 0
                xml = temp / "manifest.bin"
                xml.write_bytes(z.read("AndroidManifest.xml"))
            output = subprocess.check_output([str(exe), str(xml)], text=True).splitlines()
            assert output == [PKG, split or "(base)", str(version)], output
            if external:
                parsed = APK(str(file))
                root = parsed.get_android_manifest_xml()
                assert root.tag == "manifest" and root.nsmap["android"] == URI
                assert parsed.get_package() == root.get("package") == PKG
                assert root.get("split") == split
                assert root.get("versionCode") is None and root.get("{" + URI + "}split") is None
                assert int(root.get("{" + URI + "}versionCode"), 0) == version
            print(f"PASS {name}: {PKG}, {split or '(base)'}, versionCode={version}")
        print("PASS deterministic archived bytes, pinned hashes, ZIP CRCs, inspect_identity"
              + (", Androguard" if external else ""))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--androguard", action="store_true")
    verify(parser.parse_args().androguard)

