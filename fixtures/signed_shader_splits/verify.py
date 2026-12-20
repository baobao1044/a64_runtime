"""Independently check AXML, exact GLSL archive bytes and CPU-only pixel expectations."""

import hashlib
import json
from pathlib import Path
import zipfile

from androguard.core.bytecodes.apk import APK


ROOT = Path(__file__).resolve().parent
NS = "{http://schemas.android.com/apk/res/android}"
MANIFEST = "AndroidManifest.xml"
VERTEX, FRAGMENT = "assets/vertex.glsl", "assets/fragment.glsl"
EXPECTED = (("base.apk", None, None, None),
            ("feature-A.apk", "a", "feature_shader", (255, 0, 0, 255)),
            ("feature-B.apk", "b", "feature_shader", (0, 255, 255, 255)))


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    records = json.loads((ROOT / "provenance.json").read_text(encoding="utf-8-sig"))["archives"]
    contents = []
    for name, tag, split, color in EXPECTED:
        path, record = ROOT / name, records[name]
        require(sha(path.read_bytes()) == record["apk_sha256"], "APK hash changed")
        external = APK(str(path))
        axml = external.get_android_manifest_xml()
        require(external.get_package() == axml.get("package") == "com.example.shadersplit" and
                int(axml.get(NS + "versionCode"), 0) == 42 and axml.get("split") == split and
                not external.get_permissions() and not external.get_main_activities(), "unexpected manifest")
        with zipfile.ZipFile(path) as z:
            names = [MANIFEST] if tag is None else [MANIFEST, VERTEX, FRAGMENT]
            require(z.namelist() == names and z.testzip() is None, "unexpected contents or ZIP CRC")
            data = {n: z.read(n) for n in names}
            require({n: {"sha256": sha(data[n]), "bytes": len(data[n]), "method": z.getinfo(n).compress_type}
                     for n in names} == record["members"], "member bytes/type mismatch")
            if tag is None:
                require(record["pixel_oracle"] is None, "base should not supply shaders")
            else:
                require(data[VERTEX] == (ROOT / "src/vertex.glsl").read_bytes() and
                        data[FRAGMENT] == (ROOT / f"src/fragment-{tag}.glsl").read_bytes() and
                        z.getinfo(VERTEX).compress_type == zipfile.ZIP_STORED and
                        z.getinfo(FRAGMENT).compress_type == zipfile.ZIP_DEFLATED,
                        "signed text assets differ from the owned inputs")
                digest = sha(bytes(color) * (32 * 32))
                require(record["pixel_oracle"] == {"surface": [32, 32], "format": "RGBA8",
                        "uniform_pixel": list(color), "pixel_count": 1024,
                        "cpu_expected_readback_sha256": digest}, "mismatched CPU oracle")
                print(f"{name}: RGBA8 {color} x 1024, CPU oracle SHA-256 {digest}")
        contents.append(data)
    base, a, b = contents
    require(set(base) == {MANIFEST} and set(a) == set(b) and
            [n for n in a if a[n] != b[n]] == [FRAGMENT], "feature control changed more than the fragment asset")
    print("PASS: owned GLSL text only, same feature identity, exact CPU pixel oracles; no GPU run")


if __name__ == "__main__":
    main()
