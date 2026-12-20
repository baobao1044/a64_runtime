"""Build deterministic unsigned multidex test inputs from the two owned fixtures."""
import hashlib
import io
from pathlib import Path
import zipfile

HERE = Path(__file__).resolve().parent
TEXTVIEW = HERE.parent / "textview" / "textview.apk"
SMOKE = HERE.parent / "smoke" / "smoke.apk"
SOURCE_SHA256 = {
    TEXTVIEW: "b2ca9eb1d940affa3c8986c191e3ab058f766650c80584c1a5266d3481548636",
    SMOKE: "123edbd2410b8688bf5c22888f4ed4297a48209068395cea358afd8c56da7f33",
}
NAMES = ("multidex-textview.apk", "duplicate-class.apk")


def source_members(path):
    payload = path.read_bytes()
    if hashlib.sha256(payload).hexdigest() != SOURCE_SHA256[path]:
        raise ValueError(f"source APK changed: {path.name}")
    with zipfile.ZipFile(io.BytesIO(payload)) as z:
        if z.testzip() is not None:
            raise ValueError(f"damaged ZIP: {path.name}")
        return z.read("AndroidManifest.xml"), z.read("classes.dex")


def build(name):
    if name not in NAMES:
        raise ValueError(name)
    manifest, activity = source_members(TEXTVIEW)
    _, smoke = source_members(SMOKE)
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", compression=zipfile.ZIP_STORED) as z:
        for key, content in (("AndroidManifest.xml", manifest),
                             ("classes.dex", smoke if name == NAMES[0] else activity),
                             ("classes2.dex", activity)):
            item = zipfile.ZipInfo(key, (1980, 1, 1, 0, 0, 0))
            item.create_system = 3
            item.external_attr = 0o100644 << 16
            z.writestr(item, content, compress_type=zipfile.ZIP_STORED)
    return data.getvalue()


if __name__ == "__main__":
    for name in NAMES:
        payload = build(name)
        (HERE / name).write_bytes(payload)
        print(hashlib.sha256(payload).hexdigest(), name, len(payload))
