"""Check deterministic bundle artifacts, and optionally independently decode the APK."""
import argparse
import hashlib
from io import BytesIO
import struct
import zipfile
import zlib
from build_fixture import ROOT, LIB, LIB_ENTRY, PKG, SMOKE, build, dex

EXPECTED_SHA = "0110c7515688d1f386fc77f730f05d86051355929dc2ec79056e07baf6cac23a"
LIB_SHA = "a6ff1d09c6960763e3f781105cc91fc6f0ec73e6a0277bc143d33f4cb24e4104"

def verify(external):
    path = ROOT/"jni-smoke.apk"
    raw = path.read_bytes()
    assert raw == build() == build()
    assert hashlib.sha256(raw).hexdigest() == EXPECTED_SHA
    with zipfile.ZipFile(BytesIO(raw)) as apk:
        assert apk.testzip() is None
        assert apk.namelist() == ["AndroidManifest.xml", "classes.dex", LIB_ENTRY]
        assert all(i.compress_type == zipfile.ZIP_STORED for i in apk.infolist())
        d = apk.read("classes.dex")
        assert d == dex() == (ROOT/"classes.dex").read_bytes()
        assert d[:8] == b"dex\n035\0" and hashlib.sha1(d[32:]).digest()==d[12:32]
        assert struct.unpack_from("<I",d,8)[0] == zlib.adler32(d[12:]) & 0xffffffff
        lib = apk.read(LIB_ENTRY)
        assert lib == LIB.read_bytes() and hashlib.sha256(lib).hexdigest() == LIB_SHA
        assert lib[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<HH",lib,16) == (3,183)
    print("PASS: byte-identical rebuilds, pinned hashes, ZIP CRC, DEX integrity, packaged ET_DYN EM_AARCH64")
    if not external:
        return
    from androguard.core.bytecodes.apk import APK
    from androguard.core.bytecodes.dvm import DalvikVMFormat
    apk = APK(str(path))
    assert not apk.is_signed()
    root = apk.get_android_manifest_xml()
    assert root.tag == "manifest" and apk.get_package() == root.get("package") == PKG
    assert root.find("application") is not None and not apk.get_main_activities()
    assert not apk.get_permissions()
    [klass] = DalvikVMFormat(apk.get_dex()).get_classes()
    assert klass.get_name() == SMOKE and klass.get_superclassname() == "Ljava/lang/Object;"
    methods = {m.get_name():m for m in klass.get_methods()}
    assert set(methods) == {"answer","nativeAnswer"}
    native = methods["nativeAnswer"]
    assert (native.get_descriptor(),native.get_access_flags(),native.get_code_off()) == ("(I)I",0x109,0)
    assert native.get_code() is None
    answer = methods["answer"]
    assert (answer.get_descriptor(),answer.get_access_flags()) == ("()I",0x9)
    code = answer.get_code()
    assert (code.get_registers_size(),code.get_ins_size(),code.get_outs_size()) == (1,0,1)
    assert [(i.get_name(),i.get_output()) for i in answer.get_instructions()] == [
        ("const/16","v0, 37"),
        ("invoke-static","v0, "+SMOKE+"->nativeAnswer(I)I"),
        ("move-result","v0"), ("return","v0")]
    print("PASS: independent Androguard AXML/DEX: package, unsigned, no launcher, signatures, flags, registers, method target and instruction stream")

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--androguard",action="store_true")
    verify(ap.parse_args().androguard)
