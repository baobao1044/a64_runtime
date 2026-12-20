"""Independent archive integrity checks; optional third-party Android disassembler."""
import argparse
import hashlib
import struct
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile
import zlib

ROOT = Path(__file__).resolve().parent
EXPECTED_SHA256 = '123edbd2410b8688bf5c22888f4ed4297a48209068395cea358afd8c56da7f33'

def check(ok, message):
    if not ok:
        raise ValueError(message)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--androguard', action='store_true')
    args = ap.parse_args()
    path = ROOT / 'smoke.apk'
    saved = path.read_bytes()
    check(hashlib.sha256(saved).hexdigest() == EXPECTED_SHA256, 'unexpected SHA256')
    with tempfile.TemporaryDirectory() as tmp:
        other = Path(tmp) / 'rebuilt.apk'
        subprocess.run([sys.executable,str(ROOT/'build_fixture.py'),'--out',str(other)],check=True)
        check(other.read_bytes() == saved,'rebuild differs from checked-in bytes')
    with zipfile.ZipFile(path) as z:
        check(z.testzip() is None,'bad ZIP CRC')
        check(sorted(z.namelist()) == ['AndroidManifest.xml','classes.dex'],'wrong ZIP entries')
        check(all(i.compress_type == zipfile.ZIP_STORED for i in z.infolist()),'not stored')
        d = z.read('classes.dex')
        check(d[:8] == b'dex\n035\0','DEX magic')
        check(struct.unpack_from('<I',d,32)[0] == len(d),'DEX file size')
        check(zlib.adler32(d[12:]) == struct.unpack_from('<I',d,8)[0],'DEX checksum')
        check(hashlib.sha1(d[32:]).digest() == d[12:32],'DEX signature')
    print('PASS: byte-identical rebuild, stored entries, CRC, SHA-256, DEX header and integrity')
    if args.androguard:
        from androguard.core.bytecodes.apk import APK
        from androguard.core.bytecodes.dvm import DalvikVMFormat
        a = APK(str(path))
        check(a.is_valid_APK(),'Android binary XML rejected')
        check(a.get_package() == 'com.example.smoke','wrong manifest package')
        check((a.get_min_sdk_version(),a.get_target_sdk_version()) == ('21','28'),'SDK levels')
        classes = DalvikVMFormat(a.get_dex()).get_classes()
        check(len(classes) == 1 and classes[0].get_name() == 'Lcom/example/smoke/Smoke;','class name')
        methods = classes[0].get_methods()
        check(len(methods) == 1 and (methods[0].get_name(),methods[0].get_descriptor()) ==
              ('answer','()I'),'wrong method')
        result = [(i.get_name(),i.get_output()) for i in methods[0].get_instructions()]
        check(result == [('const/16','v0, 6'),('const/16','v1, 7'),
              ('mul-int','v0, v0, v1'),('return','v0')],'wrong program')
        print('PASS: independent Androguard manifest + DEX disassembly:',result)

if __name__ == '__main__':
    main()
