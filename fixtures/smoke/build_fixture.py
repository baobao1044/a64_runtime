"""Rebuild the tiny unsigned, no-service Android test package. Python >=3.8, stdlib."""
import hashlib
from pathlib import Path
import struct
import zlib
import zipfile

ROOT = Path(__file__).resolve().parent
NO = 0xffffffff

def p(fmt, *args):
    return struct.pack('<' + fmt, *args)

def uleb(n):
    out = bytearray()
    while n >= 128:
        out.append(128 | (n & 127))
        n >>= 7
    out.append(n)
    return bytes(out)

def align(b):
    b.extend(bytes((-len(b)) % 4))

def dex():
    strings = ['I', 'Lcom/example/smoke/Smoke;', 'Ljava/lang/Object;', 'answer']
    string_ids, type_ids, proto, method, cls, data = 112, 128, 140, 152, 160, 192
    buf = bytearray(data)
    data0 = len(buf)
    for i, s in enumerate(strings):
        struct.pack_into('<I', buf, string_ids + 4*i, len(buf))
        buf.extend(uleb(len(s)) + s.encode('ascii') + b'\x00')
    align(buf)
    code = len(buf)
    words = (0x0013,6, 0x0113,7, 0x0092,0x0100, 0x000f)
    buf.extend(p('4H2I',2,0,0,0,0,len(words)) + p('7H',*words))
    class_data = len(buf)
    buf.extend(bytes((0,0,1,0,0,9)) + uleb(code))
    align(buf)
    map_off = len(buf)
    items = ((0,1,0),(1,4,string_ids),(2,3,type_ids),(3,1,proto),
             (5,1,method),(6,1,cls),(0x2002,4,data0),(0x2001,1,code),
             (0x2000,1,class_data),(0x1000,1,map_off))
    buf.extend(p('I',len(items)))
    for kind,count,offset in items:
        buf.extend(p('HHII',kind,0,count,offset))
    buf[:8] = b'dex\n035\0'
    struct.pack_into('<20I',buf,32,len(buf),112,0x12345678,0,0,map_off,
                     4,string_ids,3,type_ids,1,proto,0,0,1,method,1,cls,len(buf)-data,data)
    struct.pack_into('<3I',buf,type_ids,0,1,2)
    struct.pack_into('<3I',buf,proto,0,0,0)
    struct.pack_into('<HHI',buf,method,1,0,3)
    struct.pack_into('<8I',buf,cls,1,0x11,2,0,NO,0,class_data,0)
    buf[12:32] = hashlib.sha1(buf[32:]).digest()
    struct.pack_into('<I',buf,8,zlib.adler32(buf[12:]) & NO)
    return bytes(buf)

def chunk(t, hsz, rest):
    return p('HHI', t, hsz, len(rest)+8) + rest

def xml():
    s = ['minSdkVersion','targetSdkVersion','android',
         'http://schemas.android.com/apk/res/android','manifest','package',
         'com.example.smoke','uses-sdk','application']
    payload, offs = bytearray(), []
    for v in s:
        raw = v.encode('utf-8')
        assert len(raw) == len(v) < 128
        offs.append(len(payload))
        payload.extend(bytes((len(v),len(raw))) + raw + b'\0')
    align(payload)
    sp = chunk(1,28,p('5I',len(s),0,0x100,28+4*len(s),0) +
               p(str(len(s))+'I',*offs) + payload)
    resmap = chunk(0x0180,8,p('II',0x0101020c,0x01010270))
    def node(t, line, ext):
        return chunk(t,16,p('II',line,NO)+ext)
    def start(line,name,attrs=()):
        ext = p('II6H', NO,s.index(name),20,20,len(attrs),0,0,0)
        return node(0x102,line,ext+b''.join(attrs))
    def end(line,name):
        return node(0x103,line,p('II',NO,s.index(name)))
    def attr(ns,name,raw,typ,value):
        return p('IIIHBBI', ns,s.index(name),raw,8,0,typ,value)
    ns = s.index('http://schemas.android.com/apk/res/android')
    prefix = s.index('android')
    pkg = s.index('com.example.smoke')
    body = (sp + resmap + node(0x100,1,p('II',prefix,ns)) +
            start(1,'manifest',[attr(NO,'package',pkg,3,pkg)]) +
            start(2,'uses-sdk',[attr(ns,'minSdkVersion',NO,16,21),
                                attr(ns,'targetSdkVersion',NO,16,28)]) +
            end(2,'uses-sdk') + start(3,'application') +
            end(3,'application') + end(4,'manifest') +
            node(0x101,4,p('II',prefix,ns)))
    return chunk(3,8,body)

def build(path):
    with zipfile.ZipFile(path,'w') as ar:
        for name,raw in [('AndroidManifest.xml', xml()),('classes.dex',dex())]:
            item = zipfile.ZipInfo(name,(1980,1,1,0,0,0))
            item.compress_type = zipfile.ZIP_STORED
            item.create_system, item.external_attr = 3, 0o100644 << 16
            ar.writestr(item,raw)

if __name__ == '__main__':
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument('--out',type=Path,default=ROOT/'smoke.apk')
    args = ap.parse_args()
    build(args.out)
    print('sha256:',hashlib.sha256(args.out.read_bytes()).hexdigest())
