"""Regenerate independently of disk, validate ZIP/DEX and decode every instruction.
Uses Androguard 3.3.5 when supplied on PYTHONPATH. Does not install or execute guest code.
"""
import argparse
from pathlib import Path
from io import BytesIO
import hashlib,struct,zipfile,zlib
from build_fixture import build

path=Path(__file__).with_name("heartbeat.apk")
sha="81bb73dcaf73c359dc330c7b7ba0df4a4dd27ef03658e256bda59907cab1ff71"
def verify(external):
    raw=path.read_bytes(); regenerated=BytesIO();build(regenerated)
    assert hashlib.sha256(raw).hexdigest()==sha and raw==regenerated.getvalue()
    with zipfile.ZipFile(BytesIO(raw)) as z:
        assert z.testzip() is None and z.namelist()==["AndroidManifest.xml","classes.dex"]
        assert all(i.compress_type==zipfile.ZIP_STORED for i in z.infolist())
        dex=z.read("classes.dex")
    assert dex[:8]==b"dex\n035\0" and dex[12:32]==hashlib.sha1(dex[32:]).digest()
    assert struct.unpack_from("<I",dex,8)[0]==zlib.adler32(dex[12:])&0xffffffff
    print("PASS deterministic archive/CRC/SHA-256, DEX035 header/SHA-1/Adler-32",sha)
    if not external: return
    from androguard.core.bytecodes.apk import APK
    from androguard.core.bytecodes.dvm import DalvikVMFormat
    a=APK(str(path)); assert a.get_package()=="com.example.heartbeat" and a.get_main_activities()=={".MainActivity"}
    vm=DalvikVMFormat(a.get_dex())
    main="Lcom/example/heartbeat/MainActivity;"; tick="Lcom/example/heartbeat/Tick;"
    handler="Landroid/os/Handler;"; act="Landroid/app/Activity;"; obj="Ljava/lang/Object;"
    cs={c.get_name():c for c in vm.get_classes()}
    assert set(cs)=={main,tick} and cs[main].get_superclassname()==act
    assert cs[tick].get_superclassname()==obj and cs[tick].get_interfaces()==["Ljava/lang/Runnable;"]
    assert cs[main].get_interfaces()==[] and cs[tick].static_values_off==0
    assert [(f.get_name(),f.get_descriptor(),f.get_access_flags()) for f in cs[tick].get_fields()]==[("count","I",9)]
    methods={(cl,m.get_name()):m for cl,c in cs.items() for m in c.get_methods()}
    assert set(methods)=={(main,"<init>"),(main,"onCreate"),(tick,"<init>"),(tick,"run")}
    def decoded(cl,n,flags,desc,frame,expected):
        m=methods[cl,n]; code=m.get_code()
        assert m.get_access_flags()==flags and m.get_descriptor()==desc
        assert (code.get_registers_size(),code.get_ins_size(),code.get_outs_size())==frame
        actual=[(i.get_name()+" "+i.get_output().split(" #")[0]).rstrip() for i in m.get_instructions()]
        assert actual==expected,(actual,expected)
        print(cl+"->"+n+desc, "registers/ins/outs",frame, *actual, sep="\n  ")
    for cl,base in [(main,act),(tick,obj)]:
        decoded(cl,"<init>",0x10001,"()V",(1,1,1),["invoke-direct v0, "+base+"-><init>()V","return-void"])
    setup=["invoke-super v4, v5, "+act+"->onCreate(Landroid/os/Bundle;)V","new-instance v0, "+handler,
           "invoke-direct v0, "+handler+"-><init>()V","new-instance v1, "+tick,"invoke-direct v1, "+tick+"-><init>()V"]
    for ms in [1000,2000,3000]:
        setup+=["const-wide/16 v2, "+str(ms),"invoke-virtual v0, v1, v2, v3, "+handler+"->postDelayed(Ljava/lang/Runnable; J)Z"]
    decoded(main,"onCreate",4,"(Landroid/os/Bundle;)V",(6,2,4),setup+["return-void"])
    decoded(tick,"run",1,"()V",(2,1,0),["sget v0, "+tick+"->count I","add-int/lit8 v0, v0, 1","sput v0, "+tick+"->count I","return-void"])
    print("PASS independent manifest, class, field, inherited constructors, signatures, frames and instruction operands")
if __name__=="__main__":
    parser=argparse.ArgumentParser();parser.add_argument("--androguard",action="store_true")
    verify(parser.parse_args().androguard)
