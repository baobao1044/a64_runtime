"""Replay private fixture against a lead-frozen, byte-pinned a64_runtime RLIB."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import sys

HERE=pathlib.Path(__file__).resolve().parent

def sha(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()

def prove(rlib, expected):
    initial_rlib=sha(rlib)
    assert re.fullmatch(r"[0-9a-f]{64}",expected) and initial_rlib==expected
    fixture=json.loads((HERE/"fixture.json").read_text())
    assert sha(HERE/"probe-v2.apk")==fixture["signed_sha256"]
    assert sha(HERE/"Beacon.java")==fixture["source_sha256"]
    signed=(HERE/"probe-v2.apk").read_bytes()
    changed=(HERE/"tamper.apk").read_bytes()
    at=int((HERE/"tamper-offset.txt").read_text())
    assert len(changed)==len(signed) and [i for i,(a,b) in enumerate(zip(signed,changed)) if a!=b]==[at]
    assert sha(HERE/"probe.apk")==fixture["unsigned_sha256"]
    ref=(HERE/"oracle-output.txt").read_text().strip()
    m=re.fullmatch(r"instance_a=(-?\d+) instance_b=(-?\d+) super=1 bundle=null",ref)
    assert m and m[1]==m[2]
    oracle=int(m[1])
    rust=shutil.which("rustc.exe")
    assert rust is not None
    def run(*a):
        return subprocess.run([str(x) for x in a],cwd=HERE,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE,timeout=45,creationflags=subprocess.CREATE_NO_WINDOW)
    exe=HERE/"direct.exe"
    b=run(rust,"--edition=2024",HERE/"direct.rs","--extern",f"a64_runtime={rlib}",
          "-L",f"dependency={rlib.parent}", "-L",f"dependency={rlib.parent/'deps'}",
          "-o",exe)
    if b.returncode: raise RuntimeError(b.stderr.decode(errors="replace"))
    assert sha(rlib)==expected, "different core at link or post-link"
    positives=[]
    for _ in range(2):
        p=run(exe,"positive")
        if p.returncode: raise RuntimeError(p.stderr.decode(errors="replace"))
        raw=p.stdout.decode("utf-8").replace("\r\n","\n")
        a=re.search(r"(?m)^value=(-?\d+) steps=(\d+)$",raw)
        assert not p.stderr and a and int(a[1])==oracle and int(a[2])>1
        assert raw.splitlines()[0]=="signed_manifest_package=com.orbitforge.winterharbor launcher=com.orbitforge.winterharbor.Beacon"
        rows=[r for r in raw.splitlines() if r.startswith("dispatch kind=virtual")]
        assert len(rows)==3 and rows[0]==("dispatch kind=virtual "
            "caller=Lcom/orbitforge/winterharbor/Beacon;::onCreate/1->void pc=0 "
            "declared=Landroid/app/Activity;::onCreate/1->void selected=Landroid/app/Activity;::onCreate/1->void "
            "receiver=Lcom/orbitforge/winterharbor/Beacon;")
        rows=rows[1:]
        virtual_head="dispatch kind=virtual caller=Lcom/orbitforge/winterharbor/Beacon;::report/0->int "
        declared="declared=Lcom/orbitforge/winterharbor/Dial;::seek/1->int "
        assert rows==[
            virtual_head+"pc=8 "+declared+"selected=Lcom/orbitforge/winterharbor/OffsetDial;::seek/1->int receiver=Lcom/orbitforge/winterharbor/OffsetDial;",
            virtual_head+"pc=17 "+declared+"selected=Lcom/orbitforge/winterharbor/Dial;::seek/1->int receiver=Lcom/orbitforge/winterharbor/Dial;",
        ]
        assert any(r.startswith("dispatch kind=static") and "Beacon;::blend/2->int" in r for r in raw.splitlines())
        positives.append(raw)
    assert positives[0]==positives[1]
    refusals={}
    for mode, token in (("unsigned","NoSigningBlock"),("tamper","DigestMismatch"),
                        ("wrong-pin","authorized byte pin"),("low-fuel","Fuel")):
        p=run(exe,mode)
        err=p.stderr.decode("utf-8").strip()
        assert p.returncode>0 and not p.stdout and token in err,(mode,err)
        refusals[mode]={"exit_code":p.returncode,"stdout":[],"stderr":err}
    final_rlib=sha(rlib)
    assert initial_rlib==final_rlib==expected and sha(HERE/"probe-v2.apk")==fixture["signed_sha256"]
    return {
        "completed_utc":datetime.now(timezone.utc).isoformat(),
        "scope":"Independent precommitted signed owned APK, compiled external harness links frozen RLIB; modeled cold Activity, not Android OS, device, UI or vendor apps.",
        "case_precommit_sha256":fixture["signed_sha256"],
        "frozen_rlib_sha256":expected, "rlib_sha256_before_link":initial_rlib, "rlib_sha256_after_tests":final_rlib,
        "rustc":run(rust,"--version").stdout.decode().strip(),
        "test_harness_sha256":sha(HERE/"direct.rs"),
        "harness_executable_sha256":sha(exe),
        "fixture":fixture,
        "oracle":"Independent OpenJDK -Xint with minimal Activity and Bundle stubs, not Android",
        "oracle_stdout":ref,
        "oracle_environment":json.loads((HERE/"oracle-env.json").read_text()),
        "positive_runs":positives,
        "negative_controls":refusals,
        "initial_harness_diagnostic":(HERE/"initial-probe-diagnostic.txt").read_text().strip(),
        "tampered_byte_offset":at,
        "android_reference":"NOT RUN (no authorized booted reference; no install/device operations)",
    }

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--core",type=pathlib.Path,required=True)
    p.add_argument("--sha256",required=True)
    opts=p.parse_args()
    report=prove(opts.core.resolve(strict=True),opts.sha256)
    (HERE/"blind-proof.json").write_text(json.dumps(report,indent=2)+"\n")
    print(f"2 positive + {len(report['negative_controls'])} fail-closed controls; Android reference NOT RUN.")
