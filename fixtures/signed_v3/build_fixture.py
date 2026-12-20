"""Official v3/v2+v3 signing fixtures with bounded metadata inspection and verifier comparisons."""

import argparse
import json
import os
from pathlib import Path
import runpy
import shutil
import struct
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parent
SIG = runpy.run_path(str(ROOT.parent / "signed_splits" / "build_fixture.py"))
run, require, sha = (SIG[k] for k in ("run", "require", "sha"))
SOURCE = ROOT.parent / "standard" / "standard-smoke.apk"
STANDARD_SHA = "064cc1dcb44570f4a331ec2587cf0fe46491332031be2b159cccdfb058ff6d52"
V2, V3, PAD, STRIPPING = 0x7109871A, 0xF05368C0, 0x42726577, 0xBEEFF00D
CASES = (("v3-only.apk", "v3"), ("v2-v3.apk", "both"))


class Cursor:
    def __init__(self, raw):
        self.data, self.pos = raw, 0

    def take(self, count):
        require(0 <= count <= len(self.data) - self.pos, "truncated fixture field")
        out = self.data[self.pos:self.pos + count]
        self.pos += count
        return out

    def number(self):
        return struct.unpack("<I", self.take(4))[0]

    def lp(self):
        return self.take(self.number())

    def done(self):
        return self.pos == len(self.data)

    def finish(self):
        require(self.done(), "unexpected bytes after fixture fields")


def single(raw):
    seq = Cursor(raw)
    value = seq.lp()
    seq.finish()
    return value


def signing_pairs(raw):
    require(128 <= len(raw) <= 65536 and raw[-22:-18] == b"PK\x05\x06", "unexpected owned fixture ZIP layout")
    cd = struct.unpack_from("<I", raw, len(raw) - 6)[0]
    require(32 <= cd <= len(raw) - 22 and raw[cd - 16:cd] == b"APK Sig Block 42", "missing APK signing block")
    size = struct.unpack_from("<Q", raw, cd - 24)[0]
    start = cd - size - 8
    require(size >= 24 and start >= 0 and struct.unpack_from("<Q", raw, start)[0] == size,
            "mismatched signing-block footer size")
    seq = Cursor(raw[start + 8:cd - 24])
    out = {}
    while not seq.done():
        count = struct.unpack("<Q", seq.take(8))[0]
        pair = Cursor(seq.take(count))
        id_ = pair.number()
        require(id_ not in out, "duplicate block id")
        out[id_] = pair.take(len(pair.data) - pair.pos)
    return out


def record(raw):
    cur = Cursor(single(raw))
    scheme = cur.number()
    data = cur.lp()
    cur.finish()
    return scheme, data


def signer(raw, v3):
    outer = Cursor(single(single(raw)))
    signed_bytes = outer.lp()
    signed = Cursor(signed_bytes)
    alg, dig = record(signed.lp())
    cert = single(signed.lp())
    inner_api = [signed.number(), signed.number()] if v3 else None
    attrs = Cursor(signed.lp())
    additional = []
    while not attrs.done():
        attr = Cursor(attrs.lp())
        id_ = attr.number()
        value = attr.take(len(attr.data) - attr.pos)
        additional.append({"id": f"0x{id_:08x}", "value_hex": value.hex()})
    tail = not signed.done()
    if tail:
        require(not v3 and signed.lp() == b"", "unexpected signed data tail")
    signed.finish()
    outer_api = [outer.number(), outer.number()] if v3 else None
    sig_alg, sig = record(outer.lp())
    public_key = outer.lp()
    outer.finish()
    require(inner_api == outer_api and (inner_api is None or inner_api[0] <= inner_api[1]) and
            sig_alg == alg and len(dig) == 32 and len(sig) == 256 and cert[:1] == public_key[:1] == b"0",
            "malformed RSA signer/range/digest metadata")
    return {"signed_sdk": inner_api, "outer_sdk": outer_api, "digest_algorithm_id": f"0x{alg:04x}",
            "signature_algorithm_id": f"0x{sig_alg:04x}", "content_digest_hex": dig.hex(), "signature_bytes": len(sig),
            "signed_attributes": additional, "signed_data_empty_length_prefixed_tail": tail,
            "signer_cert_der_sha256": sha(cert), "public_key_spki_sha256": sha(public_key)}


def reference(oracle, path, low, high):
    result = run([*oracle, "verify", path, low, high])
    values = dict(token.split("=", 1) for token in result.split())
    boolean = ("valid", "v1", "v2", "v3", "v31", "v4")
    require(set(values) == {*boolean, "signers", "sha256", "warnings", "errors"} and
            all(values[k] in ("true", "false") for k in boolean), "unexpected official verifier output")
    return {"sdk_range": [low, high], **{k: values[k] == "true" for k in boolean},
            "signers": int(values["signers"]), "signer_cert_der_sha256": values["sha256"],
            "warnings": int(values["warnings"]), "errors": int(values["errors"])}


def verify(oracle, path, case):
    raw = path.read_bytes()
    pairs = signing_pairs(raw)
    allowed = {V3} if case == "v3" else {V2, V3}
    require(set(pairs) - {PAD} == allowed and (PAD not in pairs or not any(pairs[PAD])),
            "unexpected signing scheme block or nonzero padding")
    v3 = signer(pairs[V3], True)
    require(not v3["signed_attributes"], "expected v3 without any rotation or other attribute")
    report = {"apk_sha256": sha(raw), "bytes": len(raw), "signing_block_ids": [f"0x{n:08x}" for n in pairs],
              "v3": v3}
    if case == "both":
        v2 = signer(pairs[V2], False)
        require(v2["signer_cert_der_sha256"] == v3["signer_cert_der_sha256"] and
                v2["public_key_spki_sha256"] == v3["public_key_spki_sha256"], "v2 and v3 did not use same test identity")
        require(v2["signed_attributes"] == [{"id": f"0x{STRIPPING:08x}", "value_hex": "03000000"}],
                "missing or unexpected real v2 signed stripping attribute")
        report["v2"] = v2
    # Preserve what the pinned library actually reports for maxSdk < 28.
    # It may inspect/report v3 there; that is not evidence of Android pre-28 support.
    checks = ([((28, 34), (True, False, True)), ((24, 27), None)] if case == "v3" else
              [((24, 34), (True, True, True)), ((24, 27), None), ((28, 34), (True, False, True))])
    checked = []
    for (low, high), expected in checks:
        got = reference(oracle, path, low, high)
        require((expected is None or (got["valid"], got["v2"], got["v3"]) == expected) and
                not (got["v1"] or got["v31"] or got["v4"]), f"unexpected apksig result: {got}")
        if got["valid"]:
            require(got["signers"] == 1 and got["signer_cert_der_sha256"] == v3["signer_cert_der_sha256"] and
                    got["warnings"] == got["errors"] == 0, "official verifier did not confirm expected certificate")
        checked.append(got)
    with zipfile.ZipFile(path) as signed, zipfile.ZipFile(SOURCE) as original:
        members = ["AndroidManifest.xml", "classes.dex"]
        require(signed.namelist() == original.namelist() == members and signed.testzip() is None and
                all(signed.read(n) == original.read(n) for n in members), "changed unsigned member payload")
        report["payload_sha256"] = {n: sha(signed.read(n)) for n in members}
    report["reference_apksig"] = checked
    return report


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--jdk", type=Path, required=True)
    ap.add_argument("--apksig", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=ROOT)
    ap.add_argument("--verify-only", action="store_true")
    a = ap.parse_args()
    jar = a.apksig.resolve()
    require(sha(jar.read_bytes()) == SIG["JAR_SHA256"] and sha(SOURCE.read_bytes()) == STANDARD_SHA,
            "changed pinned apksig or owned source APK")
    if not a.verify_only:
        require(not any((a.out / n).exists() for n in [*(c[0] for c in CASES), "provenance.json"]),
                "fixture output exists; choose a new directory")
        a.out.mkdir(parents=True, exist_ok=True)
    jdk = a.jdk.resolve() / "bin"
    java, javac, keytool = (shutil.which(t, path=str(jdk)) for t in ("java", "javac", "keytool"))
    require(java and javac and (keytool or a.verify_only), "JDK tools unavailable")
    with tempfile.TemporaryDirectory(prefix="owned-v3-sign-fixture-") as td:
        temp = Path(td)
        run([javac, "--release", "8", "-g:none", "-cp", jar, "-d", temp, ROOT / "ApksigV3Fixture.java"])
        oracle = [java, "-cp", f"{temp}{os.pathsep}{jar}", "ApksigV3Fixture"]
        key = temp / "ephemeral-v3.p12"
        if not a.verify_only:
            run([keytool, "-genkeypair", "-keyalg", "RSA", "-keysize", "2048", "-sigalg", "SHA256withRSA",
                 "-storetype", "PKCS12", "-storepass", "fixture-only", "-keypass", "fixture-only",
                 "-dname", "CN=Owned APK V3 Fixture", "-validity", "365", "-alias", "fixture", "-keystore", key, "-noprompt"])
        records = {}
        for name, case in CASES:
            output = (a.out if a.verify_only else temp) / name
            if not a.verify_only:
                run([*oracle, "sign", case, key, SOURCE, output])
            records[name] = verify(oracle, output, case)
            require(not output.with_suffix(output.suffix + ".idsig").exists(), "unexpected v4 output")
        require(len({r["v3"]["signer_cert_der_sha256"] for r in records.values()}) == 1,
                "fixtures must share the same ephemeral signer")
        report = {"scope": "owned same-D8 signature fixtures, no DEX or Android app execution",
                  "source_apk_sha256": STANDARD_SHA, "apksig": "8.3.2", "apksig_sha256": SIG["JAR_SHA256"],
                  "rotation_configured": False, "archives": records}
        if a.verify_only:
            prior = json.loads((a.out / "provenance.json").read_text(encoding="utf-8-sig"))
            require(report == prior, "reference fixture signature/payload changed")
        else:
            for name, _ in CASES:
                shutil.copyfile(temp / name, a.out / name)
            (a.out / "provenance.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
