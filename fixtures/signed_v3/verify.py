"""Check raw signed SDK data, SPKI, RSA signatures, and chunked content digest independently."""

import hashlib
import json
from pathlib import Path
import runpy
import struct
import zipfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


ROOT = Path(__file__).resolve().parent
BUILD = runpy.run_path(str(ROOT / "build_fixture.py"))
Cursor, single, signing_pairs = (BUILD[k] for k in ("Cursor", "single", "signing_pairs"))
V2, V3 = BUILD["V2"], BUILD["V3"]


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def apk_digest(raw):
    end = len(raw) - 22
    central = struct.unpack_from("<I", raw, end + 16)[0]
    sig_size = struct.unpack_from("<Q", raw, central - 24)[0]
    start = central - sig_size - 8
    tail = bytearray(raw[end:])
    struct.pack_into("<I", tail, 16, start)
    chunks = []
    size = 1 << 20
    for section in (raw[:start], raw[central:end], tail):
        for i in range(0, len(section), size):
            chunk = section[i:i+size]
            chunks.append(hashlib.sha256(b"\xA5" + struct.pack("<I", len(chunk)) + chunk).digest())
    return hashlib.sha256(b"\x5A" + struct.pack("<I", len(chunks)) + b"".join(chunks)).digest()


def rsa_verify(payload, record, expected_digest, v3):
    outer = Cursor(single(single(payload)))
    signed_bytes = outer.lp()
    if v3:
        require([outer.number(), outer.number()] == [24, 2147483647], "unexpected outer SDK")
    sig_record = Cursor(single(outer.lp()))
    require(sig_record.number() == 0x0103, "unexpected installed signing algorithm")
    sig = sig_record.lp()
    sig_record.finish()
    spki = outer.lp()
    outer.finish()
    signed = Cursor(signed_bytes)
    digest_record = Cursor(single(signed.lp()))
    require(digest_record.number() == 0x0103 and digest_record.lp() == expected_digest and
            expected_digest.hex() == record["content_digest_hex"], "recomputed normalized APK digest differs")
    digest_record.finish()
    cert = single(signed.lp())
    require(sha(cert) == record["signer_cert_der_sha256"] and sha(spki) == record["public_key_spki_sha256"],
            "public signer fingerprint differs")
    if v3:
        require([signed.number(), signed.number()] == [24, 2147483647] and signed.lp() == b"",
                "incorrect signed SDK bounds or unexpected v3 attrs")
    else:
        require(single(signed.lp()) == struct.pack("<II", 0xBEEFF00D, 3) and signed.lp() == b"",
                "companion v2 signed stripping attribute differs")
    signed.finish()
    key = x509.load_der_x509_certificate(cert).public_key()
    require(isinstance(key, rsa.RSAPublicKey) and key.key_size == 2048 and
            key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) == spki,
            "certificate and signer embedded key do not match")
    key.verify(sig, signed_bytes, padding.PKCS1v15(), hashes.SHA256())


def main():
    provenance = json.loads((ROOT / "provenance.json").read_text(encoding="utf-8-sig"))
    v3_bodies, members = [], []
    for name, companion in [("v3-only.apk", False), ("v2-v3.apk", True)]:
        path = ROOT / name
        raw = path.read_bytes()
        expected = provenance["archives"][name]
        require(sha(raw) == expected["apk_sha256"], "unexpected fixture SHA")
        pairs = signing_pairs(raw)
        require((V2 in pairs) == companion and [f"0x{id_:08x}" for id_ in pairs] == expected["signing_block_ids"],
                "unexpected signing schemes")
        digest = apk_digest(raw)
        rsa_verify(pairs[V3], expected["v3"], digest, True)
        v3_bodies.append(pairs[V3])
        if companion:
            rsa_verify(pairs[V2], expected["v2"], digest, False)
        with zipfile.ZipFile(path) as z:
            require(z.namelist() == ["AndroidManifest.xml", "classes.dex"] and z.testzip() is None,
                    "unexpected ZIP members")
            members.append({n: z.read(n) for n in z.namelist()})
        print(f"{name}: independent RSA PKCS#1 v1.5 SHA-256 and normalized APK digest verified ({digest.hex()})")
    require(v3_bodies[0] == v3_bodies[1] and members[0] == members[1], "v3 signers or signed member payloads differ")
    print("PASS: both share the exact v3 signer record and payload; only one adds a verified v2 companion")


if __name__ == "__main__":
    main()
