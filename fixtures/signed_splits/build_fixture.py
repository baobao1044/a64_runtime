"""Sign or verify only the checked-in manifest-only split test fixtures with Google's apksig."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parent
SPLIT = ROOT.parent / "split"
CASES = (("base_A.apk", "base.apk", "A"),
         ("split_A.apk", "config.arm64_v8a.apk", "A"),
         ("split_B.apk", "config.arm64_v8a.apk", "B"))
JAR_URL = "https://dl.google.com/dl/android/maven2/com/android/tools/build/apksig/8.3.2/apksig-8.3.2.jar"
JAR_SHA256 = "468ee1852fa12461c6629608fe47be70e50f60be7c4744bb7f62ca48e85c0a6c"
JAR_SHA1 = "9125e1bb9607abb6d2d582f6b551360b0258658a"
V2, PADDING, RSA_PKCS1_SHA256 = 0x7109871A, 0x42726577, 0x0103


def require(condition, why):
    if not condition:
        raise RuntimeError(why)


def run(args):
    p = subprocess.run([str(x) for x in args], stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, text=True)
    require(p.returncode == 0, f"{args[0]} exited {p.returncode}: {p.stdout}")
    return p.stdout.strip()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def fields(data, count):
    """Parse a known owned test fixture's expected count of length-prefixed fields."""
    fields, offset = [], 0
    for _ in range(count):
        require(offset + 4 <= len(data), "truncated v2 fixture record length")
        size = struct.unpack_from("<I", data, offset)[0]
        start, end = offset + 4, offset + 4 + size
        require(end <= len(data), "truncated v2 fixture record")
        fields.append(data[start:end])
        offset = end
    require(offset == len(data), "unexpected v2 fixture record")
    return fields


def check_v2_block(raw):
    """Inspect expected signing IDs and DER; actual cryptography is verified by Google apksig."""
    require(128 <= len(raw) <= 65536 and raw[-22:-18] == b"PK\x05\x06", "wrong fixture ZIP layout")
    cd = struct.unpack_from("<I", raw, len(raw) - 6)[0]
    require(32 <= cd <= len(raw) - 22 and raw[cd - 16:cd] == b"APK Sig Block 42",
            "no signing block immediately before the central directory")
    size = struct.unpack_from("<Q", raw, cd - 24)[0]
    start = cd - size - 8
    require(24 <= size and 0 <= start and struct.unpack_from("<Q", raw, start)[0] == size,
            "mismatched signing block size/footer")
    head, tail, pairs = start + 8, cd - 24, {}
    while head < tail:
        require(head + 12 <= tail, "truncated signing block pair header")
        width, block_id = struct.unpack_from("<QI", raw, head)
        end = head + 8 + width
        require(width >= 4 and end <= tail and block_id not in pairs, "invalid signing block pair")
        pairs[block_id] = raw[head + 12:end]
        head = end
    require(set(pairs) in ({V2}, {V2, PADDING}), "unexpected non-v2 signing block")
    if PADDING in pairs:
        require(not any(pairs[PADDING]), "nonzero alignment padding")
    [signers] = fields(pairs[V2], 1)
    [signer] = fields(signers, 1)
    signed_data, signatures, key = fields(signer, 3)
    require(key[:1] == b"0", "expected DER public key")
    [signature] = fields(signatures, 1)
    require(len(signature) == 264 and struct.unpack_from("<I", signature)[0] == RSA_PKCS1_SHA256
            and len(fields(signature[4:], 1)[0]) == 256, "unexpected RSA-2048 signature shape/algorithm")
    # The pinned official 8.3.2 signer writes an extra empty length-prefixed field.
    # Inspect its exact form; the cryptographic verification covers the original bytes.
    digests, certs, attrs, trailer = fields(signed_data, 4)
    [entry] = fields(digests, 1)
    require(len(entry) == 40 and struct.unpack_from("<I", entry)[0] == RSA_PKCS1_SHA256
            and len(fields(entry[4:], 1)[0]) == 32, "unexpected SHA-256 digest/algorithm")
    [cert] = fields(certs, 1)
    require(cert[:1] == b"0" and not attrs and not trailer, "unexpected v2 certificate/attributes/trailer")
    return {"v2_algorithm_id": "0x0103", "signer_cert_der_sha256": sha(cert),
            "signed_data_empty_length_prefixed_tail": True}


def check_one(oracle, path, source):
    raw = path.read_bytes()
    record = check_v2_block(raw)
    ref = run([*oracle, "verify", path])
    found = re.fullmatch(r"v2-only rsa2048 cert_sha256=([0-9a-f]{64}) warnings=(\d+)", ref)
    require(found and found[1] == record["signer_cert_der_sha256"], "reference verifier disagreed with DER")
    with zipfile.ZipFile(path) as signed, zipfile.ZipFile(source) as original:
        require(signed.namelist() == original.namelist() == ["AndroidManifest.xml"]
                and signed.testzip() is None and signed.read("AndroidManifest.xml") == original.read("AndroidManifest.xml"),
                "expected unchanged manifest payload and no v1 entries or other archive content")
    require(not path.with_suffix(path.suffix + ".idsig").exists(), "unexpected v4 sidecar")
    return dict(record, apk_sha256=sha(raw), bytes=len(raw), payload_sha256=sha(source.read_bytes()),
                reference_apksig=ref)


def confirms_set(records):
    base, good, foreign = (records[name]["signer_cert_der_sha256"] for name, _, _ in CASES)
    require(base == good and base != foreign, "expected A/A positive and A/B mismatched signer")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--jdk", type=Path, required=True)
    ap.add_argument("--apksig", type=Path, required=True, help="local pinned Google apksig 8.3.2 JAR")
    ap.add_argument("--out", type=Path, default=ROOT, help="fixture output/reference directory")
    ap.add_argument("--verify-only", action="store_true", help="verify a reference set without keys")
    args = ap.parse_args()
    jar = args.apksig.resolve()
    jar_bytes = jar.read_bytes()
    require(sha(jar_bytes) == JAR_SHA256 and hashlib.sha1(jar_bytes).hexdigest() == JAR_SHA1,
            "apksig does not match the pinned official Google sidecars")
    jdk = args.jdk.resolve() / "bin"
    java, javac, keytool = (shutil.which(tool, path=str(jdk)) for tool in ("java", "javac", "keytool"))
    require(java and javac and (keytool or args.verify_only), "JDK tools unavailable")
    if not args.verify_only:
        require(not any((args.out / name).exists() for name in ["provenance.json", *(c[0] for c in CASES)]),
                "refusing to overwrite an existing sample set; choose an empty directory")
        args.out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="owned-split-keys-") as td:
        temp = Path(td)
        run([javac, "--release", "8", "-g:none", "-cp", jar, "-d", temp, ROOT / "ApksigFixture.java"])
        oracle = [java, "-cp", f"{temp}{os.pathsep}{jar}", "ApksigFixture"]
        if not args.verify_only:
            for ident in ("A", "B"):
                run([keytool, "-genkeypair", "-keyalg", "RSA", "-keysize", "2048", "-sigalg", "SHA256withRSA",
                     "-storetype", "PKCS12", "-storepass", "fixture-only", "-keypass", "fixture-only",
                     "-dname", f"CN=Owned APK fixture signer {ident}", "-validity", "365",
                     "-alias", "fixture", "-keystore", temp / f"{ident}.p12", "-noprompt"])
            for name, src, ident in CASES:
                run([*oracle, "sign", temp / f"{ident}.p12", SPLIT / src, temp / name])
        directory = args.out if args.verify_only else temp
        records = {name: check_one(oracle, directory / name, SPLIT / src) for name, src, _ in CASES}
        confirms_set(records)
        report = {"scope": "owned synthetic manifests only, not installable apps", "apksig": "8.3.2",
                  "apksig_url": JAR_URL, "official_sidecar_sha256": JAR_SHA256,
                  "official_sidecar_sha1": JAR_SHA1, "javac": run([javac, "-version"]),
                  "apksig_checked_platform_versions": [24, 27], "archives": records}
        if args.verify_only:
            prior = json.loads((args.out / "provenance.json").read_text(encoding="utf-8-sig"))
            require(prior["archives"] == records, "reference fixture digests/certificates changed")
        else:
            for name, _, _ in CASES:
                shutil.copyfile(directory / name, args.out / name)
            (args.out / "provenance.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
