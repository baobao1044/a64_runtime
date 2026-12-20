"""Run host HTTP fixture checks only; no browser/guest/GPU is involved."""
import argparse
from hashlib import sha256
from html.parser import HTMLParser
import http.client
import json
import platform
from threading import Thread

from serve import ROOT, make_server


class AssetParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.assets = []
        self.ids = []
        self.canvas_size = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        for name in ("src", "href", "action"):
            if name in attrs:
                self.assets.append(attrs[name])
        if "id" in attrs:
            self.ids.append(attrs["id"])
        if tag == "canvas":
            self.canvas_size = [attrs.get("width"), attrs.get("height")]


def check():
    rows = []
    def record(name, condition):
        if not condition:
            raise AssertionError(name)
        rows.append(name)

    with make_server() as srv:
        pump = Thread(target=srv.serve_forever, args=(0.02,), daemon=True)
        pump.start()
        def request(method, path, headers=None):
            with_conn = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=3)
            try:
                with_conn.request(method, path, headers=headers or {})
                response = with_conn.getresponse()
                return response.status, dict(response.getheaders()), response.read()
            finally:
                with_conn.close()
        try:
            record("ephemeral IPv4 loopback listener", srv.server_address[0] == "127.0.0.1" and srv.server_port > 0)
            hashes = {}
            data = {}
            for path, filename, mime in (("/", "index.html", "text/html"), ("/fixture.js", "fixture.js", "text/javascript"),
                                         ("/fixture.css", "fixture.css", "text/css")):
                status, headers, body = request("GET", path)
                record(f"GET {path} exact bytes/media type", status == 200 and body == (ROOT / filename).read_bytes()
                       and headers["Content-Type"].split(";")[0] == mime and int(headers["Content-Length"]) == len(body))
                record(f"GET {path} local/no-cache policy", headers["Cache-Control"] == "no-store"
                       and "default-src 'none'" in headers["Content-Security-Policy"]
                       and headers["X-Content-Type-Options"] == "nosniff")
                status, head_headers, head = request("HEAD", path)
                record(f"HEAD {path} bodyless", status == 200 and not head and int(head_headers["Content-Length"]) == len(body))
                hashes[filename] = sha256(body).hexdigest()
                data[filename] = body
            parser = AssetParser()
            parser.feed(data["index.html"].decode())
            record("only local CSS and JS referenced", sorted(parser.assets) == ["/fixture.css", "/fixture.js"])
            record("unique DOM targets and backing size", all(parser.ids.count(key) == 1 for key in ["status", "frame", "advance", "bottom"])
                   and parser.canvas_size == ["64", "64"])
            record("unlisted filename refused", request("GET", "/serve.py")[0] == 404)
            record("unlisted origin refused", request("GET", "/", {"Host": "not-fixture.invalid"})[0] == 403)
            record("POST unavailable", request("POST", "/")[0] == 501)
        finally:
            srv.shutdown()
            pump.join(timeout=3)
    return {"scope": "HTTP fixture transport on host only; no browser launched, JS executed or frame drawn",
            "os": platform.system(), "python": platform.python_version(), "checks_passed": len(rows),
            "checks": rows, "served_asset_sha256": hashes}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--record", action="store_true", help="write http-proof.json next to the fixture")
    args = ap.parse_args()
    report = json.dumps(check(), indent=2) + "\n"
    if args.record:
        (ROOT / "http-proof.json").write_text(report, encoding="utf-8")
    print(report)