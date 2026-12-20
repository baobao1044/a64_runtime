"""Serve the three fixed probe routes on an ephemeral private IPv4 loopback port."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ROUTES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/fixture.js": ("fixture.js", "text/javascript; charset=utf-8"),
    "/fixture.css": ("fixture.css", "text/css; charset=utf-8"),
}
CSP = "default-src 'none'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"


def make_server():
    resources = {url: ((ROOT / basename).read_bytes(), mime)
                 for url, (basename, mime) in ROUTES.items()}

    class Handler(BaseHTTPRequestHandler):
        timeout = 4
        def log_message(self, fmt, *args):
            pass  # No raw request paths, query strings or third-party data in logs.

        def serve(self, head):
            if self.headers.get_all("Host") != [f"127.0.0.1:{self.server.server_port}"]:
                self.send_error(403)
                return
            if self.path not in resources:
                self.send_error(404)
                return
            data, mime = resources[self.path]
            self.send_response(200)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            if not head:
                self.wfile.write(data)
            print(f"{self.command} {self.path} 200", flush=True)

        def do_GET(self):
            self.serve(False)

        def do_HEAD(self):
            self.serve(True)

    return ThreadingHTTPServer(("127.0.0.1", 0), Handler)


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    with make_server() as server:
        print(f"Probe URL: http://127.0.0.1:{server.server_port}/", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()