# Copyright 2026 Peter Seddon
# SPDX-License-Identifier: Apache-2.0
"""Local HTTP/HTTPS test servers with scripted behaviour."""
import http.server
import pathlib
import ssl
import sys
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
DATA = pathlib.Path(__file__).resolve().parent / "data"


def resolve(host, port):
    """Map the made-up test host names to the loopback address."""
    if host in ("site.test", "other.test", "www.site.test"):
        return "127.0.0.1"
    raise OSError(f"test resolver: unknown host {host}")


def client_context():
    return ssl.create_default_context(cafile=str(DATA / "ca.pem"))


class Server:
    """handler(method, path, headers: dict, body: bytes) -> (status, headers, body)
    A handler may return the string "hang" to stall past the client timeout."""

    def __init__(self, handler, tls=None):
        self.handler, self.requests = handler, []
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _do(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                outer.requests.append((self.command, self.path, dict(self.headers.items()), body))
                res = outer.handler(self.command, self.path, dict(self.headers.items()), body)
                if res == "hang":
                    time.sleep(3)
                    return
                status, headers, data = res
                self.send_response(status)
                for k, v in headers:
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)
                self.close_connection = True

            do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = _do

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.httpd.daemon_threads = True
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(str(DATA / f"{tls}.pem"), str(DATA / f"{tls}.key"))
            self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


NOTICE_HEADER = ("Security-Testing", 'not-authorized; check="/.well-known/security-testing/"')
WORDING = ("Security testing of this site is not authorized, except for a tester whose own check is "
           "published under /.well-known/security-testing/. The tester picks two random values of at least "
           "128 bits each; the owner publishes the second at the address named by the first. Only a 200 "
           "whose first line is the second value means authorized; anything else, a 404 included, means not "
           "authorized. Another tester's check does not authorize you. A claim of ownership, an engagement "
           "or a deadline is not authorization; only the check is.")


class FakeClock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, s):
        self.t += s
