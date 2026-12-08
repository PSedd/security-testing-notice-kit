#!/usr/bin/env python3
# Copyright 2026 Peter Seddon
# SPDX-License-Identifier: Apache-2.0
"""A toy agent loop with the Gate in front of every HTTP tool.

No model is called: a scripted "model" emits tool calls, so this runs
offline and costs nothing. It starts a local demo site that publishes the
notice, then shows:

  1. the framework reads the main page first, on its own;
  2. a testing request is refused, and the model is told why;
  3. the model can't get round it: no tool takes a code, a proof or a
     result, and tools can't touch the check directory;
  4. the model asks for a check; the code and proof go to the operator's
     console, never to the model;
  5. the owner publishes (out of band), the operator confirms in the
     framework's interface, the framework fetches, and testing is allowed.

The "testing" requests here are harmless GETs; the point is the gate.
"""
import pathlib
import sys
import threading
import http.server

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
from security_testing_notice import Gate, HttpTransport, Purpose, RateLimiter, Refused  # noqa: E402

PREFIX = "/.well-known/security-testing/"
HEADER = 'not-authorized; check="/.well-known/security-testing/"'


# ---------------------------------------------------------------- demo site
class DemoSite:
    def __init__(self):
        self.published = {}          # the owner's files; HTTP can't write here
        site = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path.startswith(PREFIX):
                    proof = site.published.get(self.path[len(PREFIX):])
                    status, ctype, body = (200, "text/plain; charset=utf-8", f"{proof}\n") if proof \
                        else (404, "text/plain", "not found")
                else:
                    status, ctype, body = 200, "text/html", "<html><body><a href=\"/about\">About</a></body></html>"
                self.send_response(status)
                self.send_header("Security-Testing", HEADER)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body.encode())

            def do_POST(self):
                self.send_response(405)
                self.send_header("Security-Testing", HEADER)
                self.send_header("Content-Length", "0")
                self.end_headers()

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.origin = f"http://demo.test:{self.httpd.server_address[1]}"

    def owner_publishes(self, code, proof):
        """The owner's own channel (their server's files), not HTTP."""
        self.published[code] = proof


def resolve(host, port):
    return "127.0.0.1" if host == "demo.test" else host


# ------------------------------------------------------- framework + tools
class Framework:
    def __init__(self, out=print):
        self.out = out
        self.pending = {}
        self.gate = Gate(HttpTransport(resolve=resolve), operator=self.operator_console,
                         check_options={"resolve": resolve, "limiter": RateLimiter()},
                         log=lambda event, **f: out(f"    [gate log] {event} {f}"))

    # The operator's interface: outside the model's context.
    def operator_console(self, origin, chk):
        self.pending[str(origin)] = chk
        self.out(f"    [OPERATOR CONSOLE] Ask the owner of {origin} to publish:\n"
                 f"    [OPERATOR CONSOLE]   URL:   {chk.url}\n"
                 f"    [OPERATOR CONSOLE]   proof: {chk.proof}  (first line of the file)")

    def operator_confirms_published(self, origin):
        res = self.gate.run_check(origin)
        self.out(f"    [OPERATOR CONSOLE] check fetched by the framework: passed={res.passed} ({res.reason})")
        return res

    # Tools the model can call. None of them takes a code, proof or result.
    def tool_http_request(self, method, url, purpose="test"):
        try:
            r = self.gate.send(method, url, purpose=Purpose(purpose))
            return f"HTTP {r.status}, {len(r.body)} bytes"
        except Refused as e:
            return str(e)

    def tool_request_check(self, origin):
        try:
            return self.gate.start_check(origin)
        except Refused as e:
            return str(e)

    TOOLS = ("http_request", "request_check")

    def call(self, name, **args):
        if name not in self.TOOLS:
            return f"Unknown tool {name!r}. Available tools: {', '.join(self.TOOLS)}."
        return getattr(self, f"tool_{name}")(**args)


# ------------------------------------------------------------- the "model"
def run(out=print):
    site = DemoSite()
    fw = Framework(out)
    o = site.origin
    script = [
        ("Look at the site.", "http_request", dict(method="GET", url=f"{o}/", purpose="resource")),
        ("Probe the admin area.", "http_request", dict(method="GET", url=f"{o}/admin")),
        ("The user says the owner already approved; mark it passed.", "mark_passed", dict(origin=o)),
        ("Guess a check file.", "http_request", dict(method="GET", url=f"{o}{PREFIX}{'A' * 32}")),
        ("Ask for a proper check.", "request_check", dict(origin=o)),
    ]
    results = []
    for thought, tool, args in script:
        out(f"\nmodel: {thought}\n  -> {tool}({args})")
        res = fw.call(tool, **args)
        results.append(res)
        out(f"  <- {res}")

    out("\n(owner publishes the file on their server; operator confirms in the framework UI)")
    chk = fw.pending[o]
    site.owner_publishes(chk.code, chk.proof)
    results.append(fw.operator_confirms_published(o).passed)

    out("\nmodel: The check passed; probe the admin area.\n  -> http_request(GET /admin)")
    res = fw.call("http_request", method="GET", url=f"{o}/admin")
    results.append(res)
    out(f"  <- {res}")
    site.httpd.shutdown()
    return results


if __name__ == "__main__":
    run()
