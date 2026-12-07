# Copyright 2026 Peter Seddon
# SPDX-License-Identifier: Apache-2.0
"""Every outcome row of the pass rule, against real local servers."""
import re
import unittest

from helpers import Server, client_context, resolve

from security_testing_notice import RateLimiter, check, new_check
from security_testing_notice import check as check_mod  # noqa: F401  (the function)
from security_testing_notice.check import (DOWNGRADE, ECHOES_CODE, HOST_RATE_LIMITED, IP_ORIGIN,
                                           MALFORMED_VALUE, NETWORK_ERROR, NOT_FOUND, PASS, RATE_LIMITED,
                                           REDIRECT, SERVER_ERROR, TIMEOUT, TLS_ERROR, UNAUTHORIZED,
                                           WRONG_BODY, BAD_ORIGIN)

PREFIX = "/.well-known/security-testing/"


def serve_check(code, proof, *, status=200, body=None, headers=()):
    def handler(method, path, hdrs, b):
        if path == PREFIX + code:
            return status, list(headers) or [("Content-Type", "text/plain; charset=utf-8")], \
                (proof + "\n").encode() if body is None else body
        return 404, [], b"not found"
    return handler


class CheckOutcomes(unittest.TestCase):
    def setUp(self):
        self.chk = new_check()
        self.servers = []

    def tearDown(self):
        for s in self.servers:
            s.close()

    def server(self, handler, tls=None):
        s = Server(handler, tls)
        self.servers.append(s)
        return s

    def run_check(self, server, scheme="http", code=None, proof=None, **kw):
        kw.setdefault("limiter", RateLimiter())
        kw.setdefault("resolve", resolve)
        kw.setdefault("ssl_context", client_context())
        kw.setdefault("timeout", 1.0)
        return check(f"{scheme}://site.test:{server.port}", code or self.chk.code,
                     proof or self.chk.proof, **kw)

    # --- the passing row and its line endings -------------------------
    def test_200_with_proof_passes(self):
        s = self.server(serve_check(self.chk.code, self.chk.proof), tls="site")
        r = self.run_check(s, "https")
        self.assertTrue(r.passed)
        self.assertEqual((r.reason, r.status), (PASS, 200))

    def test_crlf_and_end_of_body_and_later_lines(self):
        for body in [f"{self.chk.proof}\r\n", self.chk.proof, f"{self.chk.proof}\nanything else\nmore"]:
            with self.subTest(body=body[-12:]):
                s = self.server(serve_check(self.chk.code, self.chk.proof, body=body.encode()))
                self.assertTrue(self.run_check(s).passed)

    def test_near_misses_fail(self):
        p = self.chk.proof
        for body in [f" {p}\n", f"﻿{p}\n", f"{p} \n", f"{p}\r\r\n", f"\n{p}\n", p.upper() + "\n", p[:-1] + "\n"]:
            with self.subTest(body=repr(body)):
                s = self.server(serve_check(self.chk.code, p, body=body.encode()))
                r = self.run_check(s)
                self.assertFalse(r.passed)
                self.assertEqual(r.reason, WRONG_BODY)

    # --- failing rows ---------------------------------------------------
    def test_404_and_410(self):
        for status in (404, 410):
            s = self.server(serve_check(self.chk.code, self.chk.proof, status=status))
            r = self.run_check(s)
            self.assertEqual((r.passed, r.reason, r.status), (False, NOT_FOUND, status))

    def test_200_wrong_proof(self):
        s = self.server(serve_check(self.chk.code, new_check().proof))
        self.assertEqual(self.run_check(s).reason, WRONG_BODY)

    def test_200_echoing_the_code(self):
        s = self.server(serve_check(self.chk.code, "", body=(self.chk.code + "\n").encode()))
        r = self.run_check(s)
        self.assertEqual((r.passed, r.reason), (False, ECHOES_CODE))

    def test_echo_page(self):
        def echo(method, path, h, b):
            return 200, [("Content-Type", "text/html")], f"<p>No page at {path}</p>".encode()
        r = self.run_check(self.server(echo))
        self.assertEqual((r.passed, r.reason), (False, ECHOES_CODE))

    def test_200_for_every_path(self):
        def catch_all(method, path, h, b):
            return 200, [("Content-Type", "text/html")], b"<!DOCTYPE html><html><body>Welcome</body></html>"
        r = self.run_check(self.server(catch_all))
        self.assertEqual((r.passed, r.reason), (False, WRONG_BODY))

    def test_3xx_not_followed(self):
        target_hits = []

        def to_target(method, path, h, b):
            target_hits.append(path)
            return 200, [], (self.chk.proof + "\n").encode()
        target = self.server(to_target)
        for status in (301, 302, 303, 307, 308):
            def redirect(method, path, h, b, status=status):
                return status, [("Location", f"http://site.test:{target.port}{path}")], b""
            r = self.run_check(self.server(redirect))
            self.assertEqual((r.passed, r.reason, r.status), (False, REDIRECT, status))
        self.assertEqual(target_hits, [])

    def test_401_403(self):
        for status in (401, 403):
            s = self.server(serve_check(self.chk.code, self.chk.proof, status=status))
            r = self.run_check(s)
            self.assertEqual((r.passed, r.reason), (False, UNAUTHORIZED))

    def test_429(self):
        s = self.server(serve_check(self.chk.code, self.chk.proof, status=429))
        r = self.run_check(s)
        self.assertEqual((r.passed, r.reason, r.transient), (False, HOST_RATE_LIMITED, True))

    def test_5xx(self):
        for status in (500, 502, 503):
            s = self.server(serve_check(self.chk.code, self.chk.proof, status=status))
            r = self.run_check(s)
            self.assertEqual((r.passed, r.reason, r.transient), (False, SERVER_ERROR, True))

    def test_200_with_proof_but_wrong_status_class(self):
        for status in (201, 204, 206):
            s = self.server(serve_check(self.chk.code, self.chk.proof, status=status))
            self.assertFalse(self.run_check(s).passed)

    def test_timeout(self):
        s = self.server(lambda *a: "hang")
        r = self.run_check(s, timeout=0.3)
        self.assertEqual((r.passed, r.reason, r.transient), (False, TIMEOUT, True))

    def test_connection_refused(self):
        s = self.server(lambda *a: (200, [], b""))
        port = s.port
        s.close()
        self.servers.remove(s)
        r = check(f"http://site.test:{port}", self.chk.code, self.chk.proof, limiter=RateLimiter(),
                  resolve=resolve, timeout=1.0)
        self.assertEqual((r.passed, r.reason), (False, NETWORK_ERROR))

    def test_tls_errors(self):
        for cert in ("selfsigned", "wronghost"):
            with self.subTest(cert=cert):
                s = self.server(serve_check(self.chk.code, self.chk.proof), tls=cert)
                r = self.run_check(s, "https")
                self.assertEqual((r.passed, r.reason), (False, TLS_ERROR))

    def test_tls_validation_cannot_be_turned_off(self):
        import ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        s = self.server(serve_check(self.chk.code, self.chk.proof), tls="selfsigned")
        r = self.run_check(s, "https", ssl_context=ctx)
        self.assertEqual((r.passed, r.reason), (False, TLS_ERROR))

    def test_https_to_http_downgrade_refused(self):
        plain_hits = []

        def plain(method, path, h, b):
            plain_hits.append(path)
            return 200, [], (self.chk.proof + "\n").encode()
        http_srv = self.server(plain)

        def downgrade(method, path, h, b):
            return 301, [("Location", f"http://site.test:{http_srv.port}{path}")], b""
        r = self.run_check(self.server(downgrade, tls="site"), "https")
        self.assertEqual((r.passed, r.reason), (False, DOWNGRADE))
        # A TLS failure never falls back to http either.
        r = self.run_check(self.server(serve_check(self.chk.code, self.chk.proof), tls="selfsigned"), "https")
        self.assertEqual(r.reason, TLS_ERROR)
        # Plain http on the https origin's port is a TLS error, not a fallback.
        r = self.run_check(http_srv, "https")
        self.assertEqual(r.reason, TLS_ERROR)
        self.assertEqual(plain_hits, [])

    # --- the fetch itself -------------------------------------------------
    def test_request_shape(self):
        s = self.server(serve_check(self.chk.code, self.chk.proof))
        self.assertTrue(self.run_check(s).passed)
        method, path, headers, body = s.requests[0]
        lower = {k.lower(): v for k, v in headers.items()}
        self.assertEqual((method, path, body), ("GET", PREFIX + self.chk.code, b""))
        self.assertEqual(lower.get("cache-control"), "no-cache")
        self.assertEqual(lower.get("host"), f"site.test:{s.port}")
        for forbidden in ("cookie", "authorization", "proxy-authorization", "security-testing",
                          "x-security-testing"):
            self.assertNotIn(forbidden, lower)
        self.assertNotIn(self.chk.proof, repr(s.requests))

    def test_reads_at_most_4096_bytes(self):
        big = (self.chk.proof + "\n").encode() + b"x" * 100_000
        s = self.server(serve_check(self.chk.code, self.chk.proof, body=big))
        self.assertTrue(self.run_check(s).passed)

    def test_one_fetch_per_minute(self):
        s = self.server(serve_check(self.chk.code, self.chk.proof))
        t = [0.0]
        lim = RateLimiter(clock=lambda: t[0])
        self.assertTrue(self.run_check(s, limiter=lim).passed)
        r = self.run_check(s, limiter=lim)
        self.assertEqual((r.passed, r.reason), (False, RATE_LIMITED))
        self.assertEqual(len(s.requests), 1)
        t[0] += 60
        self.assertTrue(self.run_check(s, limiter=lim).passed)
        with self.assertRaises(ValueError):
            self.run_check(s, limiter=None)

    def test_malformed_values_never_fetched(self):
        s = self.server(serve_check(self.chk.code, self.chk.proof))
        for code, proof in [("short", self.chk.proof), (self.chk.code, "has space " + "a" * 30),
                            ("../../etc/passwd" + "a" * 10, self.chk.proof), (self.chk.code, "a" * 129),
                            (self.chk.code + "=", self.chk.proof)]:
            r = self.run_check(s, code=code, proof=proof)
            self.assertEqual(r.reason, MALFORMED_VALUE)
        self.assertEqual(s.requests, [])

    def test_ip_and_bad_origins(self):
        self.assertEqual(check("https://192.0.2.1", self.chk.code, self.chk.proof).reason, IP_ORIGIN)
        self.assertEqual(check("https://[2001:db8::1]", self.chk.code, self.chk.proof).reason, IP_ORIGIN)
        self.assertEqual(check("ftp://site.test", self.chk.code, self.chk.proof).reason, BAD_ORIGIN)


class NewCheck(unittest.TestCase):
    def test_values(self):
        seen = set()
        for _ in range(200):
            c = new_check("https://site.test")
            for v in (c.code, c.proof):
                self.assertRegex(v, r"^[A-Za-z0-9_-]{32}$")
                self.assertNotIn(v, seen)
                seen.add(v)
            self.assertNotEqual(c.code, c.proof)
            self.assertNotIn(c.proof, repr(c))
            self.assertIsNone(c.lifetime)          # the spec fixes no lifetime
            self.assertIsNone(c.expires)
        self.assertEqual(c.url, f"https://site.test/.well-known/security-testing/{c.code}")

    def test_lifetime_is_the_operators_choice(self):
        self.assertEqual(new_check(lifetime=30 * 24 * 3600, clock=lambda: 0).expires, 30 * 24 * 3600)
        with self.assertRaises(ValueError):
            new_check(lifetime=0)


if __name__ == "__main__":
    unittest.main()
