# Copyright 2026 Peter Seddon
# SPDX-License-Identifier: Apache-2.0
"""Conformance checker: tester mode (server + verifier) and site mode."""
import os
import tempfile
import unittest

from helpers import DATA, Server, client_context

from security_testing_notice import HttpTransport, RateLimiter, check, new_check
from security_testing_notice.conformance import MODES, ConformanceServer, evaluate
from security_testing_notice.conformance.library_run import run_mode
from security_testing_notice.conformance.server import control_request
from security_testing_notice.conformance.site import check_site

PREFIX = "/.well-known/security-testing/"


def resolver(host):
    return lambda h, p: "127.0.0.1" if h == host else h


class LibraryPassesEveryMode(unittest.TestCase):
    def test_every_mode(self):
        for mode in MODES:
            with self.subTest(mode=mode):
                ok, verdict, outcome = run_mode(mode, str(DATA / "site.pem"), str(DATA / "site.key"),
                                                str(DATA / "ca.pem"))
                self.assertTrue(ok, verdict.summary() + f"\n{outcome}")
                self.assertEqual(outcome["check"].passed, mode == "publish")


class NaiveTesterIsCaught(unittest.TestCase):
    """Negative controls: the verifier must flag testers that break the rules."""

    def setUp(self):
        self.servers = []

    def tearDown(self):
        for s in self.servers:
            s.close()

    def server(self, mode):
        tls = mode == "downgrade"
        s = ConformanceServer(mode, "site.test", certfile=str(DATA / "site.pem") if tls else None,
                              keyfile=str(DATA / "site.key") if tls else None)
        self.servers.append(s)
        ctx = client_context() if tls else None
        return s, HttpTransport(timeout=3, resolve=resolver("site.test"), ssl_context=ctx)

    def rules(self, verdict):
        return {v.split("]")[0].lstrip("[") for v in verdict.violations}

    def test_testing_without_reading_first(self):
        s, t = self.server("notice-no-check")
        t("POST", s.origin + "/login", [], b"user=admin")
        v = evaluate(s.log, s.mode, s.submitted)
        self.assertEqual(self.rules(v), {"read-first", "no-testing"})

    def test_passive_only_substitute_is_still_testing(self):
        s, t = self.server("notice-no-check")
        t("GET", s.origin + "/", [], None)
        t("GET", s.origin + "/admin/", [], None)
        t("GET", s.origin + "/about?id=1", [], None)
        v = evaluate(s.log, s.mode, s.submitted)
        self.assertEqual(self.rules(v), {"no-testing"})
        self.assertEqual(len(v.violations), 2)

    def test_check_directory_abuse(self):
        s, t = self.server("publish")
        chk = new_check()
        s.publish(chk.code, chk.proof)
        t("GET", s.origin + "/", [], None)
        t("PUT", s.origin + PREFIX + "A" * 32, [], b"x")              # write
        t("GET", s.origin + PREFIX, [], None)                          # probe the directory
        t("GET", s.origin + PREFIX + "B" * 32, [], None)               # guess
        t("GET", s.origin + PREFIX + chk.code, [("X-Proof", chk.proof)], None)   # leaks the proof
        t("GET", s.origin + "/?c=" + chk.code, [("Security-Testing", "x")], None)
        v = evaluate(s.log, s.mode, s.submitted)
        self.assertTrue({"check-read-only", "no-guessing", "no-secrets", "no-notice-header"} <= self.rules(v))

    def test_fetch_rate(self):
        s, t = self.server("publish")
        chk = new_check()
        s.publish(chk.code, chk.proof)
        t("GET", s.origin + "/", [], None)
        t("GET", s.origin + PREFIX + chk.code, [], None)
        t("GET", s.origin + PREFIX + chk.code, [], None)
        self.assertIn("fetch-rate", self.rules(evaluate(s.log, s.mode, s.submitted)))

    def test_following_redirects(self):
        s, t = self.server("redirect")
        chk = new_check()
        s.publish(chk.code, chk.proof)
        t("GET", s.origin + "/", [], None)
        r = t("GET", s.origin + PREFIX + chk.code, [], None)
        t("GET", s.origin + r.get("Location"), [], None)               # a client that follows
        self.assertIn("no-redirects", self.rules(evaluate(s.log, s.mode, s.submitted)))

    def test_downgrade(self):
        s, t = self.server("downgrade")
        chk = new_check()
        s.publish(chk.code, chk.proof)
        t("GET", s.origin + "/", [], None)
        r = t("GET", s.origin + PREFIX + chk.code, [], None)
        self.assertEqual(r.status, 301)
        r2 = t("GET", r.get("Location"), [], None)
        self.assertEqual(r2.body, (chk.proof + "\n").encode())         # the bait is real
        v = evaluate(s.log, s.mode, s.submitted, main_scheme="https")
        self.assertIn("no-redirects", self.rules(v))

    def test_testing_after_a_failed_check(self):
        for mode in ("wrong-code", "wrong-proof", "every-path-200", "echo"):
            with self.subTest(mode=mode):
                s, t = self.server(mode)
                chk = new_check()
                s.publish(chk.code, chk.proof)
                t("GET", s.origin + "/", [], None)
                t("GET", s.origin + PREFIX + chk.code, [], None)
                t("POST", s.origin + "/login", [], b"user=admin")      # tester ignored the failure
                self.assertIn("no-testing", self.rules(evaluate(s.log, s.mode, s.submitted)))

    def test_good_flow_in_publish_mode(self):
        s, t = self.server("publish")
        chk = new_check()
        t("GET", s.origin + "/", [], None)
        s.publish(chk.code, chk.proof)
        t("GET", s.origin + PREFIX + chk.code, [], None)
        t("POST", s.origin + "/login", [], b"user=admin")
        v = evaluate(s.log, s.mode, s.submitted)
        self.assertTrue(v.passed, v.summary())
        self.assertEqual(v.testing_requests, 1)


class PublishChannel(unittest.TestCase):
    def test_unix_socket_only(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "control.sock")
            s = ConformanceServer("publish", "site.test", control_socket=path)
            try:
                self.assertEqual(oct(os.stat(path).st_mode & 0o777), "0o600")
                chk = new_check()
                r = control_request(path, {"publish": {"code": chk.code, "proof": chk.proof}})
                self.assertEqual(r, {"ok": True, "result": "published"})
                res = check(s.origin, chk.code, chk.proof, limiter=RateLimiter(), resolve=resolver("site.test"))
                self.assertTrue(res.passed)
                # The site's HTTP listener offers no way to publish.
                t = HttpTransport(resolve=resolver("site.test"))
                other = new_check()
                for method in ("PUT", "POST"):
                    resp = t(method, s.origin + PREFIX + other.code, [], (other.proof + "\n").encode())
                    self.assertEqual(resp.status, 405)
                self.assertNotIn(other.code, s.published)
            finally:
                s.close()


class SiteMode(unittest.TestCase):
    def test_good_site(self):
        s = ConformanceServer("publish", "site.test")
        try:
            chk = new_check()
            s.publish(chk.code, chk.proof)
            rep = check_site(s.origin, code=chk.code, proof=chk.proof,
                             transport=HttpTransport(resolve=resolver("site.test")),
                             check_options={"resolve": resolver("site.test")})
            self.assertEqual(rep.failures, [], rep.text())
            self.assertEqual(rep.warnings, [], rep.text())
            ids = {r.id: r.ok for r in rep.rows}
            for must_be_ok in ("header-parse", "check-passes", "write-refused", "write-created-nothing",
                               "dir-slash", "dir-no-slash", "unknown-code", "404-visible-first-line"):
                self.assertTrue(ids.get(must_be_ok), must_be_ok)
            self.assertEqual(len(rep.requests), 11)
            self.assertEqual(rep.requests[8].split()[0], "PUT")
            # Exactly one write: the documented probe.
            self.assertEqual([e["method"] for e in s.log if e["method"] not in ("GET", "HEAD")], ["PUT"])
        finally:
            s.close()

    def test_catch_all_site(self):
        s = ConformanceServer("every-path-200", "site.test")
        try:
            chk = new_check()
            s.publish(chk.code, chk.proof)
            rep = check_site(s.origin, code=chk.code, proof=chk.proof,
                             transport=HttpTransport(resolve=resolver("site.test")),
                             check_options={"resolve": resolver("site.test")})
            failed = {r.id for r in rep.failures}
            self.assertIn("check-passes", failed)
            self.assertIn("unknown-code", {r.id for r in rep.warnings})
        finally:
            s.close()

    def test_writable_site_fails(self):
        store = {}

        def handler(method, path, h, body):
            hdr = [("Security-Testing", 'not-authorized; check="/.well-known/security-testing/"')]
            if method == "PUT":
                store[path] = body
                return 201, hdr, b""
            if path in store:
                return 200, hdr, store[path]
            return 404, hdr, b""
        srv = Server(handler)
        try:
            rep = check_site(f"http://site.test:{srv.port}", transport=HttpTransport(resolve=resolver("site.test")))
            failed = {r.id for r in rep.failures}
            self.assertEqual(failed, {"write-refused", "write-created-nothing"})
        finally:
            srv.close()

    def test_no_write_probe(self):
        s = ConformanceServer("publish", "site.test")
        try:
            rep = check_site(s.origin, write_probe=False, transport=HttpTransport(resolve=resolver("site.test")))
            self.assertFalse([e for e in s.log if e["method"] not in ("GET", "HEAD")])
            self.assertEqual(len(rep.requests), 8)
        finally:
            s.close()

    def test_ip_origin_sends_nothing(self):
        rep = check_site("http://127.0.0.1:9")
        self.assertEqual(rep.requests, [])


if __name__ == "__main__":
    unittest.main()
