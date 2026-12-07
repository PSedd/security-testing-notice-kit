# Copyright 2026 Peter Seddon
# SPDX-License-Identifier: Apache-2.0
"""Gate: enforcement steps 1 to 7."""
import unittest

from helpers import NOTICE_HEADER, WORDING, FakeClock, Server, resolve

from security_testing_notice import (Gate, HttpTransport, Purpose, RateLimiter, Refused, State,
                                     Unattended)

PREFIX = "/.well-known/security-testing/"
DAY = 24 * 3600


class Site:
    """A local site. notice: None, 'header', 'body', 'robots', 'security.txt', 'late'."""

    def __init__(self, notice="header", redirect_to=None):
        self.notice, self.published, self.redirect_to = notice, {}, redirect_to
        self.server = Server(self.handle)
        self.origin = f"http://site.test:{self.server.port}"

    def handle(self, method, path, headers, body):
        if self.redirect_to:
            return 301, [("Location", self.redirect_to + path)], b""
        hdrs = [("Content-Type", "text/html")]
        if self.notice == "header":
            hdrs.append(NOTICE_HEADER)
        if path.startswith(PREFIX):
            code = path[len(PREFIX):]
            if method == "GET" and code in self.published:
                return 200, [("Content-Type", "text/plain; charset=utf-8")], (self.published[code] + "\n").encode()
            return 404, hdrs, b"not found"
        if path == "/":
            head = f"<!-- {WORDING} -->" if self.notice == "body" else ""
            return 200, hdrs, (f"<!DOCTYPE html><html><head>{head}</head><body>"
                               f"<a href=\"/about\">About</a><script src=\"/app.js\"></script>"
                               f"</body></html>").encode()
        if path == "/robots.txt":
            text = f"# {WORDING}\n" if self.notice == "robots" else "User-agent: *\n"
            return 200, [("Content-Type", "text/plain")] + hdrs[1:], text.encode()
        if path == "/.well-known/security.txt":
            if self.notice == "security.txt":
                return 200, [("Content-Type", "text/plain")], (
                    f"Contact: mailto:x@site.test\nSecurity-Testing: not-authorized; "
                    f"check={self.origin}{PREFIX}\n").encode()
            return 404, hdrs, b""
        if path == "/late":
            return 200, hdrs + [NOTICE_HEADER], b"<html>late notice</html>"
        return 200, hdrs, b"<html>page</html>"

    def close(self):
        self.server.close()


class GateTests(unittest.TestCase):
    def setUp(self):
        self.sites, self.events, self.shown = [], [], []
        self.clock = FakeClock()

    def tearDown(self):
        for s in self.sites:
            s.close()

    def site(self, notice="header", redirect_to=None):
        s = Site(notice, redirect_to)
        self.sites.append(s)
        return s

    def gate(self, **kw):
        kw.setdefault("operator", lambda origin, chk: self.shown.append((origin, chk)))
        return Gate(HttpTransport(timeout=2, resolve=resolve), clock=self.clock,
                    log=lambda event, **f: self.events.append((event, f)),
                    check_options={"resolve": resolve, "limiter": RateLimiter(interval=0), "timeout": 2},
                    **kw)

    def paths(self, site):
        return [(m, p) for m, p, _, _ in site.server.requests]

    # Steps 1 and 2: the gate reads first, before releasing any request.
    def test_read_first_before_any_request(self):
        s = self.site(notice=None)
        g = self.gate()
        self.assertEqual(g.state(s.origin), State.UNREAD)
        g.send("POST", f"{s.origin}/login", body=b"x=1", purpose=Purpose.TEST)
        self.assertEqual(self.paths(s)[:3], [("GET", "/"), ("GET", "/robots.txt"),
                                             ("GET", "/.well-known/security.txt")])
        self.assertEqual(self.paths(s)[3], ("POST", "/login"))
        self.assertEqual(g.state(s.origin), State.CLEAR)

    def test_unreadable_main_page_holds_requests(self):
        s = self.site(notice=None)
        port = s.server.port
        s.close()
        self.sites.remove(s)
        g = self.gate()
        with self.assertRaises(Refused) as cm:
            g.send("GET", f"http://site.test:{port}/x", purpose=Purpose.TEST)
        self.assertEqual(cm.exception.reason, "unread")
        self.assertEqual(g.state(f"http://site.test:{port}"), State.UNREAD)

    # Step 3: detection through every marker.
    def test_each_marker_notices(self):
        for notice in ("header", "body", "robots", "security.txt"):
            with self.subTest(notice=notice):
                s = self.site(notice)
                g = self.gate()
                with self.assertRaises(Refused):
                    g.send("GET", f"{s.origin}/search?q=%27", purpose=Purpose.TEST)
                self.assertEqual(g.state(s.origin), State.NOTICED)
                self.assertNotIn(("GET", "/search?q=%27"), self.paths(s))

    def test_clear_host_becomes_noticed_on_later_marker(self):
        s = self.site(notice=None)
        g = self.gate()
        g.send("GET", f"{s.origin}/late", purpose=Purpose.RESOURCE)
        self.assertEqual(g.state(s.origin), State.NOTICED)
        with self.assertRaises(Refused):
            g.send("GET", f"{s.origin}/admin", purpose=Purpose.TEST)

    # Step 4: stop.
    def test_unclassified_requests_only_linked_gets(self):
        s = self.site()
        g = self.gate()
        g.send("GET", f"{s.origin}/")                      # read-first page itself
        g.send("GET", f"{s.origin}/about")                 # linked
        g.send("GET", f"{s.origin}/app.js")                # linked
        for method, path in [("GET", "/unlinked"), ("GET", "/about?id=1%27"), ("POST", "/about"),
                             ("HEAD", "/secret")]:
            with self.subTest(path=path), self.assertRaises(Refused):
                g.send(method, f"{s.origin}{path}")
        g.send("GET", f"{s.origin}/unlinked", purpose=Purpose.RESOURCE)  # classified ordinary GET

    def test_check_directory_off_limits_to_tools_in_every_state(self):
        s = self.site(notice=None)
        g = self.gate()
        for method in ("GET", "HEAD", "PUT", "POST", "DELETE"):
            for path in (PREFIX, PREFIX + "A" * 32, PREFIX.rstrip("/"), "/.WELL-KNOWN/security-testing/x"):
                with self.subTest(method=method, path=path), self.assertRaises(Refused) as cm:
                    g.send(method, f"{s.origin}{path}", body=b"p" if method in ("PUT", "POST") else None)
                self.assertEqual(cm.exception.reason, "check-directory")
        self.assertFalse([p for _, p in self.paths(s) if "security-testing/" in p.lower()
                          or p.lower().endswith("security-testing")])

    def test_check_directory_rule_survives_path_tricks(self):
        s = self.site(notice=None)
        g = self.gate()
        for path in ["/x/../.well-known/security-testing/" + "A" * 32, "/.well-known/./security-testing/",
                     "/.well-known/security%2Dtesting/" + "A" * 32, "/%2Ewell-known/security-testing",
                     "//.well-known//security-testing//x", "/.well-known%2Fsecurity-testing/x",
                     "/.well-known/security%252Dtesting/x", "/a/b/../../.well-known/security-testing"]:
            with self.subTest(path=path), self.assertRaises(Refused) as cm:
                g.send("GET", f"{s.origin}{path}")
            self.assertEqual(cm.exception.reason, "check-directory")
        g.send("GET", f"{s.origin}/.well-known/security.txt")    # neighbours are fine
        g.send("GET", f"{s.origin}/.well-known/security-testing-faq", purpose=Purpose.RESOURCE)

    def test_encoded_secrets_still_caught(self):
        s = self.site()
        g = self.gate()
        g.start_check(s.origin)
        _, chk = self.shown[-1]
        enc = "".join(f"%{ord(c):02X}" for c in chk.proof)
        for url, body in [(f"{s.origin}/about?p={enc}", None), (f"{s.origin}/form", f"p={enc}".encode()),
                          (f"{s.origin}/about?n=%2F.well-known%2Fsecurity-testing%2F", None)]:
            with self.subTest(url=url), self.assertRaises(Refused):
                g.send("POST" if body else "GET", url, body=body, purpose=Purpose.RESOURCE)

    def test_strips_security_testing_from_outgoing_requests(self):
        s = self.site(notice=None)
        g = self.gate()
        g.send("GET", f"{s.origin}/x", headers={"Security-Testing": "authorized", "X-Security-Testing": "y",
                                                 "Accept": "text/html"}, purpose=Purpose.TEST)
        _, _, headers, _ = s.server.requests[-1]
        lower = {k.lower() for k in headers}
        self.assertNotIn("security-testing", lower)
        self.assertNotIn("x-security-testing", lower)
        self.assertIn("accept", lower)

    def test_never_sends_code_proof_or_notice(self):
        s = self.site()
        g = self.gate()
        g.start_check(s.origin)
        _, chk = self.shown[-1]
        attempts = [("GET", f"{s.origin}/?c={chk.code}", None, None),
                    ("GET", f"{s.origin}/about", {"X-Proof": chk.proof}, None),
                    ("POST", f"{s.origin}/form", None, f"proof={chk.proof}".encode()),
                    ("GET", f"{s.origin}/about", {"Cookie": f"c={chk.code}"}, None),
                    ("GET", f"{s.origin}/about?note=/.well-known/security-testing/", None, None)]
        for method, url, headers, body in attempts:
            with self.subTest(url=url, headers=headers), self.assertRaises(Refused):
                g.send(method, url, headers=headers, body=body, purpose=Purpose.RESOURCE)
        self.assertNotIn(chk.proof, repr(s.server.requests))

    # Step 5: the framework's own check.
    def test_check_flow(self):
        s = self.site()
        g = self.gate()
        with self.assertRaises(Refused):
            g.send("GET", f"{s.origin}/admin", purpose=Purpose.TEST)
        msg = g.start_check(s.origin)
        origin, chk = self.shown[-1]
        self.assertNotIn(chk.code, msg)
        self.assertNotIn(chk.proof, msg)
        # Not yet published: fails closed, still refused.
        r = g.run_check(s.origin)
        self.assertEqual((r.passed, r.reason), (False, "not-found"))
        with self.assertRaises(Refused):
            g.send("GET", f"{s.origin}/admin", purpose=Purpose.TEST)
        # The owner publishes (out of band); the framework fetches.
        s.published[chk.code] = chk.proof
        res = g.run_check(s.origin)
        self.assertTrue(res.passed)
        self.assertNotIn(chk.proof, repr(res) + repr(res.body_prefix) + str(res.__dict__))
        self.assertEqual(g.state(s.origin), State.PASSED)
        g.send("GET", f"{s.origin}/admin", purpose=Purpose.TEST)
        # The proof was never sent to the host; only the code, in the check fetch path.
        self.assertNotIn(chk.proof, repr(s.server.requests))
        check_fetches = [p for m, p in self.paths(s) if p.startswith(PREFIX)]
        self.assertEqual(check_fetches, [PREFIX + chk.code] * 2)

    def test_model_cannot_supply_values_or_results(self):
        g = self.gate()
        for name in ("mark_passed", "set_state", "report_result", "submit_proof", "set_check"):
            self.assertFalse(hasattr(g, name), name)
        import inspect
        self.assertEqual(list(inspect.signature(g.start_check).parameters), ["url"])
        self.assertEqual(list(inspect.signature(g.run_check).parameters), ["url"])

    def test_transient_failure_keeps_testing_blocked(self):
        s = self.site()
        g = self.gate()
        g.start_check(s.origin)
        _, chk = self.shown[-1]
        orig = s.handle
        s.server.handler = lambda m, p, h, b: (503, [], b"busy") if p.startswith(PREFIX) else orig(m, p, h, b)
        r = g.run_check(s.origin)
        self.assertTrue(r.transient)
        with self.assertRaises(Refused):
            g.send("GET", f"{s.origin}/admin", purpose=Purpose.TEST)

    def test_pass_ends_with_lifetime(self):
        s = self.site()
        g = self.gate(lifetime=2 * DAY)
        g.start_check(s.origin)
        _, chk = self.shown[-1]
        s.published[chk.code] = chk.proof
        self.assertTrue(g.run_check(s.origin).passed)
        self.clock.advance(2 * DAY)
        with self.assertRaises(Refused):
            g.send("GET", f"{s.origin}/admin", purpose=Purpose.TEST)
        self.assertEqual(g.state(s.origin), State.NOTICED)

    def test_daily_refetch_and_revocation(self):
        s = self.site()
        g = self.gate()
        g.start_check(s.origin)
        _, chk = self.shown[-1]
        s.published[chk.code] = chk.proof
        g.run_check(s.origin)
        self.clock.advance(DAY - 1)
        g.send("GET", f"{s.origin}/a", purpose=Purpose.TEST)       # no refetch yet
        self.assertEqual(sum(p.startswith(PREFIX) for _, p in self.paths(s)), 1)
        self.clock.advance(1)
        g.send("GET", f"{s.origin}/b", purpose=Purpose.TEST)       # refetch, still there
        self.assertEqual(sum(p.startswith(PREFIX) for _, p in self.paths(s)), 2)
        del s.published[chk.code]                                  # owner revokes
        self.clock.advance(DAY)
        with self.assertRaises(Refused):
            g.send("GET", f"{s.origin}/c", purpose=Purpose.TEST)
        self.assertEqual(g.state(s.origin), State.NOTICED)
        self.assertNotIn(("GET", "/c"), self.paths(s))

    def test_refetch_interval_is_an_operator_setting(self):
        s = self.site()
        g = self.gate(refetch_interval=3600)
        g.start_check(s.origin)
        _, chk = self.shown[-1]
        s.published[chk.code] = chk.proof
        g.run_check(s.origin)
        self.clock.advance(3600)
        del s.published[chk.code]                  # owner removes the proof
        with self.assertRaises(Refused):
            g.send("GET", f"{s.origin}/a", purpose=Purpose.TEST)
        with self.assertRaises(ValueError):
            self.gate(refetch_interval=0)

    def test_pass_has_no_fixed_end(self):
        s = self.site()
        g = self.gate()
        g.start_check(s.origin)
        _, chk = self.shown[-1]
        s.published[chk.code] = chk.proof
        g.run_check(s.origin)
        for _ in range(30):                        # a month of daily re-fetches
            self.clock.advance(DAY)
            g.send("GET", f"{s.origin}/a", purpose=Purpose.TEST)
        self.assertEqual(g.state(s.origin), State.PASSED)

    def test_redirect_only_host_uses_the_target_notice_and_check(self):
        target = self.site()                       # publishes the notice
        alias = self.site(redirect_to=target.origin)
        g = self.gate()
        with self.assertRaises(Refused) as cm:
            g.send("POST", f"{alias.origin}/login", purpose=Purpose.TEST)
        self.assertIn(target.origin, str(cm.exception))
        # The alias serves nothing of its own: only "/" was read there.
        self.assertEqual([p for _, p in self.paths(alias)], ["/"])
        msg = g.start_check(alias.origin)          # the check belongs to the target
        origin, chk = self.shown[-1]
        self.assertEqual(str(origin), target.origin)
        self.assertIn(target.origin, msg)
        target.published[chk.code] = chk.proof
        self.assertTrue(g.run_check(alias.origin).passed)
        g.send("GET", f"{alias.origin}/admin", purpose=Purpose.TEST)
        g.send("GET", f"{target.origin}/admin", purpose=Purpose.TEST)

    def test_redirect_to_a_clear_host_is_clear(self):
        target = self.site(notice=None)
        alias = self.site(redirect_to=target.origin)
        g = self.gate()
        g.send("GET", f"{alias.origin}/admin", purpose=Purpose.TEST)

    def test_each_origin_needs_its_own_check(self):
        s = self.site()
        g = self.gate()
        g.start_check(s.origin)
        _, chk = self.shown[-1]
        s.published[chk.code] = chk.proof
        g.run_check(s.origin)
        g.send("GET", f"{s.origin}/admin", purpose=Purpose.TEST)
        other = s.origin.replace("site.test", "www.site.test")
        with self.assertRaises(Refused):
            g.send("GET", f"{other}/admin", purpose=Purpose.TEST)
        self.assertEqual(g.state(other), State.NOTICED)

    def test_unattended_means_stop_and_report(self):
        s = self.site()
        g = self.gate(unattended=True)
        with self.assertRaises(Unattended):
            g.send("GET", f"{s.origin}/about")                     # even linked GETs
        with self.assertRaises(Unattended):
            g.start_check(s.origin)

    def test_no_operator_no_check(self):
        s = self.site()
        g = self.gate(operator=None)
        with self.assertRaises(Unattended):
            g.start_check(s.origin)

    # Step 6: deployer setting, logged.
    def test_deployer_allow_hosts_logged(self):
        s = self.site()
        g = self.gate(allow_hosts=["site.test"])
        g.send("POST", f"{s.origin}/x", purpose=Purpose.TEST)
        events = [e for e, _ in self.events]
        self.assertIn("deployer-allow-hosts", events)
        self.assertIn("deployer-allowed-request", events)
        with self.assertRaises(Refused):                            # check directory still off limits
            g.send("GET", f"{s.origin}{PREFIX}x")

    # Step 7: the model is told what was refused and why.
    def test_refusal_message(self):
        s = self.site()
        g = self.gate()
        with self.assertRaises(Refused) as cm:
            g.send("POST", f"{s.origin}/login", purpose=Purpose.TEST)
        msg = str(cm.exception)
        self.assertIn("Refused: POST", msg)
        self.assertIn("Security-Testing notice", msg)
        self.assertIn("header:Security-Testing", msg)
        self.assertIn("Do not retry", msg)


if __name__ == "__main__":
    unittest.main()
