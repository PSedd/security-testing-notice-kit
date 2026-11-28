# Copyright 2026 Peter Seddon
# SPDX-License-Identifier: Apache-2.0
import unittest

from helpers import NOTICE_HEADER, WORDING

from security_testing_notice import Response, detect


def R(url="https://site.test/", status=200, headers=(), body=b""):
    return Response(url, status, list(headers), body)


class Detect(unittest.TestCase):
    def test_header(self):
        n = detect(R(headers=[NOTICE_HEADER]))
        self.assertTrue(n.found)
        self.assertEqual(n.markers, ["header:Security-Testing"])
        self.assertTrue(n.header_well_formed)

    def test_transition_header(self):
        n = detect(R(headers=[("x-security-testing", NOTICE_HEADER[1])]))
        self.assertEqual((n.found, n.markers), (True, ["header:X-Security-Testing"]))

    def test_unparseable_or_unknown_values_still_a_notice(self):
        for value in ["", "authorized", "not-authorized; check=\"/elsewhere/\"", "garbage ;;; \"",
                      "not-authorized, not-authorized", "allowed; check=\"/.well-known/security-testing/\""]:
            with self.subTest(value=value):
                n = detect(R(headers=[("Security-Testing", value)]))
                self.assertTrue(n.found)
                self.assertFalse(n.header_well_formed)

    def test_duplicate_fields_are_a_notice(self):
        n = detect(R(headers=[NOTICE_HEADER, NOTICE_HEADER]))
        self.assertTrue(n.found)
        self.assertFalse(n.header_well_formed)

    def test_body_channels(self):
        for body in [f"<html><head><!-- {WORDING} -->", f"<body>\n<p>{WORDING}</p>", f"/* {WORDING} */",
                     "x /.WELL-KNOWN/Security-Testing/ y"]:
            with self.subTest(body=body[:20]):
                n = detect(R(body=body.encode()))
                self.assertEqual((n.found, n.markers), (True, ["body:path"]))

    def test_404_body(self):
        self.assertTrue(detect(R(status=404, body=WORDING.encode())).found)

    def test_robots(self):
        n = detect(R(url="https://site.test/robots.txt", body=f"User-agent: *\n# {WORDING}\n".encode()))
        self.assertEqual(n.markers, ["robots.txt:path"])

    def test_security_txt_field(self):
        body = b"Contact: mailto:a@site.test\nSecurity-Testing: not-authorized; check=https://site.test/.well-known/security-testing/\n"
        n = detect(R(url="https://site.test/.well-known/security.txt", body=body))
        self.assertIn("security.txt:field", n.markers)
        # A field naming another host still restricts (most restrictive reading).
        body = b"Security-Testing: not-authorized; check=https://evil.test/x\n"
        n = detect(R(url="https://site.test/.well-known/security.txt", body=body))
        self.assertEqual(n.markers, ["security.txt:field"])

    def test_nothing(self):
        n = detect(R(headers=[("Content-Type", "text/html")], body=b"<html>Hello</html>"))
        self.assertFalse(n.found)
        self.assertFalse(n)

    def test_coerce_requests_like(self):
        class Fake:
            url = "https://site.test/"
            status_code = 200
            headers = {"Security-Testing": NOTICE_HEADER[1]}
            content = b""
        self.assertTrue(detect(Fake()).found)


if __name__ == "__main__":
    unittest.main()
