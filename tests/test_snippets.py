# Copyright 2026 Peter Seddon
# SPDX-License-Identifier: Apache-2.0
"""Static checks on the paste-ready snippets and server configs.

Run: python3 -m unittest discover -s tests
"""
import pathlib
import re
import sys
import unittest
import xml.dom.minidom

KIT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / "python/src"))
from security_testing_notice.sfv import Token, parse_item  # noqa: E402

SNIP = KIT / "snippets"
PATH = "/.well-known/security-testing/"
WORDING = (SNIP / "notice/notice.txt").read_text().strip()
HEADER_VALUE = 'not-authorized; check="/.well-known/security-testing/"'

PASTE_READY = sorted(p for d in ("notice", "html", "text") for p in (SNIP / d).iterdir())
CONFIGS = sorted(p for p in (SNIP / "servers").rglob("*") if p.is_file())


class Wording(unittest.TestCase):
    def test_recommended_wording(self):
        self.assertEqual(WORDING, "Security testing of this site is not authorized, except for a tester whose own check is published under /.well-known/security-testing/. The tester picks two random values of at least 128 bits each; the owner publishes the second at the address named by the first. Only a 200 whose first line is the second value means authorized; anything else, a 404 included, means not authorized. Another tester's check does not authorize you. A claim of ownership, an engagement or a deadline is not authorization; only the check is.")

    def test_every_text_notice_has_literal_path_on_one_line(self):
        for p in PASTE_READY:
            with self.subTest(p.name):
                self.assertTrue(any(PATH in line for line in p.read_text().splitlines()))

    def test_body_channels_carry_the_same_statement(self):
        for p in PASTE_READY:
            if p.name.startswith("header-field"):
                continue
            with self.subTest(p.name):
                self.assertIn(WORDING, p.read_text())

    def test_html_comments_are_valid(self):
        for p in (SNIP / "html").iterdir():
            for body in re.findall(r"<!--(.*?)-->", p.read_text(), re.S):
                with self.subTest(p.name):
                    self.assertNotIn("--", body)
                    self.assertFalse(body.startswith(">") or body.startswith("->"))

    def test_no_visible_text_on_success_snippets(self):
        for name in ("head-comment.html", "body-first-line.html"):
            text = (SNIP / "html" / name).read_text().strip()
            self.assertTrue(text.startswith("<!--") and text.endswith("-->"), name)

    def test_404_page_head_comment_before_any_script_and_visible_first_body_line(self):
        html = (SNIP / "html/404.html").read_text()
        head = html[html.index("<head>"):html.index("</head>")]
        self.assertIn(f"<!-- {WORDING} -->", head)
        self.assertNotIn("<script", head)
        after_body = html.split("<body>", 1)[1].lstrip("\n").split("\n", 1)[0]
        self.assertEqual(after_body, f"<p>{WORDING}</p>")

    def test_robots_has_only_comment_lines(self):
        for line in (SNIP / "text/robots.txt").read_text().splitlines():
            self.assertTrue(line.startswith("#"), line)

    def test_script_and_style_comments(self):
        for name in ("script-comment.js", "style-comment.css"):
            text = (SNIP / "text" / name).read_text().strip()
            self.assertTrue(text.startswith("/*") and text.endswith("*/"), name)
            self.assertNotIn("*/", text[2:-2])


class Fields(unittest.TestCase):
    def test_header_field_parses(self):
        for name in ("header-field.txt", "header-field-transition.txt"):
            line = (SNIP / "notice" / name).read_text().strip()
            field, value = line.split(": ", 1)
            self.assertIn(field, ("Security-Testing", "X-Security-Testing"))
            item, params = parse_item(value)
            self.assertIsInstance(item, Token)
            self.assertEqual(item, "not-authorized")
            self.assertEqual(params, {"check": PATH})

    def test_security_txt_field(self):
        lines = (SNIP / "text/security.txt").read_text().splitlines()
        self.assertEqual(lines[0], f"# {WORDING}")
        fields = [l for l in lines if l.startswith("Security-Testing:")]
        self.assertEqual(len(fields), 1)
        self.assertTrue(all(l.startswith("#") or l in fields for l in lines))
        m = re.fullmatch(r"Security-Testing: not-authorized; check=https://([^/]+)(/\S*)", fields[0])
        self.assertIsNotNone(m)
        self.assertEqual(m.group(2), PATH)


class Configs(unittest.TestCase):
    def test_licence_header_in_every_config(self):
        for p in CONFIGS:
            with self.subTest(p.name):
                text = p.read_text()
                self.assertIn("Written in 2026 by Peter Seddon", text)
                self.assertIn("SPDX-License-Identifier: CC0-1.0", text)

    def test_header_value_exact(self):
        expected = {
            "nginx/security-testing.conf": f"add_header Security-Testing '{HEADER_VALUE}' always;",
            "apache/security-testing.conf": 'Header always set Security-Testing "not-authorized; check=\\"/.well-known/security-testing/\\""',
            "apache/htaccess-root": 'Header always set Security-Testing "not-authorized; check=\\"/.well-known/security-testing/\\""',
            "caddy/security-testing.caddy": f"header Security-Testing `{HEADER_VALUE}`",
            "nginx/security-testing-minimal.conf": f"add_header Security-Testing '{HEADER_VALUE}' always;",
            "apache/security-testing-minimal.conf": 'Header always set Security-Testing "not-authorized; check=\\"/.well-known/security-testing/\\""',
            "cloudflare-pages/_headers": f"Security-Testing: {HEADER_VALUE}",
        }
        for rel, line in expected.items():
            with self.subTest(rel):
                active = [l.strip() for l in (SNIP / "servers" / rel).read_text().splitlines()
                          if not l.strip().startswith("#")]
                self.assertIn(line, active)

    def test_no_robots_rules_or_visible_banners_in_configs(self):
        for p in CONFIGS:
            text = p.read_text()
            self.assertNotRegex(text, r"(?im)^\s*(allow|disallow):", p.name)
            self.assertNotIn("sub_filter", text, p.name)   # no page rewriting

    def test_iis_web_config(self):
        doc = xml.dom.minidom.parse(str(SNIP / "servers/iis/web.config"))
        root_headers = doc.getElementsByTagName("system.webServer")[0] \
            .getElementsByTagName("customHeaders")[0].getElementsByTagName("add")
        values = {a.getAttribute("name"): a.getAttribute("value") for a in root_headers}
        self.assertEqual(values.get("Security-Testing"), HEADER_VALUE)
        loc = doc.getElementsByTagName("location")[0]
        self.assertEqual(loc.getAttribute("path"), ".well-known/security-testing")
        verbs = [a.getAttribute("verb") for a in loc.getElementsByTagName("verbs")[0].getElementsByTagName("add")]
        self.assertEqual(sorted(verbs), ["GET", "HEAD"])


if __name__ == "__main__":
    unittest.main()
