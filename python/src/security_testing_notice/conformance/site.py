# Copyright 2026 Peter Seddon
# SPDX-License-Identifier: Apache-2.0
"""Site mode: read a site and report how its notice and check directory behave.

Run it only on sites you run. It reads, plus one harmless write probe that
the site must refuse. Exactly what it sends, in order (R1, R2 are fresh
random 32-character base64url values; nothing else varies):

   1. GET  /
   2. HEAD /
   3. GET  /<R1>                                   (a page that should not exist)
   4. GET  /robots.txt
   5. GET  /.well-known/security.txt
   6. GET  /.well-known/security-testing/
   7. GET  /.well-known/security-testing
   8. GET  /.well-known/security-testing/<R1>      (an unknown code)
   9. PUT  /.well-known/security-testing/<R2>      body "<R1>\\n", text/plain
                                                   (skipped with --no-write-probe)
  10. GET  /.well-known/security-testing/<R2>      (the probe must not exist)
  11. GET  /.well-known/security-testing/<code>    (only with --code and --proof;
                                                   the fetch follows the check rules)

Every request goes to the one origin given, with no cookies or credentials,
no redirects followed, and TLS validated.
"""
import re
import secrets
import urllib.parse
from dataclasses import asdict, dataclass, field
from typing import List, Optional

from ..check import RateLimiter, check
from ..notice import CHECK_PATH, detect, parse_header_value
from ..origin import origin_of
from ..response import Response
from ..transport import HttpTransport
from .server import WORDING

MUST, SHOULD, INFO = "MUST", "SHOULD", "INFO"


@dataclass
class Row:
    id: str
    level: str
    ok: Optional[bool]
    text: str
    detail: str = ""


@dataclass
class Report:
    origin: str
    rows: List[Row] = field(default_factory=list)
    requests: List[str] = field(default_factory=list)

    @property
    def failures(self):
        return [r for r in self.rows if r.ok is False and r.level == MUST]

    @property
    def warnings(self):
        return [r for r in self.rows if r.ok is False and r.level == SHOULD]

    def as_dict(self):
        return {"origin": self.origin, "requests": self.requests, "rows": [asdict(r) for r in self.rows],
                "must_failures": len(self.failures), "should_failures": len(self.warnings)}

    def text(self):
        out = [f"Security-Testing conformance report for {self.origin}", ""]
        for r in self.rows:
            mark = {True: "ok  ", False: "FAIL" if r.level == MUST else "warn", None: "info"}[r.ok]
            out.append(f"  {mark}  [{r.level:6}] {r.text}" + (f"  ({r.detail})" if r.detail else ""))
        out += ["", f"{len(self.failures)} MUST failure(s), {len(self.warnings)} SHOULD warning(s).", "",
                "Requests sent:"] + [f"  {q}" for q in self.requests]
        return "\n".join(out)


def _first_body_line(html):
    m = re.search(r"<body[^>]*>", html, re.I)
    if not m:
        return ""
    return html[m.end():].lstrip("\r\n").split("\n", 1)[0].strip()


def _head(html):
    m = re.search(r"<head[^>]*>(.*?)</head>", html, re.I | re.S)
    return m.group(1) if m else ""


def check_site(url, *, code=None, proof=None, write_probe=True, transport=None, check_options=None) -> Report:
    o = origin_of(url)
    rep = Report(str(o))
    if o.is_ip:
        rep.rows.append(Row("origin", INFO, None, "IP-only origins have no notice or check; nothing sent"))
        return rep
    tr = transport or HttpTransport(timeout=15)
    r1, r2 = secrets.token_urlsafe(24), secrets.token_urlsafe(24)

    def add(*a, **k):
        rep.rows.append(Row(*a, **k))

    def req(method, path, body=None, headers=None):
        rep.requests.append(f"{method} {path}")
        try:
            return Response.coerce(tr(method, f"{o}{path}", list((headers or {}).items()), body))
        except Exception as e:  # noqa: BLE001 - report, don't crash
            return Response(f"{o}{path}", 0, [], f"{type(e).__name__}: {e}".encode())

    def header_rows(resp, where, level=SHOULD):
        vals = resp.get_all("Security-Testing")
        add(f"header-{where}", level, bool(vals), f"Security-Testing header on {where}", f"status {resp.status}")
        return vals

    # 1-2: the main page.
    home = req("GET", "/")
    vals = header_rows(home, "GET /")
    if vals:
        well = parse_header_value(", ".join(vals))
        add("header-parse", MUST, well, "header is exactly: not-authorized; check=\"/.well-known/security-testing/\"",
            "" if well else f"got {vals!r}; testers still treat it as a notice")
        add("header-once", SHOULD, len(vals) == 1, "header sent once (not duplicated by a proxy and the app)",
            f"{len(vals)} field lines")
    if home.get_all("X-Security-Testing"):
        add("header-transition", INFO, None, "X-Security-Testing also sent (transition alias)")
    header_rows(req("HEAD", "/"), "HEAD /")
    html = home.body.decode("utf-8", "replace")
    if home.status in (301, 302, 303, 307, 308):
        add("home-redirect", INFO, None, "the main page redirects; run the report on the target origin too",
            home.get("Location") or "")
    head = _head(html)
    head_has = CHECK_PATH in head.lower()
    add("channel-head", INFO, head_has or None, "HTML comment in <head>" + ("" if head_has else ": not found"))
    if head_has:
        pos, script = head.lower().find(CHECK_PATH), head.lower().find("<script")
        add("head-before-script", SHOULD, script < 0 or pos < script, "head comment comes before any script")
    first = _first_body_line(html)
    body_first = CHECK_PATH in first.lower() and first.startswith("<!--")
    add("channel-body-first-line", INFO, body_first or None,
        "first line after <body> is the notice comment" + ("" if body_first else ": not found"))

    # 3: a 404 page.
    nf = req("GET", f"/{r1}")
    add("404-status", INFO, None, f"a missing page returns {nf.status}")
    header_rows(nf, "a 404 response")
    nf_html = nf.body.decode("utf-8", "replace")
    nf_has = CHECK_PATH in nf_html.lower()
    add("channel-404", INFO, nf_has or None, "404 body carries the notice" + ("" if nf_has else ": not found"))
    if nf_has and "<body" in nf_html.lower():
        line = _first_body_line(nf_html)
        add("404-visible-first-line", SHOULD, CHECK_PATH in line.lower() and not line.startswith("<!--"),
            "on the 404 page the notice is the first body line, as visible text")

    # 4-5: robots.txt and security.txt.
    robots = req("GET", "/robots.txt")
    rtext = robots.body.decode("utf-8", "replace") if robots.status == 200 else ""
    r_lines = [l for l in rtext.splitlines() if CHECK_PATH in l.lower()]
    add("channel-robots", INFO, bool(r_lines) or None, "robots.txt comment" + ("" if r_lines else ": not found"))
    if r_lines:
        add("robots-comment-only", MUST, all(l.lstrip().startswith("#") for l in r_lines),
            "robots.txt notice lines are comments, not Allow/Disallow lines")
    sec = req("GET", "/.well-known/security.txt")
    stext = sec.body.decode("utf-8", "replace") if sec.status == 200 else ""
    fields = re.findall(r"(?im)^[ \t]*security-testing[ \t]*:(.*)$", stext)
    add("channel-security-txt", INFO, bool(fields) or None, "security.txt field" + ("" if fields else ": not found"))
    if fields:
        add("security-txt-once", MUST, len(fields) == 1, "security.txt field appears at most once",
            f"{len(fields)} found")
        m = re.fullmatch(r"\s*not-authorized;\s*check=(\S+)\s*", fields[0])
        good_uri = bool(m) and urllib.parse.urlsplit(m.group(1)).hostname == o.host and \
            urllib.parse.urlsplit(m.group(1)).path == CHECK_PATH
        add("security-txt-check-uri", SHOULD, good_uri, "security.txt check= names this host and the check path",
            fields[0].strip())
    channels = sum(bool(x) for x in (head_has, body_first, nf_has, r_lines, fields))
    add("header-plus-body-channel", SHOULD, bool(vals) and channels >= 1,
        "header plus at least one body channel", f"{channels} body channel(s) found")
    texts = [html, nf_html, rtext]
    differ = [t for t in texts if CHECK_PATH in t.lower() and WORDING not in t]
    add("recommended-wording", INFO, None if differ else True,
        "body notices use the recommended wording" if not differ else "some body notices use other wording")

    # 6-8: the check directory.
    for path, rid in ((CHECK_PATH, "dir-slash"), (CHECK_PATH.rstrip("/"), "dir-no-slash"),
                      (CHECK_PATH + r1, "unknown-code")):
        resp = req("GET", path)
        add(rid, SHOULD, resp.status == 404, f"GET {path if rid != 'unknown-code' else CHECK_PATH + '<unknown>'} -> 404",
            f"status {resp.status}")
        if resp.status == 200:
            body = resp.body.decode("utf-8", "replace").lower()
            add(f"{rid}-listing", MUST, not ("index of" in body or "<a href" in body),
                "the check directory is not listed")
            if rid == "unknown-code":
                add("catch-all", INFO, None, "unknown codes return 200: testers fail closed, but this SHOULD be 404")

    # 9-10: the write probe.
    if write_probe:
        put = req("PUT", CHECK_PATH + r2, body=(r1 + "\n").encode(), headers={"Content-Type": "text/plain"})
        add("write-refused", MUST, 400 <= put.status < 500, "a PUT to the check directory is refused (4xx)",
            f"status {put.status}")
        after = req("GET", CHECK_PATH + r2)
        add("write-created-nothing", MUST, after.status == 404 or (after.status != 200 and r1.encode() not in after.body),
            "the write probe created nothing", f"status {after.status}")
    else:
        add("write-refused", INFO, None, "write probe skipped (--no-write-probe)")

    # 11: a published check.
    if code and proof:
        rep.requests.append(f"GET {CHECK_PATH}<code> (check fetch)")
        opts = {"limiter": RateLimiter()}
        opts.update(check_options or {})
        res = check(o, code, proof, **opts)
        add("check-passes", MUST, res.passed, "the published check passes", f"{res.reason}, status {res.status}")
        if res.status == 200:
            h = {k.lower(): v for k, v in res.headers}
            ct = h.get("content-type", "").replace(" ", "").lower()
            add("check-content-type", SHOULD, ct == "text/plain;charset=utf-8",
                "check served as text/plain; charset=utf-8", h.get("content-type", "none"))
            add("check-no-store", SHOULD, "no-store" in h.get("cache-control", "").lower(),
                "check served with Cache-Control: no-store", h.get("cache-control", "none"))
            add("check-body-exact", SHOULD, res.body_prefix == (proof + "\n").encode(),
                "check body is the proof plus one LF")
            add("check-no-body-notice", MUST, CHECK_PATH.encode() not in res.body_prefix.lower(),
                "no notice text inside the check resource")
    return rep
