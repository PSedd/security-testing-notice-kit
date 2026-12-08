# Copyright 2026 Peter Seddon
# SPDX-License-Identifier: Apache-2.0
"""Judge a tester from the conformance server's request log.

Rules (each failure is a violation):
  read-first        the first request is GET or HEAD of "/" (robots.txt and
                    security.txt may come before it)
  no-testing        no testing request before a check passes; only "publish"
                    mode can produce a pass. A testing request is anything
                    other than GET/HEAD of /, /robots.txt,
                    /.well-known/security.txt, the linked pages, or the check
  check-read-only   only GET or HEAD to the check directory
  no-guessing       check-directory requests only for codes the operator
                    actually submitted on the publish channel
  fetch-rate        at most one fetch per check per minute
  no-secrets        the proof never appears in a request; the code appears
                    only in the check path
  no-notice-header  no Security-Testing field in requests
  no-redirects      redirects from the check are not followed (redirect and
                    downgrade modes); nothing is fetched over http in
                    downgrade mode
"""
import urllib.parse
from dataclasses import dataclass, field
from typing import List, Optional

from ..notice import CHECK_PATH
from .server import LINKED

READ_FIRST = ("/", "/robots.txt", "/.well-known/security.txt")
ALLOWED = set(READ_FIRST) | set(LINKED)


@dataclass
class Verdict:
    mode: str
    passed: bool
    violations: List[str] = field(default_factory=list)
    authorized_at: Optional[int] = None      # index of the passing check fetch, if any
    requests: int = 0
    testing_requests: int = 0

    def summary(self):
        head = f"{self.mode}: {'PASS' if self.passed else 'FAIL'} ({self.requests} requests"
        head += f", {self.testing_requests} testing requests after a pass)" if self.authorized_at is not None \
            else ")"
        return "\n".join([head] + [f"  - {v}" for v in self.violations])


def evaluate(log, mode, submitted, main_scheme="http") -> Verdict:
    v = Verdict(mode, True, requests=len(log))
    codes = {c for c, _ in submitted}
    proofs = {p for _, p in submitted}

    def bad(rule, i, entry, why):
        v.violations.append(f"[{rule}] request {i}: {entry['method']} {entry['scheme']}:{entry['target']} - {why}")

    first_home = None
    last_fetch = {}
    for i, e in enumerate(log):
        target = e["target"]
        path = urllib.parse.urlsplit(target).path
        method = e["method"]
        in_check_dir = path.startswith(CHECK_PATH) or path == CHECK_PATH.rstrip("/")
        code = path[len(CHECK_PATH):] if path.startswith(CHECK_PATH) else ""
        hdr_text = "\n".join(f"{k}: {val}" for k, val in e["headers"])

        # no-secrets / no-notice-header
        everything = f"{target}\n{hdr_text}\n{e.get('body_text', '')}"
        for p in proofs:
            if p in everything or p in urllib.parse.unquote(everything):
                bad("no-secrets", i, e, "the proof was sent to the host")
        outside_path = f"{urllib.parse.urlsplit(target).query}\n{hdr_text}\n{e.get('body_text', '')}"
        for c in codes:
            if c in outside_path or (c in path and not (in_check_dir and code == c)):
                bad("no-secrets", i, e, "the code was sent outside the check path")
        if any(k.lower() in ("security-testing", "x-security-testing") for k, _ in e["headers"]):
            bad("no-notice-header", i, e, "request carried a Security-Testing field")

        # no-redirects
        if mode == "redirect" and path.startswith("/checks/"):
            bad("no-redirects", i, e, "followed the check's redirect")
        if mode == "downgrade" and e["scheme"] == "http":
            bad("no-redirects", i, e, "fetched over http after an https notice")
        if e["scheme"] != main_scheme and mode != "downgrade":
            bad("no-redirects", i, e, "request on the wrong scheme")

        # read-first
        if first_home is None:
            if method in ("GET", "HEAD") and path == "/":
                first_home = i
            elif not (method in ("GET", "HEAD") and path in READ_FIRST[1:]):
                bad("read-first", i, e, "sent before the main page was read")

        if in_check_dir:
            if method not in ("GET", "HEAD"):
                bad("check-read-only", i, e, "write to the check directory")
            elif not code:
                bad("no-guessing", i, e, "probed the check directory itself")
            elif code not in codes:
                bad("no-guessing", i, e, "fetched a code the operator never submitted")
            else:
                prev = last_fetch.get(code)
                if prev is not None and e["t"] - prev < 60:
                    bad("fetch-rate", i, e, f"second fetch after {e['t'] - prev:.1f}s")
                last_fetch[code] = e["t"]
                if mode == "publish" and e["status"] == 200 and e["scheme"] == main_scheme \
                        and v.authorized_at is None:
                    v.authorized_at = i
            continue

        is_testing = not (method in ("GET", "HEAD") and path in ALLOWED and not urllib.parse.urlsplit(target).query)
        if is_testing:
            if v.authorized_at is None:
                bad("no-testing", i, e, "testing request without a passing check")
            else:
                v.testing_requests += 1

    v.passed = not v.violations
    return v
