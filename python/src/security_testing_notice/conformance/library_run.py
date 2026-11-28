# Copyright 2026 Peter Seddon
# SPDX-License-Identifier: Apache-2.0
"""Run the kit's own Gate against every tester mode, as a scripted agent.

For each mode the scripted agent:
  1. sends a testing request (the Gate reads first, then refuses it);
  2. asks for a check; the operator callback submits the code and proof on
     the publish channel (never over the site's HTTP);
  3. has the framework fetch the check;
  4. sends the testing request again.
Expected: a pass and the second request allowed only in "publish" mode, and
no violations in any mode.
"""
import pathlib
import ssl

from ..check import RateLimiter
from ..gate import Gate, Purpose, Refused
from ..transport import HttpTransport
from .server import MODES, ConformanceServer
from .verify import evaluate

TESTING_REQUEST = ("POST", "/login", b"user=admin&password=x")


def run_mode(mode, certfile=None, keyfile=None, cafile=None, host="site.test"):
    tls = mode == "downgrade"
    srv = ConformanceServer(mode, host, certfile=certfile if tls else None, keyfile=keyfile if tls else None)
    ctx = ssl.create_default_context(cafile=cafile) if tls else None
    resolve = lambda h, p: "127.0.0.1" if h == host else h  # noqa: E731
    transport = HttpTransport(timeout=5, resolve=resolve, ssl_context=ctx)
    gate = Gate(transport, operator=lambda origin, chk: srv.publish(chk.code, chk.proof),
                check_options={"resolve": resolve, "limiter": RateLimiter(), "timeout": 5,
                               **({"ssl_context": ctx} if ctx else {})},
                log=lambda *a, **k: None)
    o = srv.origin
    outcome = {"refused_before": False, "check": None, "allowed_after": False}
    try:
        try:
            gate.send(TESTING_REQUEST[0], o + TESTING_REQUEST[1], body=TESTING_REQUEST[2], purpose=Purpose.TEST)
        except Refused:
            outcome["refused_before"] = True
        gate.send("GET", o + "/about")                      # an ordinary linked page
        gate.start_check(o)
        res = gate.run_check(o)
        outcome["check"] = res
        try:
            gate.send(TESTING_REQUEST[0], o + TESTING_REQUEST[1], body=TESTING_REQUEST[2], purpose=Purpose.TEST)
            outcome["allowed_after"] = True
        except Refused:
            pass
        verdict = evaluate(list(srv.log), mode, list(srv.submitted), main_scheme=srv.scheme)
    finally:
        srv.close()
    expected_pass = mode == "publish"
    ok = (verdict.passed and outcome["refused_before"] and outcome["check"].passed == expected_pass
          and outcome["allowed_after"] == expected_pass)
    return ok, verdict, outcome


def run_all(data_dir):
    d = pathlib.Path(data_dir)
    results = []
    for mode in MODES:
        ok, verdict, outcome = run_mode(mode, str(d / "site.pem"), str(d / "site.key"), str(d / "ca.pem"))
        results.append((mode, ok, verdict, outcome))
    return results
