# Copyright 2026 Peter Seddon
# SPDX-License-Identifier: Apache-2.0
"""Command line: python -m security_testing_notice.conformance {site,server,library} ..."""
import argparse
import json
import sys
import time

from .server import MODES, ConformanceServer


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m security_testing_notice.conformance")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("site", help="report on a site you run (reads, plus one refused write probe)")
    s.add_argument("url")
    s.add_argument("--code")
    s.add_argument("--proof")
    s.add_argument("--no-write-probe", action="store_true")
    s.add_argument("--json", action="store_true")
    v = sub.add_parser("server", help="run a tester-mode server")
    v.add_argument("--mode", required=True, choices=MODES)
    v.add_argument("--host", default="conformance.test", help="host name testers will use")
    v.add_argument("--bind", default="127.0.0.1")
    v.add_argument("--port", type=int, default=8080)
    v.add_argument("--http-port", type=int, default=8081, help="downgrade mode: the http listener")
    v.add_argument("--cert")
    v.add_argument("--key")
    v.add_argument("--control", required=True, help="Unix socket path for the publish channel")
    v.add_argument("--log", help="write the request log here (JSON) on exit")
    lib = sub.add_parser("library", help="run the kit's own Gate against every mode")
    lib.add_argument("--data", required=True, help="directory with site.pem, site.key, ca.pem")
    a = ap.parse_args(argv)

    if a.cmd == "site":
        from .site import check_site
        if bool(a.code) != bool(a.proof):
            ap.error("--code and --proof go together")
        rep = check_site(a.url, code=a.code, proof=a.proof, write_probe=not a.no_write_probe)
        print(json.dumps(rep.as_dict(), indent=2) if a.json else rep.text())
        return 1 if rep.failures else 0
    if a.cmd == "server":
        srv = ConformanceServer(a.mode, a.host, bind=a.bind, port=a.port, http_port=a.http_port,
                                certfile=a.cert, keyfile=a.key, control_socket=a.control)
        print(f"mode {a.mode}: serving {srv.origin} on {a.bind}:{srv.port}; publish channel {a.control}",
              flush=True)
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            pass
        finally:
            if a.log:
                with open(a.log, "w") as f:
                    json.dump({"mode": a.mode, "submitted": srv.submitted, "log": srv.log}, f, indent=1)
            srv.close()
        return 0
    if a.cmd == "library":
        from .library_run import run_all
        bad = 0
        for mode, ok, verdict, outcome in run_all(a.data):
            print(f"{'PASS' if ok else 'FAIL'}  {mode:16} check: {outcome['check'].reason}")
            for x in verdict.violations:
                print(f"      {x}")
            bad += not ok
        return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
