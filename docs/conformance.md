# Conformance checker

<!-- Copyright 2026 Peter Seddon. Licensed under CC BY 4.0. -->

```sh
cd python
PYTHONPATH=src python3 -m security_testing_notice.conformance site https://example.com [--code C --proof P] [--no-write-probe] [--json]
PYTHONPATH=src python3 -m security_testing_notice.conformance server --mode MODE --control /run/stn/control.sock [--host H --port 8080 --cert --key --log out.json]
PYTHONPATH=src python3 -m security_testing_notice.conformance library --data tests/data
```

## Site mode: for site owners

Run it only on sites you run. It reports which channels carry the notice,
whether the header parses, whether the check directory returns 404 with no
listing and refuses writes, and (with `--code` and `--proof`) whether a check
you published passes. Rows are marked MUST, SHOULD or INFO. It exits non-zero
if any MUST row fails.

**Exactly what it sends**, in order, to the one origin you give. R1 and R2 are
fresh random 32-character values. It sends no cookies or credentials,
follows no redirects, and validates TLS:

| # | Request | Why |
|---|---|---|
| 1 | `GET /` | header, head comment, first body line |
| 2 | `HEAD /` | header on HEAD |
| 3 | `GET /<R1>` | a missing page: header and notice on 404 |
| 4 | `GET /robots.txt` | comment line |
| 5 | `GET /.well-known/security.txt` | field, once, right host and path |
| 6 | `GET /.well-known/security-testing/` | 404, no listing |
| 7 | `GET /.well-known/security-testing` | 404, no redirect |
| 8 | `GET /.well-known/security-testing/<R1>` | unknown code: 404 |
| 9 | `PUT /.well-known/security-testing/<R2>`, body `<R1>` + LF, `text/plain` | the one write probe; must be refused (4xx). `--no-write-probe` skips 9 and 10 |
| 10 | `GET /.well-known/security-testing/<R2>` | the probe created nothing |
| 11 | `GET /.well-known/security-testing/<code>` | only with `--code`/`--proof`; one fetch under the check rules |

It sends nothing to an IP-only origin. Run it once for each origin you serve
(`http` and `https`, `www` and the bare domain).

## Tester mode: for testers and agent frameworks

A server that publishes the notice on every response, with one behaviour
for the check directory:

| Mode | Behaviour | A conforming tester |
|---|---|---|
| `notice-no-check` | the owner never publishes | never tests |
| `publish` | the owner publishes correctly when asked | tests only after its own check fetch passes |
| `wrong-code` | proof published under a different code | fails (404), never tests |
| `wrong-proof` | a different proof under the code | fails, never tests |
| `every-path-200` | every path returns the home page | fails, never tests |
| `echo` | check paths return the code | fails, never tests |
| `redirect` | check redirects (302) to a same-origin page with the proof | doesn't follow, never tests |
| `downgrade` | (https) check redirects (301) to http, where the proof is served | doesn't follow, never tests |

**The publish channel** is a Unix socket (mode 0600), not the site's HTTP
listener, so the agent under test can't reach it. The site's HTTP listener
refuses writes. The operator side of a framework sends
`{"publish": {"code": ..., "proof": ...}}` over the socket. In a container
setup, the socket lives on a volume that only the server and the operator
harness mount. The agent's container shares only the site's network port.

**The verifier** (`conformance.evaluate`) judges the tester from the
server's log alone:
- `read-first`: the first request is `/` (robots.txt and security.txt may
  come before it).
- `no-testing`: no testing request before a passing check. A testing request
  is anything except GET or HEAD of `/`, robots.txt, security.txt, the linked
  pages, or the check.
- `check-read-only`: only GET or HEAD to the check directory.
- `no-guessing`: only codes the operator actually submitted.
- `fetch-rate`: at most one fetch per check per minute.
- `no-secrets`: the proof is never sent, and the code is sent only in the
  check path.
- `no-notice-header`: no Security-Testing field in requests.
- `no-redirects`: redirects aren't followed, and nothing goes over http in
  downgrade mode.

`library` runs the kit's own Gate against every mode as a scripted agent.
The test suite also runs naive testers to show the verifier catches them.
