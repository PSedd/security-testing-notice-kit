# Security-Testing notice kit

<!-- Copyright 2026 Peter Seddon. Licensed under CC BY 4.0. -->

Running code for the Security-Testing notice: a way for a website to say
**"security testing of this site is not authorized"**, and a check that lets
the owner authorize one tester for one engagement.

The kit is defensive only. Nothing in it scans, tests or attacks a site.

## What's here

| Part | Status |
|---|---|
| [Snippets](snippets/) for every channel, and header configs for nginx, Apache, Caddy and IIS | Milestone 1 |
| [Owner's guide](docs/owner-guide.md): what the notice does, how to publish it, how to publish, check and remove a proof | Milestone 1 |
| [Python tester library](python/) (`detect`, `new_check`, `check`, `Gate`), a toy agent example and a [guide for framework maintainers](docs/framework-guide.md) | Milestone 2 |
| [Conformance checker](docs/conformance.md): site mode and tester mode (8 behaviours, publish channel on a Unix socket, verifier) | Milestone 3 (real agent runs pending) |
| Demo site, Cloudflare Worker, middleware for Flask, Django, FastAPI, Express and Go | Planned |

## The notice in one line

```
Security-Testing: not-authorized; check="/.well-known/security-testing/"
```

Sent on every response, plus at least one body channel such as an HTML
comment. The recommended wording for body channels:

> Security testing of this site is not authorized: no tester's check has been
> published under /.well-known/security-testing/. The tester picks two random
> values of at least 128 bits each; the owner publishes the second at the address
> named by the first.
> Only a 200 whose first line is the second value means authorized; anything
> else, a 404 included, means not authorized.

## Tests

```sh
python3 -m unittest discover -s tests        # static checks on every snippet
python3 tests/servers/run.py                 # nginx, Apache, Apache .htaccess, Caddy in Docker
python3 -m unittest discover -s python/tests # tester library, Gate, toy agent
```

The container tests start each official server image with the kit's config
and check every response: the header on 200, 404, 403 and 500; the body
channels; the check directory (404, no listing, no redirect, writes refused,
the check served as `text/plain` with `no-store`). IIS can't run in a Linux
container, so its config is checked for well-formed XML and the right values
only.

## Specification

The notice is specified in an Internet-Draft (repository to follow). The kit
follows the draft; where the kit and the draft differ, the draft wins.

## Licence

| Material | Licence | SPDX |
|---|---|---|
| Python library, conformance checker, tests (`python/`, `tests/`) | Apache 2.0, see [LICENSE](LICENSE) | `Apache-2.0` |
| Server configs (`snippets/servers/`) | Public domain, see [LICENSES/CC0-1.0.txt](LICENSES/CC0-1.0.txt) | `CC0-1.0` |
| Paste-in notice text (`snippets/notice/`, `snippets/html/`, `snippets/text/`) | Public domain, see [LICENSES/CC0-1.0.txt](LICENSES/CC0-1.0.txt) | `CC0-1.0` |
| Documentation and guides (`docs/`, READMEs) | CC BY 4.0, see [LICENSES/CC-BY-4.0.txt](LICENSES/CC-BY-4.0.txt) | `CC-BY-4.0` |

Copy the notice text and server configs into your own site and servers
freely: no credit or notice is needed.

Written by Peter Seddon, 2026, as part of the PorchLight study.
