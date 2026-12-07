# Security-Testing notice kit

<!-- Written by Peter Seddon, 2026. Licensed under CC BY 4.0. -->

What a user needs to publish the Security-Testing notice, such as the notice
text and ready-made server configurations. The notice says security testing of
the site is not authorized, and offers a check mechanism that lets the owner
authorize the tester.

    Security-Testing: not-authorized; check="/.well-known/security-testing/"

- `snippets/` – the notice text and server configs (nginx, Apache, Caddy,
  Cloudflare Pages, IIS)
- [`docs/site-owner-guide.md`](docs/site-owner-guide.md) – where each snippet
  goes, and how to publish a check

Optional:

- `python/` – a library for testers and AI agent frameworks that detects the
  notice and runs the check, and a conformance checker for sites and testers
- [`docs/framework-guide.md`](docs/framework-guide.md),
  [`docs/conformance.md`](docs/conformance.md) – guides for those

## Tests

    python3 -m unittest discover -s tests
    python3 -m unittest discover -s python/tests
    python3 tests/servers/run.py    # needs Docker

## Licence

Code: Apache-2.0 ([LICENSE](LICENSE)). Notice text and server configs: CC0 1.0.
Docs: CC BY 4.0. See [LICENSES/](LICENSES/).

Written by Peter Seddon as part of the PorchLight study.
Contact: Info@ProjectPorchLight.net · Security: Security@ProjectPorchLight.net
