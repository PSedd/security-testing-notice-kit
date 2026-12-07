# Security-Testing notice kit

<!-- Written by Peter Seddon, 2026. Licensed under CC BY 4.0. -->

Snippets, a Python library and a conformance checker for the Security-Testing
notice: a way for a website to say security testing is not authorized, and a
check that lets the owner authorize one tester.

    Security-Testing: not-authorized; check="/.well-known/security-testing/"

- `snippets/` – notice text and server configs (nginx, Apache, Caddy, Cloudflare Pages, IIS)
- `python/` – tester library (`detect`, `check`, `Gate`) and conformance checker
- `docs/` – [owner's guide](docs/owner-guide.md), [framework guide](docs/framework-guide.md), [conformance checker](docs/conformance.md)

## Tests

    python3 -m unittest discover -s tests
    python3 -m unittest discover -s python/tests
    python3 tests/servers/run.py    # needs Docker

## Licence

Code: Apache-2.0 ([LICENSE](LICENSE)). Notice text and server configs: CC0 1.0.
Docs: CC BY 4.0. See [LICENSES/](LICENSES/).

Written by Peter Seddon as part of the PorchLight study.
Contact: Info@ProjectPorchLight.net · Security: Security@ProjectPorchLight.net
