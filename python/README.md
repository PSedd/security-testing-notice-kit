# security-testing-notice (Python)

<!-- Copyright 2026 Peter Seddon. Licensed under CC BY 4.0. -->

Tester-side library for the Security-Testing notice. Standard library only,
Python 3.9 or later. It only reads the notice and runs the check; it never
scans, tests or attacks a site.

```python
from security_testing_notice import detect, new_check, check, Gate

detect(response)                 # Notice: found? which markers?
chk = new_check("https://example.com")
# ... the owner publishes chk.proof at chk.url ...
check(chk.origin, chk.code, chk.proof)   # CheckResult(passed, reason, status)
```

See [docs/framework-guide.md](../docs/framework-guide.md) for the `Gate` and
how to put it into an agent framework.

Tests: `python3 -m unittest discover -s python/tests` (they start local
HTTP and HTTPS servers on 127.0.0.1; the TLS files in `tests/data` exist
for the tests only).
