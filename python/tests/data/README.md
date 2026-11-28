Test-only TLS material for the unit tests. These keys protect nothing: they
are published on purpose so the tests can run a local HTTPS server for the
made-up host names site.test and other.test. Never use them anywhere else.

- ca.pem: test CA (its key was deleted after signing)
- site.pem / site.key: site.test, signed by the test CA
- wronghost.pem / wronghost.key: other.test, signed by the test CA
- selfsigned.pem / selfsigned.key: site.test, self-signed (untrusted)
