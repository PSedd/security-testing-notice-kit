# Copyright 2026 Peter Seddon
# SPDX-License-Identifier: Apache-2.0
"""A minimal HTTP transport for the Gate: http.client, no redirects, TLS
certificates validated. Frameworks normally plug in their own client."""
import http.client
import socket
import ssl
import urllib.parse

from .response import Response

MAX_BODY = 5 * 1024 * 1024


class HttpTransport:
    def __init__(self, timeout=15.0, ssl_context=None, resolve=None, max_body=MAX_BODY):
        self.timeout, self.max_body = timeout, max_body
        self.ssl_context = ssl_context or ssl.create_default_context()
        self.resolve = resolve

    def __call__(self, method, url, headers=(), body=None) -> Response:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname
        port = parts.port or (443 if parts.scheme == "https" else 80)
        addr = self.resolve(host, port) if self.resolve else host
        sock = socket.create_connection((addr, port), self.timeout)
        if parts.scheme == "https":
            sock = self.ssl_context.wrap_socket(sock, server_hostname=host)
            conn = http.client.HTTPSConnection(host, port, timeout=self.timeout, context=self.ssl_context)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=self.timeout)
        conn.sock = sock
        try:
            target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
            conn.request(method, target, body=body, headers=dict(headers or ()))
            r = conn.getresponse()
            data = b"" if method == "HEAD" else r.read(self.max_body)
            return Response(url, r.status, list(r.getheaders()), data)
        finally:
            conn.close()
