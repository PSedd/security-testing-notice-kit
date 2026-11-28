# Copyright 2026 Peter Seddon
# SPDX-License-Identifier: Apache-2.0
"""Web origins: scheme, host, port."""
import ipaddress
import urllib.parse
from typing import NamedTuple

DEFAULT_PORTS = {"http": 80, "https": 443}


class Origin(NamedTuple):
    scheme: str
    host: str
    port: int

    def __str__(self):
        default = DEFAULT_PORTS[self.scheme] == self.port
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host}" + ("" if default else f":{self.port}")

    @property
    def is_ip(self):
        try:
            ipaddress.ip_address(self.host)
            return True
        except ValueError:
            return False


def origin_of(url):
    """Return the Origin of an http(s) URL or Origin. Raises ValueError."""
    if isinstance(url, Origin):
        return url
    parts = urllib.parse.urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in DEFAULT_PORTS:
        raise ValueError(f"not an http or https URL: {url!r}")
    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        raise ValueError(f"no host in URL: {url!r}")
    try:
        port = parts.port or DEFAULT_PORTS[scheme]
    except ValueError as e:
        raise ValueError(f"bad port in URL: {url!r}") from e
    return Origin(scheme, host, port)
