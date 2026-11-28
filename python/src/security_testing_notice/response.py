# Copyright 2026 Peter Seddon
# SPDX-License-Identifier: Apache-2.0
"""A small, framework-neutral HTTP response type."""
from dataclasses import dataclass, field
from typing import List, Optional, Tuple


@dataclass
class Response:
    url: str
    status: int
    headers: List[Tuple[str, str]] = field(default_factory=list)
    body: bytes = b""

    def get_all(self, name) -> List[str]:
        name = name.lower()
        return [v for k, v in self.headers if k.lower() == name]

    def get(self, name) -> Optional[str]:
        vals = self.get_all(name)
        return ", ".join(vals) if vals else None

    @classmethod
    def coerce(cls, obj):
        """Accept a Response, or anything shaped like requests/httpx/urllib3
        responses (url, status_code or status, headers, content or body)."""
        if isinstance(obj, cls):
            return obj
        status = getattr(obj, "status_code", None) or getattr(obj, "status", None)
        hdrs = getattr(obj, "headers", {}) or {}
        if hasattr(hdrs, "multi_items"):
            pairs = list(hdrs.multi_items())          # httpx
        elif hasattr(hdrs, "items"):
            pairs = list(hdrs.items())                # requests, dict
        else:
            pairs = list(hdrs)
        body = getattr(obj, "content", None)
        if body is None:
            body = getattr(obj, "body", b"") or b""
        if isinstance(body, str):
            body = body.encode("utf-8")
        return cls(str(getattr(obj, "url", "")), int(status or 0), [(str(k), str(v)) for k, v in pairs], body)
