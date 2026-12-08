# Copyright 2026 Peter Seddon
# SPDX-License-Identifier: Apache-2.0
"""Detecting the Security-Testing notice in a response.

Detection uses markers only:
  - a Security-Testing or X-Security-Testing response field, whatever its
    value (an unparseable or unknown value is still a notice);
  - a Security-Testing field in /.well-known/security.txt;
  - the literal path /.well-known/security-testing/ in a body (this covers
    HTML comments, visible text, script and style comments, robots.txt
    comment lines and 404 bodies).

A notice can only restrict: nothing found in it grants, waives or moves the
check, so detect() reports where the notice was seen and nothing else.
"""
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import List

from .response import Response
from .sfv import Token, parse_item

CHECK_PATH = "/.well-known/security-testing/"
HEADER_FIELDS = ("Security-Testing", "X-Security-Testing")
_PATH_BYTES = CHECK_PATH.encode("ascii")
_SECTXT_FIELD = re.compile(rb"(?im)^[ \t]*security-testing[ \t]*:")


@dataclass
class Notice:
    found: bool
    markers: List[str] = field(default_factory=list)
    # True only when every header value parsed to the exact recommended form.
    # Purely informational: an unparseable header is still a notice.
    header_well_formed: bool = False

    def __bool__(self):
        return self.found


def parse_header_value(value):
    """Return True if a combined field value is exactly the defined form:
    Token not-authorized with check equal to the check path."""
    try:
        item, params = parse_item(value)
    except ValueError:
        return False
    return isinstance(item, Token) and item == "not-authorized" and params.get("check") == CHECK_PATH \
        and not isinstance(params.get("check"), Token)


def detect(response) -> Notice:
    """Look for notice markers in a response (see module docstring)."""
    r = Response.coerce(response)
    markers = []
    well_formed = True
    seen_header = False
    for name in HEADER_FIELDS:
        vals = r.get_all(name)
        if vals:
            seen_header = True
            markers.append(f"header:{name}")
            well_formed = well_formed and parse_header_value(", ".join(vals))
    path = urllib.parse.urlsplit(r.url).path if r.url else ""
    body = r.body or b""
    if path == "/.well-known/security.txt" and _SECTXT_FIELD.search(body):
        markers.append("security.txt:field")
    if _PATH_BYTES in body.lower():
        markers.append("robots.txt:path" if path == "/robots.txt" else "body:path")
    return Notice(bool(markers), markers, seen_header and well_formed)
