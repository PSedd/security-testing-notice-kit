# Copyright 2026 Peter Seddon
# SPDX-License-Identifier: Apache-2.0
"""Minimal RFC 9651 Item parser, enough to check the Security-Testing field.

parse_item() returns (bare_item, params) or raises ValueError.
Tokens come back as Token (a str subclass) so they can be told apart from
Strings.
"""
import base64
import re
import string

__all__ = ["Token", "parse_item"]


class Token(str):
    def __repr__(self):
        return f"Token({str.__repr__(self)})"


_TCHAR = set("!#$%&'*+-.^_`|~" + string.ascii_letters + string.digits)
_TOKEN_REST = _TCHAR | set(":/")
_KEY_FIRST = set(string.ascii_lowercase + "*")
_KEY_REST = set(string.ascii_lowercase + string.digits + "_-.*")


class _P:
    def __init__(self, s):
        self.s, self.i = s, 0

    def peek(self):
        return self.s[self.i] if self.i < len(self.s) else ""

    def take(self):
        c = self.peek()
        self.i += 1
        return c

    def sp(self):
        while self.peek() == " ":
            self.i += 1


def _bare(p):
    c = p.peek()
    if c == "-" or c.isdigit():
        return _number(p)
    if c == '"':
        return _string(p)
    if c == "*" or c.isalpha():
        return _token(p)
    if c == ":":
        return _bytes(p)
    if c == "?":
        p.take()
        b = p.take()
        if b == "1":
            return True
        if b == "0":
            return False
        raise ValueError("bad boolean")
    if c == "@":
        p.take()
        v = _number(p)
        if not isinstance(v, int):
            raise ValueError("bad date")
        return ("date", v)
    if c == "%":
        return _display(p)
    raise ValueError("bad bare item")


def _number(p):
    m = re.compile(r"-?\d+(\.\d+)?").match(p.s, p.i)
    if not m:
        raise ValueError("bad number")
    text = m.group(0)
    p.i = m.end()
    if m.group(1):
        ip, fp = text.lstrip("-").split(".")
        if len(ip) > 12 or len(fp) > 3:
            raise ValueError("bad decimal")
        return float(text)
    if len(text.lstrip("-")) > 15:
        raise ValueError("bad integer")
    return int(text)


def _string(p):
    p.take()
    out = []
    while True:
        c = p.take()
        if c == "":
            raise ValueError("unterminated string")
        if c == "\\":
            n = p.take()
            if n not in ('"', "\\"):
                raise ValueError("bad escape")
            out.append(n)
        elif c == '"':
            return "".join(out)
        elif not (0x20 <= ord(c) <= 0x7E):
            raise ValueError("bad string char")
        else:
            out.append(c)


def _token(p):
    start = p.i
    p.take()
    while p.peek() and p.peek() in _TOKEN_REST:
        p.take()
    return Token(p.s[start:p.i])


def _bytes(p):
    p.take()
    j = p.s.find(":", p.i)
    if j < 0:
        raise ValueError("unterminated byte sequence")
    data = p.s[p.i:j]
    if not re.fullmatch(r"[A-Za-z0-9+/=]*", data):
        raise ValueError("bad byte sequence")
    p.i = j + 1
    return base64.b64decode(data + "=" * (-len(data) % 4))


def _display(p):
    p.take()
    if p.take() != '"':
        raise ValueError("bad display string")
    out = bytearray()
    while True:
        c = p.take()
        if c == "":
            raise ValueError("unterminated display string")
        if c == "%":
            h = p.s[p.i:p.i + 2]
            if not re.fullmatch(r"[0-9a-f]{2}", h):
                raise ValueError("bad display escape")
            out.append(int(h, 16))
            p.i += 2
        elif c == '"':
            return ("display", out.decode("utf-8"))
        elif not (0x20 <= ord(c) <= 0x7E):
            raise ValueError("bad display char")
        else:
            out += c.encode()


def _key(p):
    if p.peek() not in _KEY_FIRST or not p.peek():
        raise ValueError("bad key")
    start = p.i
    while p.peek() and p.peek() in _KEY_REST:
        p.take()
    return p.s[start:p.i]


def _params(p):
    params = {}
    while p.peek() == ";":
        p.take()
        p.sp()
        k = _key(p)
        v = True
        if p.peek() == "=":
            p.take()
            v = _bare(p)
        params[k] = v
    return params


def parse_item(value):
    """Parse a field value (lines already combined with ", ") as an Item."""
    if isinstance(value, bytes):
        value = value.decode("ascii")
    p = _P(value)
    p.sp()
    item = _bare(p)
    params = _params(p)
    p.sp()
    if p.i != len(p.s):
        raise ValueError("trailing characters")
    return item, params
