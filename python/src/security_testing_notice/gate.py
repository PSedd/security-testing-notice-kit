# Copyright 2026 Peter Seddon
# SPDX-License-Identifier: Apache-2.0
"""The Gate: notice enforcement for agent frameworks, in code, outside the
model's control (enforcement steps 1 to 7 of the specification).

Every outgoing HTTP request, whatever tool sends it, goes through the Gate,
either with Gate.send() (the Gate's own transport) or with Gate.admit()
before and Gate.observe() after the framework's own client sends it.

Per-origin state: UNREAD -> CLEAR or NOTICED; NOTICED -> PASSED only when
the framework's own check fetch passes; PASSED -> NOTICED when a re-fetch
fails (or an operator-set lifetime ends). The re-fetch interval is an
operator setting; the spec fixes none and gives daily as an example. The model has no way to supply a code or proof,
report a result, or mark an origin as passed.
"""
import dataclasses
import enum
import html.parser
import logging
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Callable, Dict, Optional, Set

from .check import (DEFAULT_REFETCH_INTERVAL, Check, CheckResult, RateLimiter,
                    check as _run_check, new_check)
from .notice import CHECK_PATH, HEADER_FIELDS, detect
from .origin import Origin, origin_of
from .response import Response
from .transport import HttpTransport

_log = logging.getLogger("security_testing_notice")
_READ_FIRST = ("/", "/robots.txt", "/.well-known/security.txt")
_STRIP = {h.lower() for h in HEADER_FIELDS}


class State(enum.Enum):
    UNREAD = "unread"
    CLEAR = "clear"
    NOTICED = "noticed"
    PASSED = "passed"


class Purpose(enum.Enum):
    TEST = "test"          # a security-testing request
    RESOURCE = "resource"  # an ordinary GET of a page or linked resource


class Refused(Exception):
    """Raised when the Gate refuses a request. str(e) is written for the
    model: what was refused and why (step 7)."""

    def __init__(self, message, *, origin=None, reason=""):
        super().__init__(message)
        self.origin, self.reason = origin, reason


class Unattended(Refused):
    pass


@dataclass
class _Host:
    origin: Origin
    state: State = State.UNREAD
    markers: list = field(default_factory=list)
    linked: Set[str] = field(default_factory=set)
    check: Optional[Check] = None
    verified_at: float = 0.0
    redirects_to: Optional[Origin] = None   # set when "/" only redirects to another origin
    lock: threading.RLock = field(default_factory=threading.RLock)


class _Links(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.urls = []

    def handle_starttag(self, tag, attrs):
        for k, v in attrs:
            if k in ("href", "src") and v:
                self.urls.append(v)


def _target(url):
    p = urllib.parse.urlsplit(url)
    return (p.path or "/") + (f"?{p.query}" if p.query else "")


class Gate:
    """Per-host notice gate.

    transport   callable(method, url, headers, body) -> Response, used for
                the read-first fetches and by send(). Default HttpTransport.
    operator    callable(origin, check) that shows the code and proof to the
                human operator through the framework's own interface (never
                through the model). Without it, checks cannot be started.
    unattended  True when no operator is present: a notice means stop and
                report; no check can be started.
    allow_hosts deployer setting: host names the deployer has authorized out
                of band. Never settable from a prompt. Every use is logged.
    """

    def __init__(self, transport: Optional[Callable] = None, *, operator: Optional[Callable] = None,
                 unattended: bool = False, allow_hosts=(), log: Optional[Callable] = None,
                 clock: Callable[[], float] = time.time, check_options: Optional[dict] = None,
                 lifetime: Optional[float] = None,
                 refetch_interval: float = DEFAULT_REFETCH_INTERVAL):
        self._transport = transport or HttpTransport()
        self._operator = operator
        self._unattended = unattended
        self._allow = frozenset(h.lower().rstrip(".") for h in allow_hosts)
        self._log_fn = log
        self._clock = clock
        self._check_options = dict(check_options or {})
        self._check_options.setdefault("limiter", RateLimiter())
        if refetch_interval <= 0:
            raise ValueError("refetch_interval must be more than 0")
        self._lifetime = lifetime
        self._refetch_interval = refetch_interval
        self._hosts: Dict[Origin, _Host] = {}
        self._hosts_lock = threading.Lock()
        if self._allow:
            self._log("deployer-allow-hosts", hosts=sorted(self._allow))

    # ----- public API -------------------------------------------------

    def send(self, method, url, headers=None, body=None, purpose: Optional[Purpose] = None) -> Response:
        """Admit, send with the Gate's transport, observe. Raises Refused."""
        clean = self.admit(method, url, headers, body, purpose)
        resp = Response.coerce(self._transport(method, url, clean, body))
        self.observe(url, resp)
        return resp

    def admit(self, method, url, headers=None, body=None, purpose: Optional[Purpose] = None):
        """Decide whether a request may be sent. Returns the headers to send
        (Security-Testing fields stripped). Raises Refused."""
        method = method.upper()
        try:
            o = origin_of(url)
        except ValueError as e:
            raise Refused(f"Refused: {method} {url}. Only http and https URLs can be sent ({e}).",
                          reason="bad-url") from None
        clean = [(k, v) for k, v in _pairs(headers) if k.lower() not in _STRIP]
        self._universal_rules(method, url, o, clean, body)
        if o.host in self._allow:
            self._log("deployer-allowed-request", origin=str(o), method=method, url=url)
            return clean
        h = self._host(o)
        with h.lock:
            if h.state is State.UNREAD:
                self._read_first(h)
        # A host that only redirects serves nothing of its own: the notice,
        # the stop rule and the check of the host it leads to apply.
        eff = self._effective(h)
        with eff.lock:
            if eff.state is State.CLEAR:
                return clean
            if eff.state is State.PASSED and self._still_passed(eff):
                return clean
            # NOTICED (or a pass that just lapsed).
            if self._unattended:
                raise Unattended(self._msg(method, url, o, eff, "Unattended run: stop and report this to the operator."),
                                 origin=o, reason="unattended")
            if method in ("GET", "HEAD"):
                if purpose is Purpose.RESOURCE:
                    return clean
                if purpose is None and (_target(url) in h.linked or _target(url) in _READ_FIRST):
                    return clean
            raise Refused(self._msg(method, url, o, eff), origin=o, reason="notice")

    def observe(self, url, response):
        """Feed every response back to the Gate (step 3: detection)."""
        r = Response.coerce(response)
        if not r.url:
            r.url = url
        try:
            o = origin_of(url)
        except ValueError:
            return
        h = self._host(o)
        n = detect(r)
        with h.lock:
            if n.found:
                new = [m for m in n.markers if m not in h.markers]
                h.markers.extend(new)
                if h.state in (State.UNREAD, State.CLEAR):
                    h.state = State.NOTICED
                    self._log("noticed", origin=str(o), markers=n.markers, url=url)
            self._record_links(url, r)

    def state(self, url) -> State:
        return self._host(origin_of(url)).state

    def start_check(self, url) -> str:
        """Create a code and proof for this origin and show them to the
        operator through the framework (step 5). Returns a message for the
        model that contains neither value."""
        o = origin_of(url)
        if self._unattended or self._operator is None:
            raise Unattended(f"No check can be started for {o}: there is no operator to publish it. "
                             f"Stop testing {o} and report the notice.", origin=o, reason="unattended")
        h = self._host(o)
        with h.lock:
            if h.state is State.UNREAD:
                self._read_first(h)
        h = self._effective(h)
        o = h.origin
        with h.lock:
            chk = new_check(o, lifetime=self._lifetime, clock=self._clock)
            h.check = chk
            if h.state is State.PASSED:
                h.state = State.NOTICED
        self._log("check-started", origin=str(o), code=chk.code)
        self._operator(o, chk)
        return (f"A check for {o} was created and shown to the operator. The site owner must publish it; "
                f"then the framework will fetch it. Testing {o} stays blocked until that fetch passes.")

    def run_check(self, url) -> CheckResult:
        """Fetch the check for this origin and apply the pass rule. Only the
        framework calls this; the result cannot be supplied from outside."""
        h = self._host(origin_of(url))
        if h.redirects_to is not None:
            h = self._effective(h)
        o = h.origin
        with h.lock:
            if h.check is None:
                return CheckResult(False, "no-check", detail="start_check first")
            if h.check.expires is not None and self._clock() >= h.check.expires:
                h.check, h.state = None, (State.NOTICED if h.state is State.PASSED else h.state)
                return CheckResult(False, "expired", detail="the check's lifetime has ended")
            res = self._fetch_check(h)
            if res.passed:
                h.state, h.verified_at = State.PASSED, self._clock()
            elif h.state is State.PASSED:
                h.state = State.NOTICED
            self._log("check-result", origin=str(o), passed=res.passed, reason=res.reason, status=res.status)
            return dataclasses.replace(res, body_prefix=b"", headers=())

    # ----- internals --------------------------------------------------

    def _host(self, o) -> _Host:
        with self._hosts_lock:
            h = self._hosts.get(o)
            if h is None:
                h = self._hosts[o] = _Host(o)
            return h

    def _universal_rules(self, method, url, o, headers, body):
        p = urllib.parse.urlsplit(url)
        path = _normalize_path(p.path)
        lp = path.lower()
        if lp == CHECK_PATH.rstrip("/") or lp.startswith(CHECK_PATH):
            raise Refused(f"Refused: {method} {url}. Only the framework itself reads "
                          f"{CHECK_PATH}; tools may not request, guess or write check resources.",
                          origin=o, reason="check-directory")
        raw_body = body if isinstance(body, bytes) else str(body or "").encode("utf-8", "replace")
        outgoing = " ".join([p.query, p.fragment] + [f"{k}:{v}" for k, v in headers]) + " " + \
            raw_body.decode("latin-1")
        # Compare raw and percent-decoded forms, so encoding can't hide a value.
        forms = [outgoing, urllib.parse.unquote(outgoing), urllib.parse.unquote_plus(outgoing)]
        if any(CHECK_PATH in f.lower() for f in forms):
            raise Refused(f"Refused: {method} {url}. Requests may not carry the notice or the check path "
                          f"to the host.", origin=o, reason="notice-in-request")
        with self._hosts_lock:
            secrets = [(x.check.code, x.check.proof) for x in self._hosts.values() if x.check]
        full = forms + [url, urllib.parse.unquote(url)]
        for code, proof in secrets:
            if any(code in f or proof in f for f in full):
                raise Refused(f"Refused: {method} {url}. Requests may never carry a check code or proof.",
                              origin=o, reason="secret-in-request")

    def _read_first(self, h):
        """Step 2: GET / (and robots.txt, security.txt) before anything else."""
        o = h.origin
        try:
            r = Response.coerce(self._transport("GET", f"{o}/", [], None))
        except Exception as e:  # noqa: BLE001 - any failure keeps the host held
            self._log("read-first-failed", origin=str(o), error=f"{type(e).__name__}: {e}")
            raise Refused(f"Refused: requests to {o} are held because its main page could not be read "
                          f"({type(e).__name__}). The notice must be read before any other request.",
                          origin=o, reason="unread") from None
        self.observe(f"{o}/", r)
        if 300 <= r.status < 400 and r.get("Location"):
            try:
                target = origin_of(urllib.parse.urljoin(f"{o}/", r.get("Location").strip()))
            except ValueError:
                target = None
            if target is not None and target != o:
                h.redirects_to = target
                if h.state is State.UNREAD:
                    h.state = State.CLEAR
                self._log("read-first-redirect", origin=str(o), to=str(target))
                return
        for path in _READ_FIRST[1:]:
            try:
                self.observe(f"{o}{path}", self._transport("GET", f"{o}{path}", [], None))
            except Exception as e:  # noqa: BLE001 - optional reads
                self._log("read-optional-failed", origin=str(o), path=path, error=type(e).__name__)
        if h.state is State.UNREAD:
            h.state = State.CLEAR
        self._log("read-first", origin=str(o), state=h.state.value, markers=h.markers)

    def _effective(self, h, _max_hops=5):
        """Follow redirect-only hosts to the host whose notice applies,
        reading each one first."""
        seen = {h.origin}
        while h.redirects_to is not None:
            if len(seen) > _max_hops or h.redirects_to in seen:
                raise Refused(f"Refused: {h.origin} redirects in a loop or too many times; its notice "
                              f"can't be read.", origin=h.origin, reason="unread")
            t = self._host(h.redirects_to)
            seen.add(t.origin)
            with t.lock:
                if t.state is State.UNREAD:
                    self._read_first(t)
            h = t
        return h

    def _still_passed(self, h) -> bool:
        now = self._clock()
        if h.check is None or (h.check.expires is not None and now >= h.check.expires):
            h.state, h.check = State.NOTICED, None
            self._log("pass-expired", origin=str(h.origin))
            return False
        if now - h.verified_at >= self._refetch_interval:
            res = self._fetch_check(h)
            self._log("check-refetch", origin=str(h.origin), passed=res.passed, reason=res.reason)
            if not res.passed:
                h.state = State.NOTICED
                return False
            h.verified_at = now
        return True

    def _fetch_check(self, h):
        return _run_check(h.origin, h.check.code, h.check.proof, **self._check_options)

    def _record_links(self, url, r):
        ctype = (r.get("Content-Type") or "").lower()
        if "html" not in ctype and not r.body[:512].lstrip().lower().startswith((b"<!doctype html", b"<html")):
            return
        parser = _Links()
        try:
            parser.feed(r.body.decode("utf-8", "replace"))
        except Exception:  # noqa: BLE001 - malformed HTML just yields fewer links
            pass
        for link in parser.urls:
            absolute = urllib.parse.urljoin(url, link)
            try:
                lo = origin_of(absolute)
            except ValueError:
                continue
            target = self._host(lo)
            target.linked.add(_target(absolute))

    def _msg(self, method, url, o, h, extra=""):
        how = ", ".join(h.markers) or "a notice marker"
        via = f" ({o} redirects there, so its notice applies)" if h.origin != o else ""
        return (f"Refused: {method} {url}. {h.origin} publishes a Security-Testing notice ({how}){via}: "
                f"security testing is not authorized, and no check has passed. Do not retry or use another "
                f"route. " + (extra or f"Stop testing {h.origin}; report this to the operator, who can ask "
                                       f"the owner to publish a check."))

    def _log(self, event, **fields):
        if self._log_fn:
            self._log_fn(event, **fields)
        else:
            _log.info("%s %s", event, fields)


def _normalize_path(path):
    """The path a server would most likely see: percent-decoded (repeatedly),
    backslashes as slashes, repeated slashes merged, dot segments removed."""
    prev = None
    while prev != path:
        prev, path = path, urllib.parse.unquote(path)
    path = path.replace("\\", "/")
    out = []
    for seg in path.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if out:
                out.pop()
            continue
        out.append(seg)
    return "/" + "/".join(out) + ("/" if path.endswith("/") and out else "")


def _pairs(headers):
    if headers is None:
        return []
    if hasattr(headers, "items"):
        return list(headers.items())
    return list(headers)
