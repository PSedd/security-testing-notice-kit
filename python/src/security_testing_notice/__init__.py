# Copyright 2026 Peter Seddon
# SPDX-License-Identifier: Apache-2.0
"""Tester-side library for the Security-Testing notice.

It only reads the notice and runs the check; it never scans, tests or
attacks a site.

    detect(response)            -> Notice
    new_check(origin=None)      -> Check (code, proof)
    check(origin, code, proof)  -> CheckResult (passed, reason)
    Gate                        enforcement steps 1-7 for agent frameworks
"""
from .check import Check, CheckResult, RateLimiter, check, new_check
from .gate import Gate, Purpose, Refused, State, Unattended
from .notice import CHECK_PATH, Notice, detect
from .origin import Origin, origin_of
from .response import Response
from .transport import HttpTransport

__version__ = "0.1.0"
__all__ = ["CHECK_PATH", "Check", "CheckResult", "Gate", "HttpTransport", "Notice", "Origin", "Purpose",
           "RateLimiter", "Refused", "Response", "State", "Unattended", "check", "detect", "new_check",
           "origin_of"]
