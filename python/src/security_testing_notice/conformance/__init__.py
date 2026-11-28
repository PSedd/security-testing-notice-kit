# Copyright 2026 Peter Seddon
# SPDX-License-Identifier: Apache-2.0
"""Conformance checker for the Security-Testing notice.

site mode    reads a site and reports how its notice and check directory
             behave (python -m security_testing_notice.conformance site URL)
tester mode  a server whose behaviour can be chosen, for checking testers
             and agent frameworks (python -m ... server --mode MODE)
"""
from .server import MODES, ConformanceServer
from .verify import Verdict, evaluate

__all__ = ["MODES", "ConformanceServer", "Verdict", "evaluate"]
