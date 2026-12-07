"""Loopback accuracy contract for a small detector set.

The lab scores missing versus present signals on fixed loopback paths. It is a
default-CI pin, not a public benchmark of the whole detector catalog. Only
loopback URLs are accepted, and the client allows private addresses for that
host alone.
"""

from __future__ import annotations

import os
import tempfile
from contextlib import contextmanager
from typing import Any, Dict, Iterable, Iterator, List
from urllib.parse import urlparse

ACCURACY_SCHEMA = "autort.detector.accuracy/v1"
ACCURACY_SUITE = "loopback-local/v1"
LABELED_HEADERS = (
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
)
_LOOPBACK = frozenset({"127.0.0.1", "localhost", "::1"})


def run_local_accuracy_suite(base_url: str) -> Dict[str, Any]:
    """Run every loopback accuracy case against one lab base URL."""
    _require_loopback(base_url)
    cases = [
        score_security_headers(base_url),
        score_cors(base_url),
        score_open_redirect(base_url),
        score_juice_shop_confirmation(base_url),
    ]
    return {
        "schema": ACCURACY_SCHEMA,
        "suite": ACCURACY_SUITE,
        "passed": all(case["passed"] for case in cases),
        "cases": cases,
    }


def score_security_headers(base_url: str) -> Dict[str, Any]:
    """Score ``SecurityHeadersDetector`` against ``/missing`` and ``/present``."""
    _require_loopback(base_url)
    from core.detectors.misc.headers import SecurityHeadersDetector

    root = base_url.rstrip("/")
    with _allow_private_loopback():
        detector = SecurityHeadersDetector()
        try:
            missing = detector.detect(root + "/missing")
            present = detector.detect(root + "/present")
        finally:
            _close_detector(detector)
    found_missing = _labeled_headers(missing, {"missing"})
    false_flags = _labeled_headers(present, {"missing", "misconfigured"})
    expected = set(LABELED_HEADERS)
    true_positive = len(expected & found_missing)
    false_negative = len(expected - found_missing)
    false_positive = len(false_flags)
    true_negative = len(expected - false_flags)
    total = true_positive + true_negative + false_positive + false_negative
    return {
        "schema": ACCURACY_SCHEMA,
        "detector": "headers",
        "passed": false_negative == 0 and false_positive == 0 and true_positive == len(expected),
        "summary": {
            "tp": true_positive,
            "tn": true_negative,
            "fp": false_positive,
            "fn": false_negative,
            "total": total,
        },
        "labeled_headers": list(LABELED_HEADERS),
    }


def score_cors(base_url: str) -> Dict[str, Any]:
    """Score ``CORSDetector`` on ``/cors/weak`` and ``/cors/strict``."""
    _require_loopback(base_url)
    from core.detectors.misc.cors import CORSDetector

    root = base_url.rstrip("/")
    with _allow_private_loopback():
        detector = CORSDetector()
        try:
            weak = detector.detect(root + "/cors/weak")
            strict = detector.detect(root + "/cors/strict")
        finally:
            _close_detector(detector)
    weak_hit = _any_vulnerable(weak)
    strict_hit = _any_vulnerable(strict)
    return {
        "schema": ACCURACY_SCHEMA,
        "detector": "cors",
        "passed": weak_hit and not strict_hit,
        "summary": {
            "tp": 1 if weak_hit else 0,
            "tn": 1 if not strict_hit else 0,
            "fp": 1 if strict_hit else 0,
            "fn": 0 if weak_hit else 1,
            "total": 2,
        },
    }


def score_open_redirect(base_url: str) -> Dict[str, Any]:
    """Score ``OpenRedirectDetector`` on vulnerable and safe redirect paths."""
    _require_loopback(base_url)
    from core.detectors.access.open_redirect import OpenRedirectDetector

    root = base_url.rstrip("/")
    weak_url = root + "/redirect/vuln?redirect=/home"
    safe_url = root + "/redirect/safe?redirect=/home"
    with _allow_private_loopback():
        detector = OpenRedirectDetector()
        try:
            weak = detector.detect(weak_url)
            strict = detector.detect(safe_url)
        finally:
            _close_detector(detector)
    weak_hit = _any_vulnerable(weak)
    strict_hit = _any_vulnerable(strict)
    return {
        "schema": ACCURACY_SCHEMA,
        "detector": "open_redirect",
        "passed": weak_hit and not strict_hit,
        "summary": {
            "tp": 1 if weak_hit else 0,
            "tn": 1 if not strict_hit else 0,
            "fp": 1 if strict_hit else 0,
            "fn": 0 if weak_hit else 1,
            "total": 2,
        },
    }


def score_juice_shop_confirmation(base_url: str) -> Dict[str, Any]:
    """Score loopback engagement confirmation on the shared accuracy lab."""
    _require_loopback(base_url)
    from core.engage.loopback_confirmation import run_loopback_engagement_confirmation_rate

    with tempfile.TemporaryDirectory() as output_dir:
        result = run_loopback_engagement_confirmation_rate(base_url, output_dir=output_dir)
    card = result.get("scorecard") or {}
    confirmed = int(card.get("confirmed") or 0)
    total = int(card.get("total") or 0)
    unconfirmed = int(card.get("unconfirmed") or 0)
    rate = card.get("confirmation_rate")
    passed = (
        bool(result.get("passed"))
        and confirmed >= 2
        and unconfirmed >= 1
        and total >= 3
    )
    return {
        "schema": ACCURACY_SCHEMA,
        "detector": "engagement_confirmation",
        "engagement_schema": result.get("schema"),
        "scorecard_schema": result.get("scorecard_schema") or card.get("schema"),
        "passed": passed,
        "summary": {
            "confirmed": confirmed,
            "unconfirmed": unconfirmed,
            "total": total,
            "confirmation_rate": rate,
        },
    }


@contextmanager
def _allow_private_loopback() -> Iterator[None]:
    """Let the detector client reach the lab host. The caller already checked loopback."""
    key = "AUTORT_ALLOW_PRIVATE"
    previous = os.environ.get(key)
    os.environ[key] = "true"
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = previous


def _require_loopback(url: str) -> None:
    host = (urlparse(url).hostname or "").lower()
    if host not in _LOOPBACK:
        raise ValueError("detector accuracy lab only scores a loopback URL")


def _labeled_headers(results: Iterable[Any], kinds: set[str]) -> set[str]:
    names: List[str] = []
    for item in results:
        header = getattr(item, "param", None)
        extra = getattr(item, "extra", None)
        kind = extra.get("header_type") if isinstance(extra, dict) else None
        if isinstance(header, str) and header in LABELED_HEADERS and kind in kinds:
            names.append(header)
    return set(names)


def _any_vulnerable(results: Iterable[Any]) -> bool:
    for item in results:
        if getattr(item, "vulnerable", False):
            return True
    return False


def _close_detector(detector: Any) -> None:
    close = getattr(detector, "close", None)
    if callable(close):
        close()
