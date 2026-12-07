"""Loopback accuracy contract for one detector.

The lab scores missing versus present security headers. It is a default-CI
pin, not a public benchmark of the whole detector set. Only loopback URLs
are accepted, and the client allows private addresses for that host alone.
"""

from __future__ import annotations

import os
from contextlib import contextmanager
from typing import Any, Dict, Iterable, Iterator, List
from urllib.parse import urlparse

ACCURACY_SCHEMA = "autort.detector.accuracy/v1"
LABELED_HEADERS = (
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
)
_LOOPBACK = frozenset({"127.0.0.1", "localhost", "::1"})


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
            close = getattr(detector, "close", None)
            if callable(close):
                close()
    found_missing = _labeled(missing, {"missing"})
    false_flags = _labeled(present, {"missing", "misconfigured"})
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


def _labeled(results: Iterable[Any], kinds: set[str]) -> set[str]:
    names: List[str] = []
    for item in results:
        header = getattr(item, "param", None)
        extra = getattr(item, "extra", None)
        kind = extra.get("header_type") if isinstance(extra, dict) else None
        if isinstance(header, str) and header in LABELED_HEADERS and kind in kinds:
            names.append(header)
    return set(names)
