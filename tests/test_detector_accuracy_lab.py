"""Default-CI loopback accuracy suite for a small detector set.

The live Juice Shop confirmation-rate test stays marked integration/network.
This lab runs in the fast suite.
"""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Iterator
from urllib.parse import parse_qs, urlparse

import pytest

from core.detectors.accuracy_lab import (
    ACCURACY_SCHEMA,
    ACCURACY_SUITE,
    run_local_accuracy_suite,
    score_cors,
    score_juice_shop_confirmation,
    score_open_redirect,
    score_security_headers,
)

pytestmark = [pytest.mark.unit]


def _redirects_externally(target: str) -> bool:
    lowered = target.lower()
    return (
        lowered.startswith("http://") or lowered.startswith("https://") or lowered.startswith("//")
    )


class _LocalAccuracyLab(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        query = parse_qs(parsed.query, keep_blank_values=True)

        if path == "/missing":
            self._send(200, b"ok")
            return
        if path == "/present":
            self._send(
                200,
                b"ok",
                headers={
                    "Content-Security-Policy": "default-src 'self'; script-src 'self'",
                    "X-Frame-Options": "DENY",
                    "X-Content-Type-Options": "nosniff",
                },
            )
            return
        if path == "/cors/weak":
            self._send(200, b"ok", headers={"Access-Control-Allow-Origin": "*"})
            return
        if path == "/cors/strict":
            self._send(200, b"ok")
            return
        if path == "/redirect/vuln":
            target = (query.get("redirect") or ["/"])[0]
            if _redirects_externally(target):
                self._redirect(302, target)
            else:
                self._redirect(302, "/")
            return
        if path == "/redirect/safe":
            self._redirect(302, "/local")
            return
        if path == "/rest/products/search":
            needle = (query.get("q") or [""])[0]
            if any(mark in needle for mark in ("'", '"', ";")):
                body = b'{"error":{"message":"SQLITE_ERROR: near \\")\\": syntax error"}}'
                self._send(500, body, "application/json")
                return
            self._send(200, b'{"status":"success","data":[]}', "application/json")
            return
        if path == "/":
            html = (
                b"<html><head><title>OWASP Juice Shop</title></head>"
                b"<body>Juice Shop</body></html>"
            )
            self._send(200, html, "text/html; charset=utf-8")
            return
        self._send(404, b"missing")

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return

    def _send(
        self,
        status: int,
        body: bytes,
        content_type: str = "text/plain",
        headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, status: int, location: str) -> None:
        try:
            location.encode("latin-1")
        except UnicodeEncodeError:
            self._send(400, b"unsupported redirect target")
            return
        self.send_response(status)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()


@pytest.fixture
def accuracy_lab() -> Iterator[str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _LocalAccuracyLab)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        yield "http://%s:%s" % (host, port)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_local_accuracy_suite_passes(accuracy_lab: str):
    report = run_local_accuracy_suite(accuracy_lab)

    assert report["schema"] == ACCURACY_SCHEMA
    assert report["suite"] == ACCURACY_SUITE
    assert report["passed"] is True
    assert len(report["cases"]) == 4
    assert all(case["passed"] for case in report["cases"])


def test_security_header_lab_scores_true_positive_and_true_negative(accuracy_lab: str):
    card = score_security_headers(accuracy_lab)

    assert card["schema"] == ACCURACY_SCHEMA
    assert card["passed"] is True
    assert card["summary"]["tp"] == 3
    assert card["summary"]["tn"] == 3
    assert card["summary"]["fp"] == 0
    assert card["summary"]["fn"] == 0


def test_cors_lab_detects_weak_not_strict(accuracy_lab: str):
    card = score_cors(accuracy_lab)
    assert card["passed"] is True
    assert card["summary"]["tp"] == 1
    assert card["summary"]["tn"] == 1


def test_open_redirect_lab_detects_vuln_not_safe(accuracy_lab: str):
    card = score_open_redirect(accuracy_lab)
    assert card["passed"] is True
    assert card["summary"]["tp"] == 1
    assert card["summary"]["tn"] == 1


def test_juice_shop_confirmation_lab_on_mock(accuracy_lab: str):
    card = score_juice_shop_confirmation(accuracy_lab)
    assert card["passed"] is True
    assert card["summary"]["confirmed"] >= 1
    assert card["summary"]["unconfirmed"] >= 1


def test_accuracy_lab_rejects_non_loopback():
    with pytest.raises(ValueError, match="loopback"):
        score_security_headers("http://example.com")
