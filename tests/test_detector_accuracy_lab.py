"""Default-CI accuracy pin for the security-header detector.

The live Juice Shop confirmation-rate test stays marked integration/network.
This loopback lab runs in the fast suite.
"""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Iterator

import pytest

from core.detectors.accuracy_lab import ACCURACY_SCHEMA, score_security_headers

pytestmark = [pytest.mark.unit]


class _HeaderLab(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        present = self.path.split("?", 1)[0].rstrip("/") == "/present"
        body = b"ok"
        self.send_response(200)
        if present:
            self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return


@pytest.fixture
def header_lab() -> Iterator[str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _HeaderLab)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        yield "http://%s:%s" % (host, port)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_security_header_lab_scores_true_positive_and_true_negative(header_lab: str):
    card = score_security_headers(header_lab)

    assert card["schema"] == ACCURACY_SCHEMA
    assert card["passed"] is True
    assert card["summary"]["tp"] == 3
    assert card["summary"]["tn"] == 3
    assert card["summary"]["fp"] == 0
    assert card["summary"]["fn"] == 0


def test_security_header_lab_rejects_non_loopback():
    with pytest.raises(ValueError, match="loopback"):
        score_security_headers("http://example.com")
