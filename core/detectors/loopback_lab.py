"""In-process HTTP lab for detector accuracy scoring on loopback only."""

from __future__ import annotations

import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Iterator
from urllib.parse import parse_qs, urlparse


def redirects_externally(target: str) -> bool:
    lowered = target.lower()
    return (
        lowered.startswith("http://") or lowered.startswith("https://") or lowered.startswith("//")
    )


class LoopbackAccuracyLabHandler(BaseHTTPRequestHandler):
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
            if redirects_externally(target):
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
        if path == "/reflect":
            raw = (query.get("q") or [""])[0]
            body = ("<html><body><div>%s</div></body></html>" % raw).encode("utf-8")
            self._send(200, body, "text/html; charset=utf-8")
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


@contextmanager
def embedded_loopback_lab(host: str = "127.0.0.1") -> Iterator[str]:
    """Start the accuracy lab HTTP server and yield its base URL."""
    server = ThreadingHTTPServer((host, 0), LoopbackAccuracyLabHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    bind_host, port = server.server_address[:2]
    try:
        yield "http://%s:%s" % (bind_host, port)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
