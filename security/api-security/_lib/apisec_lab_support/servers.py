"""Test-only HTTP servers for the SSRF lesson: a fake cloud metadata service and a fake CDN.

Author: Animesh Kumar Dubey

The metadata server listens on 127.0.0.1 (standing in for 169.254.169.254) and hands out obviously
fake credentials. The CDN listens on 127.0.0.2 (the "internet" in the lab) and has a page that
redirects to whatever URL the test sets.
"""

from __future__ import annotations

import contextlib
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Iterator

FAKE_CREDENTIALS = {"AccessKeyId": "LAB-FAKE-ACCESS-KEY", "SecretAccessKey": "dev-only-not-a-secret",
                    "Token": "lab-session-token", "Expiration": "2099-01-01T00:00:00Z"}
CREDENTIALS_PATH = "/latest/meta-data/iam/security-credentials/lab-role"


class _Handler(BaseHTTPRequestHandler):
    routes: dict = {}

    def do_GET(self):  # noqa: N802
        route = self.routes.get(self.path.split("?")[0])
        if route is None:
            self.send_response(404)
            self.end_headers()
            return
        status, headers, body = route() if callable(route) else route
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        if isinstance(body, bytes):
            self.send_header("Content-Length", str(len(body)))
            body = [body]
        self.end_headers()
        with contextlib.suppress(BrokenPipeError, ConnectionResetError):  # the client may give up first
            for chunk in body:
                self.wfile.write(chunk)

    def log_message(self, *args):
        pass


@contextlib.contextmanager
def serve(host: str, routes: dict) -> Iterator[tuple[str, int, dict]]:
    handler = type("H", (_Handler,), {"routes": routes})
    server = ThreadingHTTPServer((host, 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield host, server.server_address[1], routes
    finally:
        server.shutdown()
        server.server_close()


def metadata_routes() -> dict:
    return {CREDENTIALS_PATH: (200, {"Content-Type": "application/json"}, json.dumps(FAKE_CREDENTIALS).encode())}


def cdn_routes() -> dict:
    return {"/logo.txt": (200, {"Content-Type": "text/plain"}, b"public logo bytes"),
            "/big": (200, {"Content-Type": "application/octet-stream"}, b"x" * 200_000)}


def redirect_to(url: str) -> tuple:
    return 302, {"Location": url}, b""


def drip_reply() -> tuple:
    """One byte every 100 ms for 30 s: each read is fast, the whole reply is not."""
    return 200, {"Content-Type": "text/plain"}, (time.sleep(0.1) or b"x" for _ in range(300))
