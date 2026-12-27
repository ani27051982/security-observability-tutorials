"""An orders service that only talks mutual TLS, and the client side of it.

Author: Animesh Kumar Dubey

Three checks, in this order, each with its own failure:

1. **TLS**: the client must present a certificate signed by our CA (``CERT_REQUIRED``), or the
   handshake fails and no HTTP request is ever read. TLS 1.2 is the minimum.
2. **Identity**: the certificate's SPIFFE URI must be on the allowlist (``spiffe://secobs.test/bff``):
   any service of the mesh can connect, only named ones may call this API (403 otherwise).
3. **Token** (optional ``verify_token``): the bearer token must be valid, and when it carries a
   confirmation claim ``cnf: {"x5t#S256": ...}`` (RFC 8705), that thumbprint must be the
   certificate on this connection: a token stolen from the BFF's logs is useless without the
   BFF's private key. Keycloak can issue such tokens (client option
   ``tls.client.certificate.bound.access.tokens``) when its token endpoint itself runs mTLS.

The server is the standard library's ``ThreadingHTTPServer`` wrapped in an ``SSLContext``:
it can read the peer certificate of each connection (``getpeercert``), which ASGI servers do not
pass to the app. The handshake runs in the connection's own thread and with a timeout: done while
accepting, one client that opens a connection and says nothing would block everybody else.
"""

from __future__ import annotations

import json
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable

import httpx

from .certs import spiffe_id, thumbprint

ORDERS = [{"id": 1, "item": "keyboard", "owner": "alice"}, {"id": 2, "item": "mouse", "owner": "bob"}]


def server_context(ca: Path, cert: Path, key: Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    ctx.load_verify_locations(ca)
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def client_context(ca: Path, cert: Path | None = None, key: Path | None = None) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=str(ca))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if cert:
        ctx.load_cert_chain(cert, key)
    return ctx


def mtls_client(ca: Path, cert: Path | None = None, key: Path | None = None, **kw) -> httpx.Client:
    return httpx.Client(verify=client_context(ca, cert, key), **kw)


class MtlsOrdersServer:
    def __init__(self, ctx: ssl.SSLContext, allowed: set[str],
                 verify_token: Callable[[str], dict] | None = None, require_bound: bool = False, port: int = 0):
        self.allowed, self.verify_token, self.require_bound = allowed, verify_token, require_bound
        self.seen: list[dict] = []
        srv = self

        class Handler(BaseHTTPRequestHandler):
            timeout = 10  # seconds of silence before the connection is closed

            def setup(self):
                self.request.settimeout(self.timeout)
                self.request.do_handshake()  # raises for a missing, foreign or expired certificate
                super().setup()

            def log_message(self, *args):
                pass

            def reply(self, status: int, body: dict) -> None:
                raw = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):  # noqa: N802
                if self.path == "/healthz":
                    return self.reply(200, {"status": "ok"})
                der = self.connection.getpeercert(binary_form=True)
                caller = spiffe_id(der)
                srv.seen.append({"caller": caller, "path": self.path})
                if caller not in srv.allowed:
                    return self.reply(403, {"error": "caller not allowed", "caller": caller})
                claims = {}
                if srv.verify_token:
                    scheme, _, token = (self.headers.get("Authorization") or "").partition(" ")
                    try:
                        claims = srv.verify_token(token) if scheme.lower() == "bearer" and token else None
                    except Exception as e:  # any verification failure is a 401
                        return self.reply(401, {"error": "invalid_token", "detail": type(e).__name__})
                    if claims is None:
                        return self.reply(401, {"error": "invalid_token", "detail": "bearer token required"})
                    bound = (claims.get("cnf") or {}).get("x5t#S256")
                    if bound is None and srv.require_bound:
                        return self.reply(401, {"error": "invalid_token", "detail": "token is not certificate-bound"})
                    if bound is not None and bound != thumbprint(der):
                        return self.reply(401, {"error": "invalid_token",
                                                "detail": "token is bound to another certificate"})
                return self.reply(200, {"orders": ORDERS, "caller": caller, "user": claims.get("preferred_username")})

        class Server(ThreadingHTTPServer):
            def handle_error(self, request, client_address):
                if not isinstance(sys.exception(), OSError):  # a failed handshake or a lost connection is no server error
                    super().handle_error(request, client_address)

        self.httpd = Server(("127.0.0.1", port), Handler)
        self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True, do_handshake_on_connect=False)
        self.url = f"https://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)

    def __enter__(self) -> "MtlsOrdersServer":
        self.thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
