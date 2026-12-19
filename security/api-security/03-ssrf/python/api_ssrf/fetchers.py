"""The vulnerable fetcher and the naive blocklist that looks like a fix.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

from urllib.parse import urlsplit

import httpx

from .guard import Blocked, Result

NAIVE_BLOCKLIST = {"localhost", "127.0.0.1", "0.0.0.0", "169.254.169.254", "metadata.google.internal", "[::1]", "::1"}


def fetch_vulnerable(url: str, transport: httpx.BaseTransport | None = None) -> Result:
    """Any scheme httpx speaks, any host, any port, follows every redirect, no size limit."""
    with httpx.Client(transport=transport, follow_redirects=True, timeout=3.0, trust_env=False) as client:
        resp = client.get(url)
        return Result(resp.status_code, resp.content, [str(r.url) for r in resp.history] + [str(resp.url)])


def fetch_naive(url: str, transport: httpx.BaseTransport | None = None) -> Result:
    """A string blocklist on the host as typed. Bypassed by other spellings, DNS names and redirects."""
    host = (urlsplit(url).hostname or "").lower()
    if host in NAIVE_BLOCKLIST or host.startswith(("10.", "192.168.", "172.16.")):
        raise Blocked(f"host {host} is blocked")
    return fetch_vulnerable(url, transport)
