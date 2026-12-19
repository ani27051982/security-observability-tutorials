"""The response headers a JSON API should send, and why each one is there.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

API_SECURITY_HEADERS = {
    # HTTPS only, for two years, subdomains too (sent behind a TLS-terminating proxy as well).
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    # An API returns data, never a document: nothing may load, nothing may frame it.
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
    # Do not guess a script out of a JSON or text response.
    "X-Content-Type-Options": "nosniff",
    # Legacy browsers that ignore frame-ancestors.
    "X-Frame-Options": "DENY",
    # URLs (with ids and tokens in them) do not leak to other sites.
    "Referrer-Policy": "no-referrer",
    # Personal data must not sit in shared or browser caches.
    "Cache-Control": "no-store",
    # Other origins may not embed the response (Spectre-class side channels).
    "Cross-Origin-Resource-Policy": "same-origin",
}
