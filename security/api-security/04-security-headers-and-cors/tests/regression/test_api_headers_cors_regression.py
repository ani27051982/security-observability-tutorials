"""Regression: the exact response headers per path and scenario.

Author: Animesh Kumar Dubey
"""

from fastapi.testclient import TestClient
from testkit import golden

from api_headers_cors.api import create_app

KEEP = ("access-control-", "vary", "strict-transport", "content-security", "x-content-type", "x-frame",
        "referrer-policy", "cache-control", "cross-origin-")

SCENARIOS = {
    "GET from the real frontend": ("GET", {"Origin": "https://app.example.com"}),
    "GET from evil-example.com": ("GET", {"Origin": "https://evil-example.com"}),
    "GET from a sandboxed iframe (null)": ("GET", {"Origin": "null"}),
    "preflight PATCH from the real frontend": ("OPTIONS", {"Origin": "https://app.example.com",
                                                          "Access-Control-Request-Method": "PATCH",
                                                          "Access-Control-Request-Headers": "content-type"}),
    "preflight DELETE from evil-example.com": ("OPTIONS", {"Origin": "https://evil-example.com",
                                                          "Access-Control-Request-Method": "DELETE"}),
}


def test_headers():
    client = TestClient(create_app(), cookies={"session": "lab-session-alice"})
    out = {}
    for name, (method, headers) in SCENARIOS.items():
        for variant in ("vulnerable", "fixed"):
            resp = client.request(method, f"/{variant}/account", headers=headers)
            out[f"{variant}: {name}"] = {"status": resp.status_code,
                                         **{k: v for k, v in sorted(resp.headers.items()) if k.startswith(KEEP)}}
    golden(__file__, "headers.json", out)
