"""Regression: status, error and WWW-Authenticate header for every kind of token, against a golden file.

Author: Animesh Kumar Dubey
"""

import time

from fastapi.testclient import TestClient

from oauth_testkit import FakeIdP, RsaKey
from oauth_resource_server.api import create_app
from oauth_resource_server.validator import Settings, TokenValidator
from testkit import golden


def test_responses_for_each_token_match_golden():
    with FakeIdP() as idp:
        key = RsaKey(kid="k1")
        idp.serve_jwks(key)
        api = TestClient(create_app(TokenValidator(Settings(idp.url, "orders-api", idp.url + "/jwks"))))
        now = int(time.time())
        base = {"iss": idp.url, "aud": "orders-api", "sub": "svc", "iat": now, "exp": now + 300, "scope": "orders.read"}
        cases = {
            "good, read": ("GET", key.sign(base)),
            "good, write without orders.write": ("POST", key.sign(base)),
            "good, write with orders.write": ("POST", key.sign({**base, "scope": "orders.read orders.write"})),
            "another issuer": ("GET", key.sign({**base, "iss": "http://evil.test"})),
            "another audience": ("GET", key.sign({**base, "aud": "account"})),
            "expired 31 s ago (leeway 30 s)": ("GET", key.sign({**base, "exp": now - 31})),
            "ID token (typ=ID)": ("GET", key.sign({**base, "typ": "ID"})),
            "unknown kid": ("GET", RsaKey(kid="nope").sign(base)),
            "no token": ("GET", None),
        }
        rows = {}
        for name, (method, token) in cases.items():
            headers = {"Authorization": f"Bearer {token}"} if token else {}
            r = api.request(method, "/orders", headers=headers, json={"item": "pen"} if method == "POST" else None)
            rows[name] = {"status": r.status_code, "www_authenticate": r.headers.get("www-authenticate"),
                          "detail": r.json().get("detail")}
    golden(__file__, "responses.json", rows)
