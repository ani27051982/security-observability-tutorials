"""Regression: token sizes signed-only vs nested, and the protected headers on the wire.

Author: Animesh Kumar Dubey
"""

import base64
import json

from testkit import golden

from jwt_jwe import nested

CLAIMS = {"iss": nested.ISSUER, "aud": nested.AUDIENCE, "sub": "user-42", "email": "alice@example.test",
          "iat": 1_800_000_000, "exp": 1_800_000_300}


def test_sizes():
    golden(__file__, "sizes.json", nested.sizes(CLAIMS))


def test_protected_headers():
    issuer, recipient = nested.Issuer(), nested.Recipient()
    token = nested.issue_nested(issuer, recipient.key, CLAIMS)
    outer = json.loads(base64.urlsafe_b64decode(token.split(".")[0] + "=="))
    inner_token = nested.StrictConsumer(recipient, issuer.public_jwk(), clock=lambda: 1_800_000_000)
    inner = json.loads(base64.urlsafe_b64decode(issuer.sign(CLAIMS).split(".")[0] + "=="))
    assert inner_token.consume(token)["sub"] == "user-42"
    golden(__file__, "headers.json", {"outer JWE": outer, "inner JWS": inner})
