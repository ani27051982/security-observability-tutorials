"""From a validated access token to the subject the policy reasons about: scopes, roles, region.

Author: Animesh Kumar Dubey

* **Scopes** (``scope``) say what the *client application* was allowed to do for the user: the
  user consented to "read orders" for this app. A scope never makes a user more powerful.
* **Roles** (``realm_access.roles`` in Keycloak) say what the *user* is: support, supervisor.
  A role never lets an app do more than its scopes.
* **Attributes** (``region``) and the resource itself (owner, amount) are what fine-grained rules
  need; neither scopes nor roles can express "support may refund up to 100 in their own region".

The API needs both: a support agent's token from an app that only got ``orders.read`` cannot
refund, and a customer's token with ``orders.refund`` cannot refund someone else's order.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass

import jwt


@dataclass(frozen=True)
class Subject:
    sub: str
    roles: list[str]
    region: str | None
    scopes: list[str]

    def as_input(self) -> dict:
        return asdict(self)


def subject_from_claims(claims: dict) -> Subject:
    region = claims.get("region")
    if isinstance(region, list):  # Keycloak's group mapper always emits a list
        region = region[0] if region else None
    return Subject(sub=claims.get("preferred_username") or claims["sub"],
                   roles=sorted(claims.get("realm_access", {}).get("roles", [])),
                   region=region, scopes=sorted(claims.get("scope", "").split()))


class TokenVerifier:
    """RS256 against the issuer's JWKS, with issuer and audience (lesson 04 explains each check)."""

    def __init__(self, issuer: str, audience: str, jwks_url: str):
        self.issuer, self.audience = issuer, audience
        self.jwks = jwt.PyJWKClient(jwks_url, cache_jwk_set=True, lifespan=300, timeout=5)

    def verify(self, token: str) -> dict:
        key = self.jwks.get_signing_key_from_jwt(token)
        return jwt.decode(token, key.key, algorithms=["RS256"], audience=self.audience, issuer=self.issuer,
                          leeway=30, options={"require": ["exp", "iat", "iss", "aud", "sub"]})
