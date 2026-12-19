"""The decision table, as data, so the README table and the tests cannot drift apart.

Author: Animesh Kumar Dubey

Rows are checked top to bottom; the first row whose condition holds decides. The order matters:
a hard requirement (instant revocation of a browser login) beats a convenience (no lookup).
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Situation:
    browser_first_party: bool = False      # a web app calling its own backend, same site
    instant_revocation: bool = False        # logout, ban, password change must bite now
    many_independent_verifiers: bool = False  # services verify without calling the issuer
    federated_identity: bool = False         # an identity provider hands identity to an app (OIDC)
    claims_change_often: bool = False        # roles and permissions change during a session
    large_authorization_data: bool = False   # dozens or hundreds of permissions
    service_to_service: bool = False         # machine callers, short calls


RULES: list[tuple[str, str, str]] = [
    ("federated_identity", "JWT (an OIDC ID token is a JWT by definition)",
     "use it once to establish a local session; do not use the ID token as an API credential"),
    ("large_authorization_data", "opaque reference token + introspection, or a session",
     "hundreds of permissions do not fit a cookie or an 8 KB header line; look them up instead"),
    ("browser_first_party", "server session in an HttpOnly, Secure, SameSite cookie",
     "same site means no cross-domain need; a session revokes instantly and is 55 bytes"),
    ("instant_revocation", "server session, or JWT + a deny-list (which is a lookup again)",
     "a JWT works until exp; immediate revocation needs shared state either way"),
    ("claims_change_often", "session, or short JWT (5 min) re-issued on refresh",
     "a JWT freezes claims until exp"),
    ("many_independent_verifiers", "short-lived JWT (5 to 15 min), keys from a JWKS",
     "verification is local: no call to the issuer, no shared session store"),
    ("service_to_service", "short-lived JWT (client credentials) or mTLS",
     "machines do not log out; minutes-long tokens bound the damage of a leak"),
]


def recommend(situation: Situation) -> tuple[str, str]:
    for flag, choice, reason in RULES:
        if getattr(situation, flag):
            return choice, reason
    return "server session", "the simple default: nothing above asks for a self-contained token"
