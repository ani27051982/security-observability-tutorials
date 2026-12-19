"""Measure what each revocation strategy costs and buys, on a virtual clock (same numbers every run).

Author: Animesh Kumar Dubey

``simulate`` runs 60 users for two hours in 30-second steps. Every user calls the API
each step, gets a new access token when the old one expires, and logs out at a random moment.
An attacker who copied the token in use at logout replays it every step until it is refused.
We count the seconds the stolen token keeps working, the store lookups per request and the
largest deny-list size.
"""

from __future__ import annotations

import random
import secrets

import jwt

from .service import TokenService
from .stores import MemoryDenyList, MemoryVersions

STRATEGIES = ("none", "denylist", "versions")


def simulate(access_ttl: int, strategy: str, users: int = 60, seconds: int = 7200, step: int = 30,
             seed: int = 7) -> dict:
    rnd = random.Random(seed)
    t = [0.0]
    clock = lambda: t[0]  # noqa: E731
    secret = secrets.token_bytes(32)
    deny, versions = MemoryDenyList(clock, leeway=0), MemoryVersions()
    svc = TokenService(secret, secret, deny, versions, clock=clock, access_ttl=access_ttl, leeway=0, alg="HS256",
                       check_denylist=strategy == "denylist", check_versions=strategy == "versions")
    logout_at = {f"u{i}": rnd.randrange(1200, 3000, step) for i in range(users)}
    tokens, expires = {}, {}
    for u in logout_at:  # steady state: every user's current token was issued at a random earlier moment
        t[0] = -rnd.randrange(0, access_ttl, step)
        tokens[u], expires[u] = svc.issue(u), t[0] + access_ttl
    t[0] = 0.0
    stolen: dict[str, str] = {}
    exposure: dict[str, int] = {}
    requests = 0
    while t[0] < seconds:
        for user, out in logout_at.items():
            if user in tokens:
                if expires[user] <= t[0]:  # the client refreshes when its token expires
                    tokens[user], expires[user] = svc.issue(user), t[0] + access_ttl
                if t[0] >= out:  # log out: the client forgets the token, the server revokes it
                    stolen[user], exposure[user] = tokens.pop(user), 0
                    if strategy == "denylist":
                        svc.revoke(stolen[user])
                    elif strategy == "versions":
                        svc.revoke_all(user)
                    continue
                svc.verify(tokens[user])
                requests += 1
            elif user in stolen:
                requests += 1  # the attacker's replays are requests too
                try:
                    svc.decode(stolen[user]) if strategy == "none" else svc.verify(stolen[user])
                    exposure[user] += step
                except jwt.InvalidTokenError:
                    del stolen[user]
        t[0] += step
    windows = sorted(exposure.values())
    return {"access_ttl_s": access_ttl, "strategy": strategy, "users": users,
            "stolen_token_works_s_mean": round(sum(windows) / len(windows), 1),
            "stolen_token_works_s_max": windows[-1],
            "store_lookups_per_request": round(svc.lookups / max(requests, 1), 2),
            "denylist_peak_entries": deny.peak}


def exposure_table(lifetimes: tuple[int, ...] = (60, 300, 900, 3600, 86400), revocations_per_hour: int = 1000,
                   active_users: int = 10_000, leeway: int = 30) -> list[dict]:
    """Closed-form costs per access-token lifetime (what you plan capacity with)."""
    return [{"access_ttl_s": ttl,
             "stolen_token_window_without_revocation_s": ttl,
             "denylist_entries_at_steady_state": round(revocations_per_hour * (ttl + leeway) / 3600),
             "token_refreshes_per_hour": round(active_users * 3600 / ttl)} for ttl in lifetimes]
