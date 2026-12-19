"""Sizes on the wire, revocation delay and per-request cost, for sessions and JWTs.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import time

import jwt
from cryptography.hazmat.primitives.asymmetric import ec, rsa

COOKIE_LIMIT = 4096          # bytes per cookie (name + value) browsers guarantee (RFC 6265 section 6.1)
NGINX_HEADER_BUFFER = 8192   # large_client_header_buffers default: one header line must fit in 8 KB
TOMCAT_HEADER_LIMIT = 8192   # server.max-http-request-header-size default in Spring Boot

BASE = {"iss": "https://issuer.lab.test", "aud": "lab-api", "sub": "7f3c2a10-5b7e-4f8e-9c1d-2a4b6c8d0e1f",
        "iat": 1_800_000_000, "exp": 1_800_000_900, "jti": "4b1d0f3e9a8c7b6d5e4f3a2b1c0d9e8f"}


def permissions(n: int) -> list[str]:
    resources = ("orders", "invoices", "customers", "shipments", "refunds")
    actions = ("read", "write", "approve", "export")
    return [f"{resources[i % 5]}:{actions[(i // 5) % 4]}:region-{i // 20:02d}" for i in range(n)]


PROFILES = {
    "minimal (sub, iss, aud, iat, exp, jti)": {},
    "typical (+ email, name, tenant, 3 roles)": {"email": "alice.example@example.test", "name": "Alice Example",
                                                  "tenant": "acme-eu", "roles": ["user", "billing", "support"]},
    "fat (+ 60 permissions)": {"roles": ["user"], "permissions": permissions(60)},
    "giant (+ 300 permissions)": {"roles": ["user"], "permissions": permissions(300)},
}


def size_report() -> list[dict]:
    es = ec.generate_private_key(ec.SECP256R1())
    rs = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    session_header = len("Cookie: sid=") + 43
    rows = []
    for name, extra in PROFILES.items():
        claims = {**BASE, **extra}
        es_tok = jwt.encode(claims, es, algorithm="ES256")
        rs_tok = jwt.encode(claims, rs, algorithm="RS256")
        rows.append({
            "claims": name,
            "session_cookie_header_bytes": session_header,
            "jwt_es256_header_bytes": len("Authorization: Bearer ") + len(es_tok),
            "jwt_rs256_header_bytes": len("Authorization: Bearer ") + len(rs_tok),
            "es256_fits_one_cookie": len("at=") + len(es_tok) <= COOKIE_LIMIT,
            "es256_fits_8k_header": len("Authorization: Bearer ") + len(es_tok) <= NGINX_HEADER_BUFFER,
            "extra_gb_per_day_at_1000_rps_vs_session": round((len(es_tok) + 22 - session_header) * 1000 * 86400 / 1e9, 1),
        })
    return rows


def revocation_report(jwt_ttl: int = 900) -> list[dict]:
    """How long after "log out" or "ban" a copied credential still works, and what it costs."""
    return [
        {"mechanism": "server session", "works_after_revoke_s": 0, "lookups_per_request": 1,
         "role_change_visible": "next request"},
        {"mechanism": f"JWT, {jwt_ttl} s lifetime", "works_after_revoke_s": jwt_ttl, "lookups_per_request": 0,
         "role_change_visible": "next token (up to the lifetime)"},
        {"mechanism": f"JWT, {jwt_ttl} s + jti deny-list", "works_after_revoke_s": 0, "lookups_per_request": 1,
         "role_change_visible": "next token (up to the lifetime)"},
    ]


def benchmark(iterations: int = 2000) -> dict[str, float]:
    """Microseconds per check on this machine (not golden): a dict lookup vs an ES256 verify."""
    from .sessions import SessionStore
    from .tokens import JwtAuth

    store, auth = SessionStore(), JwtAuth()
    sid, token = store.create("alice"), auth.issue("alice")
    t0 = time.perf_counter()
    for _ in range(iterations):
        store.get(sid)
    t1 = time.perf_counter()
    for _ in range(iterations):
        auth.verify(token)
    t2 = time.perf_counter()
    return {"session_lookup_us": (t1 - t0) / iterations * 1e6, "es256_verify_us": (t2 - t1) / iterations * 1e6}
