"""HTTP: ``POST /{vulnerable,naive,fixed}/preview {"url": ...}`` returns the first bytes of the page.

Author: Animesh Kumar Dubey

Configuration (environment): ``SSRF_ALLOWED_HOSTS`` (comma list, default ``cdn.example.com``),
``SSRF_ALLOWED_PORTS`` (default ``80,443``); lab only: ``SSRF_LAB_HOSTS`` (``name=ip`` pairs, like
/etc/hosts) and ``SSRF_LAB_PUBLIC_NETS`` (networks to treat as public).
"""

from __future__ import annotations

import ipaddress
import logging
import os

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from .fetchers import fetch_naive, fetch_vulnerable
from .guard import Blocked, Policy, Resolver, Result, fetch_fixed, lab_resolver, system_resolver

log = logging.getLogger("api_ssrf")


class Preview(BaseModel):
    url: str


def create_app(policy: Policy, resolver: Resolver = system_resolver,
               transport: httpx.BaseTransport | None = None) -> FastAPI:
    app = FastAPI(title="SSRF")

    def answer(fn, explain: bool = True) -> dict:
        """``explain=False``: the reason goes to the log; told to the caller it maps the internal network."""
        try:
            result: Result = fn()
        except Blocked as e:
            log.warning("preview refused: %s", e)
            raise HTTPException(400, f"blocked: {e}" if explain else "this URL cannot be previewed") from e
        except (httpx.HTTPError, httpx.InvalidURL) as e:
            log.warning("preview failed: %r", e)
            raise HTTPException(502, f"upstream error: {type(e).__name__}" if explain else "upstream error") from e
        return {"status": result.status, "body": result.body[:2048].decode(errors="replace"), "hops": result.hops}

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.post("/vulnerable/preview")
    def vulnerable(req: Preview) -> dict:
        return answer(lambda: fetch_vulnerable(req.url, transport))

    @app.post("/naive/preview")
    def naive(req: Preview) -> dict:
        return answer(lambda: fetch_naive(req.url, transport))

    @app.post("/fixed/preview")
    def fixed(req: Preview) -> dict:
        return answer(lambda: fetch_fixed(req.url, policy, resolver, transport), explain=False)

    return app


def policy_from_env(env: dict | None = None) -> tuple[Policy, Resolver]:
    env = os.environ if env is None else env
    hosts = frozenset(h.strip().lower() for h in env.get("SSRF_ALLOWED_HOSTS", "cdn.example.com").split(",") if h.strip())
    ports = frozenset(int(p) for p in env.get("SSRF_ALLOWED_PORTS", "80,443").split(","))
    nets = tuple(ipaddress.ip_network(n) for n in env.get("SSRF_LAB_PUBLIC_NETS", "").split(",") if n)
    overrides = dict(pair.split("=", 1) for pair in env.get("SSRF_LAB_HOSTS", "").split(",") if pair)
    return Policy(hosts, allowed_ports=ports, lab_public_nets=nets), lab_resolver(overrides)


app = create_app(*policy_from_env())
