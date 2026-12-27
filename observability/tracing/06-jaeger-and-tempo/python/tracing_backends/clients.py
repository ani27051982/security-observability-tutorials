"""Small clients for the two query APIs, written against httpx so tests can swap in a MockTransport.

Author: Animesh Kumar Dubey

==============  =====================================  ============================================
                Jaeger 2 (``/api/v3``, port 16686)      Tempo (port 3200)
==============  =====================================  ============================================
by trace id     ``GET /api/v3/traces/{id}``             ``GET /api/v2/traces/{id}``
search          service + time range + tag map          TraceQL: ``{ status = error }``
not found       404 ``{"error": {...}}``                200 with an empty trace (other tenants too)
tenancy         none (put a proxy in front)             ``X-Scope-OrgID``; 401 without it
==============  =====================================  ============================================

Both are read APIs with **no authentication**: anyone who can reach the port reads every trace.
``X-Scope-OrgID`` separates tenants; it does not authenticate them (any caller can send any value),
which the tests demonstrate.
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

import httpx

from .model import Span, parse


class NotFound(Exception):
    pass


class Jaeger:
    def __init__(self, base_url: str, transport: httpx.BaseTransport | None = None) -> None:
        self.http = httpx.Client(base_url=base_url, transport=transport, timeout=10)

    def services(self) -> list[str]:
        return sorted(self.http.get("/api/v3/services").raise_for_status().json().get("services", []))

    def trace(self, trace_id: str) -> list[Span]:
        r = self.http.get(f"/api/v3/traces/{trace_id}")
        if r.status_code == 404:
            raise NotFound(trace_id)
        return parse(r.raise_for_status().json())

    def search(self, service: str, attributes: dict[str, str], lookback: timedelta = timedelta(hours=1)) -> list[str]:
        """Trace ids of ``service`` with all ``attributes`` (Jaeger maps an ERROR status to ``error=true``)."""
        now = datetime.now(timezone.utc)
        fmt = "%Y-%m-%dT%H:%M:%S.%fZ"
        r = self.http.get("/api/v3/traces", params={
            "query.service_name": service, "query.start_time_min": (now - lookback).strftime(fmt),
            "query.start_time_max": (now + timedelta(minutes=1)).strftime(fmt),
            "query.attributes": json.dumps(attributes),
        })
        if r.status_code == 404:
            return []
        return sorted({s.trace_id for s in parse(r.raise_for_status().json())})


class Tempo:
    def __init__(self, base_url: str, tenant: str | None = None, transport: httpx.BaseTransport | None = None) -> None:
        headers = {"X-Scope-OrgID": tenant} if tenant else {}
        self.http = httpx.Client(base_url=base_url, headers=headers, transport=transport, timeout=10)

    def trace(self, trace_id: str) -> list[Span]:
        r = self.http.get(f"/api/v2/traces/{trace_id}")
        if r.status_code == 404:
            raise NotFound(trace_id)
        spans = parse(r.raise_for_status().json())
        if not spans:
            raise NotFound(trace_id)  # an unknown id, or another tenant's trace, is an empty 200
        return spans

    def search(self, traceql: str, lookback_s: int = 3600, limit: int = 20) -> list[str]:
        now = int(time.time())
        r = self.http.get("/api/search", params={"q": traceql, "start": now - lookback_s, "end": now + 60,
                                                 "limit": limit})
        return sorted(t["traceID"].rjust(32, "0") for t in r.raise_for_status().json().get("traces", []))
