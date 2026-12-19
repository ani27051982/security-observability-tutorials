"""Drive both versions with the same traffic and measure series, exposition size, and what Prometheus pays.

Author: Animesh Kumar Dubey

Traffic: ``requests`` calls spread over ``users`` users (each with a few orders) and ``tenants`` tenants.
Prometheus' head block costs roughly 3 to 4 KiB of memory per active series (a widely used rule of thumb for
Prometheus 2 and 3); the estimate below uses 4 KiB.
"""

from __future__ import annotations

from prometheus_client import CollectorRegistry, generate_latest

from .app import create_app, series_count

BYTES_PER_SERIES = 4 * 1024


def simulate(mode: str, requests: int = 5_000, users: int = 2_000, tenants: int = 50) -> dict:
    registry = CollectorRegistry()
    app = create_app(mode, registry)
    for i in range(requests):  # what the middleware records for GET /users/u-<user>/orders/o-<n>, without HTTP
        user = i % users
        app.state.record(f"/users/u-{user}/orders/o-{i % 7}", "/users/{user_id}/orders/{order_id}", f"u-{user}",
                         f"t-{i % tenants}", 200)
    exposition = generate_latest(registry)
    series = series_count(registry)
    return {"series": series, "exposition_bytes": len(exposition),
            "estimated_prometheus_memory_mib": round(series * BYTES_PER_SERIES / 2**20, 1),
            "tenants_reported_as_other": app.state.guard.overflowed if mode == "fixed" else None}
