"""The fault injector: turn on errors or latency in a running service, then send load through it.

Author: Animesh Kumar Dubey

    python -m capstone_orders.fault_injector --base-url http://127.0.0.1:8081 \\
        --token-url http://127.0.0.1:18080/realms/orders/protocol/openid-connect/token \\
        --error-rate 0.2 --seconds 30

Needs a user with the ``chaos-engineer`` role (carol in the demo realm) and a service started
with ``FAULTS_ENABLED=true``. Prints a summary of the answers; ``--reset`` turns faults off at the end.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

import httpx

from .attack import password_token


def set_faults(client: httpx.Client, token: str, error_rate: float = 0.0, latency_ms: int = 0) -> dict:
    r = client.post("/admin/faults", json={"error_rate": error_rate, "latency_ms": latency_ms},
                    headers={"Authorization": f"Bearer {token}"})
    r.raise_for_status()
    return r.json()


def load(client: httpx.Client, token: str, seconds: float, concurrency: int = 4) -> dict:
    """GET /orders from ``concurrency`` workers for ``seconds``; count statuses, measure latency."""
    deadline = time.monotonic() + seconds

    def worker() -> tuple[Counter, list[float]]:
        statuses, latencies = Counter(), []
        while time.monotonic() < deadline:
            start = time.perf_counter()
            r = client.get("/orders", headers={"Authorization": f"Bearer {token}"})
            latencies.append(time.perf_counter() - start)
            statuses[r.status_code] += 1
        return statuses, latencies

    with ThreadPoolExecutor(concurrency) as pool:
        results = list(pool.map(lambda _: worker(), range(concurrency)))
    statuses = sum((s for s, _ in results), Counter())
    latencies = sorted(x for _, lat in results for x in lat)
    p = lambda q: round(latencies[min(int(q * len(latencies)), len(latencies) - 1)] * 1000, 1) if latencies else 0.0  # noqa: E731
    return {"requests": len(latencies), "statuses": {str(k): v for k, v in sorted(statuses.items())},
            "p50_ms": p(0.5), "p95_ms": p(0.95)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--base-url", required=True)
    ap.add_argument("--token-url", required=True)
    ap.add_argument("--client-id", default="orders-cli")
    ap.add_argument("--chaos-user", default="carol")
    ap.add_argument("--load-user", default="alice")
    ap.add_argument("--password", default="dev-only-not-a-secret", help="the demo users' password")
    ap.add_argument("--error-rate", type=float, default=0.0)
    ap.add_argument("--latency-ms", type=int, default=0)
    ap.add_argument("--seconds", type=float, default=30)
    ap.add_argument("--concurrency", type=int, default=4)
    ap.add_argument("--reset", action="store_true", help="turn faults off after the load")
    args = ap.parse_args(argv)
    chaos = password_token(args.token_url, args.client_id, args.chaos_user, args.password)
    user = password_token(args.token_url, args.client_id, args.load_user, args.password)
    with httpx.Client(base_url=args.base_url, timeout=30) as client:
        print(json.dumps({"faults": set_faults(client, chaos, args.error_rate, args.latency_ms)}))
        print(json.dumps(load(client, user, args.seconds, args.concurrency)))
        if args.reset:
            print(json.dumps({"faults": set_faults(client, chaos)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
