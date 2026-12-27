"""Unit tests: RED labels follow Micrometer, USE gauges track the pool, and averages lie during an outage.

Author: Animesh Kumar Dubey
"""
import asyncio
import threading
import time

import httpx
import pytest
from fastapi.testclient import TestClient
from prometheus_client import CollectorRegistry
from prometheus_client.parser import text_string_to_metric_families

from metrics_red.app import RealClock, create_app, outcome
from metrics_red.pool import ConnectionPool, PoolTimeout
from metrics_red.signals import SIGNALS, mean_latency, sample


class FakeClock:
    def __init__(self):
        self.t = 0.0
        self.lock = threading.Lock()

    def now(self) -> float:
        return self.t

    def sleep(self, seconds: float) -> None:
        with self.lock:
            self.t += seconds


def client(**kw):
    registry = CollectorRegistry()
    app = create_app(registry, clock=FakeClock(), **kw)
    return TestClient(app), registry, app


def test_red_series_use_the_route_template_and_micrometer_labels():
    c, registry, _ = client()
    for i in range(3):
        c.get(f"/orders/o-{i}")
    c.post("/orders/o-1/pay", params={"fail": True})
    c.get("/no/such/path")
    c.get("/metrics")
    families = {f.name: f for f in text_string_to_metric_families(c.get("/metrics").text)}
    counts = {tuple(sorted(s.labels.items())): s.value for s in families["http_server_requests_seconds"].samples
              if s.name.endswith("_count")}
    assert counts == {
        (("method", "GET"), ("outcome", "SUCCESS"), ("status", "200"), ("uri", "/orders/{order_id}")): 3.0,
        (("method", "POST"), ("outcome", "SERVER_ERROR"), ("status", "500"), ("uri", "/orders/{order_id}/pay")): 1.0,
        (("method", "GET"), ("outcome", "CLIENT_ERROR"), ("status", "404"), ("uri", "UNKNOWN")): 1.0,
    }
    assert families["db_pool_connections_max"].samples[0].value == 4


def test_mean_latency_halves_during_an_outage_while_success_latency_does_not_move():
    c, registry, _ = client(work_ms=200, fail_ms=5)
    for i in range(100):
        c.get(f"/orders/o-{i}")
    healthy = mean_latency(registry)
    for i in range(100):  # an outage: half the traffic now fails fast
        if i % 2:
            c.post(f"/orders/o-{i}/pay", params={"fail": True})
        else:
            c.get(f"/orders/o-{i}")
    assert round(healthy, 3) == 0.2
    assert round(mean_latency(registry), 4) == 0.1512  # (150 x 200 ms + 50 x 5 ms) / 200: "latency improved 24%"
    assert round(mean_latency(registry, outcome="SUCCESS"), 3) == 0.2  # the honest number


def test_pool_use_signals_under_contention():
    registry = CollectorRegistry()
    pool = ConnectionPool(2, 1.0, registry)
    holding, release = threading.Event(), threading.Event()
    errors = []

    def worker():
        try:
            with pool.connection():
                holding.set()
                release.wait(10)
        except PoolTimeout as e:
            errors.append(e)

    threads = [threading.Thread(target=worker) for _ in range(3)]
    for t in threads:
        t.start()

    def wait_for(name: str, value: float) -> None:
        deadline = time.monotonic() + 5
        while sample(registry, name) != value and time.monotonic() < deadline:
            time.sleep(0.005)
        assert sample(registry, name) == value

    wait_for("db_pool_connections_active", 2)  # utilization 2/2
    wait_for("db_pool_connections_pending", 1)  # saturation: one waiting
    wait_for("db_pool_connections_timeout_total", 1)  # ... until it gives up
    release.set()
    for t in threads:
        t.join()
    assert len(errors) == 1 and sample(registry, "db_pool_connections_timeout_total") == 1
    assert sample(registry, "db_pool_connections_active") == 0 and sample(registry, "db_pool_connections_pending") == 0


def test_exhausted_pool_answers_503_and_counts_the_timeout():
    c, registry, app = client(pool_size=1, pool_timeout_s=0.05)
    app.state.pool._slots.acquire()  # someone holds the only connection
    r = c.get("/orders/o-1")
    assert r.status_code == 503
    assert sample(registry, "db_pool_connections_timeout_total") == 1
    assert sample(registry, "http_server_requests_seconds_count", outcome="SERVER_ERROR", status="503") == 1


def test_a_crash_is_counted_as_a_500_with_its_duration_and_frees_the_pool():
    registry, clock = CollectorRegistry(), FakeClock()
    app = create_app(registry, clock=clock, fail_ms=5)

    @app.get("/orders/{order_id}/invoice")
    def invoice(order_id: str):
        with app.state.pool.connection():
            clock.sleep(0.03)
            raise RuntimeError("template not found")

    c = TestClient(app, raise_server_exceptions=False)
    assert c.post("/orders/o-1/pay", params={"crash": True}).status_code == 500  # what the client sees
    assert c.get("/orders/o-1/invoice").status_code == 500
    labels = {"status": "500", "outcome": "SERVER_ERROR"}
    pay, inv = "/orders/{order_id}/pay", "/orders/{order_id}/invoice"
    assert sample(registry, "http_server_requests_seconds_count", uri=pay, method="POST", **labels) == 1
    assert sample(registry, "http_server_requests_seconds_count", uri=inv, method="GET", **labels) == 1
    assert round(mean_latency(registry, uri=pay), 4) == 0.005 and round(mean_latency(registry, uri=inv), 4) == 0.03
    assert sample(registry, "db_pool_connections_active") == 0  # the crash gave its connection back


def test_a_cancelled_request_is_counted_once_as_a_500():
    """uvicorn cancels requests that outlive its graceful shutdown; their clients get a 500."""
    registry = CollectorRegistry()
    app = create_app(registry, clock=FakeClock())
    started = asyncio.Event()

    @app.get("/slow")
    async def slow():
        started.set()
        await asyncio.sleep(60)

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
            request = asyncio.create_task(c.get("/slow"))
            await started.wait()
            request.cancel()
            with pytest.raises(asyncio.CancelledError):  # recorded, not swallowed
                await request

    asyncio.run(run())
    assert sample(registry, "http_server_requests_seconds_count") == 1
    assert sample(registry, "http_server_requests_seconds_count", uri="/slow", status="500") == 1


def test_helpers_and_defaults():
    assert [outcome(s) for s in (101, 200, 302, 404, 503)] == [
        "INFORMATIONAL", "SUCCESS", "REDIRECTION", "CLIENT_ERROR", "SERVER_ERROR"]  # Micrometer's Outcome
    assert set(SIGNALS) == {"traffic", "errors", "latency_p99", "utilization", "saturation", "pool_errors"}
    assert all("by (job" in q for q in SIGNALS.values())
    assert mean_latency(CollectorRegistry()) == 0.0
    clock = RealClock()
    start = clock.now()
    clock.sleep(0.001)
    assert clock.now() > start
    c = TestClient(create_app())
    assert c.get("/healthz").json() == {"status": "ok"} and c.get("/orders").json() == {"orders": []}
    assert c.post("/orders/o-1/pay").json() == {"order_id": "o-1", "paid": True}
