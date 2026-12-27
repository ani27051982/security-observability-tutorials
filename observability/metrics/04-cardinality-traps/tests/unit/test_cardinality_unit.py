"""Unit tests: the naive labels grow with traffic, the fixed ones do not, and the guard caps an open label.

Author: Animesh Kumar Dubey
"""
import pytest
from fastapi.testclient import TestClient
from prometheus_client import CollectorRegistry

from metrics_cardinality.app import OVERFLOW, CardinalityGuard, create_app, series_count, status_class
from metrics_cardinality.simulate import simulate


def test_naive_series_grow_with_users_fixed_series_do_not():
    naive = [simulate("naive", requests=n, users=n)["series"] for n in (100, 400)]
    fixed = [simulate("fixed", requests=n, users=n)["series"] for n in (100, 400)]
    assert naive == [800, 3200]  # 8 series per histogram label set (5 buckets + +Inf + sum + count)
    assert fixed[0] == fixed[1] == 21 * 8  # 20 tenants + __other__, one route, one status class


def test_guard_caps_distinct_values():
    guard = CardinalityGuard(2)
    assert [guard(v) for v in ("a", "b", "c", "a", "d")] == ["a", "b", OVERFLOW, "a", OVERFLOW]
    assert guard.overflowed == 2


def test_fixed_labels_are_templates_and_classes():
    registry = CollectorRegistry()
    client = TestClient(create_app("fixed", registry))
    client.get("/users/u-1/orders/o-1", headers={"x-tenant": "acme"})
    client.get("/nope")
    labels = {tuple(sorted(s.labels.items())) for m in registry.collect() for s in m.samples if s.name.endswith("_count")}
    assert labels == {(("route", "/users/{user_id}/orders/{order_id}"), ("status_class", "2xx"), ("tenant", "acme")),
                      (("route", "UNKNOWN"), ("status_class", "4xx"), ("tenant", "none"))}
    assert client.get("/healthz").json() == {"status": "ok"} and "http_requests_seconds" in client.get("/metrics").text
    assert series_count(registry) == 16 and status_class(503) == "5xx"


@pytest.mark.parametrize("mode, labels", [("naive", {"path": "/crash", "user_id": "u-1", "status": "500"}),
                                          ("fixed", {"route": "/crash", "status_class": "5xx", "tenant": "none"})])
def test_a_crash_is_counted_as_a_500(mode, labels):
    registry = CollectorRegistry()
    app = create_app(mode, registry)

    @app.get("/crash")
    def crash():
        raise RuntimeError("bug")

    assert TestClient(app, raise_server_exceptions=False).get("/crash", headers={"x-user-id": "u-1"}).status_code == 500
    assert registry.get_sample_value("http_requests_seconds_count", labels) == 1


def test_mode_is_validated():
    with pytest.raises(ValueError):
        create_app("clever")
