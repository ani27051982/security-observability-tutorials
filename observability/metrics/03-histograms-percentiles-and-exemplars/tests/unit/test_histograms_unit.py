"""Unit tests: averaging percentiles is wrong by a measured amount; bucket estimates are bounded by bucket
width; exemplars come out only in OpenMetrics.

Author: Animesh Kumar Dubey
"""
import math

from fastapi.testclient import TestClient

from metrics_histograms.app import create_app
from metrics_histograms.quantiles import (bucket_counts, classic_quantile, exact, exponential_index,
                                          exponential_quantile, fleet, report)


def test_exact_and_classic_quantile_like_promql():
    assert exact([1, 2, 3, 4], 0.5) == 2 and exact([5], 0.99) == 5
    bounds = (0.1, 0.2, 0.4)
    counts = bucket_counts([0.05, 0.15, 0.15, 0.3, 9.0], bounds)
    assert counts == [1, 3, 4, 5]
    assert classic_quantile(bounds, counts, 0.5) == 0.1 + 0.1 * (2.5 - 1) / 2  # linear inside (0.1, 0.2]
    assert classic_quantile(bounds, counts, 0.99) == 0.4  # rank in +Inf: the highest finite bound
    assert classic_quantile(bounds, [0, 1, 1, 1], 0.1) == 0.1 + 0.1 * 0.1
    assert math.isnan(classic_quantile(bounds, [0, 0, 0, 0], 0.5))


def test_exponential_buckets_grow_by_a_constant_factor():
    assert exponential_index(1.0, 3) == 0 and exponential_index(2.0, 3) == 8 and exponential_index(2.0, 0) == 1
    base = 2 ** (1 / 8)
    assert exponential_index(base * 1.0001, 3) == 2 and exponential_index(base * 0.9999, 3) == 1
    samples = [0.01 * i for i in range(1, 1001)]
    for q in (0.5, 0.9, 0.99):  # relative error is bounded by the bucket's growth factor (about 9%)
        assert abs(exponential_quantile(samples, q, 3) - exact(samples, q)) / exact(samples, q) < 0.09


def test_a_native_histogram_interpolates_on_the_same_scale_as_its_buckets():
    """Prometheus: halfway through the bucket (1, 2] is 1.4142, the bound that double the resolution would add, not 1.5."""
    samples = [1.2, 1.4, 1.6, 1.8]
    assert math.isclose(exponential_quantile(samples, 0.5, 0), math.sqrt(2))
    assert math.isclose(exponential_quantile(samples, 1.0, 0), 2.0)


def test_fleet_report_numbers():
    r = report(fleet())
    assert r["avg of per-instance quantiles"]["error_pct"] < -30  # the averaged p99 hides the degraded instance
    assert r["max of per-instance quantiles"]["error_pct"] > 50  # and max over-reports
    assert abs(r["classic, SLO buckets"]["error_pct"]) < 10
    assert abs(r["exponential, schema 3"]["error_pct"]) < 2


def test_app_exemplars_in_openmetrics_only():
    client = TestClient(create_app("degraded", seed=1))
    trace_ids = [client.get("/work").json()["trace_id"] for _ in range(20)]
    plain = client.get("/metrics").text
    assert "work_latency_seconds_bucket" in plain and "trace_id" not in plain
    om = client.get("/metrics", headers={"Accept": "application/openmetrics-text; version=1.0.0"})
    assert om.headers["content-type"].startswith("application/openmetrics-text")
    assert any(f'trace_id="{t}"' in om.text for t in trace_ids) and om.text.rstrip().endswith("# EOF")
    assert len(client.get("/samples").json()["samples"]) == 20
    assert client.get("/healthz").json() == {"status": "ok"}
