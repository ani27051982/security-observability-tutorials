"""Integration: Prometheus 3.17 computes the same quantiles as quantiles.py, keeps exemplars, and turns an
OpenTelemetry exponential histogram into a native histogram whose p99 is within 5% of the exact value.

Author: Animesh Kumar Dubey
"""
import contextlib
import json
import time
import urllib.parse
import urllib.request
from pathlib import Path

from metrics_histograms.quantiles import SLO_BUCKETS, bucket_counts, classic_quantile, exact, exponential_quantile
from metrics_testlib import prometheus, scrape_config
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader
from opentelemetry.sdk.metrics.view import ExponentialBucketHistogramAggregation, View
from opentelemetry.sdk.resources import Resource
from testkit import serve_python

LESSON = Path(__file__).resolve().parents[2]


def get(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=10) as r:
        return json.loads(r.read())


def push_native(endpoint: str, samples: list[float]) -> None:
    from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter

    reader = PeriodicExportingMetricReader(OTLPMetricExporter(endpoint=endpoint), export_interval_millis=60_000)
    provider = MeterProvider(metric_readers=[reader], resource=Resource.create({"service.name": "fleet"}),
                             views=[View(instrument_name="fleet.latency",
                                         aggregation=ExponentialBucketHistogramAggregation(max_size=160))])
    histogram = provider.get_meter("fleet").create_histogram("fleet.latency", unit="s")
    for v in samples:
        histogram.record(v)
    provider.shutdown()  # one final export


def test_quantiles_exemplars_and_native_histograms(tmp_path):
    with contextlib.ExitStack() as stack:  # the fleet of quantiles.fleet(): three healthy instances, one degraded
        fleet = [(stack.enter_context(serve_python("metrics_histograms.app:app", cwd=LESSON / "python",
                                                   env={"PROFILE": profile})), n)
                 for profile, n in (("healthy", 900), ("healthy", 900), ("healthy", 900), ("degraded", 300))]
        config = scrape_config({"fleet": [base.removeprefix("http://") for base, _ in fleet]})
        with prometheus(config, tmp_path / "prom", flags=["--enable-feature=exemplar-storage", "--web.enable-otlp-receiver"],
                        name="metrics-03") as prom:
            started = time.time()
            trace_ids = set()
            for base, n in fleet:
                for _ in range(n):
                    trace_ids.add(get(base + "/work")["trace_id"])
            prom.wait("sum(work_latency_seconds_count)", lambda v: v == 3000)
            per_instance = [get(base + "/samples")["samples"] for base, _ in fleet]
            merged = [v for s in per_instance for v in s]
            right = prom.value("histogram_quantile(0.99, sum by (le) (work_latency_seconds_bucket))")
            wrong = prom.value("avg(histogram_quantile(0.99, sum by (le, instance) (work_latency_seconds_bucket)))")
            exemplars = prom.get("/api/v1/query_exemplars?" + urllib.parse.urlencode(
                {"query": "work_latency_seconds_bucket", "start": started - 60, "end": time.time() + 60}))
            push_native(f"{prom.base}/api/v1/otlp/v1/metrics", merged)
            native = prom.wait("histogram_quantile(0.99, fleet_latency_seconds)")
            native_p50 = prom.value("histogram_quantile(0.5, fleet_latency_seconds)")

    truth = exact(merged, 0.99)
    assert abs(right - classic_quantile(SLO_BUCKETS, bucket_counts(merged, SLO_BUCKETS), 0.99)) < 1e-9  # same arithmetic
    per_instance_p99 = [classic_quantile(SLO_BUCKETS, bucket_counts(s, SLO_BUCKETS), 0.99) for s in per_instance]
    assert abs(wrong - sum(per_instance_p99) / 4) < 1e-9
    assert (truth - wrong) / truth > 0.10  # averaging hides the degraded instance (17% low in a typical run)
    assert abs(right - truth) < abs(wrong - truth)  # aggregating buckets first is closer
    found = {e["labels"]["trace_id"] for series in exemplars["data"] for e in series["exemplars"]}
    assert found and found <= trace_ids  # every stored exemplar points to a request we really made
    assert abs(native - truth) / truth < 0.05
    # same arithmetic again; the SDK chose the schema (the finest that fits the samples into 160 buckets)
    assert min(max(abs(native - exponential_quantile(merged, 0.99, schema)),
                   abs(native_p50 - exponential_quantile(merged, 0.5, schema))) for schema in range(9)) < 1e-9
