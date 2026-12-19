"""Integration: Prometheus 3.17's OTLP receiver and scrape side by side.

Author: Animesh Kumar Dubey

* every instrument pushed over OTLP is stored under exactly the name ``prometheus_name()`` predicts;
* a service pushing delta temporality is dropped (Prometheus logs "invalid temporality"), a cumulative one is not;
* the Spring Boot jar exposes Prometheus text and pushes OTLP at the same time: one counter, the same value twice.
"""
import time
import urllib.request
from pathlib import Path

from metrics_otel.naming import prometheus_name
from metrics_otel.telemetry import INSTRUMENTS, make_provider
from metrics_testlib import prometheus, run_jar, scrape_config, spring_boot_jar
from opentelemetry.metrics import Observation
from testkit import serve_python

LESSON = Path(__file__).resolve().parents[2]
EXTRA = [("process.cpu.time", "counter", "s"), ("system.network.io", "counter", "By"),
         ("db.client.operation.duration", "histogram", "s"), ("http.client.open_connections", "updowncounter", "{connection}"),
         ("jvm.cpu.recent_utilization", "gauge", "1"), ("messaging.process.rate", "gauge", "{message}/s")]


def push_every_kind(otlp: str) -> None:
    provider = make_provider("naming", endpoint=otlp, interval_ms=500)
    meter = provider.get_meter("naming")
    for name, kind, unit in INSTRUMENTS + EXTRA:
        if kind == "counter":
            meter.create_counter(name, unit=unit).add(1)
        elif kind == "updowncounter":
            meter.create_up_down_counter(name, unit=unit).add(1)
        elif kind == "histogram":
            meter.create_histogram(name, unit=unit).record(0.1)
        else:
            meter.create_observable_gauge(name, [lambda _o: [Observation(0.5)]], unit=unit)
    time.sleep(1.2)
    provider.shutdown()


def post(url: str, times: int) -> None:
    for _ in range(times):
        urllib.request.urlopen(urllib.request.Request(url, data=b"x" * 100, method="POST"), timeout=10).read()


def test_otlp_names_temporality_and_both_exports(tmp_path):
    spring_boot_jar(str(LESSON / "java"))  # build first, so the waits below are about Prometheus only
    config = scrape_config({})
    with prometheus(config, tmp_path / "prom", flags=["--web.enable-otlp-receiver"], name="metrics-02") as prom:
        otlp = f"{prom.base}/api/v1/otlp/v1/metrics"
        push_every_kind(otlp)
        common = {"OTLP_METRICS_ENDPOINT": otlp, "OTLP_INTERVAL_MS": "500"}
        with serve_python("metrics_otel.app:app", cwd=LESSON / "python", env={**common, "SERVICE_NAME": "checkout-otel"}) as cum, \
                serve_python("metrics_otel.app:app", cwd=LESSON / "python",
                             env={**common, "SERVICE_NAME": "checkout-delta", "OTLP_DELTA": "1"}) as delta, \
                run_jar(LESSON / "java", args=["--management.otlp.metrics.export.enabled=true",
                                               f"--management.otlp.metrics.export.url={otlp}"]) as (java, _):
            post(cum + "/checkout?items=10", 4)
            post(delta + "/checkout?items=10", 4)
            post(java + "/checkout?items=10", 4)
            prom.wait('orders_placed_total{job="checkout-otel"}', lambda v: v == 4)
            prom.wait('orders_placed_total{job="checkout-java"}', lambda v: v == 4)
            # the same counter in the jar's Prometheus text (the pull export) has the same value
            scraped = urllib.request.urlopen(java + "/actuator/prometheus", timeout=10).read().decode()
            names = {r["metric"]["__name__"] for r in prom.query('{job="naming"}')}
            delta_series = prom.query('{job="checkout-delta"}')

    for name, kind, unit in INSTRUMENTS + EXTRA:
        expected = prometheus_name(name, unit, kind)
        stored = {expected + s for s in ("_bucket", "_count", "_sum")} if kind == "histogram" else {expected}
        assert stored <= names, (name, expected, sorted(names))
    # delta counters and histograms are dropped; only the up-down counter and the gauge (no temporality) survive
    assert {r["metric"]["__name__"] for r in delta_series} <= {"orders_in_flight", "queue_utilization_ratio", "target_info"}
    assert 'orders_placed_total{payment_method="card"} 4.0' in scraped
