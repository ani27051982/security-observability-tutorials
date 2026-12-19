"""A checkout service whose payment call is sometimes slow, instrumented so the slow request can be found.

Author: Animesh Kumar Dubey

Each request produces:

* a ``checkout.duration`` histogram sample, labelled only by route. The SDK attaches the current
  trace id to the bucket as an **exemplar** (``OTEL_METRICS_EXEMPLAR_FILTER=trace_based``, the default);
* a trace: ``POST /checkout`` -> ``inventory.reserve``, ``payments.charge``;
* log records inside those spans, so each carries the trace id and the span id.

The customer id goes in spans and logs, never in metric labels: one label value per customer is a
new time series per customer (cardinality) and a list of customers in the metrics store (privacy).
The exemplar is the high-cardinality pointer, stored once per bucket, not once per series.

``payments_delay_ms`` makes the payment slow for one request. Run it:
``OTLP_ENDPOINT=http://127.0.0.1:4318 uvicorn collector_correlation.app:app``.
"""

from __future__ import annotations

import os
import time

from fastapi import FastAPI
from opentelemetry.logs import SeverityNumber
from opentelemetry.sdk.logs import LoggerProvider
from opentelemetry.sdk.logs.export import BatchLogRecordProcessor, LogRecordExporter, SimpleLogRecordProcessor
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import MetricReader
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SimpleSpanProcessor, SpanExporter
from opentelemetry.trace import SpanKind

SERVICE = "checkout-correlation"
BUCKETS = [0.05, 0.1, 0.25, 0.5, 1.0, 2.5]
_state: dict = {}


def install(spans: SpanExporter, metrics: MetricReader, logs: LogRecordExporter, batch: bool = False) -> dict:
    resource = Resource.create({"service.name": SERVICE})
    tp = TracerProvider(resource=resource)
    tp.add_span_processor(BatchSpanProcessor(spans, schedule_delay_millis=500) if batch else SimpleSpanProcessor(spans))
    mp = MeterProvider(resource=resource, metric_readers=[metrics])
    lp = LoggerProvider(resource=resource)
    lp.add_log_record_processor(BatchLogRecordProcessor(logs, schedule_delay_millis=500) if batch
                                else SimpleLogRecordProcessor(logs))
    _state.update(providers=(tp, mp, lp), tracer=tp.get_tracer("collector_correlation"),
                  logger=lp.get_logger("collector_correlation"),
                  duration=mp.get_meter("collector_correlation").create_histogram(
                      "checkout.duration", unit="s", explicit_bucket_boundaries_advisory=BUCKETS))
    return _state


def shutdown() -> None:
    for p in _state.get("providers", ()):
        p.shutdown()


def _log(severity: SeverityNumber, body: str, **attrs) -> None:
    _state["logger"].emit(body=body, severity_number=severity, severity_text=severity.name, attributes=attrs)


app = FastAPI(title="collector-stack correlation")


@app.get("/healthz")
def healthz() -> dict:
    return {"status": "ok"}


@app.post("/checkout")
def checkout(customer: str = "c-1", payments_delay_ms: int = 15) -> dict:
    start = time.perf_counter()
    tracer = _state["tracer"]
    with tracer.start_as_current_span("POST /checkout", kind=SpanKind.SERVER,
                                      attributes={"http.route": "/checkout", "app.customer.id": customer}) as root:
        _log(SeverityNumber.INFO, "checkout started", **{"app.customer.id": customer})
        with tracer.start_as_current_span("inventory.reserve"):
            time.sleep(0.005)
        with tracer.start_as_current_span("payments.charge", kind=SpanKind.CLIENT,
                                          attributes={"server.address": "payments.internal"}):
            t0 = time.perf_counter()
            time.sleep(payments_delay_ms / 1000)
            took = (time.perf_counter() - t0) * 1000
            if took > 500:
                _log(SeverityNumber.WARN, f"payments answered in {took:.0f} ms (retrying would double-charge)",
                     **{"app.customer.id": customer, "server.address": "payments.internal"})
        seconds = time.perf_counter() - start
        _state["duration"].record(seconds, {"http.route": "/checkout"})
        _log(SeverityNumber.INFO, f"checkout finished in {seconds * 1000:.0f} ms")
        return {"trace_id": format(root.get_span_context().trace_id, "032x"), "ms": round(seconds * 1000)}


if os.environ.get("OTLP_ENDPOINT"):
    from opentelemetry.exporter.otlp.proto.http.log_exporter import OTLPLogExporter
    from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader

    _base = os.environ["OTLP_ENDPOINT"].rstrip("/")
    install(OTLPSpanExporter(endpoint=_base + "/v1/traces"),
            PeriodicExportingMetricReader(OTLPMetricExporter(endpoint=_base + "/v1/metrics"), export_interval_millis=2000),
            OTLPLogExporter(endpoint=_base + "/v1/logs"), batch=True)
