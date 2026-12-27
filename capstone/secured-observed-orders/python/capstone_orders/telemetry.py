"""Traces (OTel SDK, OTLP over HTTP to the Collector) and RED metrics with exemplars.

Author: Animesh Kumar Dubey

RED = Rate, Errors, Duration: one counter by method, route and status, one histogram by method
and route. Every histogram observation carries the trace id as an exemplar, so a slow bucket in
Prometheus links to a trace in Jaeger. Exemplars only exist in the OpenMetrics format, which
``/metrics`` serves when the scraper asks for it (Prometheus does).
"""

from __future__ import annotations

import re

from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SpanExporter
from prometheus_client import CollectorRegistry, Counter, Histogram

ROUTES = [(re.compile(r"^/orders/[^/]+$"), "/orders/{id}"), (re.compile(r"^/orders$"), "/orders"),
          (re.compile(r"^/admin/faults$"), "/admin/faults")]
# Every security event, exported at 0 from the start: rate() cannot see a counter that is born at 12.
SECURITY_EVENTS = ("auth.token_rejected", "authz.idor_attempt", "authz.insufficient_scope", "authz.missing_role",
                   "input.injection_attempt", "input.suspicious_content", "abuse.locked", "abuse.rate_limited")
BUCKETS = (0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5)


def route_of(path: str) -> str:
    """Bounded label values: a templated route, or "other" (never the raw path: cardinality)."""
    for rx, name in ROUTES:
        if rx.match(path):
            return name
    return "other"


def tracer_provider(service: str, otlp_endpoint: str = "", exporter: SpanExporter | None = None) -> TracerProvider:
    provider = TracerProvider(resource=Resource.create({"service.name": service}))
    if exporter is None and otlp_endpoint:
        exporter = OTLPSpanExporter(endpoint=otlp_endpoint.rstrip("/") + "/v1/traces")
    if exporter is not None:
        provider.add_span_processor(BatchSpanProcessor(exporter, schedule_delay_millis=500))
    return provider


class Metrics:
    def __init__(self) -> None:
        self.registry = CollectorRegistry()
        self.requests = Counter("orders_http_requests", "HTTP requests by method, route and status.",
                                ["method", "route", "status"], registry=self.registry)
        self.duration = Histogram("orders_http_request_duration_seconds", "HTTP request duration.",
                                  ["method", "route"], buckets=BUCKETS, registry=self.registry)
        self.security = Counter("orders_security_events", "Security events by type.", ["event"],
                                registry=self.registry)
        for name in SECURITY_EVENTS:
            self.security.labels(name)

    def observe(self, method: str, route: str, status: int, seconds: float) -> None:
        self.requests.labels(method, route, str(status)).inc()
        ctx = trace.get_current_span().get_span_context()
        exemplar = {"trace_id": format(ctx.trace_id, "032x")} if ctx.is_valid and ctx.trace_flags.sampled else None
        self.duration.labels(method, route).observe(seconds, exemplar=exemplar)
