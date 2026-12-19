"""Send one checkout trace (four spans, three services, one failed payment) over OTLP/HTTP.

Author: Animesh Kumar Dubey

Three services mean three Resources, so the backends show a service graph. The trace id is
returned, so the tests can read the same trace back from Jaeger and from Tempo.
"""

from __future__ import annotations

from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor, SpanExporter
from opentelemetry.trace import SpanKind, Status, StatusCode


def providers(exporter_for) -> dict[str, TracerProvider]:
    out = {}
    for service in ("frontend", "checkout", "payments"):
        p = TracerProvider(resource=Resource.create({"service.name": service}))
        p.add_span_processor(SimpleSpanProcessor(exporter_for(service)))
        out[service] = p
    return out


def checkout_trace(exporter_for, fail_payment: bool = True) -> str:
    """Emit the trace through one provider per service; return its trace id."""
    ps = providers(exporter_for)
    fe, co, pay = (ps[s].get_tracer("tracing_backends") for s in ("frontend", "checkout", "payments"))
    with fe.start_as_current_span("GET /cart/checkout", kind=SpanKind.SERVER,
                                  attributes={"http.route": "/cart/checkout"}) as root:
        with fe.start_as_current_span("POST", kind=SpanKind.CLIENT):
            with co.start_as_current_span("POST /checkout", kind=SpanKind.SERVER,
                                          attributes={"http.route": "/checkout"}) as srv:
                with pay.start_as_current_span("charge", kind=SpanKind.SERVER,
                                               attributes={"http.response.status_code": 503 if fail_payment else 201}) as ch:
                    if fail_payment:
                        ch.set_status(Status(StatusCode.ERROR, "acquirer unavailable"))
                        srv.set_status(Status(StatusCode.ERROR))
        trace_id = format(root.get_span_context().trace_id, "032x")
    for p in ps.values():
        p.shutdown()
    return trace_id


def otlp(endpoint: str, headers: dict | None = None):
    """An exporter factory for ``checkout_trace``: every service sends to the same OTLP/HTTP endpoint."""
    def make(_service: str) -> SpanExporter:
        return OTLPSpanExporter(endpoint=endpoint.rstrip("/") + "/v1/traces", headers=headers)
    return make
