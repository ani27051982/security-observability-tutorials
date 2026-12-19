"""The OpenTelemetry data model in a few functions: resources, span trees, semantic conventions.

Author: Animesh Kumar Dubey

* ``make_provider`` builds a TracerProvider whose Resource says *who* emits (service.name,
  service.version, deployment.environment.name). The resource is attached once per export
  batch, not copied onto every span.
* ``SpanView`` is the part of a span this lesson looks at; ``render`` prints a trace as a tree.
* ``lint_attributes`` flags attribute names that the stable HTTP and database semantic
  conventions renamed (``http.method`` -> ``http.request.method``), the most common reason a
  dashboard goes empty after an SDK upgrade.
* ``http_span_status`` is the semantic-convention rule for span status on HTTP spans: a 404 is
  an error for the client that sent the request, not for the server that answered it.
* ``otlp_size`` encodes spans as an OTLP request, to measure what one span costs on the wire.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Sequence

from opentelemetry.exporter.otlp.proto.common.trace_encoder import encode_spans
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SimpleSpanProcessor, SpanExporter
from opentelemetry.trace import SpanKind, StatusCode

# Old name -> stable name (HTTP semconv 1.23, database semconv 1.33).
SEMCONV_RENAMES = {
    "http.method": "http.request.method",
    "http.status_code": "http.response.status_code",
    "http.url": "url.full",
    "http.target": "url.path",
    "http.scheme": "url.scheme",
    "http.user_agent": "user_agent.original",
    "net.peer.name": "server.address",
    "net.peer.port": "server.port",
    "net.host.name": "server.address",
    "db.system": "db.system.name",
    "db.statement": "db.query.text",
    "db.operation": "db.operation.name",
    "db.name": "db.namespace",
    "deployment.environment": "deployment.environment.name",
}
# Attributes that describe the process, not the operation: they belong on the Resource.
RESOURCE_ONLY = ("service.name", "service.version", "service.namespace", "deployment.environment.name",
                 "host.name", "telemetry.sdk.language")


def make_provider(exporter: SpanExporter, service: str, version: str, environment: str,
                  batch: bool = False) -> TracerProvider:
    """A provider with a Resource; ``batch=True`` for servers, ``False`` (export on end) for tests."""
    resource = Resource.create({"service.name": service, "service.version": version,
                                "deployment.environment.name": environment})
    provider = TracerProvider(resource=resource)
    processor = BatchSpanProcessor(exporter, schedule_delay_millis=200) if batch else SimpleSpanProcessor(exporter)
    provider.add_span_processor(processor)
    return provider


@dataclass(frozen=True)
class SpanView:
    name: str
    kind: str
    trace_id: str
    span_id: str
    parent_id: str
    start: int
    end: int
    status: str
    attributes: dict = field(default_factory=dict)


def view(span: ReadableSpan) -> SpanView:
    ctx = span.get_span_context()
    parent = span.parent
    return SpanView(
        name=span.name, kind=span.kind.name, trace_id=format(ctx.trace_id, "032x"),
        span_id=format(ctx.span_id, "016x"), parent_id=format(parent.span_id, "016x") if parent else "",
        start=span.start_time or 0, end=span.end_time or 0, status=span.status.status_code.name,
        attributes=dict(span.attributes or {}),
    )


def render(spans: Iterable[SpanView], show: Sequence[str] = ()) -> list[str]:
    """One line per span, indented under its parent, siblings in start order.

    A span whose parent is not in the set is printed at the top and marked, which is how a
    broken propagation shows up: two roots where there should be one.
    """
    spans = list(spans)
    ids = {s.span_id for s in spans}
    by_parent: dict[str, list[SpanView]] = {}
    for s in spans:
        by_parent.setdefault(s.parent_id if s.parent_id in ids else "", []).append(s)
    out: list[str] = []

    def walk(parent: str, depth: int) -> None:
        for s in sorted(by_parent.get(parent, []), key=lambda x: (x.start, x.name)):
            shown = ", ".join(f"{k}={s.attributes[k]}" for k in show if k in s.attributes)
            line = f"{'  ' * depth}{s.name} [{s.kind}] {s.status}"
            line += f" {{{shown}}}" if shown else ""
            line += " (orphan)" if depth == 0 and s.parent_id else ""
            out.append(line)
            walk(s.span_id, depth + 1)

    walk("", 0)
    return out


def check_tree(spans: Sequence[SpanView]) -> list[str]:
    """Structural problems: more than one trace, more than one root, a child outside its parent."""
    problems = []
    if len({s.trace_id for s in spans}) > 1:
        problems.append("spans belong to more than one trace")
    by_id = {s.span_id: s for s in spans}
    roots = [s for s in spans if s.parent_id not in by_id]
    if len(roots) != 1:
        problems.append(f"expected one root, found {len(roots)}")
    for s in spans:
        p = by_id.get(s.parent_id)
        if p and not (p.start <= s.start and s.end <= p.end):
            problems.append(f"{s.name} is not inside its parent {p.name}")
    return problems


def lint_attributes(attributes: dict) -> list[str]:
    """Findings for deprecated names and for process attributes put on a span."""
    findings = [f"{k} is deprecated, use {SEMCONV_RENAMES[k]}" for k in sorted(attributes) if k in SEMCONV_RENAMES]
    findings += [f"{k} belongs on the Resource, not on a span" for k in sorted(attributes) if k in RESOURCE_ONLY]
    return findings


def http_span_status(kind: SpanKind, status_code: int) -> StatusCode:
    """HTTP semantic conventions: client spans error on >= 400, server spans only on >= 500."""
    if status_code >= 500 or (kind == SpanKind.CLIENT and status_code >= 400):
        return StatusCode.ERROR
    return StatusCode.UNSET


def otlp_size(spans: Sequence[ReadableSpan]) -> int:
    """Bytes of the OTLP/protobuf request that would carry these spans (before compression)."""
    return len(encode_spans(spans).SerializeToString())
