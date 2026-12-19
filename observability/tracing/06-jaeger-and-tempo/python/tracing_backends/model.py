"""One span shape for both backends: Jaeger's v3 API and Tempo's v2 API both return OTLP/JSON, with differences.

Author: Animesh Kumar Dubey

* ids: the OTLP/JSON spec says lowercase hex; Tempo returns base64 (protobuf's JSON mapping of
  ``bytes``), Jaeger returns hex. ``hex_id`` accepts both.
* envelopes: Jaeger wraps the trace in ``{"result": ...}``, Tempo in ``{"trace": ...}``.
* kinds and status codes come as enum names (``SPAN_KIND_SERVER``) or numbers.
* integers are strings in OTLP/JSON (``"intValue": "503"``), because JSON numbers lose precision
  beyond 2^53.

``tree`` renders a trace without ids or timestamps, so the same trace read from the two backends
prints the same lines.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from typing import Any

KINDS = {0: "UNSPECIFIED", 1: "INTERNAL", 2: "SERVER", 3: "CLIENT", 4: "PRODUCER", 5: "CONSUMER"}
STATUS = {0: "UNSET", 1: "OK", 2: "ERROR"}


@dataclass(frozen=True)
class Span:
    trace_id: str
    span_id: str
    parent_id: str
    name: str
    kind: str
    status: str
    start: int
    service: str
    attributes: dict = field(default_factory=dict)


def hex_id(value: str | None, size: int) -> str:
    if not value:
        return ""
    if len(value) == 2 * size:
        try:
            int(value, 16)
            return value.lower()
        except ValueError:
            pass
    raw = base64.b64decode(value)
    if len(raw) != size:
        raise ValueError(f"id {value!r} is {len(raw)} bytes, expected {size}")
    return raw.hex()


def any_value(v: dict) -> Any:
    if not v:
        return None
    (key, val), = v.items()
    if key == "intValue":
        return int(val)
    if key == "arrayValue":
        return [any_value(x) for x in val.get("values", [])]
    return val


def _enum(value: Any, table: dict, prefix: str) -> str:
    if isinstance(value, int):
        return table[value]
    return str(value or f"{prefix}UNSPECIFIED").removeprefix(prefix) if value else table[0]


def parse(doc: dict) -> list[Span]:
    """Spans of a Jaeger v3 (``result``) or Tempo v2 (``trace``) response, or bare OTLP/JSON."""
    body = doc.get("result") or doc.get("trace") or doc
    out = []
    for rs in body.get("resourceSpans", []):
        res = {a["key"]: any_value(a["value"]) for a in rs.get("resource", {}).get("attributes", [])}
        for ss in rs.get("scopeSpans", []):
            for sp in ss.get("spans", []):
                out.append(Span(
                    trace_id=hex_id(sp["traceId"], 16), span_id=hex_id(sp["spanId"], 8),
                    parent_id=hex_id(sp.get("parentSpanId"), 8), name=sp["name"],
                    kind=_enum(sp.get("kind"), KINDS, "SPAN_KIND_"),
                    status=_enum(sp.get("status", {}).get("code"), STATUS, "STATUS_CODE_"),
                    start=int(sp.get("startTimeUnixNano", 0)), service=str(res.get("service.name", "")),
                    attributes={a["key"]: any_value(a["value"]) for a in sp.get("attributes", [])},
                ))
    return out


def tree(spans: list[Span], show: tuple[str, ...] = ()) -> list[str]:
    ids = {s.span_id for s in spans}
    kids: dict[str, list[Span]] = {}
    for s in spans:
        kids.setdefault(s.parent_id if s.parent_id in ids else "", []).append(s)
    lines: list[str] = []

    def walk(parent: str, depth: int) -> None:
        for s in sorted(kids.get(parent, []), key=lambda x: (x.start, x.name)):
            extra = ", ".join(f"{k}={s.attributes[k]}" for k in show if k in s.attributes)
            lines.append(f"{'  ' * depth}{s.service}: {s.name} [{s.kind}] {s.status}" + (f" {{{extra}}}" if extra else ""))
            walk(s.span_id, depth + 1)

    walk("", 0)
    return lines
