"""Keep secrets and personal data out of spans: rules by attribute name and by value, applied before export.

Author: Animesh Kumar Dubey

A span attribute is stored in a tracing backend that far more people can read than the payments
database, usually for 7 to 30 days, often without encryption at the field level. A card number in
one attribute puts that backend in PCI DSS scope. These rules catch the common leaks:

* by key: ``authorization``, ``cookie``, ``password``, ``card.number`` ... (any key that names a secret);
* by value: card numbers (13 to 19 digits that pass the Luhn check, so order ids do not trip it),
  JWTs, AWS access key ids, e-mail addresses.

Each rule replaces its group ``secret`` and reads a text once, however it was crafted. The e-mail rule takes a whole run
of address characters at a time and the JWT rule stops at the first ``eyJ`` of a run: a rule that starts again at every
character costs the square of the length (0.8 s for 32,000 characters of ``a.a.a.``) for text that a caller chose.

``RedactingExporter`` wraps any exporter and rewrites spans on their way out. It is the in-process
line of defence; the Collector's ``redaction`` processor is the second one (see collector.yaml).
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Any, Sequence

from opentelemetry.sdk.trace import Event, ReadableSpan
from opentelemetry.sdk.trace.export import SpanExporter, SpanExportResult

KEY_RULE = re.compile(r"(?i)(authorization|cookie|password|passwd|secret|api[_.-]?key|card\.number|cvv|ssn)")
VALUE_RULES = {
    "jwt": re.compile(r"(?<![A-Za-z0-9_-])(?>[A-Za-z0-9_-]*?(?=eyJ))"
                      r"(?P<secret>eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+)"),
    "aws_key_id": re.compile(r"\b(?P<secret>(AKIA|ASIA)[0-9A-Z]{16})\b"),
    "email": re.compile(r"(?P<secret>[A-Za-z0-9._%+-]++@[A-Za-z0-9.-]+\.[A-Za-z]{2,})|[A-Za-z0-9._%+-]++"),
}
PAN = re.compile(r"\b\d(?:[ -]?\d){12,18}\b")


def luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def _mask_pans(text: str, hits: list[str]) -> str:
    def repl(m: re.Match) -> str:
        digits = re.sub(r"\D", "", m.group(0))
        if luhn(digits):
            hits.append("card_number")
            return "[REDACTED:card_number]"
        return m.group(0)

    return PAN.sub(repl, text)


def _mask(name: str, text: str, hits: list[str]) -> str:
    def repl(m: re.Match) -> str:
        if m["secret"] is None:  # the pattern only read past this, for example a word that is not an address
            return m[0]
        hits.append(name)
        return m[0][:m.start("secret") - m.start()] + f"[REDACTED:{name}]"

    return VALUE_RULES[name].sub(repl, text)


def redact_value(key: str, value: Any) -> tuple[Any, list[str]]:
    """The value to export and the names of the rules that fired."""
    if KEY_RULE.search(key):
        return "[REDACTED:key]", ["key"]
    if isinstance(value, (list, tuple)):
        out, hits = [], []
        for v in value:
            nv, h = redact_value(key, v)
            out.append(nv)
            hits += h
        return tuple(out), hits
    if not isinstance(value, str):
        return value, []
    hits: list[str] = []
    text = _mask_pans(value, hits)
    for name in VALUE_RULES:
        text = _mask(name, text, hits)
    return text, hits


def redact_attributes(attributes: dict | None) -> tuple[dict, list[str]]:
    out, hits = {}, []
    for k, v in (attributes or {}).items():
        out[k], h = redact_value(k, v)
        hits += h
    return out, hits


class RedactingExporter(SpanExporter):
    """Wraps an exporter; spans (and their events) are copied with redacted attributes."""

    def __init__(self, inner: SpanExporter) -> None:
        self.inner = inner
        self.hits: Counter[str] = Counter()

    def _copy(self, span: ReadableSpan) -> ReadableSpan:
        attrs, hits = redact_attributes(dict(span.attributes or {}))
        events = []
        for e in span.events:
            e_attrs, e_hits = redact_attributes(dict(e.attributes or {}))
            events.append(Event(e.name, e_attrs, e.timestamp))
            hits += e_hits
        self.hits.update(hits)
        return ReadableSpan(name=span.name, context=span.context, parent=span.parent, resource=span.resource,
                            attributes=attrs, events=events, links=span.links, kind=span.kind, status=span.status,
                            start_time=span.start_time, end_time=span.end_time,
                            instrumentation_scope=span.instrumentation_scope)

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        return self.inner.export([self._copy(s) for s in spans])

    def shutdown(self) -> None:
        self.inner.shutdown()
