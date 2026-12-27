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
An address may have letters outside ASCII, and a query string carries its ``@`` as ``%40``.

``RedactingExporter`` wraps any exporter and rewrites spans on their way out: attributes, event attributes and the
text of an error status. It also cuts long values, after redacting them: cut first, a value ends in half a card number
or half an address, which no rule recognises. It is the in-process line of defence; the Collector's ``redaction`` processor is the second one (see collector.yaml).
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Any, Sequence

from opentelemetry.attributes import BoundedAttributes
from opentelemetry.sdk.trace import Event, ReadableSpan
from opentelemetry.sdk.trace.export import SpanExporter, SpanExportResult
from opentelemetry.sdk.util import BoundedList
from opentelemetry.trace import Status

KEY_RULE = re.compile(r"(?i)(authorization|cookie|password|passwd|secret|api[_.-]?key|card\.number|cvv|ssn)")
_LOCAL = r"[A-Za-z0-9._%+\u0080-\U0010ffff-]"
_DOMAIN = r"[A-Za-z0-9.\u0080-\U0010ffff-]+\.[A-Za-z\u0080-\U0010ffff]{2,}"
VALUE_RULES = {
    "jwt": re.compile(r"(?<![A-Za-z0-9_-])(?>[A-Za-z0-9_-]*?(?=eyJ))"
                      r"(?P<secret>eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+)"),
    "aws_key_id": re.compile(r"(?<![A-Za-z0-9_])(?P<secret>(AKIA|ASIA)[0-9A-Z]{16})(?![A-Za-z0-9_])"),
    "email": re.compile(f"(?P<secret>{_LOCAL}++@{_DOMAIN}|{_LOCAL}*?%40{_DOMAIN})|{_LOCAL}++"),
}
# Groups of digits, 13 or more in all. Not \b: Python counts the letters of every alphabet as word characters, so there
# is no boundary between the letters and the card in "卡号4111 ...".
DIGITS = re.compile(r"(?<![A-Za-z0-9_])(?=\d(?:[ -]?\d){12})\d++(?![A-Za-z0-9_])(?:[ -]\d++(?![A-Za-z0-9_]))*+")


def luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def _rank(digits: str) -> int:
    """How much a number looks like a card: 16 digits before 15 before any other length from 13 to 19."""
    n = len(digits)
    return {16: 100, 15: 99}.get(n, n) if 13 <= n <= 19 else 0


def _mask_pans(text: str, hits: list[str]) -> str:
    """Mask each card in a run of digits. A card is one to five groups: ``4111 1111 1111 1111 12/27`` is a card and a
    month, and as one number they would fail the Luhn check."""
    def repl(m: re.Match) -> str:
        parts = re.split(r"([ -])", m.group(0))  # groups at the even places, separators between them
        out, hidden = "", 0  # the parts before index ``hidden`` belong to a card already
        for i in range(0, len(parts), 2):
            digits, best, end = "", "", 0
            window = parts[i:i + 10:2]  # one to five groups; most runs are too short to hold a card
            for j in range(i, i + 2 * len(window), 2) if len("".join(window)) >= 13 else ():
                digits += parts[j]
                if _rank(digits) > _rank(best) and luhn(digits):
                    best, end = digits, j + 1
            if i >= hidden:
                out += (parts[i - 1] if i else "") + ("[REDACTED:card_number]" if end else parts[i])
                if end:
                    hits.append("card_number")
            hidden = max(hidden, end)
        digits = "".join(parts[::2])
        if not hidden and _rank(digits) and luhn(digits):  # written digit by digit
            hits.append("card_number")
            return "[REDACTED:card_number]"
        return out

    return DIGITS.sub(repl, text)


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


def _bounded(items: Sequence, dropped: int) -> BoundedList:
    """The list type the SDK uses, so that the exporter still reports how many items the span limits dropped."""
    out = BoundedList.from_seq(None, items)
    out.dropped = dropped
    return out


class RedactingExporter(SpanExporter):
    """Wraps an exporter; spans (and their events) are copied with redacted attributes and a redacted status text."""

    def __init__(self, inner: SpanExporter, max_value_length: int = 256) -> None:
        self.inner = inner
        self.max_value_length = max_value_length
        self.hits: Counter[str] = Counter()

    def _copy(self, span: ReadableSpan) -> ReadableSpan:
        attrs, hits = redact_attributes(dict(span.attributes or {}))
        attributes = BoundedAttributes(attributes=attrs, max_value_len=self.max_value_length)  # cuts strings, also in lists
        attributes.dropped = span.dropped_attributes
        status = span.status
        if status.description:  # the SDK writes the message of an escaping exception here
            description, s_hits = redact_value("status.description", status.description)
            status = Status(status.status_code, description)
            hits += s_hits
        events = []
        for e in span.events:
            e_attrs, e_hits = redact_attributes(dict(e.attributes or {}))
            events.append(Event(e.name, e_attrs, e.timestamp))
            hits += e_hits
        self.hits.update(hits)
        return ReadableSpan(name=span.name, context=span.context, parent=span.parent, resource=span.resource,
                            attributes=attributes, events=_bounded(events, span.dropped_events),
                            links=_bounded(span.links, span.dropped_links), kind=span.kind, status=status,
                            start_time=span.start_time, end_time=span.end_time,
                            instrumentation_scope=span.instrumentation_scope)

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        return self.inner.export([self._copy(s) for s in spans])

    def shutdown(self) -> None:
        self.inner.shutdown()
