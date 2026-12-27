"""The two W3C headers that carry context, parsed by hand so every rule is visible.

Author: Animesh Kumar Dubey

``traceparent: 00-<32 hex trace id>-<16 hex parent span id>-<2 hex flags>``

* version ``ff`` is invalid; version ``00`` is exactly 55 characters; a higher version may append
  fields after a ``-`` and a parser must still read the first four;
* hex must be lowercase; an all-zero trace id or span id is invalid (and the whole header is ignored);
* flag bit ``01`` is *sampled*: the caller asks you to record this trace.

``baggage: key=value;property,key2=value2``: application key/values that travel with the trace,
percent-encoded, at most 8192 bytes and 180 members here (the Python SDK's limits; Java's reads 64 members). Anything
in baggage is sent to every downstream service, so it is neither secret nor trustworthy.

The tests feed the same corpus of traceparent headers to these functions and to the OpenTelemetry propagators
and check that both accept and reject the same ones.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import quote, unquote

_TP = re.compile(r"^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})(-.*)?$")
_KEY = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
MAX_BAGGAGE_BYTES = 8192
MAX_BAGGAGE_MEMBERS = 180


@dataclass(frozen=True)
class TraceParent:
    version: str
    trace_id: str
    span_id: str
    flags: int

    @property
    def sampled(self) -> bool:
        return bool(self.flags & 0x01)

    def header(self) -> str:
        return f"{self.version}-{self.trace_id}-{self.span_id}-{self.flags:02x}"


def parse_traceparent(value: str | None) -> TraceParent | None:
    """A valid traceparent, or None when the header must be ignored."""
    if not value:
        return None
    m = _TP.match(value)
    if not m:
        return None
    version, trace_id, span_id, flags, rest = m.groups()
    if version == "ff" or (version == "00" and rest is not None):
        return None
    if trace_id == "0" * 32 or span_id == "0" * 16:
        return None
    return TraceParent(version, trace_id, span_id, int(flags, 16))


def parse_baggage(value: str | None) -> dict[str, str]:
    """Baggage members as a dict; an oversized header is dropped whole, bad members one by one."""
    if not value or len(value.encode()) > MAX_BAGGAGE_BYTES:
        return {}
    out: dict[str, str] = {}
    for member in value.split(","):
        if len(out) >= MAX_BAGGAGE_MEMBERS:
            break
        kv = member.split(";", 1)[0]
        if "=" not in kv:
            continue
        key, val = (p.strip() for p in kv.split("=", 1))
        if _KEY.match(key):
            out[key] = unquote(val)
    return out


def format_baggage(members: dict[str, str]) -> str:
    return ",".join(f"{k}={quote(str(v), safe='')}" for k, v in members.items())
