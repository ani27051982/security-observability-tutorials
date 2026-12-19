"""How Prometheus 3 names an OTLP metric (its default ``UnderscoreEscapingWithSuffixes`` translation).

Author: Animesh Kumar Dubey

``http.server.request.duration`` (unit ``s``, a histogram) becomes ``http_server_request_duration_seconds``;
``orders.placed`` (unit ``{order}``, a monotonic counter) becomes ``orders_placed_total``. The rules:

1. characters outside ``[a-zA-Z0-9_:]`` become ``_`` (dots included), repeated underscores collapse;
2. the unit is appended, translated (``s`` -> ``seconds``, ``By`` -> ``bytes``, ``a/b`` -> ``a_per_b``), unless
   the name already ends with it; curly-brace annotations (``{order}``) are dropped;
3. a gauge with unit ``1`` gets ``_ratio``; a monotonic counter gets ``_total``.

The integration test checks every name here against what a real Prometheus stores.
"""

from __future__ import annotations

import re

UNITS = {
    "d": "days", "h": "hours", "min": "minutes", "s": "seconds", "ms": "milliseconds", "us": "microseconds",
    "ns": "nanoseconds", "By": "bytes", "KiBy": "kibibytes", "MiBy": "mebibytes", "GiBy": "gibibytes",
    "KBy": "kilobytes", "MBy": "megabytes", "GBy": "gigabytes", "bit": "bits", "m": "meters", "V": "volts",
    "A": "amperes", "J": "joules", "W": "watts", "g": "grams", "Cel": "celsius", "Hz": "hertz", "%": "percent",
}
PER = {"s": "second", "m": "minute", "h": "hour", "d": "day", "w": "week", "mo": "month", "y": "year"}


def _clean(text: str) -> str:
    return re.sub(r"_+", "_", re.sub(r"[^a-zA-Z0-9_:]", "_", text)).strip("_")


def unit_suffix(unit: str) -> str:
    unit = re.sub(r"\{[^}]*\}", "", unit).strip()
    if not unit or unit == "1":
        return ""
    if "/" in unit:
        top, bottom = unit.split("/", 1)
        top_name = UNITS.get(top, top) if top and top != "1" else ""
        bottom_name = PER.get(bottom, bottom)
        return _clean(f"{top_name}_per_{bottom_name}" if top_name else f"per_{bottom_name}")
    return _clean(UNITS.get(unit, unit))


def prometheus_name(name: str, unit: str, kind: str) -> str:
    """``kind``: counter, updowncounter, histogram, gauge."""
    base = _clean(name)
    suffix = unit_suffix(unit)
    if suffix and not base.endswith(suffix):
        base = f"{base}_{suffix}"
    if kind == "gauge" and unit == "1" and not base.endswith("_ratio"):
        base += "_ratio"
    if kind == "counter" and not base.endswith("_total"):
        base += "_total"
    return base
