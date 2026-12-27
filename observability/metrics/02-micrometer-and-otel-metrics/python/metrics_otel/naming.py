"""How Prometheus 3 names an OTLP metric (its default ``UnderscoreEscapingWithSuffixes`` translation).

Author: Animesh Kumar Dubey

``http.server.request.duration`` (unit ``s``, a histogram) becomes ``http_server_request_duration_seconds``;
``orders.placed`` (unit ``{order}``, a monotonic counter) becomes ``orders_placed_total``. The rules:

1. the name is split into words at every character outside ``[a-zA-Z0-9:]`` and joined with ``_``;
2. the unit is appended, translated (``s`` -> ``seconds``, ``By`` -> ``bytes``, ``a/b`` -> ``a_per_b``), unless
   one of the words is it already; curly-brace annotations (``{order}``) are dropped;
3. a gauge with unit ``1`` ends in ``_ratio``, a monotonic counter in ``_total`` (moved there if it stood elsewhere);
4. a name that starts with a digit gets a ``_`` in front.

These are the rules of ``otlptranslator`` 1.0.0, the library inside Prometheus 3.17. The integration test compares
eleven names with what a real Prometheus stores.
"""

from __future__ import annotations

import re

UNITS = {
    "d": "days", "h": "hours", "min": "minutes", "s": "seconds", "ms": "milliseconds", "us": "microseconds",
    "ns": "nanoseconds", "By": "bytes", "KiBy": "kibibytes", "MiBy": "mebibytes", "GiBy": "gibibytes",
    "TiBy": "tibibytes", "KBy": "kilobytes", "MBy": "megabytes", "GBy": "gigabytes", "TBy": "terabytes", "m": "meters", "V": "volts",
    "A": "amperes", "J": "joules", "W": "watts", "g": "grams", "Cel": "celsius", "Hz": "hertz", "%": "percent",
}
PER = {"s": "second", "m": "minute", "h": "hour", "d": "day", "w": "week", "mo": "month", "y": "year"}


def _clean(text: str) -> str:
    return "_".join(re.findall(r"[a-zA-Z0-9:]+", text))


def _unit_words(unit: str) -> tuple[str, str]:
    """``By/s`` -> (``bytes``, ``per_second``); a part with an annotation (``{order}``) counts for nothing."""
    top, _, bottom = (part.strip() for part in unit.partition("/"))
    top, bottom = ("" if "{" in part or "}" in part else part for part in (top, bottom))
    main = "" if top == "1" else _clean(UNITS.get(top, top))
    return main, f"per_{_clean(PER.get(bottom, bottom))}" if bottom else ""


def unit_suffix(unit: str) -> str:
    return "_".join(filter(None, _unit_words(unit)))


def prometheus_name(name: str, unit: str, kind: str) -> str:
    """``kind``: counter, updowncounter, histogram, gauge."""
    words = re.findall(r"[a-zA-Z0-9:]+", name)
    words += [suffix for suffix in _unit_words(unit) if suffix and suffix not in words]
    last = "total" if kind == "counter" else "ratio" if kind == "gauge" and unit == "1" else None
    if last:
        words = [w for w in words if w != last] + [last]
    base = "_".join(words)
    return f"_{base}" if base[:1].isdigit() else base
