"""The investigation, as code: slow bucket -> exemplar trace id -> slowest span -> that span's logs.

Author: Animesh Kumar Dubey

1. **Metric.** ``query_exemplars`` on the latency histogram returns, per bucket series, a few
   samples with the trace id that produced them. Keep the ones above the threshold.
2. **Trace.** Fetch that trace from Tempo and find the child span that took longest: the
   dependency to blame.
3. **Logs.** Query Loki for that trace id (``| trace_id="..."`` filters on structured metadata, not
   a label, so it costs no index), and keep the lines of the slow span.

Each step's parser is a pure function over the API's JSON, so it is tested on recorded responses.
"""

from __future__ import annotations

import base64
import time
from dataclasses import dataclass

import httpx


@dataclass(frozen=True)
class Exemplar:
    trace_id: str
    span_id: str
    seconds: float
    bucket_le: str


def slow_exemplars(response: dict, threshold_s: float) -> list[Exemplar]:
    """Exemplars above ``threshold_s``, slowest first, one per trace."""
    found: dict[str, Exemplar] = {}
    for series in response.get("data", []):
        for ex in series.get("exemplars", []):
            value = float(ex["value"])
            tid = ex["labels"].get("trace_id", "")
            if value > threshold_s and tid and (tid not in found or found[tid].seconds < value):
                found[tid] = Exemplar(tid, ex["labels"].get("span_id", ""), value, series["seriesLabels"].get("le", ""))
    return sorted(found.values(), key=lambda e: -e.seconds)


def _hex(v: str, size: int) -> str:
    if len(v) == size * 2:
        return v.lower()
    return base64.b64decode(v).hex() if v else ""


def spans(trace: dict) -> list[dict]:
    body = trace.get("trace", trace)
    out = []
    for rs in body.get("resourceSpans", []):
        for ss in rs.get("scopeSpans", []):
            for s in ss.get("spans", []):
                out.append({"name": s["name"], "span_id": _hex(s["spanId"], 8),
                            "parent_id": _hex(s.get("parentSpanId", ""), 8),
                            "ms": (int(s["endTimeUnixNano"]) - int(s["startTimeUnixNano"])) / 1e6})
    return out


def slowest_child(trace: dict) -> dict:
    children = [s for s in spans(trace) if s["parent_id"]]
    return max(children, key=lambda s: s["ms"])


def logql(service: str, trace_id: str) -> str:
    return f'{{service_name="{service}"}} | trace_id="{trace_id}"'


def log_lines(response: dict) -> list[dict]:
    """Every line of a Loki query_range response, oldest first, with its severity and span id."""
    lines = []
    for stream in response.get("data", {}).get("result", []):
        labels = stream["stream"]
        for ts, body in stream["values"]:
            lines.append({"ts": int(ts), "severity": labels.get("severity_text", ""), "span_id": labels.get("span_id", ""),
                          "body": body})
    return sorted(lines, key=lambda x: x["ts"])


def investigate(prometheus: httpx.Client, tempo: httpx.Client, loki: httpx.Client, service: str,
                threshold_s: float = 0.5, lookback_s: int = 900) -> dict:
    now = time.time()
    ex = prometheus.get("/api/v1/query_exemplars", params={
        "query": f'checkout_duration_seconds_bucket{{service_name="{service}"}}',
        "start": now - lookback_s, "end": now + 60}).raise_for_status().json()
    for worst in slow_exemplars(ex, threshold_s):
        trace = tempo.get(f"/api/v2/traces/{worst.trace_id}").raise_for_status().json()
        if spans(trace):  # a trace that was sampled out is a 200 with nothing in it: try the next exemplar
            break
    else:
        return {"found": False}
    culprit = slowest_child(trace)
    logs = log_lines(loki.get("/loki/api/v1/query_range", params={
        "query": logql(service, worst.trace_id), "start": int((now - lookback_s) * 1e9),
        "end": int((now + 60) * 1e9)}).raise_for_status().json())
    return {"found": True, "trace_id": worst.trace_id, "seconds": worst.seconds, "bucket_le": worst.bucket_le,
            "slowest_span": culprit["name"], "slowest_span_ms": culprit["ms"],
            "logs": [line for line in logs if line["span_id"] == culprit["span_id"]],
            "all_logs": len(logs)}
