"""Regression: the investigation report from the recorded responses (ids and timings rounded away) vs golden.

Author: Animesh Kumar Dubey
"""
import json
from pathlib import Path

from testkit import golden

from collector_correlation.correlate import log_lines, slow_exemplars, slowest_child, spans

FIX = Path(__file__).resolve().parents[1] / "fixtures"


def test_investigation_report():
    ex, trace, logs = (json.loads((FIX / n).read_text()) for n in ("exemplars.json", "tempo_trace.json", "loki_logs.json"))
    worst = slow_exemplars(ex, 0.5)
    culprit = slowest_child(trace)
    golden(__file__, "investigation.json", {
        "slow_exemplars_over_500ms": len(worst),
        "bucket_le": worst[0].bucket_le,
        "exemplar_series_labels": sorted(ex["data"][0]["seriesLabels"]),
        "spans": sorted(s["name"] for s in spans(trace)),
        "slowest_child": culprit["name"],
        "slowest_child_over_800ms": culprit["ms"] > 790,
        "logs": [{"severity": line["severity"], "in_slow_span": line["span_id"] == culprit["span_id"],
                  "body_starts": line["body"].split(" ")[0]} for line in log_lines(logs)],
        "loki_labels_on_the_warning": sorted(next(s["stream"] for s in logs["data"]["result"]
                                                  if s["stream"].get("severity_text") == "WARN")),
    })
