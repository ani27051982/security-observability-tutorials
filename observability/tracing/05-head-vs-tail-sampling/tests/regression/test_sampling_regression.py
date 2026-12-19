"""Regression: kept and dropped traces per kind for head ratios and the tail policy, on the seeded 10,000-request workload.

Author: Animesh Kumar Dubey
"""
from opentelemetry.sdk.trace.sampling import ALWAYS_ON
from testkit import golden

from tracing_sampling.policies import TailPolicy, by_trace, head_sampler, kinds_kept, run, tail
from tracing_sampling.workload import workload

REQUESTS = workload(10_000)
TOTAL = {k: sum(r.kind == k for r in REQUESTS) for k in ("ok", "error", "slow")}


def row(kept: dict, spans: int) -> dict:
    return {
        "kept_traces": sum(kept.values()),
        "spans_stored": spans,
        "errors_kept_percent": round(100 * kept.get("error", 0) / TOTAL["error"], 1),
        "slow_kept_percent": round(100 * kept.get("slow", 0) / TOTAL["slow"], 1),
        "ok_kept_percent": round(100 * kept.get("ok", 0) / TOTAL["ok"], 1),
    }


def test_head_vs_tail_table():
    table = {"workload": TOTAL}
    for ratio in (0.01, 0.10, 0.50):
        spans = run(REQUESTS, head_sampler(ratio))
        table[f"head {int(ratio * 100)}%"] = row(kinds_kept(spans), len(spans))
    everything = run(REQUESTS, ALWAYS_ON)
    result = tail(everything, TailPolicy())
    spans_per_trace = len(everything) // len(by_trace(everything))
    table["tail errors+slow+5%"] = row(result["kept"], spans_per_trace * sum(result["kept"].values()))
    table["tail decided by"] = dict(sorted(result["policy"].items()))
    golden(__file__, "head_vs_tail.json", table)
