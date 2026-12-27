"""Unit tests: what head sampling keeps and loses, the parent-based rules, the edge fix, and the tail model.

Author: Animesh Kumar Dubey
"""
from opentelemetry import trace
from opentelemetry.sdk.trace.sampling import ALWAYS_ON
from opentelemetry.trace import NonRecordingSpan, SpanContext, TraceFlags

from tracing_sampling.policies import (TailPolicy, by_trace, edge_sampler, head_sampler, kinds_kept, run, tail,
                                       tail_buffer_bytes, tail_decide)
from tracing_sampling.workload import SeededIds, workload

N = 10_000
REQUESTS = workload(N)
TOTAL = {k: sum(r.kind == k for r in REQUESTS) for k in ("ok", "error", "slow")}


def test_the_workload_is_reproducible():
    assert TOTAL == {"ok": 9702, "error": 98, "slow": 200}
    assert workload(50) == workload(50)
    ids = SeededIds(3)
    assert ids.generate_trace_id() == SeededIds(3).generate_trace_id() and ids.is_trace_id_random()
    assert ids.generate_span_id() > 0


def test_head_sampling_keeps_ten_percent_of_everything_including_errors():
    kept = kinds_kept(run(REQUESTS, head_sampler(0.10)))
    assert 0.09 * N < sum(kept.values()) < 0.11 * N
    assert kept["error"] / TOTAL["error"] < 0.2   # about nine in ten failures are never recorded
    assert kept["slow"] / TOTAL["slow"] < 0.2


def test_whole_traces_are_kept_or_dropped():
    for spans in by_trace(run(REQUESTS[:2000], head_sampler(0.10))).values():
        assert len(spans) == 3


def test_ratio_samplers_are_consistent_across_services():
    # TraceIdRatioBased compares the trace id with a bound, so a 10% service keeps a subset of a 20% one.
    ten = set(by_trace(run(REQUESTS[:3000], head_sampler(0.10))))
    twenty = set(by_trace(run(REQUESTS[:3000], head_sampler(0.20))))
    assert ten < twenty


def remote(trace_id: int, sampled: bool = True):
    ctx = SpanContext(trace_id, 0xB, is_remote=True,
                      trace_flags=TraceFlags(TraceFlags.SAMPLED if sampled else TraceFlags.DEFAULT))
    return trace.set_span_in_context(NonRecordingSpan(ctx))


def random_ids(r):
    return remote(SeededIds(1000 + r.index).generate_trace_id())


def chosen_ids(r):
    return remote((0xBAD << 64) | r.index)  # low 64 bits tiny: under every ratio bound


def traces(spans):
    return len(by_trace(spans))


def test_parent_based_obeys_the_callers_flag_whatever_the_ratio():
    assert len(run(REQUESTS[:100], head_sampler(0.0), parent=lambda r: remote(r.index + 1))) == 300
    assert run(REQUESTS[:100], head_sampler(1.0), parent=lambda r: remote(r.index + 1, sampled=False)) == []


def test_a_client_can_force_full_sampling_and_only_a_new_root_stops_it():
    attack = REQUESTS[:1000]
    assert traces(run(attack, head_sampler(0.10), parent=random_ids)) == 1000   # sampled flag obeyed: 10x
    assert 70 < traces(run(attack, edge_sampler(0.10), parent=random_ids)) < 130  # resampled: back to ~10%
    assert traces(run(attack, edge_sampler(0.10), parent=chosen_ids)) == 1000   # ...unless it picks the ids
    assert 70 < traces(run(attack, head_sampler(0.10))) < 130                   # new root, our ids: ~10%


def test_tail_sampling_keeps_every_error_and_every_slow_trace():
    result = tail(run(REQUESTS, ALWAYS_ON), TailPolicy())
    assert result["kept"]["error"] == TOTAL["error"] and result["kept"]["slow"] == TOTAL["slow"]
    assert 0.04 < result["kept"]["ok"] / TOTAL["ok"] < 0.06
    assert result["policy"]["errors"] == TOTAL["error"]
    assert sum(result["kept"].values()) + sum(result["dropped"].values()) == N


def test_tail_decide_order_and_cost():
    spans = run(REQUESTS[:300], ALWAYS_ON)
    decisions = {tail_decide(t, TailPolicy(baseline_percent=0)) for t in by_trace(spans).values()}
    assert decisions == {"errors", "slow", None}
    assert tail_decide(by_trace(spans)[spans[0].context.trace_id], TailPolicy(error=False, latency_ms=10**6,
                                                                               baseline_percent=100)) == "baseline"
    # The processor compares whole milliseconds, so 500.9 ms is not "over 500".
    ok = next(t for t in by_trace(spans).values() if tail_decide(t, TailPolicy(baseline_percent=0)) is None)
    root = next(s for s in ok if s.parent is None)
    root._end_time = root.start_time + 500_900_000
    assert tail_decide(ok, TailPolicy(baseline_percent=0)) is None
    root._end_time = root.start_time + 501_000_000
    assert tail_decide(ok, TailPolicy(baseline_percent=0)) == "slow"
    # 2,000 traces/s, 10 s decision_wait, 3 spans of ~400 bytes: 24 MB before any overhead.
    assert tail_buffer_bytes(2000, 10, 3, 400) == 24_000_000
