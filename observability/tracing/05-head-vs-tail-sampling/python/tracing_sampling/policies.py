"""Head sampling (decided when the trace starts, in the SDK) and tail sampling (decided after it ends, in the Collector).

Author: Animesh Kumar Dubey

* ``head_sampler`` is what most services run: ``ParentBased(TraceIdRatioBased(r))``. The decision
  is made before anyone knows whether the request will fail, so it keeps r of the errors too.
* ``edge_sampler`` is the same, except that a *remote* parent's sampled flag is not obeyed blindly:
  the ratio is applied again. That stops a client that only sets the flag, but the ratio is computed
  from the trace id, which the client also chooses: ids whose low 64 bits are small are kept every
  time. The robust fix is lesson 04's: at the edge, start a new trace with your own id.
* ``TailPolicy`` / ``tail_decide`` mirror the Collector's ``tail_sampling`` processor in
  collector.yaml: keep every trace with an error, every trace slower than 500 ms, and 5% of the
  rest. The tests compare this model with the real processor.
* ``tail_buffer_bytes`` is the price: the Collector holds every span of every trace for
  ``decision_wait`` seconds before it can decide.
"""

from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Callable, Iterable

from opentelemetry.context import Context
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.sdk.trace.sampling import ParentBased, Sampler, TraceIdRatioBased

from .workload import Request, SeededIds, emit


def head_sampler(ratio: float) -> Sampler:
    return ParentBased(TraceIdRatioBased(ratio))


def edge_sampler(ratio: float) -> Sampler:
    return ParentBased(TraceIdRatioBased(ratio), remote_parent_sampled=TraceIdRatioBased(ratio))


def run(requests: list[Request], sampler: Sampler, seed: int = 11,
        parent: Callable[[Request], Context] | None = None) -> list[ReadableSpan]:
    """Emit every request through ``sampler``; ``parent`` gives a request its remote parent context."""
    exporter = InMemorySpanExporter()
    provider = TracerProvider(sampler=sampler, id_generator=SeededIds(seed))
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    tracer = provider.get_tracer("tracing_sampling")
    for r in requests:
        emit(tracer, r, context=parent(r) if parent else None)
    return list(exporter.get_finished_spans())


def by_trace(spans: Iterable[ReadableSpan]) -> dict[int, list[ReadableSpan]]:
    out: dict[int, list[ReadableSpan]] = defaultdict(list)
    for s in spans:
        out[s.context.trace_id].append(s)
    return out


def kinds_kept(spans: Iterable[ReadableSpan]) -> Counter:
    roots = [s for s in spans if s.parent is None or s.parent.is_remote]
    return Counter(s.attributes["app.request.kind"] for s in roots)


@dataclass(frozen=True)
class TailPolicy:
    error: bool = True
    latency_ms: int = 500
    baseline_percent: float = 5.0


def _hash_percent(trace_id: int) -> float:
    digest = hashlib.sha256(trace_id.to_bytes(16, "big")).digest()
    return int.from_bytes(digest[:8], "big") / 2**64 * 100


def tail_decide(trace_spans: list[ReadableSpan], policy: TailPolicy) -> str | None:
    """The name of the first policy that keeps the trace, or None (dropped)."""
    if policy.error and any(s.status.status_code.name == "ERROR" for s in trace_spans):
        return "errors"
    start = min(s.start_time for s in trace_spans)
    end = max(s.end_time for s in trace_spans)
    if (end - start) // 1_000_000 > policy.latency_ms:  # whole milliseconds, like the processor
        return "slow"
    if _hash_percent(trace_spans[0].context.trace_id) < policy.baseline_percent:
        return "baseline"
    return None


def tail(spans: list[ReadableSpan], policy: TailPolicy) -> dict[str, Counter]:
    """Kept and dropped traces by request kind, and kept traces by deciding policy."""
    kept, dropped, why = Counter(), Counter(), Counter()
    for trace_spans in by_trace(spans).values():
        root = next(s for s in trace_spans if s.parent is None)
        decision = tail_decide(trace_spans, policy)
        (kept if decision else dropped)[root.attributes["app.request.kind"]] += 1
        if decision:
            why[decision] += 1
    return {"kept": kept, "dropped": dropped, "policy": why}


def tail_buffer_bytes(traces_per_second: float, decision_wait_s: float, spans_per_trace: float,
                      bytes_per_span: int) -> int:
    """Memory the Collector needs to hold traces until it decides (one replica, no overhead)."""
    return int(traces_per_second * decision_wait_s * spans_per_trace * bytes_per_span)
