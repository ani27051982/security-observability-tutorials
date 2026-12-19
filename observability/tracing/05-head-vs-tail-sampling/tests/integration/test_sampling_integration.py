"""Integration: 2,000 traces through the real tail_sampling processor; measured kept/dropped ratios per kind.

Author: Animesh Kumar Dubey
"""
import re
import time
import urllib.request
from collections import Counter
from pathlib import Path

import pytest
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.sdk.trace.sampling import ALWAYS_ON
from tracing_testlib import collector, read_file_exporter

from tracing_sampling.policies import TailPolicy, run, tail
from tracing_sampling.workload import SeededIds, emit, workload

LESSON = Path(__file__).resolve().parents[2]
N = 2000


@pytest.fixture(scope="module")
def otelcol():
    with collector(LESSON / "collector.yaml", name_prefix="tracing-05", extra_ports=[8888]) as c:
        yield c


def collector_metric(otelcol, name: str) -> dict[str, float]:
    text = urllib.request.urlopen(f"http://127.0.0.1:{otelcol['ports'][8888]}/metrics", timeout=10).read().decode()
    out = {}
    for line in text.splitlines():
        m = re.match(rf"^{name}(\{{[^}}]*\}})?\s+([0-9.e+]+)$", line)
        if m:
            out[m.group(1) or ""] = float(m.group(2))
    return out


def test_tail_sampling_keeps_all_errors_and_slow_traces_and_about_5_percent_of_the_rest(otelcol):
    requests = workload(N, seed=21)
    total = Counter(r.kind for r in requests)
    provider = TracerProvider(sampler=ALWAYS_ON, id_generator=SeededIds(5),
                              resource=Resource.create({"service.name": "checkout"}))
    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=otelcol["otlp"] + "/v1/traces"),
                                                   max_export_batch_size=512, max_queue_size=8192))
    # The default queue (2048 spans) overflows at this burst and drops spans silently: partial traces.
    tracer = provider.get_tracer("tracing_sampling")
    for r in requests:
        emit(tracer, r)
    provider.shutdown()

    expected_min = total["error"] + total["slow"]
    traces: dict[str, list[dict]] = {}
    stable_since, last = time.monotonic(), -1
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        time.sleep(1)
        traces = {}
        for s in read_file_exporter(otelcol["out"] / "traces.jsonl"):
            traces.setdefault(s["trace_id"], []).append(s)
        if len(traces) != last:
            stable_since, last = time.monotonic(), len(traces)
        elif len(traces) >= expected_min and time.monotonic() - stable_since > 4:
            break
    kept = Counter(next(s for s in t if not s["parent_id"])["attributes"]["app.request.kind"] for t in traces.values())
    assert all(len(t) == 3 for t in traces.values())          # whole traces, never parts
    assert kept["error"] == total["error"] and kept["slow"] == total["slow"]
    assert 0.025 < kept["ok"] / total["ok"] < 0.075            # 5% +- about 2.5 standard deviations

    # The Python model of the same policies predicts the same shape.
    model = tail(run(requests, ALWAYS_ON), TailPolicy())
    assert model["kept"]["error"] == kept["error"] and model["kept"]["slow"] == kept["slow"]

    # The Collector counts its own decisions: what to alert on when sampling silently changes.
    final = collector_metric(otelcol, "otelcol_processor_tail_sampling_global_count_traces_sampled")
    assert sum(v for k, v in final.items() if 'sampled="true"' in k) == len(traces)
    assert sum(final.values()) == N
    per_policy = collector_metric(otelcol, "otelcol_processor_tail_sampling_count_traces_sampled")
    assert per_policy['{decision="sampled",policy="errors",sampled="true"}'] == total["error"]
    assert per_policy['{decision="sampled",policy="slow",sampled="true"}'] == total["slow"]
