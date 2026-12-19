"""Regression: the span trees of the three checkout outcomes and the OTLP cost per span, vs golden files.

Author: Animesh Kumar Dubey
"""
from fastapi.testclient import TestClient
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from testkit import golden

from tracing_concepts import shop
from tracing_concepts.telemetry import make_provider, otlp_size, render, view

SHOW = ["http.response.status_code", "db.system.name", "server.address", "app.items.count"]
CASES = {
    "paid": "4242-4242-4242-4242",
    "declined": "4000-0000-0000-0002",
    "outage": "4000-0000-0000-0119",
}


def test_span_trees_per_outcome():
    trees = {}
    for case, card in CASES.items():
        exp = InMemorySpanExporter()
        shop.configure(exp)
        TestClient(shop.app).post("/checkout", json={"items": [{"sku": "A1", "cents": 900}], "card": card})
        trees[case] = render([view(s) for s in exp.get_finished_spans()], show=SHOW)
    golden(__file__, "span_trees.json", trees)


def test_otlp_bytes_per_span():
    exp = InMemorySpanExporter()
    tracer = make_provider(exp, "shop", "1.4.0", "dev").get_tracer("tracing_concepts.bench")
    for _ in range(100):
        with tracer.start_as_current_span("SELECT orders", attributes={"db.system.name": "postgresql",
                                                                         "db.collection.name": "orders"}):
            pass
    spans = exp.get_finished_spans()
    sizes = {n: otlp_size(spans[:n]) for n in (1, 10, 100)}
    golden(__file__, "otlp_sizes.json", {
        "bytes": sizes,
        "bytes_per_span_at_100": round(sizes[100] / 100, 1),
        "first_span_overhead": sizes[1] - round((sizes[100] - sizes[1]) / 99),
    })
