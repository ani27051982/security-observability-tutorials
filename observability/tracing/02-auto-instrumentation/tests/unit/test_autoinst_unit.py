"""Unit tests: the uninstrumented app, instrumented in-process with the same instrumentations the agent uses.

Author: Animesh Kumar Dubey
"""
import os
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from tracing_autoinst import agent
from tracing_autoinst.app import create_app

PKG = Path(agent.__file__).parent


def traced(quiet: bool):
    from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor

    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    app = create_app()
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://inventory")
    app.state.client = client
    agent.instrument(app, client, provider, quiet=quiet)
    return app, exporter, lambda: FastAPIInstrumentor.uninstrument_app(app)


@pytest.fixture()
def quiet_app():
    app, exporter, undo = traced(quiet=True)
    yield TestClient(app), exporter
    undo()


def test_the_app_has_no_tracing_code():
    imports = [line for line in (PKG / "app.py").read_text().splitlines() if line.startswith(("import ", "from "))]
    assert imports and not [line for line in imports if "opentelemetry" in line]


def test_one_request_becomes_one_trace(quiet_app):
    client, exporter = quiet_app
    assert client.get("/orders/7").json() == {"order": 7, "sku": "A1", "in_stock": True}
    spans = exporter.get_finished_spans()
    assert [s.name for s in spans] == ["GET /inventory/{sku}", "GET", "GET /orders/{order_id}"]
    assert len({s.context.trace_id for s in spans}) == 1
    inner, client_span, root = spans
    assert root.parent is None and client_span.parent.span_id == root.context.span_id
    assert inner.parent.span_id == client_span.context.span_id
    assert client_span.kind.name == "CLIENT" and root.kind.name == "SERVER"


def test_default_python_instrumentation_still_uses_the_old_attribute_names(quiet_app):
    if os.environ.get("OTEL_SEMCONV_STABILITY_OPT_IN"):
        pytest.skip("semantic-convention opt-in set in this environment")
    client, exporter = quiet_app
    client.get("/orders/7")
    root = exporter.get_finished_spans()[-1]
    assert root.attributes["http.status_code"] == 200 and "http.response.status_code" not in root.attributes
    assert root.attributes["http.route"] == "/orders/{order_id}"


def test_send_and_receive_spans_are_most_of_the_trace():
    app, exporter, undo = traced(quiet=False)
    try:
        TestClient(app).get("/orders/7")
        noisy, total = agent.noise(s.name for s in exporter.get_finished_spans())
    finally:
        undo()
    assert (noisy, total) == (4, 7)


def test_unknown_order_and_sku(quiet_app):
    client, exporter = quiet_app
    assert client.get("/orders/99").status_code == 404
    root = exporter.get_finished_spans()[-1]
    assert root.status.status_code.name == "UNSET"  # a 404 is not a server error
    assert client.get("/inventory/ZZ").status_code == 404
    assert client.get("/healthz").json() == {"status": "ok"}


def test_lazy_client_uses_the_inventory_url(monkeypatch):
    monkeypatch.setenv("INVENTORY_URL", "http://inventory.test")
    seen = []

    def handler(request):
        seen.append(str(request.url))
        return httpx.Response(200, json={"available": 0})

    app = create_app()
    real = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda base_url: real(base_url=base_url, transport=httpx.MockTransport(handler)))
    assert TestClient(app).get("/orders/8").json() == {"order": 8, "sku": "B2", "in_stock": False}
    assert seen == ["http://inventory.test/inventory/B2"]


def test_agent_env_and_checks():
    plain, tuned = agent.agent_env("http://x/v1/traces", "orders", tuned=False), agent.agent_env("http://x/v1/traces", "orders")
    assert "OTEL_SEMCONV_STABILITY_OPT_IN" not in plain
    assert tuned["OTEL_PYTHON_ASGI_EXCLUDE_SPANS"] == "receive,send"
    assert "authorization" in tuned["OTEL_INSTRUMENTATION_HTTP_CAPTURE_HEADERS_SANITIZE_FIELDS"]
    spans = [{"name": "GET /x", "attributes": {"url.query": "token=abc", "h": ["Bearer abc"], "ok": 1}}]
    assert agent.leaks(spans, ["abc"]) == ["GET /x: h", "GET /x: url.query"]
    assert agent.noise(["a", "a http send", "a http receive"]) == (2, 3)
