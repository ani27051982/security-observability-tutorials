"""Unit tests: every line of a request carries its trace id; the trace continues across services; a naive
thread pool loses it.

Author: Animesh Kumar Dubey
"""
import asyncio
import json

import httpx
import pytest
from fastapi.testclient import TestClient
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from logs_trace_ids import app as app_module
from logs_trace_ids.app import create_app, fraud_check
from logs_trace_ids.telemetry import capture, configure_logging, make_tracer_provider

TRACE = "4bf92f3577b34da6a3ce929d0e0e4736"
PARENT = "00f067aa0ba902b7"


def harness():
    out = capture()
    configure_logging("checkout", out)
    exporter = InMemorySpanExporter()
    provider = make_tracer_provider("checkout", exporter)
    app = create_app("checkout", provider)
    app.state.payments = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://payments")
    return TestClient(app), out, exporter


def lines(out) -> list[dict]:
    return [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]


def test_incoming_traceparent_is_continued_on_every_line():
    client, out, exporter = harness()
    r = client.post("/checkout", params={"order_id": "o-9"}, headers={"traceparent": f"00-{TRACE}-{PARENT}-01"})
    assert r.status_code == 200 and r.headers["x-trace-id"] == TRACE
    events = lines(out)
    assert {e["event"] for e in events} >= {"checkout.started", "payment.charged", "fraud.checked", "checkout.completed"}
    assert all(e["trace_id"] == TRACE and len(e["span_id"]) == 16 for e in events)
    # the payment line was written inside the downstream server span, which is a child of our client span
    spans = {s.name: s for s in exporter.get_finished_spans()}
    payment_line = next(e for e in events if e["event"] == "payment.charged")
    server = next(s for s in exporter.get_finished_spans()
                  if s.name == "POST /payments/charge" and s.kind.name == "SERVER")
    assert payment_line["span_id"] == format(server.context.span_id, "016x")
    client_span = next(s for s in exporter.get_finished_spans() if s.kind.name == "CLIENT")
    assert server.parent.span_id == client_span.context.span_id
    assert spans["POST /checkout"].parent.span_id == int(PARENT, 16)


def test_without_traceparent_a_new_trace_starts_and_all_lines_share_it():
    client, out, _ = harness()
    trace_id = client.post("/checkout").headers["x-trace-id"]
    assert trace_id != TRACE and {e["trace_id"] for e in lines(out)} == {trace_id}
    # the request id stops at the service boundary (nobody forwarded it); the trace id does not
    started, completed = (next(e for e in lines(out) if e["event"] == n) for n in ("checkout.started", "checkout.completed"))
    payment = next(e for e in lines(out) if e["event"] == "payment.charged")
    assert started["request_id"] == completed["request_id"] != payment["request_id"]


def test_naive_thread_pool_loses_trace_and_request_id():
    client, out, exporter = harness()
    client.post("/checkout", params={"pool": "naive"}, headers={"traceparent": f"00-{TRACE}-{PARENT}-01"})
    fraud = next(e for e in lines(out) if e["event"] == "fraud.checked")
    assert "trace_id" in fraud  # it has one, but ...
    assert fraud["trace_id"] != TRACE  # ... of a brand-new orphan trace started in the thread
    assert "request_id" not in fraud
    traces = {s.context.trace_id for s in exporter.get_finished_spans()}
    assert len(traces) == 2  # the request's trace plus an orphan "fraud.check" root
    orphan = next(s for s in exporter.get_finished_spans() if s.name == "fraud.check")
    assert orphan.parent is None


def test_unsampled_trace_still_logs_ids_but_exports_no_spans():
    client, out, exporter = harness()
    client.post("/checkout", headers={"traceparent": f"00-{TRACE}-{PARENT}-00"})
    events = lines(out)
    assert all(e["trace_id"] == TRACE and e["trace_sampled"] is False for e in events)
    assert exporter.get_finished_spans() == ()


def test_a_crashed_request_is_logged_and_its_span_says_so():
    _, out, exporter = harness()
    app = create_app("checkout", make_tracer_provider("checkout", exporter))

    def refused(_request):
        raise httpx.ConnectError("payments is down")

    app.state.payments = httpx.AsyncClient(transport=httpx.MockTransport(refused), base_url="http://payments")
    client = TestClient(app, raise_server_exceptions=False)  # as over the network: the exception stays in the server
    r = client.post("/checkout", headers={"traceparent": f"00-{TRACE}-{PARENT}-01", "x-request-id": "r-1"})
    assert r.status_code == 500 and r.headers["x-trace-id"] == TRACE  # the id a support ticket would quote
    (completed,) = [e for e in lines(out) if e["event"] == "request.completed"]
    assert completed["status"] == 500 and completed["error"] == "ConnectError" and completed["level"] == "error"
    assert completed["trace_id"] == TRACE and completed["request_id"] == "r-1"
    assert completed["exception"].endswith("httpx.ConnectError: payments is down")  # the traceback has the ids too
    server = next(s for s in exporter.get_finished_spans() if s.kind.name == "SERVER")
    assert server.attributes["http.response.status_code"] == 500 and server.status.status_code.name == "ERROR"
    with pytest.raises(httpx.ConnectError):  # still raised: the server's own error handling sees it
        TestClient(app).post("/checkout")


def test_a_cancelled_request_is_logged_too():
    """uvicorn cancels running requests when its shutdown grace period ends; CancelledError is not an Exception."""
    _, out, exporter = harness()
    app = create_app("checkout", make_tracer_provider("checkout", exporter))
    entered = asyncio.Event()

    async def never(_request):
        entered.set()
        await asyncio.Event().wait()

    app.state.payments = httpx.AsyncClient(transport=httpx.MockTransport(never), base_url="http://payments")

    async def cancel_one():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://shop") as client:
            request = asyncio.create_task(client.post("/checkout"))
            await entered.wait()
            request.cancel()
            await asyncio.gather(request, return_exceptions=True)

    asyncio.run(cancel_one())
    (completed,) = [e for e in lines(out) if e["event"] == "request.completed"]
    assert completed["status"] == 500 and completed["error"] == "CancelledError"
    server = next(s for s in exporter.get_finished_spans() if s.kind.name == "SERVER")
    assert server.status.status_code.name == "ERROR"


def test_lines_outside_any_span_have_no_trace_fields():
    out = capture()
    configure_logging("checkout", out)
    fraud_check(make_tracer_provider("checkout").get_tracer("t"), "o-0")  # its own root span: has ids
    assert "trace_id" in lines(out)[-1]
    import structlog

    structlog.get_logger("boot").info("started")
    boot = lines(out)[-1]
    assert boot["event"] == "started" and "trace_id" not in boot and "span_id" not in boot


def test_health_and_environment_wiring(monkeypatch, tmp_path):
    import importlib

    monkeypatch.setenv("LOG_FILE", str(tmp_path / "app.log"))
    monkeypatch.setenv("SERVICE_NAME", "checkout")
    monkeypatch.setenv("PAYMENTS_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:9")
    module = importlib.reload(app_module)
    assert str(module.app.state.payments.base_url) == "http://127.0.0.1:9"
    monkeypatch.delenv("PAYMENTS_URL")
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT")
    module = importlib.reload(app_module)
    assert str(module.app.state.payments.base_url) == "http://payments"
    assert TestClient(module.app).get("/healthz").json() == {"status": "ok"}
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:9")
    assert len(make_tracer_provider("x")._active_span_processor._span_processors) == 1
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT")
    assert make_tracer_provider("x")._active_span_processor._span_processors == ()
    assert isinstance(make_tracer_provider("x", InMemorySpanExporter())._active_span_processor._span_processors[0],
                      SimpleSpanProcessor)


def test_clear_contextvars_clobbers_the_caller_and_bound_contextvars_restores_it():
    import structlog

    def handle_inner_naively():
        structlog.contextvars.clear_contextvars()
        structlog.contextvars.bind_contextvars(request_id="payments-req")

    structlog.contextvars.clear_contextvars()
    structlog.contextvars.bind_contextvars(request_id="checkout-req")
    handle_inner_naively()  # an in-process call to another handler
    assert structlog.contextvars.get_contextvars()["request_id"] == "payments-req"  # the caller's id is gone

    structlog.contextvars.bind_contextvars(request_id="checkout-req")
    with structlog.contextvars.bound_contextvars(request_id="payments-req"):
        assert structlog.contextvars.get_contextvars()["request_id"] == "payments-req"
    assert structlog.contextvars.get_contextvars()["request_id"] == "checkout-req"
    structlog.contextvars.clear_contextvars()
