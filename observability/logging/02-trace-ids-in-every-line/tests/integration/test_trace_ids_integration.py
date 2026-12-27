"""Integration: two real services export spans to Jaeger; the trace id in their log lines opens that trace.

Author: Animesh Kumar Dubey

checkout and payments run as separate uvicorn processes, each with its own log file. The test takes the
trace id from checkout's log line, asks Jaeger for that trace, and checks that every span id written in
either service's log lines is a span of that trace, from the right service. A checkout that crashes because
payments is down leaves its line and an error span too.
"""
from pathlib import Path

import httpx
import pytest
from logging_testlib import json_lines, wait_until
from testkit import free_port, http, serve_python, wait_http, docker_run

LESSON = Path(__file__).resolve().parents[2]
JAEGER = "jaegertracing/jaeger:2.23.0"


@pytest.fixture(scope="module")
def jaeger():
    otlp = free_port()
    with docker_run(JAEGER, port=16686, name=f"logging-02-jaeger-{otlp}", args=["-p", f"127.0.0.1:{otlp}:4318"]) as c:
        wait_http(f"http://127.0.0.1:{c['port']}/api/v3/services", timeout=90)
        yield {"query": f"http://127.0.0.1:{c['port']}", "otlp": f"http://127.0.0.1:{otlp}"}


def test_log_trace_id_opens_the_trace_in_jaeger(jaeger, tmp_path):
    env = {"OTEL_EXPORTER_OTLP_ENDPOINT": jaeger["otlp"]}
    with serve_python("logs_trace_ids.app:app", cwd=LESSON / "python",
                      env={**env, "SERVICE_NAME": "payments", "LOG_FILE": str(tmp_path / "payments.log")}) as payments, \
            serve_python("logs_trace_ids.app:app", cwd=LESSON / "python",
                         env={**env, "SERVICE_NAME": "checkout", "PAYMENTS_URL": payments,
                              "LOG_FILE": str(tmp_path / "checkout.log")}) as checkout:
        status, body = http("POST", checkout + "/checkout?order_id=o-int")
        assert status == 200 and body["payment"] == "charged"

    def traced(path):  # lines written inside a span, minus the readiness probes' own traces
        return [e for e in json_lines(path)[0] if "trace_id" in e and e.get("path") != "/healthz"]

    checkout_lines = traced(tmp_path / "checkout.log")
    payment_lines = traced(tmp_path / "payments.log")
    trace_id = next(e["trace_id"] for e in checkout_lines if e["event"] == "checkout.started")
    assert {e["trace_id"] for e in payment_lines} == {trace_id}

    def fetch():  # Jaeger v2's query API v3 answers in OTLP JSON
        code, data = http("GET", f"{jaeger['query']}/api/v3/traces/{trace_id}")
        if code != 200:
            return None
        found = {}
        for rs in data["result"]["resourceSpans"]:
            service = next(a["value"]["stringValue"] for a in rs["resource"]["attributes"] if a["key"] == "service.name")
            for scope in rs["scopeSpans"]:
                found.update({s["spanId"]: service for s in scope["spans"]})
        return found if len(found) >= 4 else None  # checkout: server, client, fraud.check; payments: server

    span_service = wait_until(fetch, timeout=60, what="the trace in Jaeger")
    for e in checkout_lines + payment_lines:
        assert span_service[e["span_id"]] == e["service"], e
    assert set(span_service.values()) == {"checkout", "payments"}


def test_a_crashed_checkout_can_be_found_by_the_id_in_its_answer(jaeger, tmp_path):
    log_file = tmp_path / "checkout.log"
    with serve_python("logs_trace_ids.app:app", cwd=LESSON / "python",
                      env={"OTEL_EXPORTER_OTLP_ENDPOINT": jaeger["otlp"], "SERVICE_NAME": "checkout",
                           "PAYMENTS_URL": f"http://127.0.0.1:{free_port()}", "LOG_FILE": str(log_file)}) as checkout:
        answer = httpx.post(checkout + "/checkout")
    assert answer.status_code == 500
    trace_id = answer.headers["x-trace-id"]
    (line,) = [e for e in json_lines(log_file)[0] if e["event"] == "request.completed" and e["trace_id"] == trace_id]
    assert line["status"] == 500 and "ConnectError" in line["exception"]

    def server_span():
        code, data = http("GET", f"{jaeger['query']}/api/v3/traces/{trace_id}")
        spans = [s for rs in data["result"]["resourceSpans"] for scope in rs["scopeSpans"] for s in scope["spans"]] \
            if code == 200 else []
        return next((s for s in spans if s["spanId"] == line["span_id"]), None)

    assert wait_until(server_span, timeout=60, what="the crashed request's span")["status"]["code"] == 2  # ERROR
