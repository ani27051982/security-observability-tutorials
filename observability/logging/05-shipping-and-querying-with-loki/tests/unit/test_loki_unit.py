"""Unit tests: LogQL built from user input cannot be rewritten by it; the Collector config keeps
high-cardinality fields out of the index; the client parses Loki's answers.

Author: Animesh Kumar Dubey
"""
import io
import json
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient
from testkit import need, sh

from logs_loki import logql
from logs_loki.app import configure, create_app
from logs_loki.loki import Line, Loki, parse_streams, parse_vector

LESSON = Path(__file__).resolve().parents[2]
COLLECTOR = LESSON / "collector" / "collector.yaml"
ATTACK = 'x" or customer_id=~".+'


def test_quote_escapes_everything_that_could_end_the_literal():
    assert logql.quote('a"b') == r'"a\"b"'
    assert logql.quote("a\\b") == r'"a\\b"'
    assert logql.quote("l1\nl2\r\t\x01") == r'"l1\nl2\r\t\x01"'
    assert logql.quote("o-1") == '"o-1"'


def test_naive_query_is_rewritten_by_the_attack_and_the_safe_one_is_not():
    naive = logql.naive_order_query("checkout-py", "c-1", ATTACK)
    assert naive == '{service_name="checkout-py"} | customer_id="c-1" and order_id="x" or customer_id=~".+"'
    safe = logql.logs({"service_name": "checkout-py"}, customer_id="c-1", order_id=ATTACK)
    assert safe == r'{service_name="checkout-py"} | customer_id="c-1" | order_id="x\" or customer_id=~\".+"'


def test_builders_validate_names_and_durations():
    assert logql.selector(service_name="a", env="prod") == '{env="prod", service_name="a"}'
    assert logql.logs({"service_name": "a"}, contains="timeout") == '{service_name="a"} |= "timeout"'
    assert logql.count_by("detected_level", {"service_name": "a"}, "5m") == \
        'sum by (detected_level) (count_over_time({service_name="a"} [5m]))'
    for bad in (lambda: logql.selector(), lambda: logql.selector(**{"bad-name": "x"}), lambda: logql.name("order_id\n"),
                lambda: logql.count_by("level", {"a": "b"}, "5 minutes"),
                lambda: logql.logs({"a": "b"}, **{"x) or (y": "z"})):
        with pytest.raises(ValueError):
            bad()


def test_collector_config_promotes_only_service_name():
    cfg = yaml.safe_load(COLLECTOR.read_text())
    moved_to_resource = [op["to"] for r in cfg["receivers"].values() for op in r["operators"]
                         if op["type"] == "move" and op["to"].startswith("resource")]
    assert moved_to_resource == ['resource["service.name"]', 'resource["service.name"]']
    assert cfg["exporters"]["otlphttp/loki"]["endpoint"] == "http://loki:3100/otlp"
    assert set(cfg["service"]["pipelines"]["logs"]["receivers"]) == {"filelog/python", "filelog/java"}


def test_collector_config_is_valid_for_the_pinned_collector():
    need("docker")
    sh(["docker", "run", "--rm", "-v", f"{COLLECTOR.parent}:/cfg:ro", "otel/opentelemetry-collector-contrib:0.167.0",
        "validate", "--config=/cfg/collector.yaml"], timeout=300)


STREAMS = {"data": {"result": [
    {"stream": {"service_name": "checkout-py", "order_id": "o-2"}, "values": [["20", "payment.failed"], ["10", "order.placed"]]}]}}
VECTOR = {"data": {"result": [{"metric": {"detected_level": "error"}, "value": [1, "3"]}]}}


def test_parsers_and_client(monkeypatch):
    assert [line.body for line in parse_streams(STREAMS)] == ["order.placed", "payment.failed"]
    assert parse_vector(VECTOR) == {"detected_level=error": 3.0}
    seen = []

    class Reply(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_urlopen(url, timeout):
        seen.append(url)
        if "/labels" in url:
            return Reply(json.dumps({"data": ["service_name"]}).encode())
        return Reply(json.dumps(VECTOR if "/query?" in url else STREAMS).encode())

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    loki = Loki("http://loki:3100/")
    assert len(loki.query_range('{service_name="a"}')) == 2
    assert loki.query("count_over_time({a=\"b\"}[1m])") == {"detected_level=error": 3.0}
    assert loki.labels() == ["service_name"]
    assert seen[0].startswith("http://loki:3100/loki/api/v1/query_range?query=%7Bservice_name")


def test_app_logs_fields_not_sentences_and_scopes_search(monkeypatch):
    out = io.StringIO()
    configure(out)
    client = TestClient(create_app("http://loki:3100"))
    assert client.get("/checkout", params={"customer": "c-1", "order_id": "o-1"}).json()["status"] == "placed"
    assert client.get("/checkout", params={"customer": "c-1", "order_id": "o-2", "fail": True}).json()["status"] == "failed"
    lines = [json.loads(line) for line in out.getvalue().splitlines()]
    assert [(e["event"], e["level"], e["service"]) for e in lines] == [
        ("order.placed", "info", "checkout-py"), ("payment.failed", "error", "checkout-py")]
    assert all(len(e["trace_id"]) == 32 and e["timestamp"].endswith("Z") for e in lines)
    queries = []
    monkeypatch.setattr(Loki, "query_range", lambda self, q: queries.append(q) or [Line({"order_id": "o-1"}, 1, "x")])
    r = client.get(f"/orders/{ATTACK}/logs", params={"customer": "c-1"}).json()
    assert r["lines"] == [{"body": "x", "order_id": "o-1"}] and " or customer_id" not in r["query"].split('order_id="')[0]
    client.get(f"/orders/{ATTACK}/logs", params={"customer": "c-1", "safe": False})
    assert queries[1].endswith('or customer_id=~".+"')
    assert client.get("/healthz").json() == {"status": "ok"}


def test_module_wiring(monkeypatch, tmp_path):
    import importlib

    import logs_loki.app as module

    monkeypatch.setenv("LOG_FILE", str(tmp_path / "py-x.log"))
    module = importlib.reload(module)
    TestClient(module.app).get("/checkout", params={"customer": "c", "order_id": "o"})
    assert json.loads((tmp_path / "py-x.log").read_text().splitlines()[-1])["event"] == "order.placed"
