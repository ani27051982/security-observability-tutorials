"""Unit tests: the stack's static checks, each component's own config check, and the three signals in memory.

Author: Animesh Kumar Dubey
"""
import copy
import logging
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from opentelemetry.sdk.logs.export import InMemoryLogRecordExporter
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from testkit import need, sh

from collector_lgtm_stack import shop, stack
from collector_lgtm_stack.telemetry import OtelLogHandler, otlp, setup

LESSON = Path(__file__).resolve().parents[2]
COMPOSE = stack.load(LESSON / "compose.yaml")
IMAGES = {name: svc["image"] for name, svc in COMPOSE["services"].items()}


def test_the_stack_passes_its_own_checks():
    assert stack.lint_stack(LESSON) == []


def test_the_checks_catch_the_usual_mistakes():
    bad = copy.deepcopy(COMPOSE)
    bad["services"]["tempo"]["image"] = "grafana/tempo:latest"
    bad["services"]["loki"]["ports"] = ["3100:3100"]
    bad["services"]["grafana"]["environment"]["GF_AUTH_ANONYMOUS_ENABLED"] = "true"
    bad["services"]["grafana"]["environment"]["GF_SECURITY_ADMIN_PASSWORD"] = "admin"
    bad["services"]["prometheus"]["volumes"] = ["./configs/missing.yaml:/etc/p.yaml"]
    assert stack.lint_compose(bad, LESSON) == [
        "grafana: anonymous access is enabled",
        "grafana: admin password is not the labelled demo value",
        "loki: port '3100:3100' is published on every interface",
        "prometheus: mounted file ./configs/missing.yaml does not exist",
        "tempo: image 'grafana/tempo:latest' is not pinned to a release tag",
    ]


@pytest.mark.parametrize("image,ok", [("grafana/tempo:3.1.2", True), ("prom/prometheus:v3.17.0", True),
                                      ("grafana/tempo@sha256:" + "a" * 64, True), ("grafana/tempo:3", False),
                                      ("grafana/tempo:main", False), ("registry.example:5000/grafana/tempo", False)])
def test_only_an_exact_release_or_a_digest_is_pinned(image, ok):
    assert (stack.lint_compose({"services": {"x": {"image": image}}}, LESSON) == []) is ok


def test_no_password_means_grafanas_own_default_admin_admin():
    compose = {"services": {"g": {"image": "grafana/grafana:13.3.3", "environment": {}}}}
    assert stack.lint_compose(compose, LESSON) == ["g: admin password is not the labelled demo value"]


def test_every_datasource_link_resolves():
    ds = stack.load(LESSON / "configs/grafana/datasources.yaml")
    assert sorted(stack.datasource_links(ds)) == [
        ("loki", "derivedField", "tempo"), ("prometheus", "exemplar", "tempo"),
        ("tempo", "serviceMap", "prometheus"), ("tempo", "tracesToLogsV2", "loki"),
        ("tempo", "tracesToMetrics", "prometheus")]
    ds["datasources"] = [d for d in ds["datasources"] if d["uid"] != "loki"]
    assert stack.lint_datasources(ds) == ["tempo: tracesToLogsV2 points at unknown datasource loki"]


def test_collector_exporters_target_services_in_the_stack():
    otel = stack.load(LESSON / "configs/otelcol.yaml")
    otel["exporters"]["otlphttp/x"] = {"endpoint": "http://jaeger:4318"}
    otel["exporters"]["debug"] = None
    assert stack.lint_collector_targets(otel, COMPOSE) == [
        "exporter otlphttp/x sends to jaeger, which is not a service in the stack"]


def docker_check(image: str, *args: str, entrypoint: str | None = None, mount: Path = LESSON / "configs"):
    need("docker")
    cmd = ["docker", "run", "--rm", "-v", f"{mount}:/cfg:ro"]
    if entrypoint:
        cmd += ["--entrypoint", entrypoint]
    return sh([*cmd, image, *args], check=False, timeout=180)


def test_collector_config_validates():
    r = docker_check(IMAGES["otelcol"], "validate", "--config=/cfg/otelcol.yaml")
    assert r.returncode == 0, r.stderr


def test_prometheus_config_passes_promtool():
    r = docker_check(IMAGES["prometheus"], "check", "config", "/cfg/prometheus.yaml", entrypoint="promtool")
    assert r.returncode == 0, r.stdout + r.stderr


def test_loki_config_verifies():
    r = docker_check(IMAGES["loki"], "-config.file=/cfg/loki.yaml", "-verify-config")
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.fixture()
def signals():
    spans, metrics, logs = InMemorySpanExporter(), InMemoryMetricReader(), InMemoryLogRecordExporter()
    t = setup("checkout", spans, metrics, logs)
    shop.install(t)
    yield TestClient(shop.app), spans, metrics, logs
    t.shutdown()


def exemplars(reader):
    out = []
    for rm in reader.get_metrics_data().resource_metrics:
        for sm in rm.scope_metrics:
            for m in sm.metrics:
                for dp in m.data.data_points:
                    out += [(m.name, format(e.trace_id, "032x")) for e in dp.exemplars]
    return out


def test_one_request_three_signals_one_trace_id(signals):
    client, spans, metrics, logs = signals
    body = client.post("/checkout?delay_ms=5&customer=c-9").json()
    tid = body["trace_id"]
    assert {format(s.context.trace_id, "032x") for s in spans.get_finished_spans()} == {tid}
    assert ("checkout.duration", tid) in exemplars(metrics)
    [record] = logs.get_finished_logs()
    assert format(record.log_record.trace_id, "032x") == tid
    assert record.log_record.body == "checkout done" and record.log_record.attributes["app.customer.id"] == "c-9"
    assert record.resource.attributes["service.name"] == "checkout"


def test_a_slow_request_logs_a_warning(signals):
    client, _, _, logs = signals
    assert client.post("/checkout?delay_ms=520").json()["ms"] >= 520
    [record] = logs.get_finished_logs()
    assert record.log_record.severity_text == "WARNING" and record.log_record.body.startswith("slow checkout took")


def test_handler_maps_levels_and_otlp_wiring(signals):
    client, _, _, logs = signals
    assert client.get("/healthz").json() == {"status": "ok"}
    handler = next(h for h in shop.log.handlers if isinstance(h, OtelLogHandler))
    handler.emit(logging.LogRecord("x", 5, __file__, 1, "trace-level", None, None))
    assert logs.get_finished_logs()[-1].log_record.severity_number.name == "INFO"
    t = otlp("http://127.0.0.1:1", "x", export_interval_ms=60_000)
    t.tracer_provider.shutdown()
    t.logger_provider.shutdown()
