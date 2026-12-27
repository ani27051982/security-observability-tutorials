"""Unit tests: `otelcol-contrib validate` (the pinned image) on good and broken configs, and the lint that goes further.

Author: Animesh Kumar Dubey
"""
from pathlib import Path

import pytest
from testkit import need, sh

from collector_pipelines.lint import is_external, lint, load, render

LESSON = Path(__file__).resolve().parents[2]
CONFIGS = LESSON / "configs"
IMAGE = "otel/opentelemetry-collector-contrib:0.167.0"


def validate(path: Path):
    need("docker")
    return sh(["docker", "run", "--rm", "-e", "VENDOR_ENDPOINT=https://otlp.vendor.example:4318",
               "-e", "VENDOR_TOKEN=Bearer dev-only-not-a-secret", "-v", f"{path}:/c.yaml:ro", IMAGE,
               "validate", "--config=/c.yaml"], check=False, timeout=120)


@pytest.mark.parametrize("name", ["gateway.yaml", "vendor-sink.yaml", "broken/valid-but-unsafe.yaml"])
def test_these_load(name):
    r = validate(CONFIGS / name)
    assert r.returncode == 0, r.stderr


@pytest.mark.parametrize("name,error", [
    ("broken/unknown-type.yaml", "unknown type: \"batchh\""),
    ("broken/undefined-reference.yaml", "references exporter \"otlphttp/vendor\" which is not configured"),
])
def test_validate_rejects_these(name, error):
    r = validate(CONFIGS / name)
    assert r.returncode != 0 and error in r.stderr + r.stdout


def test_the_gateway_and_the_sink_pass_the_lint():
    assert lint(load(CONFIGS / "gateway.yaml")) == []
    assert lint(load(CONFIGS / "vendor-sink.yaml")) == []


def test_validate_is_not_enough():
    assert lint(load(CONFIGS / "broken/valid-but-unsafe.yaml")) == [
        "traces: memory_limiter must be the first processor, not batch",
        "traces: exports outside (otlphttp/vendor) with no processor that removes data",
        "processor attributes/unused is defined but no pipeline uses it",
        "otlphttp/vendor: headers.authorization holds a literal credential; use ${env:...}",
        "otlphttp/vendor: TLS verification is off for https://otlp.vendor.example:4318",
        "pprof: listens on 0.0.0.0:1777; bind it to 127.0.0.1",
    ]


def test_more_rules():
    cfg = {"processors": {"batch": {}, "filter/x": {}}, "exporters": {"debug": None},
           "receivers": {"otlp": {"protocols": {"http": {"endpoint": "0.0.0.0:4318"}}}},
           "extensions": {"zpages": {"endpoint": "127.0.0.1:55679"}},
           "service": {"pipelines": {"logs": {"receivers": ["otlp"], "processors": ["batch", "filter/x"],
                                              "exporters": ["debug"]}}}}
    assert lint(cfg) == ["logs: no memory_limiter; a traffic spike becomes an out-of-memory kill",
                         "logs: batch runs before filter/x"]
    assert render(cfg) == ["logs: otlp -> batch -> filter/x -> debug"]
    assert lint({}) == []


@pytest.mark.parametrize("value,literal", [("${env:VENDOR_TOKEN}", False), ("Bearer ${env:VENDOR_TOKEN}", False),
                                           ("Bearer abc123", True), ("abc${env:VENDOR_TOKEN}", True)])
def test_a_scheme_in_front_of_the_variable_is_not_a_literal_credential(value, literal):
    found = lint({"exporters": {"otlphttp/x": {"headers": {"authorization": value}}}})
    assert any("literal credential" in f for f in found) is literal


@pytest.mark.parametrize("endpoint,external", [
    ("https://otlp.vendor.example:4318", True), ("${env:VENDOR_ENDPOINT}", True), ("http://tempo:4318", False),
    ("http://tempo.observability.svc:4318", False), ("localhost:4317", False), ("http://otel.internal", False),
    ("https://${env:VENDOR_HOST}:4318/v1", True), ("${env:REGION}.vendor.example:4317", True),
    ("https://api.svcs.example:4318", True), ("http://tempo.observability.svc.cluster.local:4318", False),
    ("http://tempo:${env:TEMPO_PORT}", False), (None, False),
])
def test_what_counts_as_leaving_the_cluster(endpoint, external):
    assert is_external(endpoint) is external
