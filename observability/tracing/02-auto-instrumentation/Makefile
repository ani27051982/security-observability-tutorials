# Targets for the auto-instrumentation lesson (see CONTRIBUTING.md). Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden | java
#   make run        run the orders service under opentelemetry-instrument, exporting to $(OTLP)
#   make collector  a Collector on :4318 that redacts, writing to ./out/traces.jsonl
LESSON := observability/tracing/02-auto-instrumentation
ROOT := ../../..
PYTHON ?= python3
OTLP ?= http://127.0.0.1:4318
KAFKA ?=
COLLECTOR := otel/opentelemetry-collector-contrib:0.167.0

.PHONY: test unit integration regression golden java run collector

test:
	cd $(ROOT) && $(PYTHON) -m pytest $(LESSON)

unit:
	cd $(ROOT) && $(PYTHON) -m pytest -m unit $(LESSON)

integration:
	cd $(ROOT) && $(PYTHON) -m pytest -m integration $(LESSON)

regression:
	cd $(ROOT) && $(PYTHON) -m pytest -m regression $(LESSON)

golden:
	cd $(ROOT) && UPDATE_GOLDEN=1 $(PYTHON) -m pytest -m regression $(LESSON)

java:
	$(MAKE) -C $(ROOT) java-parent
	mvn -B -q -f java/pom.xml verify

run:
	cd python && OTEL_SERVICE_NAME=orders OTEL_TRACES_EXPORTER=otlp OTEL_METRICS_EXPORTER=none OTEL_LOGS_EXPORTER=none OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf OTEL_EXPORTER_OTLP_ENDPOINT=$(OTLP) OTEL_SEMCONV_STABILITY_OPT_IN=http OTEL_PYTHON_ASGI_EXCLUDE_SPANS=receive,send INVENTORY_URL=http://127.0.0.1:8000 opentelemetry-instrument $(PYTHON) -m uvicorn tracing_autoinst.app:app --port 8000

collector:
	mkdir -p out && docker run --rm --user $$(id -u):$$(id -g) -p 127.0.0.1:4318:4318 -v $$PWD/collector.yaml:/etc/otelcol/config.yaml:ro -v $$PWD/out:/out $(COLLECTOR)
