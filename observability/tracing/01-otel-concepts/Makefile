# Targets for the OpenTelemetry concepts lesson (see CONTRIBUTING.md). Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden | java
#   make run        run the shop on :8000, exporting to $(OTLP)
#   make collector  a Collector on :4318 writing spans to ./out/traces.jsonl
LESSON := observability/tracing/01-otel-concepts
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
	cd python && TRACING_OTLP_ENDPOINT=$(OTLP) $(PYTHON) -m uvicorn tracing_concepts.shop:app --port 8000

collector:
	mkdir -p out && docker run --rm --user $$(id -u):$$(id -g) -p 127.0.0.1:4318:4318 -v $$PWD/collector.yaml:/etc/otelcol/config.yaml:ro -v $$PWD/out:/out $(COLLECTOR)
