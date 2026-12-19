# Targets for the manual-spans lesson (see CONTRIBUTING.md). Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden | java
#   make run        run the payments service on :8000, exporting to $(OTLP)
#   make go         the Go version's tests with coverage
#   make collector  a Collector on :4318 with the redaction processor
LESSON := observability/tracing/03-manual-spans-and-attributes
ROOT := ../../..
PYTHON ?= python3
OTLP ?= http://127.0.0.1:4318
KAFKA ?=
COLLECTOR := otel/opentelemetry-collector-contrib:0.167.0

.PHONY: test unit integration regression golden java run go collector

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
	cd python && TRACING_OTLP_ENDPOINT=$(OTLP) $(PYTHON) -m uvicorn tracing_manual.payments:app --port 8000

go:
	cd go && go test -coverprofile=coverage.out ./... && go tool cover -func=coverage.out | tail -1

collector:
	mkdir -p out && docker run --rm --user $$(id -u):$$(id -g) -p 127.0.0.1:4318:4318 -v $$PWD/collector.yaml:/etc/otelcol/config.yaml:ro -v $$PWD/out:/out $(COLLECTOR)
