# Targets for the metric-to-trace-to-logs lesson (see CONTRIBUTING.md). Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden | java
#   make up         start the lesson-02 stack
#   make down       stop it
#   make run        the checkout service on :8000 (POST /checkout?payments_delay_ms=800 is a slow one)
LESSON := observability/collector-stack/03-metric-to-trace-to-logs
ROOT := ../../..
PYTHON ?= python3
OTLP ?= http://127.0.0.1:4318
KAFKA ?=
COLLECTOR := otel/opentelemetry-collector-contrib:0.167.0

.PHONY: test unit integration regression golden java up down run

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

up:
	docker compose -f ../02-grafana-loki-tempo-prometheus-compose/compose.yaml up -d

down:
	docker compose -f ../02-grafana-loki-tempo-prometheus-compose/compose.yaml down -v

run:
	cd python && OTLP_ENDPOINT=http://127.0.0.1:4318 $(PYTHON) -m uvicorn collector_correlation.app:app --port 8000
