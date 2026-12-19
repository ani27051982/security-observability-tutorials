# Targets for the Compose stack lesson (see CONTRIBUTING.md). Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden | java
#   make up         start the stack (Grafana on 127.0.0.1:3000, admin / dev-only-not-a-secret)
#   make down       stop the stack and delete its volumes
#   make run        the checkout service on :8000, sending all three signals to the stack
LESSON := observability/collector-stack/02-grafana-loki-tempo-prometheus-compose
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
	docker compose up -d

down:
	docker compose down -v

run:
	cd python && OTLP_ENDPOINT=http://127.0.0.1:4318 $(PYTHON) -m uvicorn collector_lgtm_stack.shop:app --port 8000
