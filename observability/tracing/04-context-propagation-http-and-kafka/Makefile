# Targets for the context-propagation lesson (see CONTRIBUTING.md). Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden | java
#   make run        orders and payments in one process on :8000 (Kafka at $(KAFKA) when set)
#   make kafka      a single-node Kafka 4.4.0 (KRaft) on 127.0.0.1:9092
LESSON := observability/tracing/04-context-propagation-http-and-kafka
ROOT := ../../..
PYTHON ?= python3
OTLP ?= http://127.0.0.1:4318
KAFKA ?=
COLLECTOR := otel/opentelemetry-collector-contrib:0.167.0

.PHONY: test unit integration regression golden java run kafka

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
	cd python && TRACING_OTLP_ENDPOINT=$(OTLP) KAFKA_BOOTSTRAP=$(KAFKA) PAYMENTS_URL=http://127.0.0.1:8000 $(PYTHON) -m uvicorn tracing_propagation.services:app --port 8000

kafka:
	docker run --rm -p 127.0.0.1:9092:9092 apache/kafka:4.4.0
