# Targets for the Jaeger and Tempo lesson (see CONTRIBUTING.md). Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden | java
#   make jaeger     Jaeger 2.23.0: UI and API on :16686, OTLP/HTTP on :4318
#   make tempo      Tempo with tenants: API on :3200, OTLP/HTTP on :4319
LESSON := observability/tracing/06-jaeger-and-tempo
ROOT := ../../..
PYTHON ?= python3
OTLP ?= http://127.0.0.1:4318
KAFKA ?=
COLLECTOR := otel/opentelemetry-collector-contrib:0.167.0

.PHONY: test unit integration regression golden java jaeger tempo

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

jaeger:
	docker run --rm -p 127.0.0.1:16686:16686 -p 127.0.0.1:4318:4318 jaegertracing/jaeger:2.23.0

tempo:
	docker run --rm -p 127.0.0.1:3200:3200 -p 127.0.0.1:4319:4318 -v $$PWD/tempo.yaml:/etc/tempo.yaml:ro grafana/tempo:3.1.2 -config.file=/etc/tempo.yaml
