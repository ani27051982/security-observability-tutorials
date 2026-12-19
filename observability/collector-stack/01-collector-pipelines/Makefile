# Targets for the Collector pipelines lesson (see CONTRIBUTING.md). Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden | java
#   make validate   otelcol-contrib validate on every config (two fail on purpose)
#   make lint       the checks validate does not make
LESSON := observability/collector-stack/01-collector-pipelines
ROOT := ../../..
PYTHON ?= python3
OTLP ?= http://127.0.0.1:4318
KAFKA ?=
COLLECTOR := otel/opentelemetry-collector-contrib:0.167.0

.PHONY: test unit integration regression golden java validate lint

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

validate:
	for f in configs/*.yaml configs/broken/*.yaml; do echo "== $$f"; docker run --rm -e VENDOR_ENDPOINT=https://otlp.vendor.example:4318 -e VENDOR_TOKEN=x -v $$PWD/$$f:/c.yaml:ro $(COLLECTOR) validate --config=/c.yaml || true; done

lint:
	cd python && for f in ../configs/*.yaml ../configs/broken/*.yaml; do $(PYTHON) -m collector_pipelines.lint $$f; done
