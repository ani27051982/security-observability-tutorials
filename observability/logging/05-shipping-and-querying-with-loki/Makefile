# Targets for the shipping-and-querying-with-loki lesson (see CONTRIBUTING.md). Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden | java
#   make run-python          checkout-py on :8000 (LOG_FILE=$PWD/logs/py-checkout.log LOKI_URL=http://127.0.0.1:3100)
#   make run-java            checkout-java on :8080 (LOGGING_FILE_NAME=$PWD/logs/java-checkout.log)
#   make stack | stack-down  Loki 3.7 on :3100 and the Collector tailing ./logs (containers run with --rm)
LESSON := observability/logging/05-shipping-and-querying-with-loki
ROOT := ../../..
PYTHON ?= python3

.PHONY: test unit integration regression golden java run-python run-java stack stack-down

stack:
	mkdir -p logs && chmod 755 logs
	docker network create logging-05 || true
	docker run -d --rm --name logging-05-loki --network logging-05 --network-alias loki -p 127.0.0.1:3100:3100 grafana/loki:3.7.11
	docker run -d --rm --name logging-05-col --network logging-05 --user $$(id -u):$$(id -g) -v $$PWD/collector:/cfg:ro \
	  -v $$PWD/logs:/logs:ro otel/opentelemetry-collector-contrib:0.167.0 --config=/cfg/collector.yaml

stack-down:
	docker stop logging-05-loki logging-05-col || true
	docker network rm logging-05 || true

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

run-python:
	cd python && $(PYTHON) -m uvicorn logs_loki.app:app --host 127.0.0.1 --port 8000

run-java:
	$(MAKE) -C $(ROOT) java-parent
	mvn -B -q -f java/pom.xml spring-boot:run
