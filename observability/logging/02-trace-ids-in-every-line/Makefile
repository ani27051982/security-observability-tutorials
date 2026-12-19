# Targets for the trace-ids-in-every-line lesson (see CONTRIBUTING.md). Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden | java
#   make run-python          checkout and payments in one process on :8000 (SERVICE_NAME, PAYMENTS_URL to split them)
#   make run-java            the Spring Boot app on :8080; the trace id is in every JSON line
LESSON := observability/logging/02-trace-ids-in-every-line
ROOT := ../../..
PYTHON ?= python3

.PHONY: test unit integration regression golden java run-python run-java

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
	cd python && $(PYTHON) -m uvicorn logs_trace_ids.app:app --host 127.0.0.1 --port 8000

run-java:
	$(MAKE) -C $(ROOT) java-parent
	mvn -B -q -f java/pom.xml spring-boot:run
