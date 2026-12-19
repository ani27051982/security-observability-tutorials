# Targets for the structured-json-logs lesson (see CONTRIBUTING.md). Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden | java
#   make run-python          the FastAPI app on :8000, JSON lines on stdout (LOG_FORMAT=text to compare)
#   make run-java            the Spring Boot app on :8080, ECS JSON lines on stdout
LESSON := observability/logging/01-structured-json-logs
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
	cd python && $(PYTHON) -m uvicorn logs_structured.app:app --host 127.0.0.1 --port 8000

run-java:
	$(MAKE) -C $(ROOT) java-parent
	mvn -B -q -f java/pom.xml spring-boot:run
