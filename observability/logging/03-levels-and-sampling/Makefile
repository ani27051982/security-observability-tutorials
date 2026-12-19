# Targets for the levels-and-sampling lesson (see CONTRIBUTING.md). Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden | java
#   make run-python          the app on :8000 (LOG_POLICY=sampled LOG_SAMPLE_RATE=0.1 ADMIN_TOKEN=...)
#   make run-java            the Spring Boot app on :8080 (--admin.token=... turns on the admin API)
#   make cost                the policy cost table (10,000 requests on a virtual clock)
LESSON := observability/logging/03-levels-and-sampling
ROOT := ../../..
PYTHON ?= python3

.PHONY: test unit integration regression golden java run-python run-java cost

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
	cd python && $(PYTHON) -m uvicorn logs_sampling.app:app --host 127.0.0.1 --port 8000

run-java:
	$(MAKE) -C $(ROOT) java-parent
	mvn -B -q -f java/pom.xml spring-boot:run

cost:
	cd python && $(PYTHON) -c "import json; from logs_sampling.cost import simulate; from logs_sampling.app import POLICIES; [print(p, json.dumps(simulate(p))) for p in POLICIES]"
