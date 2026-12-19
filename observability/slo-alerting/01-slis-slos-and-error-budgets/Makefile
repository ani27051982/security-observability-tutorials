# Targets for this lesson (see CONTRIBUTING.md). Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden | java
#   make example          print the 75-day replay: every budget-policy decision change
#   make run              the Python app on 127.0.0.1:8080 (FAULT_ERROR_EVERY=50 for 2% errors)
#   make run-java         the Java API on 127.0.0.1:8080
LESSON := observability/slo-alerting/01-slis-slos-and-error-budgets
ROOT := ../../..
PYTHON ?= python3

.PHONY: test unit integration regression golden java example run run-java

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

example:
	cd python && $(PYTHON) -m slo_budget

run:
	cd python && $(PYTHON) -m uvicorn slo_budget.app:app --host 127.0.0.1 --port 8080

run-java:
	mvn -B -q -f java/pom.xml spring-boot:run
