# Targets for this lesson (see CONTRIBUTING.md). Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden | java
#   make rules            regenerate prometheus/slo-burn-rate-rules.yaml from slo-spec.yaml
#   make promtool         promtool check and unit-test the rules
#   make run | run-java   the apps on 127.0.0.1:8080
LESSON := observability/slo-alerting/02-multi-window-burn-rate-alerts
ROOT := ../../..
PYTHON ?= python3

.PHONY: test unit integration regression golden java rules promtool run run-java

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

rules:
	cd python && $(PYTHON) -m slo_burnrate

promtool:
	cd prometheus && promtool check rules slo-burn-rate-rules.yaml && promtool test rules slo-burn-rate-rules.test.yaml

run:
	cd python && $(PYTHON) -m uvicorn slo_burnrate.app:app --host 127.0.0.1 --port 8080

run-java:
	mvn -B -q -f java/pom.xml spring-boot:run
