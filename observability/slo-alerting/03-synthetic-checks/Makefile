# Targets for this lesson (see CONTRIBUTING.md). Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden | java
#   make promtool | amtool  check and test the alert rules and the routing
#   make run-target         the app under test on 127.0.0.1:8080
#   make run-prober         the prober on 127.0.0.1:8081, probing it every 15 s
LESSON := observability/slo-alerting/03-synthetic-checks
ROOT := ../../..
PYTHON ?= python3

.PHONY: test unit integration regression golden java promtool amtool run-target run-prober run-java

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

promtool:
	cd prometheus && promtool check rules synthetic-rules.yaml && promtool test rules synthetic-rules.test.yaml

amtool:
	amtool check-config alertmanager/alertmanager.yml
	amtool config routes --config.file=alertmanager/alertmanager.yml
	amtool config routes test --config.file=alertmanager/alertmanager.yml severity=page team=orders alertname=SyntheticCheckFailing

run-target:
	cd python && $(PYTHON) -m uvicorn slo_synthetic.target:app --host 127.0.0.1 --port 8080

run-prober:
	cd python && TARGET_URL=http://127.0.0.1:8080 $(PYTHON) -m uvicorn slo_synthetic.prober:app --host 127.0.0.1 --port 8081

run-java:
	mvn -B -q -f java/pom.xml spring-boot:run
