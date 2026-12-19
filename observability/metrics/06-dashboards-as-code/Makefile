# Targets for the dashboards-as-code lesson (see CONTRIBUTING.md). Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden | java
#   make dashboards          regenerate dashboards/red-overview.json from metrics_dashboards/builder.py
#   make grafana             Grafana 13.3 on :3000 with the provisioning folder (PROMETHEUS_URL=http://127.0.0.1:9090)
LESSON := observability/metrics/06-dashboards-as-code
ROOT := ../../..
PYTHON ?= python3
PROMETHEUS_URL ?= http://127.0.0.1:9090

.PHONY: test unit integration regression golden java dashboards grafana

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

dashboards:
	cd python && $(PYTHON) -m metrics_dashboards

grafana:
	docker run --rm --network host -e GF_SERVER_HTTP_ADDR=127.0.0.1 -e PROMETHEUS_URL=$(PROMETHEUS_URL) \
	  -v $$PWD/provisioning:/etc/grafana/provisioning:ro -v $$PWD/dashboards:/var/lib/grafana/dashboards:ro \
	  grafana/grafana:13.3.3
