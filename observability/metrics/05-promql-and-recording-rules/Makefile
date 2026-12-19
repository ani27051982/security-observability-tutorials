# Targets for the promql-and-recording-rules lesson (see CONTRIBUTING.md). Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden | java
#   make rules               regenerate rules/slo-rules.yml from metrics_promql/slo.py
#   make promtool            promtool check rules + promtool test rules (local promtool or the pinned image)
LESSON := observability/metrics/05-promql-and-recording-rules
ROOT := ../../..
PYTHON ?= python3
PROMETHEUS_IMAGE := prom/prometheus:v3.17.0

.PHONY: test unit integration regression golden java rules promtool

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
	cd python && $(PYTHON) -c "from metrics_promql.slo import ORDERS, generate, to_yaml; open('../rules/slo-rules.yml', 'w').write(to_yaml(generate(ORDERS)))"

promtool:
	if command -v promtool >/dev/null; then \
	  promtool check rules rules/slo-rules.yml && cd tests/promtool && promtool test rules slo-rules-test.yml; \
	else \
	  docker run --rm -v $$PWD:/work -w /work --entrypoint promtool $(PROMETHEUS_IMAGE) check rules rules/slo-rules.yml && \
	  docker run --rm -v $$PWD:/work -w /work/tests/promtool --entrypoint promtool $(PROMETHEUS_IMAGE) test rules slo-rules-test.yml; \
	fi
