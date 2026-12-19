# Targets for the dependency-scanning lesson (see CONTRIBUTING.md). Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden
#   make scan        OSV-Scanner and pip-audit on the old targets, merged and gated
#   make record      re-record the scanner outputs the regression test replays (review the diff)
LESSON := security/supply-chain/01-dependency-scanning
ROOT := ../../..
PYTHON ?= python3

.PHONY: test unit integration regression golden scan record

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

scan:
	osv-scanner scan source --offline-vulnerabilities --download-offline-databases --no-resolve \
	  --lockfile targets/python/requirements.txt --lockfile targets/maven/pom.xml || true
	pip-audit --no-deps --disable-pip --requirement targets/python/requirements.txt || true

record:
	$(PYTHON) tests/regression/record_scans.py
