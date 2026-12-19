# A08 Software and Data Integrity Failures: tests, the CI audit, and targets to run both services on loopback.
# Author: Animesh Kumar Dubey
ROOT := $(abspath ../../..)
LESSON := security/owasp-top-10/a08-software-and-data-integrity-failures
PYTHON ?= python3
PORT ?= 8608
# Demo value for running the fixed service by hand; tests set their own.
export A08_WEBHOOK_SECRET ?= dev-only-not-a-secret

.PHONY: test unit integration regression java run-vulnerable run-fixed run-java-vulnerable run-java-fixed audit-ci

test:
	cd $(ROOT) && $(PYTHON) -m pytest $(LESSON)

unit:
	cd $(ROOT) && $(PYTHON) -m pytest -m unit $(LESSON)

integration:
	cd $(ROOT) && $(PYTHON) -m pytest -m integration $(LESSON)

regression:
	cd $(ROOT) && $(PYTHON) -m pytest -m regression $(LESSON)

java:
	$(MAKE) -C $(ROOT) java-parent
	mvn -B -q -f vulnerable/java/pom.xml verify
	mvn -B -q -f fixed/java/pom.xml verify

run-vulnerable:
	cd vulnerable/python && $(PYTHON) -m uvicorn owasp_a08_vuln.app:app --host 127.0.0.1 --port $(PORT)

run-fixed:
	cd fixed/python && $(PYTHON) -m uvicorn owasp_a08_fixed.app:app --host 127.0.0.1 --port $(PORT)

run-java-vulnerable:
	mvn -q -f vulnerable/java/pom.xml spring-boot:run -Dspring-boot.run.arguments=--server.port=$(PORT)

run-java-fixed:
	mvn -q -f fixed/java/pom.xml spring-boot:run -Dspring-boot.run.arguments=--server.port=$(PORT)

audit-ci:
	-cd fixed/python && $(PYTHON) -m owasp_a08_fixed.ci_audit ../../ci/vulnerable-release.yml
	cd fixed/python && $(PYTHON) -m owasp_a08_fixed.ci_audit ../../ci/fixed-release.yml
