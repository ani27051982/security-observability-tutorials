# A07 Authentication Failures: tests for both login services (Python and Java) and targets to run them on loopback.
# Author: Animesh Kumar Dubey
ROOT := $(abspath ../../..)
LESSON := security/owasp-top-10/a07-authentication-failures
PYTHON ?= python3
PORT ?= 8607

.PHONY: test unit integration regression java run-vulnerable run-fixed run-java-vulnerable run-java-fixed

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
	cd vulnerable/python && $(PYTHON) -m uvicorn owasp_a07_vuln.app:app --host 127.0.0.1 --port $(PORT)

run-fixed:
	cd fixed/python && $(PYTHON) -m uvicorn owasp_a07_fixed.app:app --host 127.0.0.1 --port $(PORT)

run-java-vulnerable:
	mvn -q -f vulnerable/java/pom.xml spring-boot:run -Dspring-boot.run.arguments=--server.port=$(PORT)

run-java-fixed:
	mvn -q -f fixed/java/pom.xml spring-boot:run -Dspring-boot.run.arguments=--server.port=$(PORT)
