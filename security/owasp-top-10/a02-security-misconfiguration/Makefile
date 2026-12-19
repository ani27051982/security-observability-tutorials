# OWASP A02 Security Misconfiguration: Python tests (with the ZAP scan), the Java build, and the apps on loopback.
# Run every target from this folder. Author: Animesh Kumar Dubey
ROOT := $(abspath ../../..)
LESSON := security/owasp-top-10/a02-security-misconfiguration
PYTHON ?= python3
# For `make run-fixed` only; the tests make up their own password every run.
DEMO_ADMIN_PASSWORD ?= demo-only-not-a-real-password

.PHONY: test unit integration regression golden java run-vulnerable run-fixed run-java-vulnerable run-java-fixed

test:
	cd $(ROOT) && $(PYTHON) -m pytest $(LESSON)

unit:
	cd $(ROOT) && $(PYTHON) -m pytest -m unit $(LESSON)

# Needs Docker: pulls zaproxy/zap-stable:2.17.1 (about 1 GB) the first time.
integration:
	cd $(ROOT) && $(PYTHON) -m pytest -m integration $(LESSON)

regression:
	cd $(ROOT) && $(PYTHON) -m pytest -m regression $(LESSON)

golden:
	cd $(ROOT) && UPDATE_GOLDEN=1 $(PYTHON) -m pytest -m regression $(LESSON)

java:
	$(MAKE) -C $(ROOT) java-parent
	mvn -B -q -f vulnerable/java/pom.xml verify
	mvn -B -q -f fixed/java/pom.xml verify

run-vulnerable:
	cd vulnerable/python && $(PYTHON) -m uvicorn owasp_a02_vuln.main:app --host 127.0.0.1 --port 8201

run-fixed:
	cd fixed/python && OWASP_A02_ADMIN_PASSWORD=$(DEMO_ADMIN_PASSWORD) $(PYTHON) -m uvicorn owasp_a02_fixed.main:app --host 127.0.0.1 --port 8202

run-java-vulnerable:
	mvn -B -q -f vulnerable/java/pom.xml spring-boot:run -Dspring-boot.run.arguments=--server.port=8203

run-java-fixed:
	mvn -B -q -f fixed/java/pom.xml spring-boot:run -Dspring-boot.run.arguments="--server.port=8204 --lesson.admin.password=$(DEMO_ADMIN_PASSWORD)"
