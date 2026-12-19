# OWASP A05 Injection: Python tests (PostgreSQL in Docker for integration), the Java build, and the four apps.
# Run every target from this folder. Author: Animesh Kumar Dubey
ROOT := $(abspath ../../..)
LESSON := security/owasp-top-10/a05-injection
PYTHON ?= python3

.PHONY: setup test unit integration regression golden java run-vulnerable run-fixed run-java-vulnerable run-java-fixed

# jinja2, ldap3 and psycopg are pinned for this lesson only.
setup:
	$(PYTHON) -m pip install -r requirements.txt

test:
	cd $(ROOT) && $(PYTHON) -m pytest $(LESSON)

unit:
	cd $(ROOT) && $(PYTHON) -m pytest -m unit $(LESSON)

# Starts postgres:18.7-alpine with Docker.
integration:
	cd $(ROOT) && $(PYTHON) -m pytest -m integration $(LESSON)

regression:
	cd $(ROOT) && $(PYTHON) -m pytest -m regression $(LESSON)

golden:
	cd $(ROOT) && UPDATE_GOLDEN=1 $(PYTHON) -m pytest -m regression $(LESSON)

# The PostgreSQL JUnit tests use Testcontainers and are skipped when Docker is not available.
java:
	$(MAKE) -C $(ROOT) java-parent
	mvn -B -q -f vulnerable/java/pom.xml verify
	mvn -B -q -f fixed/java/pom.xml verify

run-vulnerable:
	cd vulnerable/python && $(PYTHON) -m uvicorn owasp_a05_vuln.app:app --host 127.0.0.1 --port 8501

run-fixed:
	cd fixed/python && $(PYTHON) -m uvicorn owasp_a05_fixed.app:app --host 127.0.0.1 --port 8502

run-java-vulnerable:
	mvn -B -q -f vulnerable/java/pom.xml spring-boot:run -Dspring-boot.run.arguments=--server.port=8503

run-java-fixed:
	mvn -B -q -f fixed/java/pom.xml spring-boot:run -Dspring-boot.run.arguments=--server.port=8504
