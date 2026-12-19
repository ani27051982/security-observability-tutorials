# OWASP A01 Broken Access Control: Python tests, the Java build, and the four apps on loopback.
# Run every target from this folder. Author: Animesh Kumar Dubey
ROOT := $(abspath ../../..)
LESSON := security/owasp-top-10/a01-broken-access-control
PYTHON ?= python3
# Demo users for `make run-*` only; the tests make up their own passwords every run.
DEMO_USERS ?= alice:alice-demo-only:user,bob:bob-demo-only:user,carol:carol-demo-only:user,admin:admin-demo-only:admin
DOCS ?= $(abspath vulnerable/python/owasp_a01_vuln/docs)

.PHONY: test unit integration regression golden java run-vulnerable run-fixed run-java-vulnerable run-java-fixed

test:
	cd $(ROOT) && $(PYTHON) -m pytest $(LESSON)

unit:
	cd $(ROOT) && $(PYTHON) -m pytest -m unit $(LESSON)

integration:
	cd $(ROOT) && $(PYTHON) -m pytest -m integration $(LESSON)

regression:
	cd $(ROOT) && $(PYTHON) -m pytest -m regression $(LESSON)

# Rewrite tests/regression/golden after a deliberate change, then review the diff.
golden:
	cd $(ROOT) && UPDATE_GOLDEN=1 $(PYTHON) -m pytest -m regression $(LESSON)

java:
	$(MAKE) -C $(ROOT) java-parent
	mvn -B -q -f vulnerable/java/pom.xml verify
	mvn -B -q -f fixed/java/pom.xml verify

run-vulnerable:
	cd vulnerable/python && OWASP_A01_USERS=$(DEMO_USERS) OWASP_A01_DOCS=$(DOCS) $(PYTHON) -m uvicorn owasp_a01_vuln.app:app --host 127.0.0.1 --port 8101

run-fixed:
	cd fixed/python && OWASP_A01_USERS=$(DEMO_USERS) OWASP_A01_DOCS=$(DOCS) $(PYTHON) -m uvicorn owasp_a01_fixed.app:app --host 127.0.0.1 --port 8102

run-java-vulnerable:
	mvn -B -q -f vulnerable/java/pom.xml spring-boot:run -Dspring-boot.run.arguments="--server.port=8103 --lesson.users=$(DEMO_USERS) --lesson.docs-dir=$(DOCS)"

run-java-fixed:
	mvn -B -q -f fixed/java/pom.xml spring-boot:run -Dspring-boot.run.arguments="--server.port=8104 --lesson.users=$(DEMO_USERS) --lesson.docs-dir=$(DOCS)"
