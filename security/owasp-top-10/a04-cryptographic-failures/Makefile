# OWASP A04 Cryptographic Failures: Python tests, the Java build, and the four apps on loopback.
# Run every target from this folder. Author: Animesh Kumar Dubey
ROOT := $(abspath ../../..)
LESSON := security/owasp-top-10/a04-cryptographic-failures
PYTHON ?= python3
# A fresh 32-byte key per `make run-*`; the tests make their own.
KEY = $(shell $(PYTHON) -c "import base64, os; print(base64.b64encode(os.urandom(32)).decode())")

.PHONY: test unit integration regression golden java run-vulnerable run-fixed run-java-vulnerable run-java-fixed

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
	mvn -B -q -f vulnerable/java/pom.xml verify
	mvn -B -q -f fixed/java/pom.xml verify

run-vulnerable:
	cd vulnerable/python && $(PYTHON) -m uvicorn owasp_a04_vuln.app:app --host 127.0.0.1 --port 8401

run-fixed:
	cd fixed/python && OWASP_A04_PROFILE_KEY=$(KEY) $(PYTHON) -m uvicorn owasp_a04_fixed.main:app --host 127.0.0.1 --port 8402

run-java-vulnerable:
	mvn -B -q -f vulnerable/java/pom.xml spring-boot:run -Dspring-boot.run.arguments=--server.port=8403

run-java-fixed:
	mvn -B -q -f fixed/java/pom.xml spring-boot:run -Dspring-boot.run.arguments="--server.port=8404 --lesson.profile-key=$(KEY)"
