# OWASP A03 Software Supply Chain Failures: Python tests (with the real pip), the Java build, and the services.
# Run every target from this folder. Author: Animesh Kumar Dubey
ROOT := $(abspath ../../..)
LESSON := security/owasp-top-10/a03-software-supply-chain-failures
PYTHON ?= python3

.PHONY: test unit integration regression golden java run-vulnerable run-fixed

test:
	cd $(ROOT) && $(PYTHON) -m pytest $(LESSON)

unit:
	cd $(ROOT) && $(PYTHON) -m pytest -m unit $(LESSON)

# Real pip against two local PEP 503 indexes on 127.0.0.1; no internet needed.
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

# The services start with an empty catalog; the tests configure indexes, lock and keys in-process.
run-vulnerable:
	cd vulnerable/python && $(PYTHON) -c "import uvicorn; from owasp_a03_vuln.app import create_app; uvicorn.run(create_app(), host='127.0.0.1', port=8301)"

run-fixed:
	cd fixed/python && $(PYTHON) -c "import uvicorn; from owasp_a03_fixed.app import create_app; uvicorn.run(create_app(), host='127.0.0.1', port=8302)"
