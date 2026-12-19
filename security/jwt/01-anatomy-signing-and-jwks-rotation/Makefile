# Targets for this lesson (see CONTRIBUTING.md). Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden | java
#   make node             the Node.js (jose) tests of this lesson
#   make run | run-java   the apps on 127.0.0.1:8080
LESSON := security/jwt/01-anatomy-signing-and-jwks-rotation
ROOT := ../../..
PYTHON ?= python3

.PHONY: test unit integration regression golden java node run run-java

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

node:
	cd .. && npm ci --no-audit --no-fund && node --test "01-anatomy-signing-and-jwks-rotation/node/test/*.test.mjs"

run:
	cd python && LAB_ADMIN=1 $(PYTHON) -m uvicorn jwt_anatomy.api:app --host 127.0.0.1 --port 8080

run-java:
	mvn -B -q -f java/pom.xml spring-boot:run -Dspring-boot.run.arguments="--server.address=127.0.0.1 --server.port=8080"
