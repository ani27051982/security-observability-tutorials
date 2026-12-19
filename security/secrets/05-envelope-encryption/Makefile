# Targets for the envelope encryption lesson (see CONTRIBUTING.md). Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden | java
#   make run          the Python API with a local key ring on http://127.0.0.1:8000
#   make run-java     the Spring Boot API with a Tink keyset on http://127.0.0.1:8080
#   make demo         write a record, rotate, re-wrap, retire, read it back (against make run)
LESSON := security/secrets/05-envelope-encryption
ROOT := ../../..
PYTHON ?= python3
URL ?= http://127.0.0.1:8000

.PHONY: test unit integration regression golden java run run-java demo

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

run:
	cd python && $(PYTHON) -m uvicorn secrets_envelope.app:app --host 127.0.0.1 --port 8000

run-java:
	mvn -q -f java/pom.xml spring-boot:run

demo:
	curl -fsS -X PUT -H 'Content-Type: text/plain' --data 'ship to Berlin' $(URL)/records/o1; echo
	curl -fsS $(URL)/records/o1/raw; echo
	curl -fsS -X POST $(URL)/admin/rotate; echo
	curl -fsS -X POST $(URL)/admin/rewrap; echo
	curl -fsS -X POST $(URL)/admin/retire-below/2; echo
	curl -fsS $(URL)/records/o1; echo
