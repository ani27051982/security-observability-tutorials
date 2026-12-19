# Targets for lesson 05 (client credentials); see CONTRIBUTING.md. Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden | java
#   make run               the reporting job on http://127.0.0.1:8405/report (needs Keycloak and lesson 04's `make run`)
#   make run-java          the Spring job on 8415
LESSON := security/oauth2-oidc/05-client-credentials
ROOT := ../../..
PYTHON ?= python3

.PHONY: test unit integration regression golden java run run-java

test:
	cd $(ROOT) && $(PYTHON) -m pytest $(LESSON)

unit:
	cd $(ROOT) && $(PYTHON) -m pytest -m unit $(LESSON)

# integration starts Keycloak 26.8.3 itself; to reuse one from `make -C .. keycloak`:
#   OAUTH2_OIDC_KEYCLOAK_URL=http://127.0.0.1:8080 make integration
integration:
	cd $(ROOT) && $(PYTHON) -m pytest -m integration $(LESSON)

regression:
	cd $(ROOT) && $(PYTHON) -m pytest -m regression $(LESSON)

golden:
	cd $(ROOT) && UPDATE_GOLDEN=1 $(PYTHON) -m pytest -m regression $(LESSON)

java:
	$(MAKE) -C $(ROOT) java-parent
	mvn -B -q -f java/pom.xml verify

run-java:
	mvn -q -f java/pom.xml spring-boot:run

run:
	cd python && ORDERS_URL=http://127.0.0.1:8404 $(PYTHON) -m uvicorn oauth_client_credentials.service:app --host 127.0.0.1 --port 8405
