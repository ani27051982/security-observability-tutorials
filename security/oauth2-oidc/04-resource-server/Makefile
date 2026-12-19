# Targets for lesson 04 (resource server); see CONTRIBUTING.md. Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden | java
#   make run               the orders API on http://127.0.0.1:8404 (needs `make -C .. keycloak`)
#   make token             a client credentials token for orders-reader (demo secret of the test realm)
#   make run-java          the Spring resource server on 8414
LESSON := security/oauth2-oidc/04-resource-server
ROOT := ../../..
PYTHON ?= python3

.PHONY: test unit integration regression golden java run token run-java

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
	cd python && $(PYTHON) -m uvicorn oauth_resource_server.api:app --host 127.0.0.1 --port 8404

token:
	@curl -s -u orders-reader:dev-only-not-a-secret-orders-reader -d grant_type=client_credentials -d scope=orders.read \
	  http://127.0.0.1:8080/realms/oauth2-oidc/protocol/openid-connect/token
