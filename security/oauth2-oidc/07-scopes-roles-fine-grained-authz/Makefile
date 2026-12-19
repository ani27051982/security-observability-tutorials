# Targets for lesson 07 (scopes, roles and fine-grained authorization); see CONTRIBUTING.md. Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden | java
#   make opa-test          the Rego unit tests (opa binary)
#   make opa               OPA 1.23.3 on http://127.0.0.1:8181 with policy/ loaded
#   make run               the orders API on http://127.0.0.1:8407 (needs Keycloak and `make opa`)
#   make run-java          the Spring API on 8417
LESSON := security/oauth2-oidc/07-scopes-roles-fine-grained-authz
ROOT := ../../..
PYTHON ?= python3

.PHONY: test unit integration regression golden java run opa opa-test run-java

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

OPA_IMAGE := openpolicyagent/opa:1.23.3-static

opa-test:
	opa test policy/ -v

opa:
	docker run --rm -d --name oauth2-oidc-opa -p 127.0.0.1:8181:8181 -v $(CURDIR)/policy:/policy:ro $(OPA_IMAGE) run --server --addr=0.0.0.0:8181 /policy/orders.rego

run:
	cd python && $(PYTHON) -m uvicorn oauth_authz.api:app --host 127.0.0.1 --port 8407
