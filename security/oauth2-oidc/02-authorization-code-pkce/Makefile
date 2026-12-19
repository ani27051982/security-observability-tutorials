# Targets for lesson 02 (authorization code with PKCE); see CONTRIBUTING.md. Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden | java
#   make run               the hand-written client on http://127.0.0.1:8402/login (needs `make -C .. keycloak`)
#   make run-java          the Spring client on http://127.0.0.1:8412/me
LESSON := security/oauth2-oidc/02-authorization-code-pkce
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
	cd python && REDIRECT_URI=http://127.0.0.1:8402/callback $(PYTHON) -m uvicorn oauth_pkce.serve:app --host 127.0.0.1 --port 8402
