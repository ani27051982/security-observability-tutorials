# Section targets for OAuth2 and OIDC: every lesson's tests, and a Keycloak with the shared realm
# for the lessons' run targets.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | java | coverage
#   make keycloak        Keycloak 26.8.3 on http://127.0.0.1:8080 with _realm/ imported (admin / dev-only-not-a-secret)
#   make keycloak-down
SECTION := security/oauth2-oidc
ROOT := ../..
PYTHON ?= python3
KC_NAME := oauth2-oidc-keycloak

.PHONY: test unit integration regression java coverage keycloak keycloak-down

test unit integration regression java coverage:
	$(MAKE) -C $(ROOT) $@ SECTION=$(SECTION) PYTHON=$(PYTHON)

keycloak:
	-docker rm -f $(KC_NAME) >/dev/null 2>&1
	docker create --name $(KC_NAME) -p 127.0.0.1:8080:8080 \
	  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=dev-only-not-a-secret \
	  keycloak/keycloak:26.8.3 start-dev --import-realm >/dev/null
	docker cp _realm $(KC_NAME):/opt/keycloak/data/import
	docker start $(KC_NAME) >/dev/null
	@i=0; until curl -fs -o /dev/null http://127.0.0.1:8080/realms/oauth2-oidc/.well-known/openid-configuration; do \
	  i=$$((i+1)); [ $$i -lt 120 ] || { echo "Keycloak did not start" >&2; exit 1; }; sleep 1; done
	@echo "Keycloak: http://127.0.0.1:8080/realms/oauth2-oidc (export OAUTH2_OIDC_KEYCLOAK_URL=http://127.0.0.1:8080 to reuse it in tests)"

keycloak-down:
	-docker rm -f $(KC_NAME)
