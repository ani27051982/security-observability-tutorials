# Targets for the config and twelve-factor lesson (see CONTRIBUTING.md). Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden | java
#   make run          the Python app with secrets from ./.local-secrets (created with throwaway values)
#   make run-java     the Spring Boot app with the same folder as its config tree
#   make refuse       start without secrets and watch it refuse (exit 78)
LESSON := security/secrets/02-config-and-twelve-factor
ROOT := ../../..
PYTHON ?= python3
SECRETS := $(CURDIR)/.local-secrets

.PHONY: test unit integration regression golden java run run-java refuse secrets-dir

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

secrets-dir:
	mkdir -p $(SECRETS) && chmod 700 $(SECRETS)
	$(PYTHON) -c "import secrets;print('pw-'+secrets.token_urlsafe(18),end='')" > $(SECRETS)/db_password
	$(PYTHON) -c "import secrets;print('pk-'+secrets.token_hex(16),end='')" > $(SECRETS)/payments_api_key
	cp $(SECRETS)/db_password $(SECRETS)/orders.db-password && cp $(SECRETS)/payments_api_key $(SECRETS)/orders.payments-api-key
	chmod 400 $(SECRETS)/*

run: secrets-dir
	cd python && ORDERS_SECRETS_DIR=$(SECRETS) $(PYTHON) -m uvicorn secrets_config12f.app:app --host 127.0.0.1 --port 8000

run-java: secrets-dir
	ORDERS_SECRETS_DIR=$(SECRETS)/ mvn -q -f java/pom.xml spring-boot:run

refuse:
	-cd python && env -u ORDERS_DB_PASSWORD -u ORDERS_PAYMENTS_API_KEY ORDERS_SECRETS_DIR=/nonexistent $(PYTHON) -m secrets_config12f; echo "exit code $$?"
