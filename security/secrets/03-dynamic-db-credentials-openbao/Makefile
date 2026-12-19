# Targets for the dynamic database credentials lesson (see CONTRIBUTING.md). Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden | java
#   make up          Postgres 18 + OpenBao (dev mode) on a private network, engine configured (TTL 30s, max 2m)
#   make creds       ask OpenBao for a user and show it in pg_roles
#   make run         the Python app on dynamic credentials (http://127.0.0.1:8000/db-user)
#   make run-java    the Spring Boot app on dynamic credentials (http://127.0.0.1:8080/db-user)
#   make down
LESSON := security/secrets/03-dynamic-db-credentials-openbao
ROOT := ../../..
PYTHON ?= python3
NET := secobs-secrets-dyndb
# Dev-mode demo values for throwaway local containers only (obviously not secrets).
BAO_TOKEN := dev-only-not-a-secret
PG_ADMIN := dev-only-postgres-admin
APP_ENV := ORDERS_BAO_ADDR=http://127.0.0.1:8200 ORDERS_BAO_TOKEN=$(BAO_TOKEN) ORDERS_DB_PORT=5432 ORDERS_LEASE_INCREMENT=30

.PHONY: test unit integration regression golden java up creds run run-java down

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

up:
	docker network create $(NET)
	docker run -d --name $(NET)-pg --network $(NET) --network-alias orders-db -p 127.0.0.1:5432:5432 \
	  -e POSTGRES_PASSWORD=$(PG_ADMIN) -e POSTGRES_DB=orders postgres:18.1
	docker run -d --name $(NET)-bao --network $(NET) --cap-add IPC_LOCK -p 127.0.0.1:8200:8200 \
	  -e BAO_DEV_ROOT_TOKEN_ID=$(BAO_TOKEN) -e BAO_DEV_LISTEN_ADDRESS=0.0.0.0:8200 openbao/openbao:2.7.4
	sleep 6
	docker exec $(NET)-pg psql -U postgres -d orders -c "$$(PYTHONPATH=python $(PYTHON) -c 'from secrets_dyndb.bootstrap import SCHEMA;print(SCHEMA)')"
	PYTHONPATH=python $(PYTHON) -c "import hvac; from secrets_dyndb.bootstrap import EngineConfig, configure; \
	  configure(hvac.Client('http://127.0.0.1:8200', token='$(BAO_TOKEN)'), EngineConfig( \
	  db_url='postgresql://{{username}}:{{password}}@orders-db:5432/orders?sslmode=disable', \
	  admin_user='postgres', admin_password='$(PG_ADMIN)', default_ttl='30s', max_ttl='2m'))"

creds:
	docker exec -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN=$(BAO_TOKEN) $(NET)-bao bao read database/creds/orders-app
	docker exec $(NET)-pg psql -U postgres -d orders -c "SELECT rolname, rolvaliduntil FROM pg_roles WHERE rolname LIKE 'v-%'"

run:
	cd python && $(APP_ENV) $(PYTHON) -m uvicorn secrets_dyndb.app:app --host 127.0.0.1 --port 8000

run-java:
	$(APP_ENV) mvn -q -f java/pom.xml spring-boot:run

down:
	-docker container rm --force $(NET)-pg $(NET)-bao
	-docker network rm $(NET)
