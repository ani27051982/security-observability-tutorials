# Targets for this lesson (see CONTRIBUTING.md). Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden | java
#   make images           build both service images (the jar first)
#   make up | down        the whole stack (Keycloak on 127.0.0.1:18080, Python 18081, Java 18082,
#                         Jaeger 16686, Prometheus 9090, Loki 3100)
#   make attack           run the attack script against the Python service (TARGET=18082 for Java)
#   make faults           20% errors for 60 s through the fault injector
LESSON := capstone/secured-observed-orders
ROOT := ../..
PYTHON ?= python3

.PHONY: test unit integration regression golden java images up down attack faults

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
COMPOSE := docker compose -f compose/docker-compose.yml
TARGET ?= 18081
TOKEN_URL := http://127.0.0.1:18080/realms/orders/protocol/openid-connect/token

images:
	$(MAKE) -C $(ROOT) java-parent
	mvn -B -q -f java/pom.xml package -DskipTests
	docker build -f Dockerfile.python -t secobs-capstone/orders-python:test .
	docker build -f Dockerfile.java -t secobs-capstone/orders-java:test .

up: images
	mkdir -p compose/logs && chmod 777 compose/logs
	$(COMPOSE) up -d

down:
	$(COMPOSE) down -v

attack:
	cd python && $(PYTHON) -m capstone_orders.attack --base-url http://127.0.0.1:$(TARGET) --token-url $(TOKEN_URL)

faults:
	cd python && $(PYTHON) -m capstone_orders.fault_injector --base-url http://127.0.0.1:$(TARGET) \
	  --token-url $(TOKEN_URL) --error-rate 0.2 --seconds 60 --reset
