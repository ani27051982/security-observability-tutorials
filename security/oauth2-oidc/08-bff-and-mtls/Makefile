# Targets for lesson 08 (BFF and mTLS); see CONTRIBUTING.md. Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden | java
#   make certs             a test CA, the orders server and the BFF client certificates in $(PKI)
#   make orders-mtls       the mTLS orders service on https://127.0.0.1:8448 (allows spiffe://secobs.test/bff)
#   make run               the BFF on http://127.0.0.1:8408/bff/login, calling https://127.0.0.1:8448 with mTLS
#   make run-java          the Spring BFF on 8418 (add the --spring.ssl.bundle.pem.bff.* arguments from application.yaml)
LESSON := security/oauth2-oidc/08-bff-and-mtls
ROOT := ../../..
PYTHON ?= python3

.PHONY: test unit integration regression golden java run certs orders-mtls run-java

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

PKI ?= /tmp/oauth2-oidc-08-pki

certs:
	cd python && $(PYTHON) -c "from pathlib import Path; from oauth_bff_mtls.certs import Ca; d = Path('$(PKI)'); ca = Ca(); ca.write(d); ca.issue('orders', server=True).write(d, 'server'); ca.issue('bff').write(d, 'bff'); print(d)"

orders-mtls: certs
	cd python && $(PYTHON) -c "import time; from pathlib import Path; from oauth_bff_mtls.mtls import MtlsOrdersServer, server_context; \
	d = Path('$(PKI)'); srv = MtlsOrdersServer(server_context(d / 'ca.crt', d / 'server.crt', d / 'server.key'), {'spiffe://secobs.test/bff'}, port=8448); \
	srv.__enter__(); print(srv.url); time.sleep(10**9)"

run: certs
	cd python && BFF_MTLS_DIR=$(PKI) BFF_REDIRECT_URI=http://127.0.0.1:8408/bff/callback $(PYTHON) -m uvicorn oauth_bff_mtls.bff:app --host 127.0.0.1 --port 8408
