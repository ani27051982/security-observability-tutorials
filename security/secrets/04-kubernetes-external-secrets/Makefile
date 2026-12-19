# Targets for the External Secrets lesson (see CONTRIBUTING.md). Run them from this folder.
# Author: Animesh Kumar Dubey
#
#   make test | unit | integration | regression | golden | java
#   make lint                kubeconform (Kubernetes + External Secrets CRD schemas) and the lesson's rules
#   make cluster             a kind cluster named sot (needs a Docker host that can run kind)
#   make eso                 External Secrets Operator from its pinned Helm chart
#   make deploy              OpenBao, Kubernetes auth, a first secret, the ExternalSecret and the app
#   make rotate              write new values to OpenBao and watch the Secret change
#   make cluster-down
LESSON := security/secrets/04-kubernetes-external-secrets
ROOT := ../../..
PYTHON ?= python3
KIND_CLUSTER ?= sot
ESO_CHART_VERSION := 2.15.0
CRD_SCHEMAS := https://raw.githubusercontent.com/datreeio/CRDs-catalog/main/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json
NEW_VALUES = $(PYTHON) -c "import json,secrets;print(json.dumps({'db_password':'pw-'+secrets.token_urlsafe(16),'payments_api_key':'pk-'+secrets.token_hex(16)}))"

.PHONY: test unit integration regression golden java lint cluster eso deploy rotate cluster-down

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

lint:
	kubeconform -strict -summary -schema-location default -schema-location '$(CRD_SCHEMAS)' k8s/
	PYTHONPATH=python $(PYTHON) -c "from secrets_eso import manifests as m; p=m.lint(m.load('k8s'), open('k8s/configure-openbao.sh').read()); print('\n'.join(p) or 'no problems'); raise SystemExit(bool(p))"

cluster:
	kind create cluster --name $(KIND_CLUSTER) --wait 120s

eso:
	helm upgrade --install external-secrets external-secrets --repo https://charts.external-secrets.io \
	  --version $(ESO_CHART_VERSION) --namespace external-secrets --create-namespace --set installCRDs=true --wait

deploy:
	kubectl apply -f k8s/00-namespace.yaml -f k8s/10-openbao.yaml
	kubectl rollout status -n orders deploy/openbao --timeout=180s
	kubectl exec -i -n orders deploy/openbao -- sh -s < k8s/configure-openbao.sh
	$(NEW_VALUES) | kubectl exec -i -n orders deploy/openbao -- env BAO_TOKEN=dev-only-not-a-secret bao kv put -mount=secret orders -
	kubectl apply -f k8s/20-external-secrets.yaml
	kubectl wait -n orders externalsecret/orders-db --for=condition=Ready --timeout=120s
	kubectl apply -f k8s/30-app.yaml
	kubectl rollout status -n orders deploy/orders-app --timeout=180s

rotate:
	$(NEW_VALUES) | kubectl exec -i -n orders deploy/openbao -- env BAO_TOKEN=dev-only-not-a-secret bao kv put -mount=secret orders -
	kubectl get secret -n orders orders-db -o jsonpath='{.metadata.resourceVersion}{"\n"}' --watch --request-timeout=30s || true

cluster-down:
	kind delete cluster --name $(KIND_CLUSTER)
