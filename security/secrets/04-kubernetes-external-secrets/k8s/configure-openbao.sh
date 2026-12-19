#!/bin/sh
# Configure OpenBao for External Secrets: Kubernetes auth, a read-only policy, and a role bound to one
# service account. Run inside the OpenBao pod: kubectl exec -i -n orders deploy/openbao -- sh -s < configure-openbao.sh
# No secret values here: the test writes them with `bao kv put ... -` from stdin.
# Author: Animesh Kumar Dubey
set -eu
export BAO_TOKEN="${BAO_TOKEN:-dev-only-not-a-secret}"

bao auth enable kubernetes
# No token_reviewer_jwt: running in a pod, OpenBao reviews tokens with its own service account token.
bao write auth/kubernetes/config kubernetes_host="https://${KUBERNETES_SERVICE_HOST}:${KUBERNETES_SERVICE_PORT}"

bao policy write orders-read - <<'POLICY'
path "secret/data/orders" {
  capabilities = ["read"]
}
POLICY

# Only tokens of orders/orders-secrets-reader with audience "openbao" get the policy, for 10 minutes.
bao write auth/kubernetes/role/orders \
  bound_service_account_names=orders-secrets-reader \
  bound_service_account_namespaces=orders \
  audience=openbao \
  token_policies=orders-read \
  token_ttl=10m
