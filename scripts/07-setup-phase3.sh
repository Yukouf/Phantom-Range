#!/usr/bin/env bash
# Phantom Range - phase 3 : prépare la défense adaptative.
#  - cible web-legacy avec ses secrets factices (appâts pour T1552.001)
#  - ConfigMap orca-rules (règles déjà validées) montée dans Falco
#  - jeton volé (ci-deployer), runner CI « compromis » (dev), Falco d'audit de l'API
set -euo pipefail
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
cd "$(dirname "$0")/.."

kubectl apply -f deploy/range/victim.yaml
kubectl -n range rollout status deploy/web-legacy --timeout=120s
kubectl apply -f deploy/clients/benign-client.yaml
kubectl -n clients rollout status deploy/benign-client --timeout=120s

RULES=deploy/falco/rules/orca-applied.yaml
if [[ ! -f $RULES ]]; then
  mkdir -p deploy/falco/rules
  printf -- '- list: orca_placeholder\n  items: []\n' > "$RULES"
fi
kubectl -n falco create configmap orca-rules --from-file=orca_rules.yaml="$RULES" \
  --dry-run=client -o yaml | kubectl apply -f -
helm upgrade --install falco falcosecurity/falco --version 9.2.2 -n falco --create-namespace -f deploy/falco/values.yaml
kubectl -n falco rollout status ds/falco --timeout=300s

# Modèle de menace : jeton de compte de service volé + pod CI compromis hors du range
kubectl apply -f deploy/range/stolen-sa.yaml -f deploy/clients/dev-runner.yaml
kubectl -n dev rollout status deploy/build-runner --timeout=120s

# 2e Falco : audit de l'API Kubernetes (à brancher ensuite : sudo bash scripts/08-enable-k8s-audit.sh)
kubectl -n falco create configmap orca-audit-rules --from-file=deploy/falco/rules/orca-audit-rules.yaml   --dry-run=client -o yaml | kubectl apply -f -
helm upgrade --install falco-audit falcosecurity/falco --version 9.2.2 -n falco -f deploy/falco/values-k8saudit.yaml
kubectl -n falco rollout status deploy/falco-audit --timeout=300s
echo "Prêt : python3 defender/purple.py"
