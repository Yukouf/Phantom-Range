#!/usr/bin/env bash
# Phantom Range - phase 3 : prépare la défense adaptative.
#  - cible web-legacy avec ses secrets factices (appâts pour T1552.001)
#  - ConfigMap orca-rules (règles déjà validées) montée dans Falco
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
helm upgrade falco falcosecurity/falco -n falco -f deploy/falco/values.yaml
kubectl -n falco rollout status ds/falco --timeout=300s
echo "Prêt : python3 defender/purple.py"
