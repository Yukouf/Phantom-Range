#!/usr/bin/env bash
# Phantom Range - phase 2 : déploie la Gateway ORCA, la cible web-legacy, et branche Falco dessus.
set -euo pipefail
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
cd "$(dirname "$0")/.."

kubectl -n orca create configmap orca-gateway-code --from-file=gateway/app.py --from-file=gateway/mcp_server.py \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -f deploy/orca/gateway.yaml
kubectl apply -f deploy/range/victim.yaml
# Le code est dans une ConfigMap : on redémarre pour prendre la nouvelle version.
kubectl -n orca rollout restart deploy/orca-gateway
kubectl -n orca rollout status deploy/orca-gateway --timeout=300s
kubectl -n range rollout status deploy/web-legacy --timeout=120s

helm upgrade falco falcosecurity/falco -n falco -f deploy/falco/values.yaml
kubectl -n falco rollout status ds/falco --timeout=300s
echo "Gateway ORCA prête, Falco branché dessus."
