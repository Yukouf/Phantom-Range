#!/usr/bin/env bash
# Observabilité : métriques Falco, Prometheus, Grafana + tableau de bord ORCA.
#   bash scripts/09-deploy-observability.sh
set -euo pipefail
export KUBECONFIG=${KUBECONFIG:-/etc/rancher/k3s/k3s.yaml}
cd "$(dirname "$0")/.."

helm repo add prometheus-community https://prometheus-community.github.io/helm-charts >/dev/null
helm repo add grafana https://grafana.github.io/helm-charts >/dev/null
helm repo update >/dev/null

# Falco expose ses métriques (metrics.enabled dans les deux fichiers de valeurs)
helm upgrade --install falco falcosecurity/falco --version 9.2.2 -n falco -f deploy/falco/values.yaml >/dev/null
helm upgrade --install falco-audit falcosecurity/falco --version 9.2.2 -n falco -f deploy/falco/values-k8saudit.yaml >/dev/null

kubectl create namespace observability --dry-run=client -o yaml | kubectl apply -f -
python3 deploy/observability/make_dashboard.py >/dev/null
kubectl -n observability create configmap grafana-dashboard-orca \
  --from-file=orca.json=deploy/observability/orca-dashboard.json --dry-run=client -o yaml | kubectl apply -f -

helm upgrade --install prometheus prometheus-community/prometheus --version 31.0.2 \
  -n observability -f deploy/observability/prometheus-values.yaml >/dev/null
helm upgrade --install grafana grafana/grafana --version 10.5.15 \
  -n observability -f deploy/observability/grafana-values.yaml >/dev/null

kubectl -n observability rollout status deploy/prometheus-server --timeout=300s
kubectl -n observability rollout status deploy/grafana --timeout=300s
kubectl -n falco rollout status ds/falco --timeout=300s
kubectl -n falco rollout status deploy/falco-audit --timeout=300s
echo
echo "Grafana : kubectl -n observability port-forward svc/grafana 3000:80  puis http://localhost:3000"
echo "Mot de passe admin : kubectl -n observability get secret grafana -o jsonpath='{.data.admin-password}' | base64 -d"
