#!/usr/bin/env bash
# Active l'audit de l'API k3s vers Falco k8saudit. À lancer avec sudo.
#   sudo bash scripts/08-enable-k8s-audit.sh
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Lance-le avec sudo"; exit 1; }
cd "$(dirname "$0")/.."
install -m 600 deploy/k8s-audit/audit-policy.yaml  /etc/rancher/k3s/audit-policy.yaml
install -m 600 deploy/k8s-audit/audit-webhook.yaml /etc/rancher/k3s/audit-webhook.yaml
cfg=/etc/rancher/k3s/config.yaml
touch "$cfg"
if ! grep -q audit-policy-file "$cfg"; then
  cat >> "$cfg" <<'CFG'
kube-apiserver-arg:
  - "audit-policy-file=/etc/rancher/k3s/audit-policy.yaml"
  - "audit-webhook-config-file=/etc/rancher/k3s/audit-webhook.yaml"
  - "audit-webhook-batch-max-wait=2s"
CFG
fi
echo "Redémarrage de k3s (les pods continuent de tourner)…"
systemctl restart k3s
for i in $(seq 60); do
  k3s kubectl get --raw /readyz >/dev/null 2>&1 && { echo "API prête. Audit actif."; exit 0; }
  sleep 2
done
echo "ÉCHEC : l'API ne répond pas. Regarde : journalctl -u k3s -n 50"; exit 1
