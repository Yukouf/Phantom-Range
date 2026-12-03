#!/usr/bin/env bash
# Phantom Range - phase 1 : k3s + GPU dans Ubuntu WSL2.
# Prérequis : systemd actif dans WSL (/etc/wsl.conf : [boot] systemd=true), nvidia-smi qui répond dans WSL.
# À lancer : sudo ./scripts/03-install-k3s-gpu.sh
set -euo pipefail
REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"

echo "== GPU visible depuis WSL ?"
# Sous WSL, nvidia-smi est dans /usr/lib/wsl/lib, que sudo retire du PATH.
export PATH="$PATH:/usr/lib/wsl/lib"
nvidia-smi --query-gpu=name,memory.total --format=csv

echo "== NVIDIA Container Toolkit"
if ! command -v nvidia-ctk >/dev/null; then
  curl -fsSL https://nvidia.github.io/libnvidia-container/gpgkey | gpg --dearmor -o /usr/share/keyrings/nvidia-container-toolkit-keyring.gpg
  curl -fsSL https://nvidia.github.io/libnvidia-container/stable/deb/nvidia-container-toolkit.list \
    | sed 's#deb https://#deb [signed-by=/usr/share/keyrings/nvidia-container-toolkit-keyring.gpg] https://#g' \
    > /etc/apt/sources.list.d/nvidia-container-toolkit.list
  apt-get update -qq
  apt-get install -y -qq nvidia-container-toolkit
fi

echo "== k3s (containerd détecte le runtime nvidia s'il est installé)"
if ! command -v k3s >/dev/null; then
  curl -sfL https://get.k3s.io | INSTALL_K3S_EXEC="--write-kubeconfig-mode 644 --disable traefik" sh -
fi
until k3s kubectl get nodes 2>/dev/null | grep -q " Ready"; do sleep 3; done
grep -q nvidia /var/lib/rancher/k3s/agent/etc/containerd/config.toml && echo "runtime nvidia présent dans containerd"

echo "== Helm"
command -v helm >/dev/null || curl -fsSL https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | bash

export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
kubectl apply -f "$REPO_DIR/deploy/gpu/"
echo "== Attente de nvidia.com/gpu sur le nœud"
for _ in $(seq 1 40); do
  n=$(kubectl get nodes -o jsonpath='{.items[0].status.allocatable.nvidia\.com/gpu}' 2>/dev/null || true)
  [[ -n "$n" && "$n" != "0" ]] && { echo "GPU alloué au cluster : $n"; exit 0; }
  sleep 5
done
echo "Le device plugin n'expose pas de GPU :"; kubectl -n kube-system logs -l app=nvidia-device-plugin --tail=30; exit 1
