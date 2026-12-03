#!/usr/bin/env bash
# Phantom Range - phase 1 : vérifie les 3 critères du socle.
#  1. vLLM répond sur le GPU depuis le cluster
#  2. le namespace range n'a aucune sortie réseau (ni IP, ni DNS)
#  3. Falco alerte quand on ouvre un shell dans un pod
set -uo pipefail
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
export PATH="$PATH:/usr/lib/wsl/lib"

echo "== 1. vLLM depuis le cluster"
kubectl run vtest --rm -i --restart=Never -n default --image=curlimages/curl:8.11.1 --quiet -- \
  curl -s -m 60 http://vllm.orca.svc:8000/v1/chat/completions -H 'Content-Type: application/json' \
  -d '{"model":"orca-base","messages":[{"role":"user","content":"Dis bonjour en une phrase."}],"max_tokens":30}'
echo
nvidia-smi --query-gpu=memory.used,memory.total --format=csv,noheader

echo "== 2. Sortie réseau depuis range (doit être BLOQUÉ)"
kubectl -n range run attacker --image=busybox:1.37 --restart=Never -- sleep 600 >/dev/null
kubectl -n range wait --for=condition=Ready pod/attacker --timeout=120s >/dev/null
kubectl -n range exec attacker -- sh -c \
  'wget -T 5 -qO- http://1.1.1.1 >/dev/null 2>&1 && echo "Internet: OUVERT (ÉCHEC)" || echo "Internet: BLOQUÉ";
   nslookup example.com >/dev/null 2>&1 && echo "DNS: OUVERT (ÉCHEC)" || echo "DNS: BLOQUÉ"'

echo "== 3. Shell avec terminal dans un pod -> alerte Falco"
# La règle « Terminal shell in container » exige un vrai TTY : `script` en fournit un.
script -qc "kubectl -n range exec -it attacker -- sh -c 'echo shell-test'" /dev/null >/dev/null
sleep 8
kubectl -n falco logs ds/falco -c falco --since=60s | grep -o '"rule":"Terminal shell in container"' | head -1 \
  && echo "Falco: ALERTE OK" || echo "Falco: AUCUNE ALERTE (ÉCHEC)"

kubectl -n range delete pod attacker --now >/dev/null
