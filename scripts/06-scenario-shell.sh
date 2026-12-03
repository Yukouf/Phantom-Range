#!/usr/bin/env bash
# Phantom Range - phase 2 : scénario fixe sur web-legacy, puis affichage du rapport ORCA.
# Étapes (catalogue ATT&CK connu, rien ne sort du range) :
#   T1059  shell interactif dans le conteneur
#   T1555  lecture de /etc/shadow
#   T1105  binaire déposé puis exécuté (copie de busybox dans /tmp)
set -euo pipefail
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml

POD=$(kubectl -n range get pod -l app=web-legacy -o jsonpath='{.items[0].metadata.name}')
count_reports() { kubectl -n orca exec deploy/orca-gateway -- sh -c "ls /reports/*-$POD.md 2>/dev/null | wc -l"; }
BEFORE=$(count_reports)
echo "== Attaque sur range/$POD"
# `script` fournit un vrai terminal : la règle « Terminal shell in container » l'exige.
script -qc "kubectl -n range exec -it $POD -- sh -c '
  id;
  cat /etc/shadow > /dev/null;
  cp /bin/busybox /tmp/.x && /tmp/.x echo binaire-depose;
'" /dev/null

echo "== Attente du rapport (fenêtre de regroupement 20 s + analyse LLM)"
for _ in $(seq 1 40); do
  if (( $(count_reports) > BEFORE )); then
    last=$(kubectl -n orca exec deploy/orca-gateway -- sh -c "ls -t /reports/*-$POD.md | head -1")
    kubectl -n orca exec deploy/orca-gateway -- cat "$last"
    exit 0
  fi
  sleep 5
done
echo "Pas de rapport : voir kubectl -n orca logs deploy/orca-gateway"
exit 1
