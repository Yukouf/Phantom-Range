#!/usr/bin/env bash
# Phase 5 : réentraînement LoRA « nocturne », évalué avant d'être promu.
#   bash scripts/10-nightly-lora.sh
# Pour la nuit (crontab -e) :  0 3 * * *  cd <repo> && bash scripts/10-nightly-lora.sh >> runs/lora.log 2>&1
#
# 1. vLLM est arrêté (12 Go : on ne peut pas entraîner et servir en même temps) ;
# 2. un Job GPU exporte les rapports sans défaut et entraîne l'adaptateur vN ;
# 3. vLLM redémarre, charge vN à chaud sous le nom orca-lora-cand ;
# 4. eval.py note la production actuelle et le candidat sur le jeu d'évaluation FIXE ;
# 5. promu seulement s'il fait strictement mieux. Sinon on garde l'existant.
set -euo pipefail
export KUBECONFIG=${KUBECONFIG:-/etc/rancher/k3s/k3s.yaml}
cd "$(dirname "$0")/.."
MIN_EXAMPLES=${MIN_EXAMPLES:-8}
V="v$(date -u +%Y%m%d%H%M)"
RUN="runs/phase5-$V"
say() { echo "[$(date +%H:%M:%S)] $*"; }

kubectl -n orca create configmap orca-training-code --from-file=training/ --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl apply -f deploy/training/vllm-lora.yaml >/dev/null   # vLLM qui recharge l'adaptateur promu au démarrage

say "Arrêt de vLLM pour libérer le GPU"
kubectl -n orca scale deploy/vllm --replicas=0
kubectl -n orca wait --for=delete pod -l app=vllm --timeout=180s || true

say "Entraînement $V"
sed "s/VERSION/$V/g" deploy/training/lora-job.yaml | kubectl apply -f -
JOB_OK=0
kubectl -n orca wait --for=condition=complete job/orca-lora-$V --timeout=3h && JOB_OK=1 || true
kubectl -n orca logs job/orca-lora-$V | grep -v -E "^\s*$|it/s\]|Loading checkpoint" | tail -40 > "$RUN-train.log" || true
tail -5 "$RUN-train.log"

say "Redémarrage de vLLM"
kubectl -n orca scale deploy/vllm --replicas=1
kubectl -n orca rollout status deploy/vllm --timeout=900s
if [ "$JOB_OK" != 1 ]; then say "ÉCHEC de l'entraînement, rien n'est promu (journal : $RUN-train.log)"; exit 1; fi

POD=$(kubectl -n orca get pod -l app=vllm -o jsonpath='{.items[0].metadata.name}')
N=$(kubectl -n orca exec "$POD" -- sh -c "wc -l < /cache/orca-lora/$V/train.jsonl")
kubectl -n orca exec "$POD" -- cat "/cache/orca-lora/$V/train-stats.json" > "$RUN-train-stats.json"
kubectl -n orca exec "$POD" -- cat "/cache/orca-lora/$V/dataset-stats.json" > "$RUN-dataset.json"
kubectl -n orca exec "$POD" -- cat /cache/orca-lora/data/eval.jsonl > "$RUN-eval-set.jsonl"
if [ "$N" -lt "$MIN_EXAMPLES" ]; then say "Seulement $N exemples (< $MIN_EXAMPLES) : pas de promotion"; exit 0; fi

URL="http://$(kubectl -n orca get svc vllm -o jsonpath='{.spec.clusterIP}'):8000"
curl -sf "$URL/v1/load_lora_adapter" -H 'Content-Type: application/json' \
  -d "{\"lora_name\":\"orca-lora-cand\",\"lora_path\":\"/cache/orca-lora/$V\"}" >/dev/null
PROD=orca-base
curl -s "$URL/v1/models" | python3 -c "import json,sys; sys.exit(0 if 'orca-lora' in [m['id'] for m in json.load(sys.stdin)['data']] else 1)" && PROD=orca-lora
say "Évaluation : $PROD (production) contre orca-lora-cand ($V, $N exemples)"
python3 training/eval.py "$RUN-eval-set.jsonl" "$URL" "$PROD" orca-lora-cand > "$RUN-eval.json"
read -r P C < <(python3 -c "import json,sys; m=json.load(open('$RUN-eval.json'))['models']; print(m['$PROD']['sans_defaut'], m['orca-lora-cand']['sans_defaut'])")
curl -sf "$URL/v1/unload_lora_adapter" -H 'Content-Type: application/json' -d '{"lora_name":"orca-lora-cand"}' >/dev/null || true

if [ "$C" -gt "$P" ]; then
  kubectl -n orca exec "$POD" -- sh -c "ln -sfn /cache/orca-lora/$V /cache/orca-lora/current"
  curl -s "$URL/v1/unload_lora_adapter" -H 'Content-Type: application/json' -d '{"lora_name":"orca-lora"}' >/dev/null || true
  curl -sf "$URL/v1/load_lora_adapter" -H 'Content-Type: application/json' \
    -d '{"lora_name":"orca-lora","lora_path":"/cache/orca-lora/current"}' >/dev/null
  say "PROMU : $V ($C rapports sans défaut contre $P). La Gateway utilise maintenant orca-lora."
  echo "{\"version\":\"$V\",\"verdict\":\"promu\",\"candidat\":$C,\"production\":$P,\"prod_model\":\"$PROD\"}" > "$RUN-verdict.json"
else
  say "NON PROMU : $V ($C sans défaut) ne bat pas $PROD ($P). On garde $PROD."
  echo "{\"version\":\"$V\",\"verdict\":\"rejete\",\"candidat\":$C,\"production\":$P,\"prod_model\":\"$PROD\"}" > "$RUN-verdict.json"
fi
