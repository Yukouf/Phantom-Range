#!/usr/bin/env bash
# Phantom Range - phase 1, premier risque : Falco (pilote modern eBPF) tourne-t-il sous le noyau WSL2 ?
# À lancer dans Ubuntu WSL2 : sudo ./scripts/02-check-falco-wsl.sh
set -euo pipefail

echo "== Noyau"
uname -r
echo "== BTF (requis par modern eBPF)"
if [[ -f /sys/kernel/btf/vmlinux ]]; then echo "OK /sys/kernel/btf/vmlinux"; else echo "ABSENT : modern eBPF ne pourra pas démarrer"; fi
echo "== Options noyau utiles"
if [[ -f /proc/config.gz ]]; then
  zgrep -E '^CONFIG_(BPF|BPF_SYSCALL|BPF_JIT|DEBUG_INFO_BTF|BPF_LSM)=' /proc/config.gz || true
fi

if ! command -v falco >/dev/null; then
  echo "== Installation de Falco (dépôt falcosecurity)"
  curl -fsSL https://falco.org/repo/falcosecurity-packages.asc | gpg --dearmor -o /usr/share/keyrings/falco-archive-keyring.gpg
  echo "deb [signed-by=/usr/share/keyrings/falco-archive-keyring.gpg] https://download.falco.org/packages/deb stable main" \
    > /etc/apt/sources.list.d/falcosecurity.list
  apt-get update -qq
  # FALCO_FRONTEND=noninteractive : pas de service installé, on teste à la main.
  FALCO_FRONTEND=noninteractive FALCO_DRIVER_CHOICE=none apt-get install -y -qq falco
fi

echo "== Test : Falco modern eBPF pendant 20 s, avec lecture de /etc/shadow pour déclencher une règle"
LOG=$(mktemp)
timeout 20 falco -o engine.kind=modern_ebpf -o json_output=true >"$LOG" 2>&1 &
PID=$!
sleep 10
cat /etc/shadow >/dev/null
wait $PID || true

if grep -q '"rule"' "$LOG"; then
  echo "RÉSULTAT : Falco modern eBPF FONCTIONNE sous WSL2"
  grep '"rule"' "$LOG" | head -3
  exit 0
else
  echo "RÉSULTAT : Falco modern eBPF NE FONCTIONNE PAS (aucune alerte)"
  tail -30 "$LOG"
  exit 1
fi
