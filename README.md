<p align="center"><img src="docs/img/banner.webp" alt="Phantom Range: AI attacks. AI defends. One GPU." width="100%"></p>

# 🐋 Phantom Range: an AI that attacks, an AI that defends, on one GPU

<p align="center">
  <strong>English</strong> &bull;
  <a href="README_fr.md">Français</a>
</p>

> **A purple-team lab where an AI red team attacks a Kubernetes cluster, an AI blue team writes the missing detection rules, tests them, and the red team has to adapt. Everything runs locally on a single 12 GB graphics card, with no cloud API.**

![k3s](https://img.shields.io/badge/k3s-Kubernetes-FFC61C?logo=k3s&logoColor=black)
![vLLM](https://img.shields.io/badge/vLLM-Qwen2.5--7B-30A2FF)
![Falco](https://img.shields.io/badge/Falco-eBPF%20%2B%20k8s%20audit-00AEC7?logo=falco&logoColor=white)
![MITRE](https://img.shields.io/badge/MITRE-ATT%26CK-C8102E)
![GPU](https://img.shields.io/badge/GPU-RTX%205070%2012%20GB-76B900?logo=nvidia&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-yellow.svg)

---

## 🧒 In 30 seconds

Imagine a building with security cameras.

1. A **burglar AI** tries to get in using real-world techniques.
2. The **cameras** (Falco) record what they see.
3. When the burglar gets through unseen, a **guard AI** proposes a new camera, then **tests** it: it must catch the burglar **and** must not ring for normal staff.
4. The burglar tries again and has to find another way.

That loop is the project. Here the "building" is a Kubernetes cluster and the "techniques" come from [MITRE ATT&CK](https://attack.mitre.org/).

## ✅ What works vs ❌ what does not (yet)

**✅ Done and tested**
- Local GPU stack: k3s + NVIDIA + **vLLM** serving Qwen2.5-7B on an RTX 5070 (12 GB), under WSL2.
- Isolated cyber-range: vulnerable targets (OWASP Juice Shop, a "legacy" container with **fake** secrets), **no outbound network**.
- Detection: **Falco** (eBPF, inside containers) + a second **Falco on the Kubernetes API audit log** (who did what).
- **AI red team** (`red/campaign.py`): walks a kill chain (execution → discovery → credential access → C2), picks a variant from a closed catalog of Atomic Red Team techniques, and switches variant when detected.
- **AI blue team**, rules (`defender/purple.py`): proposes a Falco rule for each blind spot, validated by replay before going live.
- **AI blue team**, network (`defender/network.py`): proposes a Kubernetes NetworkPolicy, validated the same way.
- **Incident reports**: each alert becomes an ATT&CK report written by the local model, which remembers similar past incidents.
- **MCP server**: 6 read-only investigation tools any AI agent can call.
- **Grafana dashboard**: reports, alerts per rule, model speed (time to first token, tokens/s).

**❌ Not done**
- **LoRA fine-tuning**: the pipeline is written (`training/`, `scripts/10-nightly-lora.sh`) but has **never been run**.
- Loki (logs), OpenTelemetry (traces), DCGM (GPU metrics).

## 🔁 How it works

<p align="center"><img src="docs/img/loop.webp" alt="AI attacks, Falco watches, AI writes a new rule, rule tested" width="80%"></p>

<details>
<summary>Detailed diagram</summary>

```mermaid
flowchart LR
    R["🔴 AI red team<br/>(picks a technique)"] -->|attack| T["🎯 Targets<br/>isolated range"]
    T -->|syscalls| F1["👁️ Falco<br/>inside containers"]
    R -->|kubectl exec<br/>stolen token| F2["📒 Falco<br/>Kubernetes API audit"]
    F1 -->|detected?| R
    F1 -->|blind spot| B["🔵 AI blue team<br/>(proposes a rule)"]
    B --> V{"✔️ Replay test<br/>catches attack?<br/>silent on normal?"}
    V -->|yes| P["Rule goes live"]
    V -->|no| X["Rejected"]
    P --> R
    F1 -->|alert| G["🧠 ORCA gateway<br/>ATT&CK report"]
    G <--> L["vLLM<br/>local model"]
```

</details>

**Safety by design:** the AI never writes code that runs. It fills in a strict JSON form (which file, which process, which namespace) and the code builds the rule. The red team can only pick from a fixed list of commands.

## 📊 Results (real runs, in [`runs/`](runs/))

| What | Result |
|---|---|
| Blind spots closed by the AI blue team | Falco rules for T1552.001, T1082, T1613 (3 variants), each with **0 false positives** on the normal-activity replay |
| Red team adapting | After a variant got detected, it switched to another one that evaded, until that was covered too |
| Attack invisible inside the container (`sh -c` without a terminal) | Seen by the **API audit**: 11/11 attacker execs flagged, **0** for the admin |
| Network blind spot (compromised CI pod → Juice Shop admin API) | NetworkPolicy proposed, validated: attack blocked, legitimate client still works |

Failed runs are kept on purpose, as evidence.

## 🪤 Pitfalls found (and fixed)

1. **Clock drift under WSL:** Falco timestamps drifted by about 9 s, so an alert was credited to the wrong attack. Fixed by timing each step on Falco's own clock.
2. **A rule that was "too good":** a rule passed both tests but fired on almost everything, because my normal-activity sample was too simple. Fixed by adding realistic admin commands and rejecting generic keywords.
3. **"Everything is detected":** the API audit sees every `kubectl exec`, including the test harness itself. Counting it would have been cheating, so it is shown in a separate column, and the attacker uses a distinct stolen identity.
4. **Sensor not ready:** right after a restart Falco is "Running" but still blind. Every test first waits for a canary alert.

## 🧰 Stack

k3s · NVIDIA Container Toolkit · vLLM (Qwen2.5-7B-Instruct AWQ) · Falco 0.45 (modern eBPF + k8saudit) · Python · FastAPI · MCP · Prometheus · Grafana · OWASP Juice Shop · Atomic Red Team · MITRE ATT&CK

## ⚡ Quick start

Requirements: NVIDIA GPU with 12 GB, Windows 11 + WSL2 (or Linux), about 40 GB of disk.

```bash
# Windows only: install WSL2 + Ubuntu 24.04
powershell -File scripts/windows/01-install-wsl.ps1

bash scripts/02-check-falco-wsl.sh          # Falco eBPF works on this kernel?
bash scripts/03-install-k3s-gpu.sh          # k3s + GPU
kubectl apply -f deploy/vllm/vllm.yaml -f deploy/range/juice-shop.yaml
bash scripts/04-verify-socle.sh             # GPU, isolation, detection: all green?
bash scripts/05-deploy-gateway.sh           # ORCA gateway + MCP
bash scripts/07-setup-phase3.sh             # targets, normal client, ORCA rules
sudo bash scripts/08-enable-k8s-audit.sh    # Kubernetes API audit
bash scripts/09-deploy-observability.sh     # Prometheus + Grafana

python3 red/campaign.py --defend            # attack, defend, attack again
python3 defender/network.py                 # network side
```

## 📁 Layout

| Folder | Contents |
|---|---|
| `red/` | AI red team (campaign over the kill chain) |
| `defender/` | AI blue team: Falco rules, NetworkPolicies |
| `gateway/` | ORCA: alert → context → local model → report; MCP server |
| `catalog/` | Attack techniques and normal activity used for testing |
| `deploy/` | Kubernetes manifests (GPU, vLLM, range, Falco, audit, Grafana) |
| `training/` | LoRA pipeline (written, not run yet) |
| `runs/` | Raw results of every run, including failures |
| `docs/` | [Architecture in detail](docs/ARCHITECTURE.md) (French) |

## ❓ FAQ

**Is it dangerous?** The targets have no outbound network, the secrets are fake, and the attacks are well-known test commands (Atomic Red Team). Run it on a lab machine, never on a production network.

**Why a local model instead of ChatGPT?** Logs and alerts contain sensitive data (accounts, hosts, commands) that should not leave the machine. A local model is also free per call and can be specialised. The trade-off: everything must fit in 12 GB.

**Why two Falco instances?** One watches what happens *inside* containers (files, processes). The other watches *who* talks to the Kubernetes API. One attack was invisible to the first but caught by the second.

**How do you know an AI-written rule is good?** Two replays: the attack must trigger it, and normal activity must not. If either fails, the rule is rejected.

**Is the AI any good?** The 7B model reasons modestly. Sometimes its JSON is invalid (fallback logged) or it repeats a failed proposal (detected and rejected). The framework is built so a weak model cannot do damage: closed choices, replay tests, everything logged.

**Did you use AI to build it?** Yes, as a coding assistant. The design, the testing method and the checks are mine: I had an independent agent audit the code for cheating, and the bugs above were found by checking results, not by trusting them.

## ⚠️ Warning

This repository deliberately deploys vulnerable applications. Lab use only.

## 📄 License

MIT. See [LICENSE](LICENSE).
