<div align="center">

# Phantom Range

**ORCA, un lab purple team autonome qui tourne sur un seul GPU.**

On lance une attaque dans un cyber-range isolé, Falco la voit passer, et un agent branché sur un LLM local enquête puis rédige le rapport ATT&CK. Le tout sans appeler d'API externe.

![k3s](https://img.shields.io/badge/k3s-cluster%20léger-FFC61C?logo=k3s&logoColor=black)
![vLLM](https://img.shields.io/badge/vLLM-inférence%20locale-30A2FF)
![Falco](https://img.shields.io/badge/Falco-détection-00AEC7?logo=falco&logoColor=white)
![NVIDIA](https://img.shields.io/badge/GPU-RTX%2012%20Go-76B900?logo=nvidia&logoColor=white)
![Status](https://img.shields.io/badge/statut-en%20construction-lightgrey)

</div>

![Architecture ORCA](docs/img/orca-architecture.png)

## L'idée

Monter un SOC pour s'entraîner coûte cher et finit souvent par dépendre d'un LLM hébergé chez quelqu'un d'autre. Ici tout tient sur une machine avec une carte NVIDIA de 12 Go (RTX 5070). Le red team attaque, le blue team détecte, et l'agent ORCA fait le boulot d'un analyste de niveau 1 : il récupère le contexte, interroge le modèle et sort un rapport avec la remédiation.

Le range est fermé en sortie (deny-all egress). Les scénarios d'attaque ne peuvent rien toucher en dehors du cluster.

## Comment ça s'enchaîne

```mermaid
sequenceDiagram
    participant S as Scénario
    participant C as Cible (pod / Juice Shop)
    participant F as Falco
    participant G as Gateway ORCA
    participant V as vLLM
    S->>C: attaque
    C-->>F: syscalls
    F->>G: alerte
    G->>C: contexte du pod (API k8s, lecture seule)
    G->>V: prompt
    V-->>G: réponse
    G->>G: rapport ATT&CK + remédiation
```

## Les cinq blocs

| # | Bloc | Composants | Rôle |
|---|------|------------|------|
| 1 | Cyber-range | Scénarios, cible `web-legacy`, OWASP Juice Shop (pod privilégié : prévu) | Cibles vulnérables, egress bloqué |
| 2 | Détection | Falco modern eBPF + règles ORCA validées, Falco k8saudit (audit de l'API) | Repère les syscalls anormaux et les `kubectl exec` |
| 3 | Agent ORCA | Gateway (mémoire des rapports), serveur MCP, défenseurs `purple.py` et `network.py` | Reçoit l'alerte, enquête, rédige le rapport, comble les angles morts |
| 4 | Inférence | vLLM, Qwen2.5-7B AWQ + adaptateur LoRA promu | LLM local d'analyse sécurité |
| 5 | Socle GPU | k3s, RTX 5070 12 Go | Cluster léger et allocation GPU |

**Observabilité :** Prometheus scrape vLLM, les deux Falco et la Gateway ; Grafana affiche le tableau de bord « Phantom Range — ORCA » (rapports, délai alerte → rapport, alertes par règle, TTFT et tokens/s de vLLM, cache KV, pertes d'événements de Falco). `scripts/09-deploy-observability.sh`. Pas encore en place : Loki (logs), OpenTelemetry (traces), DCGM (VRAM, conso GPU).

Dans le schéma, le vert c'est l'infra GPU, le rouge l'attaque, l'orange les actions de l'agent et le pointillé la télémétrie.

## Prérequis visés

- une carte NVIDIA avec 12 Go de VRAM
- un hôte Linux avec les drivers NVIDIA et le device plugin (ou le GPU Operator)
- k3s
- un accès à Hugging Face pour tirer les poids du modèle la première fois

## Avancement

- [x] Socle k3s avec le GPU exposé au cluster
- [x] vLLM qui sert un modèle sur la carte
- [x] Cyber-range isolé (NetworkPolicy deny-all egress)
- [x] Falco et audit Kubernetes (modern eBPF + k8saudit, `scripts/08-enable-k8s-audit.sh`)
- [x] Gateway ORCA (alerte Falco → contexte k8s → vLLM) + serveur MCP d'enquête en lecture seule (`gateway/mcp_server.py`)
- [x] Génération du rapport ATT&CK (`scripts/06-scenario-shell.sh`)
- [x] Observabilité : Prometheus + Grafana (`scripts/09-deploy-observability.sh`)
- [x] Phase 3 : défense adaptative, règles Falco (`defender/purple.py`) et NetworkPolicy (`defender/network.py`)
- [x] Phase 4 : attaque adaptative (`red/campaign.py` : kill chain, variantes du catalogue choisies par ORCA-red selon les détections, angles morts confiés au défenseur)
- [x] Phase 5 : mémoire des rapports (Gateway, testée)
- [ ] Phase 5 : réentraînement LoRA évalué avant promotion — pipeline écrit (`training/`, `scripts/10-nightly-lora.sh`), **pas encore lancé**

Le détail de la boucle adaptative est dans [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Le pitch en 2 minutes : [docs/PITCH.md](docs/PITCH.md).

## Avertissement

Ce dépôt déploie exprès des applications vulnérables. À lancer sur une machine de lab, jamais sur un réseau de prod ni exposé sur Internet.
