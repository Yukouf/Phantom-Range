<p align="center"><img src="docs/img/banner.webp" alt="Phantom Range: AI attacks. AI defends. One GPU." width="100%"></p>

# 🐋 Phantom Range : une IA qui attaque, une IA qui défend, sur un seul GPU

<p align="center">
  <a href="README_en.md">English</a> &bull;
  <strong>Français</strong>
</p>

> **Un lab purple team : une IA red team attaque un cluster Kubernetes, une IA blue team écrit les règles de détection qui manquent et les teste, puis le red team doit s'adapter. Tout tourne en local sur une seule carte graphique de 12 Go, sans API dans le cloud.**

![k3s](https://img.shields.io/badge/k3s-Kubernetes-FFC61C?logo=k3s&logoColor=black)
![vLLM](https://img.shields.io/badge/vLLM-Qwen2.5--7B-30A2FF)
![Falco](https://img.shields.io/badge/Falco-eBPF%20%2B%20audit%20k8s-00AEC7?logo=falco&logoColor=white)
![MITRE](https://img.shields.io/badge/MITRE-ATT%26CK-C8102E)
![GPU](https://img.shields.io/badge/GPU-RTX%205070%2012%20Go-76B900?logo=nvidia&logoColor=white)
![Licence](https://img.shields.io/badge/Licence-MIT-yellow.svg)

---

## 🧒 En 30 secondes

Imagine un immeuble avec des caméras.

1. Une **IA cambrioleur** essaie d'entrer avec de vraies techniques d'attaquant.
2. Les **caméras** (Falco) filment ce qu'elles voient.
3. Si le cambrioleur passe sans être vu, une **IA gardien** propose une nouvelle caméra, puis la **teste** : elle doit attraper le cambrioleur **et** ne pas sonner pour le personnel normal.
4. Le cambrioleur réessaie et doit trouver un autre chemin.

Le projet, c'est cette boucle. Ici l'« immeuble » est un cluster Kubernetes, et les « techniques » viennent de [MITRE ATT&CK](https://attack.mitre.org/).

## ✅ Ce qui marche, ❌ ce qui ne marche pas (encore)

**✅ Fait et testé**
- Socle GPU local : k3s + NVIDIA + **vLLM** qui sert Qwen2.5-7B sur une RTX 5070 (12 Go), sous WSL2.
- Cyber-range isolé : cibles vulnérables (OWASP Juice Shop, un conteneur « legacy » avec de **faux** secrets), **aucune sortie réseau**.
- Détection : **Falco** (eBPF, dans les conteneurs) + un 2e **Falco sur l'audit de l'API Kubernetes** (qui fait quoi).
- **IA red team** (`red/campaign.py`) : avance dans une kill chain (exécution → découverte → vol d'identifiants → C2), choisit une variante dans un catalogue fermé de techniques Atomic Red Team, et change de variante quand elle est détectée.
- **IA blue team**, règles (`defender/purple.py`) : propose une règle Falco pour chaque angle mort, validée par rejeu avant d'être mise en place.
- **IA blue team**, réseau (`defender/network.py`) : propose une NetworkPolicy Kubernetes, validée de la même façon.
- **Rapports d'incident** : chaque alerte donne un rapport ATT&CK rédigé par le modèle local, qui se souvient des incidents similaires.
- **Serveur MCP** : 6 outils d'enquête en lecture seule, utilisables par n'importe quel agent IA.
- **Tableau de bord Grafana** : rapports, alertes par règle, vitesse du modèle (temps jusqu'au 1er token, tokens/s).

**❌ Pas fait**
- **Réentraînement LoRA** : le pipeline est écrit (`training/`, `scripts/10-nightly-lora.sh`) mais **n'a jamais été lancé**.
- Loki (logs), OpenTelemetry (traces), DCGM (métriques GPU).

## 🔁 Comment ça marche

<p align="center"><img src="docs/img/loop.webp" alt="AI attacks, Falco watches, AI writes a new rule, rule tested" width="80%"></p>

<details>
<summary>Schéma détaillé</summary>

```mermaid
flowchart LR
    R["🔴 IA red team<br/>(choisit une technique)"] -->|attaque| T["🎯 Cibles<br/>range isolé"]
    T -->|syscalls| F1["👁️ Falco<br/>dans les conteneurs"]
    R -->|kubectl exec<br/>jeton volé| F2["📒 Falco<br/>audit de l'API Kubernetes"]
    F1 -->|détecté ?| R
    F1 -->|angle mort| B["🔵 IA blue team<br/>(propose une règle)"]
    B --> V{"✔️ Rejeu<br/>attrape l'attaque ?<br/>muette sur le normal ?"}
    V -->|oui| P["Règle mise en place"]
    V -->|non| X["Rejetée"]
    P --> R
    F1 -->|alerte| G["🧠 Gateway ORCA<br/>rapport ATT&CK"]
    G <--> L["vLLM<br/>modèle local"]
```

</details>

**Sécurité dès la conception :** l'IA n'écrit jamais de code exécuté. Elle remplit un formulaire JSON strict (quel fichier, quel processus, quel namespace) et c'est le code qui construit la règle. Le red team ne peut choisir que dans une liste fixe de commandes.

## 📊 Résultats (vrais runs, dans [`runs/`](runs/))

| Quoi | Résultat |
|---|---|
| Angles morts comblés par l'IA blue team | Règles Falco pour T1552.001, T1082, T1613 (3 variantes), chacune avec **0 faux positif** au rejeu de l'activité normale |
| Le red team s'adapte | Après une détection, il est passé à une autre variante qui passait, jusqu'à ce qu'elle soit couverte à son tour |
| Attaque invisible dans le conteneur (`sh -c` sans terminal) | Vue par l'**audit de l'API** : 11/11 exec de l'attaquant repérés, **0** pour l'admin |
| Angle mort réseau (pod CI compromis → API admin de Juice Shop) | NetworkPolicy proposée et validée : attaque bloquée, client légitime toujours OK |

Les runs ratés sont gardés exprès, comme preuves.

## 🪤 Pièges trouvés (et corrigés)

1. **Horloge qui dérive sous WSL :** l'heure des événements Falco décalait d'environ 9 s, donc une alerte était attribuée à la mauvaise attaque. Corrigé en datant chaque étape avec l'horloge de Falco lui-même.
2. **Une règle « trop bonne » :** une règle a passé les deux tests mais sonnait sur presque tout, car mon échantillon d'activité normale était trop simple. Corrigé : commandes d'admin réalistes ajoutées, mots-clés trop génériques refusés.
3. **« Tout est détecté » :** l'audit de l'API voit chaque `kubectl exec`, y compris celui du banc de test. Le compter aurait été de la triche. Il est donc affiché dans une colonne séparée, et l'attaquant utilise une identité volée distincte.
4. **Capteur pas prêt :** juste après un redémarrage, Falco est « Running » mais encore aveugle. Chaque test attend d'abord une alerte sonde.

## 🧰 Stack

k3s · NVIDIA Container Toolkit · vLLM (Qwen2.5-7B-Instruct AWQ) · Falco 0.45 (modern eBPF + k8saudit) · Python · FastAPI · MCP · Prometheus · Grafana · OWASP Juice Shop · Atomic Red Team · MITRE ATT&CK

## ⚡ Démarrage rapide

Prérequis : GPU NVIDIA 12 Go, Windows 11 + WSL2 (ou Linux), environ 40 Go de disque.

```bash
# Windows seulement : installe WSL2 + Ubuntu 24.04
powershell -File scripts/windows/01-install-wsl.ps1

bash scripts/02-check-falco-wsl.sh          # Falco eBPF marche sur ce noyau ?
bash scripts/03-install-k3s-gpu.sh          # k3s + GPU
kubectl apply -f deploy/vllm/vllm.yaml -f deploy/range/juice-shop.yaml
bash scripts/04-verify-socle.sh             # GPU, isolation, détection : tout est vert ?
bash scripts/05-deploy-gateway.sh           # Gateway ORCA + MCP
bash scripts/07-setup-phase3.sh             # cibles, client normal, règles ORCA, Falco d'audit
sudo bash scripts/08-enable-k8s-audit.sh    # audit de l'API Kubernetes
bash scripts/09-deploy-observability.sh     # Prometheus + Grafana

python3 red/campaign.py --defend            # attaque, défense, nouvelle attaque
python3 defender/network.py                 # volet réseau
```

## 📁 Organisation

| Dossier | Contenu |
|---|---|
| `red/` | IA red team (campagne sur la kill chain) |
| `defender/` | IA blue team : règles Falco, NetworkPolicy |
| `gateway/` | ORCA : alerte → contexte → modèle local → rapport ; serveur MCP |
| `catalog/` | Techniques d'attaque et activité normale utilisées pour les tests |
| `deploy/` | Manifestes Kubernetes (GPU, vLLM, range, Falco, audit, Grafana) |
| `training/` | Pipeline LoRA (écrit, pas encore lancé) |
| `runs/` | Résultats bruts de chaque run, ratés compris |
| `docs/` | [Architecture en détail](docs/ARCHITECTURE.md) |

## ❓ FAQ

**C'est dangereux ?** Les cibles n'ont aucune sortie réseau, les secrets sont faux, et les attaques sont des commandes de test connues (Atomic Red Team). À lancer sur une machine de lab, jamais sur un réseau de production.

**Pourquoi un modèle local et pas ChatGPT ?** Les logs et les alertes contiennent des données sensibles (comptes, machines, commandes) qui ne doivent pas sortir de la machine. Un modèle local ne coûte rien par appel et peut être spécialisé. La contrepartie : tout doit tenir dans 12 Go.

**Pourquoi deux Falco ?** L'un regarde ce qui se passe *dans* les conteneurs (fichiers, processus). L'autre regarde *qui* parle à l'API Kubernetes. Une attaque invisible pour le premier a été attrapée par le second.

**Comment savoir si une règle écrite par l'IA est bonne ?** Deux rejeux : l'attaque doit la déclencher, l'activité normale ne doit pas. Si l'un des deux échoue, la règle est rejetée.

**L'IA est-elle bonne ?** Le modèle 7B raisonne moyennement. Parfois son JSON est invalide (repli journalisé) ou il répète une proposition déjà ratée (détecté et rejeté). Le cadre est conçu pour qu'un modèle faible ne puisse pas faire de dégâts : choix fermés, tests par rejeu, tout est journalisé.

**Tu as utilisé l'IA pour le construire ?** Oui, comme assistant de code. La conception, la méthode de test et les vérifications sont de moi : j'ai fait auditer le code par un agent indépendant pour vérifier l'absence de triche, et les bugs ci-dessus ont été trouvés en vérifiant les résultats, pas en leur faisant confiance.

## ⚠️ Avertissement

Ce dépôt déploie volontairement des applications vulnérables. Usage en lab uniquement.

## 📄 Licence

MIT. Voir [LICENSE](LICENSE).
