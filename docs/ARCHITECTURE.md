# Architecture d'ORCA : la boucle adaptative

Phantom Range n'est pas une chaîne figée attaque → détection → rapport. C'est un lab purple team qui **s'adapte en temps réel** des deux côtés : l'attaque change de technique selon ce qui a été vu, la défense comble les angles morts qu'elle découvre, et l'IA qui enquête apprend de ses propres rapports.

Tout tourne sur une seule machine (RTX 5070 12 Go, 32 Go de RAM) dans un cluster k3s. Le cyber-range n'a **aucune sortie réseau**.

```mermaid
flowchart LR
    subgraph RED[Attaque adaptative]
        CAT[Catalogue<br/>Atomic Red Team<br/>Stratus Red Team] --> PLAN[Planificateur red team]
    end
    subgraph RANGE[Cyber-range, egress bloqué]
        T[Cibles<br/>Juice Shop, pods]
    end
    subgraph BLUE[Détection]
        F[Falco<br/>audit k8s]
    end
    subgraph ORCA[Agent ORCA]
        G[Gateway + MCP tools] --> V[vLLM<br/>7B AWQ + LoRA]
        MEM[(Mémoire<br/>rapports + verdicts)] <--> G
    end
    subgraph DEF[Défense adaptative]
        R[Règle Falco /<br/>NetworkPolicy proposée] --> RE[Rejeu de validation]
    end
    PLAN -->|technique| T
    T -->|syscalls| F
    F -->|alerte| G
    F -.->|non détecté| PLAN
    G -->|rapport ATT&CK| MEM
    PLAN -.->|technique ratée| G
    G --> R
    RE -->|validée| F
    MEM -->|rapports validés| LORA[Réentraînement LoRA<br/>chaque nuit]
    LORA -->|adaptateur chargé à chaud| V
```

## 1. Attaque adaptative

Le red team ne joue pas un script fixe. Un planificateur choisit la prochaine technique dans un **catalogue connu** et l'enchaîne selon le résultat de la précédente :

- **Atomic Red Team** pour les techniques côté hôte et conteneur (exécution, persistance, découverte, accès aux secrets…)
- **Stratus Red Team** pour les techniques propres à Kubernetes

Règles de décision (première version) :

- technique détectée → on passe à une variante de la même tactique, ou à la tactique suivante de la kill chain ;
- technique non détectée → on la note comme angle mort (elle part vers la défense adaptative) et on avance dans la chaîne.

Limites strictes :

- **aucun malware inventé** : uniquement des techniques publiées et référencées ATT&CK ;
- tout s'exécute **dans le range**, avec une NetworkPolicy deny-all en sortie. Rien ne sort du cluster.

## 2. Défense adaptative

Quand une technique passe sans alerte, l'agent ORCA propose une correction :

- une **règle Falco** (syscall, fichier, processus) ;
- ou une **NetworkPolicy** (flux qui n'aurait pas dû être possible).

La correction n'est appliquée qu'après un **rejeu de validation** :

1. on rejoue la technique ratée → l'alerte doit maintenant se déclencher ;
2. on rejoue le trafic normal de référence (navigation Juice Shop, probes, jobs du cluster) → **aucune** fausse alerte ne doit apparaître.

Si l'un des deux échoue, la règle est rejetée et le rapport garde la trace de l'essai. Les règles validées sont versionnées dans le dépôt.

**Implémenté (volet Falco, `defender/purple.py`)** :

- le modèle remplit un **gabarit JSON imposé** (sortie structurée vLLM) : type, chemins ou processus, mots-clés. Le script construit la condition Falco. Le LLM choisit *quoi* surveiller, pas la syntaxe ;
- validation statique `falco -V`, puis chargement via la ConfigMap `orca-rules` montée sur `/etc/falco/rules.d` ;
- **sonde de disponibilité** : après chaque redémarrage, Falco doit remonter une sonde inoffensive avant tout test (sinon un capteur encore aveugle crée de faux angles morts) ;
- `rule_matching: all` : sinon une règle ORCA qui recouvre une règle standard ne peut jamais alerter ;
- un test échoue si une commande d'attaque ou de trafic normal n'a pas réellement tourné ;
- journaux de chaque run dans `runs/`, y compris les runs ratés.

**Audit de l'API Kubernetes (Falco k8saudit)** :

- un 2e Falco (`deploy/falco/values-k8saudit.yaml`) reçoit l'audit de l'API k3s par webhook (`deploy/k8s-audit/`, NodePort 30007) ;
- la politique d'audit ne garde que `pods/exec`, `attach`, secrets et configmaps (métadonnées, jamais le contenu), RBAC et créations de pods ;
- résultat : `T1059.004-notty` (un `sh -c` sans terminal), invisible côté syscalls, apparaît côté API : « Attach/Exec Pod », avec le compte et la commande ;
- **honnêteté de la mesure** : le banc de test passe lui aussi par `kubectl exec`, donc chaque technique déclenche cette alerte. Elle est affichée dans une colonne « API » séparée et **ne compte pas** comme détection de la technique. Pour distinguer l'attaquant de l'admin, le red team joue avec le **jeton volé** du compte de service `ci-deployer` (`deploy/range/stolen-sa.yaml`, droit d'exec trop large, erreur de config courante), l'admin garde `system:admin`. La règle `ORCA T1609 exec par un compte de service` (`deploy/falco/rules/orca-audit-rules.yaml`, écrite à la main) sonne sur chaque exec de l'attaquant et sur aucune action de l'admin (vérifié au démarrage de chaque campagne). Elle détecte l'**accès** (qui, par où), pas la technique jouée ensuite dans le shell.
- piège rencontré : `kubectl` récent fait l'exec en websocket, que l'API journalise en `get` et non `create`.

**Volet réseau (`defender/network.py`)** :

- un pod « runner CI compromis » (`dev/build-runner`) tente d'atteindre l'API admin de Juice Shop (T1210) et de sonder son port (T1046) ;
- si le flux passe, ORCA choisit (JSON imposé) l'appli à protéger, les namespaces autorisés et les ports ; le script écrit la NetworkPolicy ;
- validation : l'attaque doit être bloquée **et** le client légitime (`clients/benign-client`) doit encore joindre Juice Shop ;
- les NetworkPolicy s'additionnent : la règle large `ingress-from-cluster-only` est réécrite pour exclure les applis protégées, sinon elle laisserait tout passer ;
- résultat : `orca-protect-juice-shop` (seul `clients` sur 3000) promue au 1er essai, T1046 bloqué du même coup.

**Garde-fou contre les règles trop larges** : une règle `sh` + mot-clé `-i`/`env`/`grep` a passé la validation, car l'activité normale de référence ne contenait aucun de ces mots, puis a sonné sur presque toutes les attaques. Corrections : l'activité normale contient maintenant des commandes d'admin avec `grep -i`, `env`, `head` ; les mots-clés trop génériques (options, mots courts, noms de commande) sont refusés à la construction de la règle. La règle a été rejouée et remplacée par une règle précise (`kubernetes`).

Limites connues : le trafic normal de référence reste petit (6 commandes directes, 6 commandes d'admin, 3 requêtes HTTP, 1 flux réseau) ; une règle validée ici peut encore être trop large sur un vrai cluster.

## 3. L'IA apprend de ses rapports

Deux mécanismes, à deux vitesses :

- **Mémoire (en ligne)** : chaque rapport est indexé (`index.jsonl`). Pendant une enquête, la Gateway retrouve les 3 incidents passés les plus proches (mêmes règles Falco, mêmes techniques MITRE : recherche déterministe, pas d'embedding) et donne au modèle leur gravité et leur remédiation. Le rapport signale alors la récurrence (« déjà signalé à 13:04 et 13:33 ») et ne répète pas une remédiation qui n'a pas suffi.
- **Réentraînement LoRA (hors ligne, chaque nuit)** : les rapports validés servent de jeu d'entraînement pour un adaptateur LoRA sur le modèle 7B. Le nouvel adaptateur est **chargé à chaud** dans vLLM.

Contrainte matérielle : avec 12 Go de VRAM, on ne peut pas entraîner et servir en même temps. La nuit, vLLM est arrêté (ou réduit), l'entraînement tourne, puis vLLM redémarre avec l'adaptateur. Chaque version d'adaptateur est notée sur un jeu d'évaluation fixe avant d'être promue ; sinon on garde la précédente.

**Écrit mais pas encore lancé (`training/`, `scripts/10-nightly-lora.sh`)** : aucun adaptateur n'a été entraîné ni évalué à ce jour. Le lancement demande environ 1 h (téléchargement de la base 15 Go, entraînement, évaluation) et au moins 8 rapports sans défaut avec leurs faits (`*.facts.json`, écrits depuis le 03/12).

- chaque rapport garde ses faits d'entrée exacts (`*.facts.json`) ;
- `checks.py` contrôle un rapport sans LLM : 5 sections, gravité en un mot, aucune technique MITRE ni tactique inventée, récurrence signalée si et seulement si la mémoire en contient ;
- `export_dataset.py` : un quart des incidents forme un **jeu d'évaluation fixe**, jamais utilisé à l'entraînement ; le reste n'entre dans l'entraînement que s'il passe `checks.py` (auto-distillation filtrée : le modèle réapprend ses bonnes réponses, pas ses erreurs) ;
- `train_lora.py` : QLoRA 4 bits sur Qwen2.5-7B-Instruct, rang 16, perte sur la réponse seulement ;
- `eval.py` note la production et le candidat sur le jeu fixe ; promotion **seulement si strictement meilleur**. vLLM recharge l'adaptateur promu à chaque démarrage (`orca-lora`), et la Gateway le préfère à la base quand il est servi.

Limite honnête : le jeu de données est petit (quelques dizaines de rapports) et vient du modèle lui-même. On peut corriger des défauts de forme, pas apprendre de nouvelles connaissances. Le vrai gain viendrait de rapports corrigés par un humain.

## 4. Ce qu'affiche Grafana

En place (`deploy/observability/`, tableau « Phantom Range — ORCA ») :

- rapports écrits, rapports avec mémoire, délai alerte → rapport, temps LLM ;
- alertes par règle : Falco syscalls et Falco audit API ;
- vLLM : TTFT p50/p95, tokens/s, requêtes en cours, cache KV ;
- santé de Falco : événements noyau perdus (doit rester à 0, sinon un « 0 alerte » ne prouve rien), mémoire.

Pas encore : couverture ATT&CK par campagne et score de chaque adaptateur LoRA dans Grafana (ces chiffres sont aujourd'hui dans `runs/`), VRAM via DCGM.

## 5. Ordre de construction

| Phase | Contenu | Fini quand |
|-------|---------|------------|
| 1. Socle | WSL2/Linux, k3s + GPU, vLLM 7B AWQ, Juice Shop isolé, Falco | vLLM répond sur le GPU depuis le cluster, Juice Shop sans sortie réseau, Falco alerte sur un shell dans un pod |
| 2. Chaîne simple | Scénario fixe → Falco → Gateway ORCA → rapport ATT&CK | Un rapport est produit pour une alerte réelle |
| 3. Défense adaptative | Proposition de règle Falco / NetworkPolicy + rejeu de validation | Une technique ratée devient détectée sans nouvelle fausse alerte |
| 4. Attaque adaptative | Planificateur sur Atomic / Stratus Red Team | La chaîne d'attaque change selon les détections |
| 5. Mémoire et LoRA | Recherche dans les rapports passés, réentraînement nocturne, chargement à chaud | Un adaptateur bat le modèle de base sur le jeu d'évaluation |

## Choix du socle (phase 1)

| Élément | Choix | Pourquoi |
|---------|-------|----------|
| Hôte | WSL2 Ubuntu sur Windows 11 | Pas de double démarrage ; GPU accessible via le pilote Windows |
| Cluster | k3s | Léger, un seul nœud |
| GPU dans le cluster | NVIDIA Container Toolkit + device plugin | Expose `nvidia.com/gpu` aux pods |
| Modèle | Qwen2.5-7B-Instruct-AWQ | Tient dans 12 Go avec de la place pour le cache KV |
| Détection | Falco, pilote modern eBPF | Pas de module noyau à compiler ; **à valider sous le noyau WSL2** |
| Cible | OWASP Juice Shop, namespace `range` | NetworkPolicy deny-all egress |

Le point de risque est Falco sous WSL2 : le noyau Microsoft doit exposer BTF et les hooks eBPF nécessaires. S'il ne le fait pas, l'alternative est une VM Linux (Hyper-V, avec GPU passthrough limité) ou un double démarrage.
