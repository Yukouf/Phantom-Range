#!/usr/bin/env python3
"""Phantom Range - phase 3 : défense adaptative.

Pour chaque technique du catalogue :
  1. on la joue dans le range (pod web-legacy) et on regarde si Falco alerte ;
  2. si rien n'est détecté (angle mort), ORCA (vLLM) propose une règle Falco.
     Le modèle ne rédige pas la condition : il remplit un gabarit (JSON imposé),
     et ce script construit la règle. Ça évite les règles invalides ou trop larges ;
  3. validation statique : `falco -V` ;
  4. rejeu : la règle est chargée dans Falco, on rejoue l'attaque (elle DOIT alerter),
     puis l'activité normale (elle ne doit PAS alerter) ;
  5. si les deux passent, la règle est promue et versionnée dans
     deploy/falco/rules/ ; sinon elle est retirée et le rejet est journalisé.

À lancer depuis Ubuntu WSL (kubectl + falco installés) :
    python3 defender/purple.py               # tout le catalogue
    python3 defender/purple.py T1552.001     # une technique
Sans dépendance externe : bibliothèque standard uniquement.
"""
import base64
import datetime as dt
import json
import os
import pathlib
import re
import shlex
import subprocess
import sys
import tempfile
import time
import uuid
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
CATALOG = json.loads((ROOT / "catalog/techniques.json").read_text(encoding="utf-8"))
RULES_DIR = ROOT / "deploy/falco/rules"
RULES_STATE = RULES_DIR / "orca-rules.json"     # règles promues (source de vérité)
RULES_YAML = RULES_DIR / "orca-applied.yaml"    # rendu YAML, chargé par Falco
RUNS = ROOT / "runs"
NS, FALCO_NS = "range", "falco"
HOST_FALCO_RULES = "/etc/falco/falco_rules.yaml"
os.environ.setdefault("KUBECONFIG", "/etc/rancher/k3s/k3s.yaml")

RUN_ID = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
RUNS.mkdir(exist_ok=True)
LOG = RUNS / f"phase3-{RUN_ID}.jsonl"


# ---------------------------------------------------------------- utilitaires
def say(msg: str) -> None:
    print(f"[{dt.datetime.now():%H:%M:%S}] {msg}", flush=True)


def sh(cmd: list[str], check: bool = True, stdin: str | None = None) -> str:
    r = subprocess.run(cmd, input=stdin, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd[:4])}... : {r.stderr.strip()[:400]}")
    return r.stdout


def kubectl(*args: str, check: bool = True, stdin: str | None = None) -> str:
    return sh(["kubectl", *args], check=check, stdin=stdin)


def now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def record(entry: dict) -> None:
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"run": RUN_ID, **entry}, ensure_ascii=False) + "\n")


# ------------------------------------------------------------- range & Falco
def victim_pod() -> str:
    return kubectl("-n", NS, "get", "pod", "-l", "app=web-legacy",
                   "-o", "jsonpath={.items[0].metadata.name}").strip()


ATTACKER_SA = "ci-deployer"  # jeton volé (deploy/range/stolen-sa.yaml)
_attacker: list[str] = []


def attacker_kubectl() -> list[str]:
    """kubectl avec le jeton VOLÉ du compte ci-deployer, sans le certificat admin.
    L'attaque ne passe donc pas par system:admin : l'audit de l'API voit l'identité
    de l'attaquant, l'admin (trafic normal) garde la sienne."""
    if not _attacker:
        cfg = pathlib.Path(os.environ["KUBECONFIG"]).read_text()
        server = re.search(r"server:\s*(\S+)", cfg).group(1)
        ca = base64.b64decode(re.search(r"certificate-authority-data:\s*(\S+)", cfg).group(1))
        ca_file = pathlib.Path(tempfile.gettempdir()) / "orca-attacker-ca.crt"
        ca_file.write_bytes(ca)
        token = kubectl("-n", NS, "create", "token", ATTACKER_SA, "--duration=2h").strip()
        _attacker.extend(["kubectl", "--kubeconfig=/dev/null", f"--server={server}",
                          f"--certificate-authority={ca_file}", f"--token={token}"])
    return list(_attacker)


def run_in_victim(pod: str, command: str, tty: bool = False) -> None:
    """Exécute une commande dans la cible. Un code retour non nul de la commande elle-même
    est accepté (find renvoie 1 sur un dossier illisible), mais si kubectl n'a pas pu
    l'exécuter, le test échoue : un « 0 alerte » doit venir d'une commande qui a tourné."""
    if tty:  # la règle « Terminal shell in container » exige un vrai terminal
        inner = " ".join(shlex.quote(x) for x in attacker_kubectl()) +             f" -n {NS} exec -it {pod} -- sh -c {shlex.quote(command + '; echo __ORCA_RAN__')}"
        r = subprocess.run(["script", "-qc", inner, "/dev/null"], capture_output=True, text=True)
    else:
        r = subprocess.run([*attacker_kubectl(), "-n", NS, "exec", pod, "--", "sh", "-c", command + "; echo __ORCA_RAN__"],
                           capture_output=True, text=True)
    if "__ORCA_RAN__" not in r.stdout:
        raise RuntimeError(f"commande non exécutée dans {pod} : {command!r} ({(r.stderr or r.stdout).strip()[:200]})")


def alert_time(a: dict) -> dt.datetime | None:
    t = a.get("time", "")
    try:  # "2026-12-03T14:50:45.805123456Z" -> microsecondes
        return dt.datetime.fromisoformat(t.replace("Z", "")[:26]).replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return None


def falco_alerts(since: dt.datetime, pod: str | None = None) -> list[dict]:
    """Alertes Falco dont l'heure de l'ÉVÉNEMENT est >= since.
    On lit les logs avec 15 s de marge (l'horodatage des logs peut différer de
    celui de l'événement de quelques secondes sous WSL), puis on filtre sur l'heure
    de l'événement lui-même."""
    raw = kubectl("-n", FALCO_NS, "logs", "ds/falco", "-c", "falco",
                  f"--since-time={(since - dt.timedelta(seconds=15)).strftime('%Y-%m-%dT%H:%M:%SZ')}",
                  check=False)
    out = []
    for line in raw.splitlines():
        if not line.startswith("{"):
            continue
        try:
            a = json.loads(line)
        except json.JSONDecodeError:
            continue
        if a.get("rule") == CANARY_RULE:
            continue  # la sonde n'est jamais une détection
        if pod and a.get("output_fields", {}).get("k8s.pod.name") != pod:
            continue
        at = alert_time(a)
        if at is None or at < since:
            continue
        out.append(a)
    return out


CANARY_RULE = "ORCA canary"
AUDIT_DEPLOY = "deploy/falco-audit"  # Falco k8saudit (deploy/falco/values-k8saudit.yaml)
CANARY_ARG = "orca-canary-ping"


def wait_sensor_ready(pod: str, timeout: int = 120) -> int:
    """Falco « Running » ne veut pas dire « voit déjà les syscalls ».
    On envoie une sonde inoffensive jusqu'à ce que Falco la remonte."""
    start = time.monotonic()
    while time.monotonic() - start < timeout:
        t0 = now() - dt.timedelta(seconds=1)
        kubectl("-n", NS, "exec", pod, "--", "sh", "-c", f": {CANARY_ARG}", check=False)
        time.sleep(3)
        raw = kubectl("-n", FALCO_NS, "logs", "ds/falco", "-c", "falco",
                      f"--since-time={t0.strftime('%Y-%m-%dT%H:%M:%SZ')}", check=False)
        if f'"rule":"{CANARY_RULE}"' in raw:
            return round(time.monotonic() - start)
    raise RuntimeError(f"Falco ne voit pas la sonde après {timeout} s : capteur aveugle, on arrête")


def mark(pod: str, timeout: int = 60) -> dt.datetime:
    """Repère de départ pris sur l'horloge de Falco, pas sur celle de l'hôte.
    Sous WSL, l'heure des événements Falco dérive de quelques secondes par rapport
    à l'horloge murale : une alerte de l'étape précédente pouvait passer le filtre
    « heure >= début de l'étape » et être attribuée à la mauvaise technique.
    On lance une sonde unique et on prend SON heure d'événement comme début."""
    tag = f"{CANARY_ARG}-{uuid.uuid4().hex[:8]}"
    t_wall = now()
    kubectl("-n", NS, "exec", pod, "--", "sh", "-c", f": {tag}", check=False)
    start = time.monotonic()
    while time.monotonic() - start < timeout:
        time.sleep(2)
        raw = kubectl("-n", FALCO_NS, "logs", "ds/falco", "-c", "falco",
                      f"--since-time={(t_wall - dt.timedelta(seconds=30)).strftime('%Y-%m-%dT%H:%M:%SZ')}",
                      check=False)
        for line in raw.splitlines():
            if tag in line and line.startswith("{"):
                at = alert_time(json.loads(line))
                if at:
                    return at
    raise RuntimeError(f"sonde {tag} jamais vue par Falco : capteur aveugle, on arrête")


def audit_alerts(since_wall: dt.datetime, pod: str) -> list[dict]:
    """Alertes du Falco k8saudit (audit de l'API Kubernetes) visant ce pod.
    Couche séparée : le banc de test lui-même passe par kubectl exec, donc ces
    alertes ne comptent PAS comme détection de la technique (sinon tout serait
    « détecté »). Elles disent ce que l'API a vu : qui a fait l'exec, et quoi.
    L'heure vient de l'API (horloge murale), d'où since_wall."""
    raw = kubectl("-n", FALCO_NS, "logs", AUDIT_DEPLOY, "-c", "falco",
                  f"--since-time={(since_wall - dt.timedelta(seconds=15)).strftime('%Y-%m-%dT%H:%M:%SZ')}",
                  check=False)
    out = []
    for line in raw.splitlines():
        if not line.startswith("{"):
            continue
        try:
            a = json.loads(line)
        except json.JSONDecodeError:
            continue
        f = a.get("output_fields", {})
        at = alert_time(a)
        if f.get("ka.target.name") == pod and at and at >= since_wall:
            out.append(a)
    return out


def play_with_api(pod: str, tech: dict, settle: int = 8) -> tuple[list[dict], list[dict]]:
    """Joue la technique ; renvoie (alertes syscall, alertes audit API)."""
    t0 = mark(pod)
    w0 = now()  # après la sonde : son propre exec n'est pas compté côté API
    for c in tech["commands"]:
        run_in_victim(pod, c, tty=tech.get("tty", False))
    time.sleep(settle)
    return falco_alerts(t0, pod), audit_alerts(w0, pod)


def play(pod: str, tech: dict, settle: int = 8) -> list[dict]:
    return play_with_api(pod, tech, settle)[0]


def play_benign(pod: str, settle: int = 8) -> list[dict]:
    b = CATALOG["benign"]
    t0 = mark(pod)
    # Commandes normales lancées directement (sans le « sh -c » du banc de test d'attaque),
    # pour ne pas mesurer le banc de test lui-même.
    for c in b["victim_commands"]:
        r = subprocess.run(["kubectl", "-n", NS, "exec", pod, "--", *shlex.split(c)], capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"activité normale non exécutée : {c!r} ({r.stderr.strip()[:200]})")
    # Une vraie habitude d'admin : un « sh -c » ponctuel. Une règle qui le prend pour une attaque est trop large.
    for c in b.get("admin_shell_commands", []):
        r = subprocess.run(["kubectl", "-n", NS, "exec", pod, "--", "sh", "-c", c], capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"commande d'admin non exécutée : {c!r} ({r.stderr.strip()[:200]})")
    # Client HTTP hors du range (le range n'a pas de sortie, même vers lui-même).
    urls = " ".join(shlex.quote(u) for u in b["http_client"])
    kubectl("-n", "clients", "exec", "deploy/benign-client", "--",
            "sh", "-c", f"for u in {urls}; do curl -sf -o /dev/null -m 10 $u || exit 1; done")
    # check=True : si Juice Shop ne répond pas, le rejeu « normal » n'a rien prouvé → échec.
    time.sleep(settle)
    return falco_alerts(t0)  # tout le cluster : une règle trop large se verrait ailleurs


AUDIT_RULE_PREFIX = "ORCA T1609"  # deploy/falco/rules/orca-audit-rules.yaml


def check_audit_baseline(pod: str) -> int:
    """La règle d'audit T1609 ne doit PAS sonner sur l'activité normale de l'admin."""
    w0 = now()
    play_benign(pod)
    fp = [a for a in audit_alerts(w0, pod) if a["rule"].startswith(AUDIT_RULE_PREFIX)]
    if fp:
        raise RuntimeError(f"règle d'audit trop large : {len(fp)} alerte(s) sur l'activité normale")
    return 0


# ------------------------------------------------------------ règles Falco
SAFE_GLOB = re.compile(r"^[A-Za-z0-9_./*?\-\[\]]{2,120}$")
SAFE_WORD = re.compile(r"^[A-Za-z0-9_.\-]{1,60}$")
SHELLS = {"sh", "bash", "ash", "dash", "zsh"}
GENERIC_WORDS = {"env", "grep", "cat", "head", "tail", "echo", "find", "sh", "bash", "ls", "true", "test",
                 "sed", "awk", "sort", "uniq", "wc", "cut", "tr", "xargs", "printf", "read", "exec"}


def render_rule(tech: dict, p: dict) -> dict:
    """Construit une règle Falco à partir du gabarit rempli par le modèle."""
    kind = p.get("kind")
    procs = [x for x in p.get("process_names", []) if SAFE_WORD.match(x)][:10]
    conds = ["container", f'k8s.ns.name = "{NS}"']
    if kind == "file_open":
        globs = [g for g in p.get("path_patterns", []) if SAFE_GLOB.match(g) and g.startswith("/")][:10]
        if not globs:
            raise ValueError("aucun chemin valide (path_patterns)")
        conds = ["open_read"] + conds + ["(" + " or ".join(f'fd.name glob "{g}"' for g in globs) + ")"]
        what = "%fd.name"
    elif kind == "process_exec":
        raw = [w for w in p.get("arg_keywords", []) if SAFE_WORD.match(w.lstrip("*")) or SAFE_GLOB.match(w)][:10]
        # Mots trop génériques : une option (-i), un mot court, ou un simple nom de commande.
        # « proc.args contains "-i" » sonnerait sur la moitié des shells du cluster.
        words = [w for w in raw if len(w) >= 4 and not w.startswith("-") and w.lower() not in GENERIC_WORDS]
        if not procs:
            raise ValueError("process_exec demande au moins un process_names")
        if raw and not words:
            raise ValueError(f"mots-clés trop génériques ({raw}) : donne un chemin, un fichier ou un motif précis")
        if not words and set(procs) & SHELLS:
            raise ValueError("règle trop large : un shell sans mot-clé précis sonnerait sur toute l'activité normale")
        conds = ["spawned_process"] + conds
        if words:
            conds.append("(" + " or ".join(f'proc.args contains "{w}"' for w in words) + ")")
        what = "%proc.args"
    else:
        raise ValueError(f"kind inconnu : {kind!r}")
    if procs:
        conds.append(f"proc.name in ({', '.join(procs)})")
    label = re.sub(r"[^A-Za-z0-9 _-]", "", p.get("rule_name", ""))[:60].strip() or tech["name"][:60]
    prio = p.get("priority", "WARNING").upper()
    return {
        "rule": f"ORCA {tech['key']} {label}",
        "desc": f"Généré par ORCA (phase 3) pour {tech['id']} {tech['name']}. {p.get('rationale', '')[:300]}",
        "condition": " and ".join(conds),
        "output": f"ORCA {tech['key']} détecté ({what}) | proc=%proc.name cmd=%proc.cmdline "
                  f"user=%user.name k8s_ns=%k8s.ns.name k8s_pod=%k8s.pod.name container=%container.name",
        "priority": prio if prio in {"NOTICE", "WARNING", "ERROR", "CRITICAL"} else "WARNING",
        "tags": ["orca_generated", tech["id"].split(".")[0], tech["id"], f"mitre_{tech['tactic']}"],
        "technique": tech["key"],
    }


def to_yaml(rules: list[dict]) -> str:
    out = ["# Règles générées par ORCA et validées par rejeu (defender/purple.py).",
           "# Ne pas éditer à la main : la source est orca-rules.json.",
           "",
           "# Sonde de disponibilité : prouve que Falco voit les syscalls avant chaque test.",
           f"- rule: {CANARY_RULE}",
           '  desc: "Sonde ORCA (defender/purple.py), pas une détection"',
           f'  condition: spawned_process and container and proc.args contains "{CANARY_ARG}"',
           '  output: "ORCA canary k8s_ns=%k8s.ns.name k8s_pod=%k8s.pod.name cmd=%proc.cmdline"',
           "  priority: NOTICE",
           "  tags: [orca_canary]", ""]
    for r in rules:
        out += [f"- rule: {r['rule']}",
                f"  desc: {json.dumps(r['desc'], ensure_ascii=False)}",
                f"  condition: {json.dumps(r['condition'])}",
                f"  output: {json.dumps(r['output'], ensure_ascii=False)}",
                f"  priority: {r['priority']}",
                f"  tags: [{', '.join(r['tags'])}]", ""]
    return "\n".join(out)


def validate_static(rules: list[dict]) -> str | None:
    """`falco -V` sur l'hôte (même version que le cluster). Renvoie l'erreur ou None."""
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as fh:
        fh.write(to_yaml(rules))
    r = subprocess.run(["falco", "-V", HOST_FALCO_RULES, "-V", fh.name], capture_output=True, text=True)
    os.unlink(fh.name)
    text = (r.stdout + r.stderr)
    if r.returncode != 0 or "LOAD_ERR" in text or "Error" in text:
        return text.strip()[-600:]
    return None


def load_into_falco(rules: list[dict], pod: str) -> None:
    """Pousse les règles dans la ConfigMap montée sur /etc/falco/rules.d et redémarre Falco."""
    with tempfile.TemporaryDirectory() as d:
        f = pathlib.Path(d) / "orca_rules.yaml"
        f.write_text(to_yaml(rules), encoding="utf-8")
        manifest = kubectl("-n", FALCO_NS, "create", "configmap", "orca-rules",
                           f"--from-file={f}", "--dry-run=client", "-o", "yaml")
    kubectl("apply", "-f", "-", stdin=manifest)
    kubectl("-n", FALCO_NS, "rollout", "restart", "ds/falco")
    kubectl("-n", FALCO_NS, "rollout", "status", "ds/falco", "--timeout=300s")
    say(f"   Falco prêt (sonde vue après {wait_sensor_ready(pod)} s)")


def applied_rules() -> list[dict]:
    return json.loads(RULES_STATE.read_text(encoding="utf-8")) if RULES_STATE.exists() else []


def save_applied(rules: list[dict]) -> None:
    RULES_DIR.mkdir(parents=True, exist_ok=True)
    RULES_STATE.write_text(json.dumps(rules, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    RULES_YAML.write_text(to_yaml(rules), encoding="utf-8")


# ------------------------------------------------------------------- ORCA
PROPOSAL_SCHEMA = {
    "type": "object",
    "properties": {
        "rule_name": {"type": "string", "maxLength": 60},
        "kind": {"type": "string", "enum": ["file_open", "process_exec"]},
        "path_patterns": {"type": "array", "items": {"type": "string"}, "maxItems": 8},
        "process_names": {"type": "array", "items": {"type": "string"}, "maxItems": 8},
        "arg_keywords": {"type": "array", "items": {"type": "string"}, "maxItems": 8},
        "priority": {"type": "string", "enum": ["NOTICE", "WARNING", "ERROR", "CRITICAL"]},
        "rationale": {"type": "string", "maxLength": 300},
    },
    "required": ["rule_name", "kind", "path_patterns", "process_names", "arg_keywords", "priority", "rationale"],
}

SYSTEM = """Tu es ORCA, ingénieur détection dans un cyber-range Kubernetes.
Une technique d'attaque vient de passer SANS alerte Falco. Propose de quoi la détecter.
Tu ne rédiges pas la règle : tu remplis un gabarit JSON.
- kind "file_open" : lecture d'un fichier. path_patterns = chemins absolus (glob : * et ?).
- kind "process_exec" : lancement d'un programme. process_names = noms exacts (ex: find),
  arg_keywords = mots présents dans les arguments.
- Vise précisément l'attaque. L'activité normale listée ne doit PAS déclencher la règle.
- process_names peut être vide pour file_open (tout programme), jamais pour process_exec."""


def vllm_url() -> str:
    ip = kubectl("-n", "orca", "get", "svc", "vllm", "-o", "jsonpath={.spec.clusterIP}").strip()
    return f"http://{ip}:8000/v1/chat/completions"


def propose(tech: dict, feedback: str | None) -> dict:
    facts = {
        "technique": {k: tech[k] for k in ("id", "name", "tactic", "source")},
        "commandes_jouees": tech["commands"],
        "activite_normale": CATALOG["benign"]["victim_commands"],
        "conteneur": "busybox (sh, cat, find...), fichiers applicatifs dans /app",
    }
    msgs = [{"role": "system", "content": SYSTEM},
            {"role": "user", "content": json.dumps(facts, ensure_ascii=False)}]
    if feedback:
        msgs.append({"role": "user", "content": f"Ta proposition précédente a échoué : {feedback}. Corrige-la."})
    body = json.dumps({
        "model": "orca-base", "temperature": 0.2, "max_tokens": 400, "messages": msgs,
        "response_format": {"type": "json_schema", "json_schema": {"name": "falco_rule", "schema": PROPOSAL_SCHEMA}},
    }).encode()
    req = urllib.request.Request(vllm_url(), data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=180) as r:
        return json.loads(json.loads(r.read())["choices"][0]["message"]["content"])


# ------------------------------------------------------------------ boucle
def defend(tech: dict, pod: str, attempts: int = 2) -> dict:
    t_start = time.monotonic()
    say(f"== {tech['key']} {tech['name']}")
    alerts = play(pod, tech)
    if alerts:
        rules = sorted({a["rule"] for a in alerts})
        say(f"   détecté par Falco : {', '.join(rules)}")
        return {"technique": tech["key"], "verdict": "deja_detecte", "rules": rules}

    say("   ANGLE MORT : aucune alerte. ORCA propose une règle.")
    applied = [r for r in applied_rules() if r["technique"] != tech["key"]]
    feedback, history = None, []
    for attempt in range(1, attempts + 1):
        step: dict = {"attempt": attempt}
        history.append(step)
        try:
            proposal = propose(tech, feedback)
            step["proposal"] = proposal
            rule = render_rule(tech, proposal)
            step["rule"] = rule
        except Exception as e:
            feedback = step["error"] = f"gabarit inutilisable : {e}"
            say(f"   essai {attempt} : {feedback}")
            continue
        say(f"   essai {attempt} : {rule['condition']}")
        previous = [h.get("rule", {}).get("condition") for h in history[:-1]]
        if rule["condition"] in previous:
            step["same_as_previous"] = True
            feedback = step["error"] = (f"proposition IDENTIQUE à un essai précédent ({rule['condition']}), "
                                        f"qui a échoué pour : {history[-2].get('error', '?')}. Change d'approche.")
            say("   proposition identique à la précédente : pas de rejeu, on le signale au modèle")
            continue

        err = validate_static(applied + [rule])
        if err:
            feedback = step["error"] = f"falco -V a refusé la règle : {err[-200:]}"
            say("   falco -V : REFUS")
            continue
        say("   falco -V : ok. Chargement dans Falco et rejeu…")
        load_into_falco(applied + [rule], pod)

        hits = [a for a in play(pod, tech) if a["rule"] == rule["rule"]]
        step["attack_alerts"] = len(hits)
        if not hits:
            feedback = step["error"] = "la règle n'a PAS alerté quand on a rejoué l'attaque"
            say(f"   rejeu attaque : aucune alerte -> {feedback}")
            continue
        fps = [a for a in play_benign(pod) if a["rule"] == rule["rule"]]
        step["false_positives"] = len(fps)
        if fps:
            sample = fps[0].get("output", "")[:160]
            feedback = step["error"] = f"{len(fps)} faux positif(s) sur l'activité normale, ex. : {sample}"
            say(f"   rejeu normal : {feedback}")
            continue

        say(f"   VALIDÉE : {len(hits)} alerte(s) sur l'attaque, 0 faux positif. Promue.")
        rule["validated_at"] = now().isoformat(timespec="seconds")
        save_applied(applied + [rule])
        return {"technique": tech["key"], "verdict": "promue", "rule": rule["rule"],
                "attempts": history, "seconds": round(time.monotonic() - t_start)}

    say("   REJETÉE après tous les essais. Falco revient aux règles validées.")
    load_into_falco(applied, pod)
    return {"technique": tech["key"], "verdict": "rejetee", "attempts": history,
            "seconds": round(time.monotonic() - t_start)}


def main() -> int:
    args = sys.argv[1:]
    fresh = "--fresh" in args  # revalide de zéro : retire d'abord les règles ORCA des techniques visées
    wanted = {a for a in args if not a.startswith("--")}
    if fresh and wanted:
        save_applied([r for r in applied_rules() if r["technique"] not in wanted])
    techs = [t for t in CATALOG["techniques"] if not wanted or t["key"] in wanted]
    if not techs:
        print(f"Technique inconnue. Catalogue : {[t['key'] for t in CATALOG['techniques']]}")
        return 2
    pod = victim_pod()
    say(f"Cible : {NS}/{pod} — journal : {LOG.relative_to(ROOT)}")
    # Point de départ connu : Falco = règles par défaut + règles ORCA déjà validées (+ sonde).
    say("Chargement des règles validées dans Falco")
    save_applied(applied_rules())  # régénère le YAML versionné (sonde comprise)
    load_into_falco(applied_rules(), pod)
    results = []
    for tech in techs:
        res = defend(tech, pod)
        record(res)
        results.append(res)
    say("== Bilan")
    for r in results:
        say(f"   {r['technique']:<16} {r['verdict']:<13} {r.get('rule') or ', '.join(r.get('rules', []))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
