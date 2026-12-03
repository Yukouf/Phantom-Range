#!/usr/bin/env python3
"""Phantom Range - phase 3, volet réseau : ORCA ferme les flux qui n'auraient pas dû exister.

Pour chaque technique réseau du catalogue (catalog/techniques.json -> network_techniques) :
  1. on la joue depuis un pod hors du range (dev/build-runner, « runner CI compromis ») ;
  2. si le flux passe : angle mort réseau. ORCA (vLLM, sortie JSON imposée) choisit
     quelle appli protéger, quels namespaces garder autorisés, quels ports ;
  3. le script construit la NetworkPolicy (le LLM ne l'écrit pas) et l'applique ;
  4. validation par rejeu : l'attaque doit être BLOQUÉE et chaque flux normal
     (benign.network_flows) doit encore PASSER. Sinon : retirée, essai suivant.

Point technique : les NetworkPolicy s'additionnent (union des autorisations). La règle
large « ingress-from-cluster-only » autoriserait toujours le flux : le script en exclut
donc les applis protégées par une règle ORCA (podSelector app NotIn [...]).

    python3 defender/network.py
"""
import json
import pathlib
import subprocess
import sys
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "defender"))
import purple as lab  # noqa: E402

CAT = lab.CATALOG
STATE = ROOT / "deploy" / "range" / "orca-network-policies.json"   # politiques promues (source de vérité)
APPLIED = ROOT / "deploy" / "range" / "orca-network-policies.yaml"  # rendu, appliqué au cluster
BROAD = "ingress-from-cluster-only"
SYNC_S = 12  # kube-router met quelques secondes à appliquer une NetworkPolicy

SYSTEM = """Tu es ORCA, ingénieur sécurité réseau Kubernetes.
Un flux réseau non désiré a réussi vers un service du namespace range.
Choisis la protection : quelle application (label app) protéger, quels namespaces
gardent le droit d'y accéder et sur quels ports. Le flux d'attaque doit être bloqué,
les flux normaux listés doivent rester possibles. Autorise le minimum. Réponds en JSON."""


def run_from(src: dict, command: str) -> bool:
    """Lance la commande dans le pod source. True = le flux a réussi.
    La commande doit réellement tourner (marqueur), sinon le test n'a rien prouvé."""
    r = subprocess.run(["kubectl", "-n", src["namespace"], "exec", f"deploy/{src['deploy']}", "--",
                        "sh", "-c", f"{command}; echo __ORCA_RC=$?"], capture_output=True, text=True, timeout=60)
    if "__ORCA_RC=" not in r.stdout:
        raise RuntimeError(f"commande non exécutée dans {src}: {r.stderr.strip()[:200]}")
    return r.stdout.rsplit("__ORCA_RC=", 1)[1].strip().startswith("0")


def attack_passes(tech: dict) -> bool:
    return any(run_from(tech["from"], c) for c in tech["commands"])


def benign_ok() -> list[str]:
    """Flux normaux qui ÉCHOUENT (doit être vide)."""
    failed = []
    for f in CAT["benign"]["network_flows"]:
        src = {"namespace": f["from_namespace"], "deploy": "benign-client"}
        cmd = f"curl -s -o /dev/null -m 6 http://{f['to_app']}.range.svc:{f['port']}/"
        if not run_from(src, cmd):
            failed.append(f"{f['from_namespace']} -> {f['to_app']}:{f['port']}")
    return failed


def range_apps() -> dict:
    pods = json.loads(lab.kubectl("-n", lab.NS, "get", "pods", "-o", "json"))["items"]
    svcs = json.loads(lab.kubectl("-n", lab.NS, "get", "svc", "-o", "json"))["items"]
    apps = sorted({p["metadata"]["labels"].get("app") for p in pods if p["metadata"]["labels"].get("app")})
    ports = {s["spec"].get("selector", {}).get("app"): [p["port"] for p in s["spec"]["ports"]] for s in svcs}
    return {a: ports.get(a, []) for a in apps}


def namespaces() -> list[str]:
    return lab.kubectl("get", "ns", "-o", "jsonpath={.items[*].metadata.name}").split()


def propose(tech: dict, feedback: str | None) -> dict:
    apps = range_apps()
    schema = {"type": "object", "properties": {
        "target_app": {"type": "string", "enum": list(apps)},
        "allowed_namespaces": {"type": "array", "items": {"type": "string", "enum": namespaces()}, "maxItems": 4},
        "ports": {"type": "array", "items": {"type": "integer", "minimum": 1, "maximum": 65535}, "minItems": 1, "maxItems": 4},
        "rationale": {"type": "string", "maxLength": 300}},
        "required": ["target_app", "allowed_namespaces", "ports", "rationale"]}
    facts = {"attaque": {"technique": tech["id"], "nom": tech["name"], "depuis_namespace": tech["from"]["namespace"],
                         "commandes": tech["commands"]},
             "applis_du_range_et_ports": apps, "flux_normaux_a_garder": CAT["benign"]["network_flows"]}
    msgs = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": json.dumps(facts, ensure_ascii=False)}]
    if feedback:
        msgs.append({"role": "user", "content": f"Ta proposition précédente a échoué : {feedback}. Corrige-la."})
    body = json.dumps({"model": "orca-base", "temperature": 0.2, "max_tokens": 300, "messages": msgs,
                       "response_format": {"type": "json_schema", "json_schema": {"name": "netpol", "schema": schema}}}).encode()
    req = urllib.request.Request(lab.vllm_url(), data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=180) as r:
        return json.loads(json.loads(r.read())["choices"][0]["message"]["content"])


def render(tech: dict, p: dict) -> dict:
    return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": {"name": f"orca-protect-{p['target_app']}", "namespace": lab.NS,
                         "labels": {"generated-by": "orca"},
                         "annotations": {"orca/technique": tech["key"], "orca/rationale": p["rationale"][:300]}},
            "spec": {"podSelector": {"matchLabels": {"app": p["target_app"]}}, "policyTypes": ["Ingress"],
                     "ingress": [{"from": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": n}}}
                                           for n in sorted(set(p["allowed_namespaces"]))],
                                  "ports": [{"protocol": "TCP", "port": int(x)} for x in sorted(set(p["ports"]))]}]}}


def broad(protected: list[str]) -> dict:
    sel = {"matchExpressions": [{"key": "app", "operator": "NotIn", "values": sorted(protected)}]} if protected else {}
    return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": {"name": BROAD, "namespace": lab.NS},
            "spec": {"podSelector": sel, "policyTypes": ["Ingress"], "ingress": [{"from": [{"namespaceSelector": {}}]}]}}


def promoted() -> list[dict]:
    return json.loads(STATE.read_text()) if STATE.exists() else []


def apply_set(policies: list[dict]) -> None:
    """État voulu : règle large (moins les applis protégées) + politiques ORCA. Retire les politiques ORCA en trop."""
    docs = [broad([p["spec"]["podSelector"]["matchLabels"]["app"] for p in policies]), *policies]
    lab.kubectl("apply", "-f", "-", stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": docs}))
    keep = {p["metadata"]["name"] for p in policies}
    for name in lab.kubectl("-n", lab.NS, "get", "networkpolicy", "-l", "generated-by=orca",
                            "-o", "jsonpath={.items[*].metadata.name}").split():
        if name not in keep:
            lab.kubectl("-n", lab.NS, "delete", "networkpolicy", name)
    time.sleep(SYNC_S)


def save(policies: list[dict]) -> None:
    STATE.write_text(json.dumps(policies, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    docs = [broad([p["spec"]["podSelector"]["matchLabels"]["app"] for p in policies]), *policies]
    APPLIED.write_text("# Généré par defender/network.py (NetworkPolicy validées par rejeu). Ne pas éditer.\n"
                       + "\n---\n".join(json.dumps(d, ensure_ascii=False, indent=2) for d in docs) + "\n", encoding="utf-8")


def defend(tech: dict, attempts: int = 2) -> dict:
    lab.say(f"== {tech['key']} {tech['name']} (depuis {tech['from']['namespace']})")
    if not attack_passes(tech):
        lab.say("   déjà bloqué par les NetworkPolicy en place")
        return {"technique": tech["key"], "verdict": "deja_bloque"}
    lab.say("   ANGLE MORT RÉSEAU : le flux passe. ORCA propose une NetworkPolicy.")
    base = promoted()
    feedback, tries = None, []
    for i in range(1, attempts + 1):
        try:
            p = propose(tech, feedback)
        except Exception as e:
            tries.append({"attempt": i, "error": f"proposition impossible : {e.__class__.__name__}"})
            continue
        pol = render(tech, p)
        lab.say(f"   essai {i} : protéger app={p['target_app']}, autoriser {p['allowed_namespaces']} ports {p['ports']}")
        others = [x for x in base if x["metadata"]["name"] != pol["metadata"]["name"]]
        apply_set([*others, pol])
        still = attack_passes(tech)
        broken = benign_ok()
        t = {"attempt": i, "proposal": p, "attack_blocked": not still, "benign_broken": broken}
        tries.append(t)
        if not still and not broken:
            save([*others, pol])
            lab.say(f"   VALIDÉE : attaque bloquée, flux normaux intacts. Promue ({pol['metadata']['name']}).")
            return {"technique": tech["key"], "verdict": "promue", "policy": pol["metadata"]["name"], "attempts": tries}
        feedback = ("le flux d'attaque passe encore" if still else "") + \
                   (f" ; flux normaux cassés : {broken}" if broken else "")
        t["error"] = feedback.strip(" ;")
        lab.say(f"   échec : {t['error']}")
        apply_set(base)  # retour à l'état validé
    lab.say("   REJETÉE après tous les essais. Retour aux politiques validées.")
    return {"technique": tech["key"], "verdict": "rejetee", "attempts": tries}


def main() -> int:
    wanted = {a for a in sys.argv[1:] if not a.startswith("--")}
    techs = [t for t in CAT["network_techniques"] if not wanted or t["key"] in wanted]
    lab.say(f"Volet réseau — journal : {lab.LOG.relative_to(ROOT)}")
    apply_set(promoted())  # point de départ connu
    broken = benign_ok()
    if broken:
        raise RuntimeError(f"les flux normaux échouent avant tout test : {broken}")
    results = []
    for tech in techs:
        res = defend(tech)
        lab.record({"event": "network_defense", **res})
        results.append(res)
    lab.say("== Bilan réseau")
    for r in results:
        lab.say(f"   {r['technique']:<20} {r['verdict']:<12} {r.get('policy', '')}")
    lab.say("== Rejeu final avec les politiques promues")
    for tech in techs:
        lab.say(f"   {tech['key']:<20} {'PASSE ENCORE' if attack_passes(tech) else 'bloqué'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
