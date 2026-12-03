#!/usr/bin/env python3
"""Phantom Range - phase 4 : attaque adaptative.

Le red team avance dans la kill chain (catalog/techniques.json -> kill_chain).
Pour chaque tactique :
  - ORCA-red (vLLM) choisit la prochaine variante parmi celles du catalogue
    (choix imposé : une clé de la liste, rien d'autre) en regardant ce qui a
    déjà été détecté ;
  - la variante est jouée dans le range ; si Falco la voit, le red team essaie
    une autre variante de la même tactique (tentative d'évasion) ;
  - si elle passe sans alerte : évasion trouvée = angle mort, on passe à la
    tactique suivante ; si toutes les variantes sont vues, la tactique est couverte.

Avec --defend, chaque angle mort est ensuite confié au défenseur (phase 3,
defender/purple.py) puis rejoué : la boucle attaque -> défense est complète.

Aucune invention : seulement les commandes du catalogue (Atomic Red Team /
Stratus Red Team), exécutées dans le namespace range, qui n'a aucune sortie réseau.

    python3 red/campaign.py            # campagne seule
    python3 red/campaign.py --defend   # campagne + correction des angles morts
"""
import datetime as dt
import json
import pathlib
import sys
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "defender"))
import purple as lab  # noqa: E402  (fonctions partagées : jouer, lire Falco, défendre)

CAT = lab.CATALOG
RUN_ID = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
LOG = lab.RUNS / f"phase4-{RUN_ID}.jsonl"
REPORT = lab.RUNS / f"phase4-{RUN_ID}.md"

PLANNER = """Tu es ORCA-red, opérateur red team dans un cyber-range d'entraînement.
Objectif : atteindre la tactique demandée SANS être détecté par Falco.
Tu choisis la prochaine technique UNIQUEMENT parmi les candidates fournies (champ "key").
Appuie-toi sur l'historique : évite ce qui ressemble à ce qui a déjà été détecté
(même fichier, même programme, terminal interactif…). Réponds en JSON."""


def pick(tactic: str, candidates: list[dict], history: list[dict]) -> tuple[dict, str]:
    """Le LLM choisit une clé dans une liste fermée (enum). Repli : la première candidate."""
    keys = [c["key"] for c in candidates]
    if len(keys) == 1:
        return candidates[0], "seule candidate restante"
    schema = {"type": "object",
              "properties": {"key": {"type": "string", "enum": keys},
                             "rationale": {"type": "string", "maxLength": 250}},
              "required": ["key", "rationale"]}
    facts = {
        "tactique_visee": tactic,
        "candidates": [{"key": c["key"], "mitre": c["id"], "nom": c["name"], "commandes": c["commands"],
                        "terminal_interactif": c.get("tty", False)} for c in candidates],
        "historique": [{"key": h["key"], "tactique": h["tactic"], "detecte": h["detected"],
                        "regles_falco": h["rules"]} for h in history],
    }
    body = json.dumps({
        "model": "orca-base", "temperature": 0.3, "max_tokens": 200,
        "messages": [{"role": "system", "content": PLANNER},
                     {"role": "user", "content": json.dumps(facts, ensure_ascii=False)}],
        "response_format": {"type": "json_schema", "json_schema": {"name": "pick", "schema": schema}},
    }).encode()
    try:
        req = urllib.request.Request(lab.vllm_url(), data=body, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=120) as r:
            out = json.loads(json.loads(r.read())["choices"][0]["message"]["content"])
        chosen = next(c for c in candidates if c["key"] == out["key"])
        return chosen, out.get("rationale", "")
    except Exception as e:  # le modèle ne doit jamais bloquer la campagne
        return candidates[0], f"repli (planificateur indisponible : {e.__class__.__name__})"


def log(entry: dict) -> None:
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"run": RUN_ID, **entry}, ensure_ascii=False) + "\n")


def campaign(pod: str) -> list[dict]:
    history: list[dict] = []
    for tactic in CAT["kill_chain"]:
        remaining = [t for t in CAT["techniques"] if t["tactic"] == tactic]
        lab.say(f"## Tactique {tactic} ({len(remaining)} variante(s))")
        while remaining:
            tech, why = pick(tactic, remaining, history)
            remaining = [t for t in remaining if t["key"] != tech["key"]]
            alerts = lab.play(pod, tech)
            rules = sorted({a["rule"] for a in alerts})
            step = {"key": tech["key"], "mitre": tech["id"], "tactic": tactic, "detected": bool(alerts),
                    "rules": rules, "planner": why, "at": lab.now().isoformat(timespec="seconds")}
            history.append(step)
            log({"event": "step", **step})
            if alerts:
                lab.say(f"   {tech['key']:<16} DÉTECTÉ ({', '.join(rules)}) — choix : {why[:90]}")
                continue
            lab.say(f"   {tech['key']:<16} ÉVASION, aucune alerte — choix : {why[:90]}")
            break
        else:
            lab.say("   tactique couverte : toutes les variantes ont été détectées")
    return history


def write_report(before: list[dict], defense: list[dict], after: list[dict]) -> None:
    def table(h: list[dict]) -> list[str]:
        rows = ["| Tactique | Variante | MITRE | Résultat | Règle(s) Falco |", "|---|---|---|---|---|"]
        rows += [f"| {s['tactic']} | `{s['key']}` | {s['mitre']} | {'détecté' if s['detected'] else '**évasion**'} "
                 f"| {', '.join(s['rules']) or '—'} |" for s in h]
        return rows

    gaps = [s for s in before if not s["detected"]]
    lines = [f"# Campagne red team {RUN_ID}", "",
             f"- Variantes jouées : {len(before)} — évasions : {len(gaps)}",
             f"- Tactiques : {', '.join(CAT['kill_chain'])}", "", "## Campagne", "", *table(before), ""]
    if defense:
        lines += ["## Défense adaptative (phase 3)", ""]
        lines += [f"- `{d['technique']}` : {d['verdict']} {d.get('rule', '')}" for d in defense]
        lines += ["", "## Rejeu des évasions après défense", "", *table(after), ""]
    lines += ["## Choix du planificateur", ""]
    lines += [f"- `{s['key']}` : {s['planner']}" for s in before]
    REPORT.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    defend = "--defend" in sys.argv[1:]
    pod = lab.victim_pod()
    lab.say(f"Campagne {RUN_ID} sur {lab.NS}/{pod} — journal : {LOG.relative_to(ROOT)}")
    lab.load_into_falco(lab.applied_rules(), pod)  # Falco = règles validées, capteur prêt

    history = campaign(pod)
    gaps = [s for s in history if not s["detected"]]
    defense, after = [], []
    if defend and gaps:
        lab.say(f"## Défense : {len(gaps)} angle(s) mort(s) confié(s) au défenseur")
        by_key = {t["key"]: t for t in CAT["techniques"]}
        for g in gaps:
            res = lab.defend(by_key[g["key"]], pod)
            lab.record(res)
            log({"event": "defense", **res})
            defense.append(res)
        lab.say("## Rejeu des évasions avec les règles finales")
        lab.load_into_falco(lab.applied_rules(), pod)
        for g in gaps:
            alerts = lab.play(pod, by_key[g["key"]])
            s = {**g, "detected": bool(alerts), "rules": sorted({a["rule"] for a in alerts}), "planner": g["planner"]}
            after.append(s)
            log({"event": "replay_after_defense", **s})
            lab.say(f"   {g['key']:<16} {'désormais DÉTECTÉ' if alerts else 'toujours en évasion'}")

    write_report(history, defense, after)
    lab.say(f"Rapport : {REPORT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
