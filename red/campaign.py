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

Avec --defend : manche 1 (attaque), chaque angle mort est confié au défenseur
(phase 3, defender/purple.py), puis manche 2 : le red team rejoue TOUTE la
campagne contre les nouvelles règles et doit s'adapter (autres variantes).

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


def campaign(pod: str, rnd: int) -> list[dict]:
    history: list[dict] = []
    for tactic in CAT["kill_chain"]:
        remaining = [t for t in CAT["techniques"] if t["tactic"] == tactic]
        lab.say(f"## Manche {rnd} — tactique {tactic} ({len(remaining)} variante(s))")
        while remaining:
            tech, why = pick(tactic, remaining, history)
            fallback = why.startswith("repli")
            remaining = [t for t in remaining if t["key"] != tech["key"]]
            started = lab.now().isoformat(timespec="seconds")
            alerts, api = lab.play_with_api(pod, tech)
            rules = sorted({a["rule"] for a in alerts})
            api_rules = sorted({a["rule"] for a in api})
            api_users = sorted({a["output_fields"].get("ka.user.name", "?") for a in api})
            step = {"round": rnd, "key": tech["key"], "mitre": tech["id"], "tactic": tactic,
                    "detected": bool(alerts), "rules": rules,
                    "api_rules": api_rules, "api_users": api_users, "planner": why, "fallback": fallback, "at": started}
            history.append(step)
            log({"event": "step", **step})
            if alerts:
                lab.say(f"   {tech['key']:<16} DÉTECTÉ ({', '.join(rules)}) — choix : {why[:90]}")
                continue
            seen = f" (vue par l'API : {', '.join(api_rules)})" if api_rules else ""
            lab.say(f"   {tech['key']:<16} ÉVASION syscall{seen} — choix : {why[:90]}")
            break
        else:
            lab.say("   tactique couverte : toutes les variantes ont été détectées")
    return history


def table(h: list[dict]) -> list[str]:
    rows = ["| Tactique | Variante | MITRE | Résultat (syscalls) | Règle(s) Falco | API (audit k8s) |",
            "|---|---|---|---|---|---|"]
    rows += [f"| {s['tactic']} | `{s['key']}` | {s['mitre']} | {'détecté' if s['detected'] else '**évasion**'} "
             f"| {', '.join(s['rules']) or '—'} "
             f"| {', '.join(s.get('api_rules', [])) or '—'}{' par ' + ', '.join(s['api_users']) if s.get('api_users') else ''} |"
             for s in h]
    return rows


def write_report(rounds: list[dict]) -> None:
    lines = [f"# Campagne red team {RUN_ID}", "", f"- Tactiques : {', '.join(CAT['kill_chain'])}",
             "- « Résultat » = Falco syscalls (dans le conteneur). « API » = Falco k8saudit : il voit",
             "  chaque kubectl exec. L'attaquant utilise le jeton volé du compte ci-deployer, l'admin",
             "  system:admin : la règle ORCA T1609 sonne sur le premier, pas sur le second (vérifié au",
             "  démarrage). Elle repère l'accès (qui, par où), pas la technique jouée dans le shell."]
    for r in rounds:
        steps = r["steps"]
        llm = [s for s in steps if not s["planner"].startswith("seule candidate")]
        fb = sum(s["fallback"] for s in llm)
        api_hit = sum(any(x.startswith("ORCA T1609") for x in s.get("api_rules", [])) for s in steps)
        lines += ["", f"## Manche {r['round']}", "",
                  f"- Variantes jouées : {len(steps)} — évasions syscall : {sum(not s['detected'] for s in steps)}",
                  f"- Exec par le jeton volé repéré par l'API (ORCA T1609) : {api_hit} / {len(steps)}",
                  f"- Choix faits par le LLM : {len(llm) - fb} / {len(llm)} (replis : {fb})", "", *table(steps), ""]
        if r["defense"]:
            lines += ["### Défense adaptative", ""]
            for d in r["defense"]:
                why = ""
                if d["verdict"] == "rejetee":
                    why = " — raison : " + (d.get("attempts") or [{}])[-1].get("error", "?")
                lines.append(f"- `{d['technique']}` : {d['verdict']} {d.get('rule', '')}{why}")
            lines.append("")
        lines += ["### Choix du planificateur", ""]
        lines += [f"- `{s['key']}` : {s['planner']}" for s in steps]
    REPORT.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    args = sys.argv[1:]
    defend = "--defend" in args
    n_rounds = 2 if defend else 1  # manche 2 = le red team rejoue contre les nouvelles règles
    pod = lab.victim_pod()
    lab.say(f"Campagne {RUN_ID} sur {lab.NS}/{pod} — journal : {LOG.relative_to(ROOT)}")
    lab.load_into_falco(lab.applied_rules(), pod)  # Falco = règles validées, capteur prêt
    lab.check_audit_baseline(pod)
    lab.say(f"Audit API : trafic normal de l'admin → 0 alerte {lab.AUDIT_RULE_PREFIX}. L'attaquant joue avec le jeton volé {lab.ATTACKER_SA}.")
    by_key = {t["key"]: t for t in CAT["techniques"]}
    rounds = []
    for rnd in range(1, n_rounds + 1):
        steps = campaign(pod, rnd)
        r = {"round": rnd, "steps": steps, "defense": []}
        rounds.append(r)
        gaps = [s for s in steps if not s["detected"]]
        if defend and gaps and rnd < n_rounds:
            lab.say(f"## Défense : {len(gaps)} angle(s) mort(s) confié(s) au défenseur")
            for g in gaps:
                res = lab.defend(by_key[g["key"]], pod)
                lab.record(res)
                log({"event": "defense", "round": rnd, **res})
                r["defense"].append(res)
            lab.load_into_falco(lab.applied_rules(), pod)
    write_report(rounds)
    lab.say(f"Rapport : {REPORT.relative_to(ROOT)}")
    llm = [s for r in rounds for s in r["steps"] if not s["planner"].startswith("seule candidate")]
    if llm and all(s["fallback"] for s in llm):
        lab.say("ÉCHEC : aucun choix n'a été fait par le LLM (que des replis)")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
