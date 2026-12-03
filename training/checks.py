"""Contrôle qualité automatique d'un rapport ORCA (sans LLM, règles fixes).

Sert deux fois :
  - export_dataset.py : seuls les rapports SANS défaut entrent dans le jeu d'entraînement
    (on n'apprend pas au modèle ses propres erreurs) ;
  - eval.py : score de la base et de chaque adaptateur sur un jeu d'évaluation fixe.
"""
import re

SECTIONS = ["Résumé", "Chronologie", "Analyse", "Gravité", "Remédiation"]
LEVELS = {"critique", "élevée", "elevée", "moyenne", "faible"}
# Tactiques ATT&CK que le modèle ne doit citer que si Falco les a taguées.
TACTIC_WORDS = {
    "persistence": ["persistance", "persistence"],
    "exfiltration": ["exfiltration"],
    "lateral movement": ["mouvement latéral", "lateral movement"],
    "privilege escalation": ["élévation de privilèges", "escalade de privilèges", "privilege escalation"],
    "impact": ["tactique impact", "tactique d'impact"],
    "collection": ["tactique collection", "tactique de collecte"],
    "command and control": ["commande et contrôle", "command and control"],
}


def problems(answer: str, facts: dict) -> list[str]:
    out = []
    heads = re.findall(r"^##\s+(.+?)\s*$", answer, re.M)
    if [h.strip() for h in heads] != SECTIONS:
        out.append(f"sections {heads} au lieu de {SECTIONS}")
    m = re.search(r"^##\s+Gravité\s*\n(.*?)(?=^##\s|\Z)", answer, re.M | re.S)
    if m:
        body = m.group(1).strip()
        first = re.sub(r"[*_:#.\-]", " ", body).split()
        if not first or first[0].lower() not in LEVELS:
            out.append(f"gravité ne commence pas par un niveau : {body[:40]!r}")
        if "|" in body:
            out.append("tableau dans Gravité")
    allowed = set(facts.get("techniques_mitre", []))
    cited = set(re.findall(r"\bT\d{4}(?:\.\d{3})?\b", answer))
    bad = {c for c in cited if c not in allowed and c.split(".")[0] not in {a.split(".")[0] for a in allowed}}
    if bad:
        out.append(f"techniques MITRE inventées : {sorted(bad)}")
    tactics = set(facts.get("tactiques_mitre", []))
    low = answer.lower()
    for tactic, words in TACTIC_WORDS.items():
        if tactic not in tactics and any(w in low for w in words):
            out.append(f"tactique non taguée citée : {tactic}")
    recurring = "récurren" in low or "recurren" in low or "déjà été signalé" in low
    if facts.get("memoire") and not recurring:
        out.append("mémoire fournie mais récurrence non signalée")
    if not facts.get("memoire") and recurring:
        out.append("récurrence inventée (mémoire vide)")
    if len(answer) > 6000:
        out.append("rapport trop long")
    return out
