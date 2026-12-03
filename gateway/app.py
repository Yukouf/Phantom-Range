"""Gateway ORCA - phase 2 (chaîne simple) + mémoire des rapports (phase 5).

Falco (http_output) -> POST /alert -> regroupement par pod -> contexte Kubernetes
-> vLLM -> rapport ATT&CK en Markdown dans /reports.

Les identifiants MITRE du rapport viennent des tags Falco (faits), pas du modèle :
le LLM rédige l'analyse et la remédiation, il n'invente pas la technique.

Mémoire (phase 5) : avant d'écrire, ORCA relit les rapports passés qui partagent
les mêmes règles Falco ou techniques MITRE (recherche déterministe dans
index.jsonl, pas d'embedding) et reçoit leur remédiation. Il peut ainsi dire
« incident récurrent, la remédiation proposée le JJ/MM n'a pas suffi ».
"""
import asyncio
import datetime as dt
import json
import os
import pathlib
import re
import time

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import PlainTextResponse
from kubernetes import client, config

VLLM_URL = os.getenv("VLLM_URL", "http://vllm.orca.svc:8000/v1/chat/completions")
# Modèles par ordre de préférence : l'adaptateur LoRA promu (phase 5) s'il est chargé, sinon la base.
MODELS = [m.strip() for m in os.getenv("MODELS", "orca-lora,orca-base").split(",") if m.strip()]
WATCH_NS = {n.strip() for n in os.getenv("WATCH_NAMESPACES", "range").split(",") if n.strip()}
REPORT_DIR = pathlib.Path(os.getenv("REPORT_DIR", "/reports"))
WINDOW_S = int(os.getenv("INCIDENT_WINDOW_SECONDS", "20"))
REPORT_DIR.mkdir(parents=True, exist_ok=True)

config.load_incluster_config()
core = client.CoreV1Api()
app = FastAPI(title="ORCA gateway")

incidents: dict[tuple[str, str], list[dict]] = {}  # (ns, pod) -> alertes en cours
work: asyncio.Queue = asyncio.Queue()

# Noms des techniques présentes dans les règles Falco stables (complété au fil des phases).
MITRE_NAMES = {
    "T1059": "Command and Scripting Interpreter",
    "T1555": "Credentials from Password Stores",
    "T1003": "OS Credential Dumping",
    "T1105": "Ingress Tool Transfer",
    "T1620": "Reflective Code Loading",
    "T1070": "Indicator Removal",
    "T1611": "Escape to Host",
    "T1610": "Deploy Container",
    "T1068": "Exploitation for Privilege Escalation",
}

SYSTEM_PROMPT = """Tu es ORCA, analyste SOC de niveau 1 dans un cyber-range Kubernetes isolé.
Tu reçois des alertes Falco regroupées par pod et le contexte du pod.
Règles :
- Appuie-toi UNIQUEMENT sur les faits fournis. N'invente ni commande, ni IP, ni identifiant MITRE.
- Les techniques MITRE sont déjà établies à partir des tags Falco : reprends-les telles quelles.
- Réponds en français, en Markdown, avec exactement ces sections :
## Résumé
## Chronologie
## Analyse
## Gravité
## Remédiation
- Gravité : commence par UN SEUL mot choisi parmi Critique, Élevée, Moyenne, Faible, puis une phrase de justification. Pas de tableau.
- N'attribue pas de tactique (persistance, exfiltration…) qui ne figure pas dans "tactiques_mitre".
- Remédiation : actions concrètes et courtes (Kubernetes, Falco, NetworkPolicy).
- "memoire" liste des incidents passés similaires (date, règles, remédiation proposée).
  S'il y en a, dis dans l'Analyse que l'incident est récurrent (combien de fois, depuis quand)
  et, en Remédiation, ne répète pas telle quelle une mesure déjà proposée : dis qu'elle n'a
  manifestement pas été appliquée ou n'a pas suffi, et propose l'étape suivante.
  Si "memoire" est vide, n'en parle pas."""


def mitre_ids(alerts: list[dict]) -> list[str]:
    ids = {t for a in alerts for t in a.get("tags", []) if re.fullmatch(r"T\d{4}(\.\d{3})?", t)}
    return sorted(ids)


def mitre_tactics(alerts: list[dict]) -> list[str]:
    # Falco tague aussi la tactique : "mitre_execution", "mitre_persistence"...
    return sorted({t.removeprefix("mitre_").replace("_", " ") for a in alerts
                   for t in a.get("tags", []) if t.startswith("mitre_")})


MEMORY_MAX = int(os.getenv("MEMORY_MAX_REPORTS", "3"))


def section(md: str, title: str, limit: int = 600) -> str:
    m = re.search(rf"^## {title}\s*\n(.*?)(?=^## |\Z)", md, re.S | re.M)
    return m.group(1).strip()[:limit] if m else ""


def similar_reports(rules: list[str], ids: list[str]) -> list[dict]:
    """Rapports passés qui partagent des règles (poids 2) ou des techniques MITRE (poids 1)."""
    idx = REPORT_DIR / "index.jsonl"
    if not idx.exists():
        return []
    scored = []
    for line in idx.read_text().splitlines():
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        score = 2 * len(set(rules) & set(e.get("rules", []))) + len(set(ids) & set(e.get("mitre", [])))
        if score:
            scored.append((score, e.get("reported_at", ""), e))
    scored.sort(key=lambda x: (x[0], x[1]), reverse=True)
    out = []
    for _, _, e in scored[:MEMORY_MAX]:
        path = REPORT_DIR / e["report"]
        md = path.read_text() if path.exists() else ""
        out.append({"rapport": e["report"], "date": e.get("reported_at", "")[:16], "regles": e.get("rules", []),
                    "gravite": section(md, "Gravité", 120), "remediation_proposee": section(md, "Remédiation")})
    return out


def pod_context(ns: str, pod: str) -> dict:
    ctx: dict = {"namespace": ns, "pod": pod}
    try:
        p = core.read_namespaced_pod(pod, ns)
        ctx["node"] = p.spec.node_name
        ctx["service_account"] = p.spec.service_account_name
        ctx["automount_sa_token"] = p.spec.automount_service_account_token
        ctx["labels"] = p.metadata.labels or {}
        ctx["containers"] = [
            {
                "name": c.name,
                "image": c.image,
                "privileged": bool(c.security_context and c.security_context.privileged),
                "run_as_user": c.security_context.run_as_user if c.security_context else None,
            }
            for c in p.spec.containers
        ]
    except Exception as e:  # le pod a pu disparaître entre l'alerte et l'enquête
        ctx["error"] = f"pod introuvable: {e.__class__.__name__}"
        return ctx
    try:
        ctx["logs_tail"] = core.read_namespaced_pod_log(pod, ns, tail_lines=20)[-2000:]
    except Exception:
        ctx["logs_tail"] = ""
    return ctx


def slim(a: dict) -> dict:
    f = a.get("output_fields", {})
    return {
        "time": a.get("time"),
        "rule": a.get("rule"),
        "priority": a.get("priority"),
        "tags": a.get("tags", []),
        "process": f.get("proc.name"),
        "cmdline": f.get("proc.cmdline"),
        "file": f.get("fd.name"),
        "user": f.get("user.name"),
        "container": f.get("container.name"),
        "image": f.get("container.image.repository"),
    }


@app.get("/healthz")
def healthz():
    return {"ok": True, "pending_incidents": len(incidents), "queue": work.qsize()}


@app.post("/alert")
async def alert(req: Request):
    a = await req.json()
    f = a.get("output_fields", {})
    ns, pod = f.get("k8s.ns.name"), f.get("k8s.pod.name")
    if ns not in WATCH_NS or not pod or "orca_canary" in a.get("tags", []):
        return {"ignored": True}  # hors périmètre, ou sonde de disponibilité de Falco
    key = (ns, pod)
    if key not in incidents:
        incidents[key] = []
        asyncio.get_running_loop().call_later(WINDOW_S, lambda: work.put_nowait(key))
    incidents[key].append(a)
    return {"queued": True, "incident": f"{ns}/{pod}", "alerts": len(incidents[key])}


@app.get("/metrics", response_class=PlainTextResponse)
def metrics():
    """Métriques Prometheus calculées depuis index.jsonl (source unique, survit aux redémarrages)."""
    idx = REPORT_DIR / "index.jsonl"
    entries = []
    if idx.exists():
        for line in idx.read_text().splitlines():
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    by_rule: dict[str, int] = {}
    for e in entries:
        for r in e.get("rules", []):
            by_rule[r] = by_rule.get(r, 0) + 1
    esc = lambda v: v.replace("\\", "\\\\").replace('"', '\\"')
    out = ["# HELP orca_reports_total Rapports écrits par ORCA", "# TYPE orca_reports_total counter",
           f"orca_reports_total {len(entries)}",
           "# HELP orca_reports_by_rule_total Rapports par règle Falco", "# TYPE orca_reports_by_rule_total counter",
           *[f'orca_reports_by_rule_total{{rule="{esc(r)}"}} {n}' for r, n in sorted(by_rule.items())],
           "# HELP orca_reports_with_memory_total Rapports qui ont retrouvé un incident similaire",
           "# TYPE orca_reports_with_memory_total counter",
           f"orca_reports_with_memory_total {sum(1 for e in entries if e.get('similar'))}"]
    for name, key in (("orca_time_to_report_seconds", "time_to_report_s"), ("orca_llm_seconds", "llm_seconds")):
        vals = [e[key] for e in entries if isinstance(e.get(key), (int, float))]
        out += [f"# TYPE {name} summary", f"{name}_sum {sum(vals)}", f"{name}_count {len(vals)}",
                f"# TYPE {name}_last gauge", f"{name}_last {vals[-1] if vals else 0}"]
    out += ["# TYPE orca_pending_incidents gauge", f"orca_pending_incidents {len(incidents)}"]
    return "\n".join(out) + "\n"


@app.get("/reports")
def list_reports():
    idx = REPORT_DIR / "index.jsonl"
    return [json.loads(l) for l in idx.read_text().splitlines()] if idx.exists() else []


@app.get("/reports/{name}", response_class=PlainTextResponse)
def get_report(name: str):
    path = REPORT_DIR / pathlib.Path(name).name
    if not path.exists():
        raise HTTPException(404)
    return path.read_text()


async def investigate(key: tuple[str, str]):
    ns, pod = key
    alerts = sorted(incidents.pop(key, []), key=lambda a: a.get("time", ""))
    if not alerts:
        return
    first = dt.datetime.fromisoformat(alerts[0]["time"].replace("Z", "+00:00")[:26] + "+00:00")
    ctx = await asyncio.to_thread(pod_context, ns, pod)
    ids = mitre_ids(alerts)
    tactics = mitre_tactics(alerts)
    rules = sorted({a["rule"] for a in alerts})
    memory = await asyncio.to_thread(similar_reports, rules, ids)
    facts = {"techniques_mitre": ids, "tactiques_mitre": tactics, "alertes": [slim(a) for a in alerts],
             "contexte_pod": ctx, "memoire": memory}

    t0 = time.monotonic()
    async with httpx.AsyncClient(timeout=180) as http:
        served = {m["id"] for m in (await http.get(VLLM_URL.replace("/chat/completions", "/models"))).json()["data"]}
        model = next((m for m in MODELS if m in served), MODELS[-1])
        r = await http.post(VLLM_URL, json={
            "model": model,
            "temperature": 0.2,
            "max_tokens": 900,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": json.dumps(facts, ensure_ascii=False, default=str)},
            ],
        })
        r.raise_for_status()
        body = r.json()
    llm_s = round(time.monotonic() - t0, 1)
    analysis = body["choices"][0]["message"]["content"]

    now = dt.datetime.now(dt.timezone.utc)
    name = f"{now:%Y%m%dT%H%M%SZ}-{ns}-{pod}.md"
    header = [
        f"# Rapport ORCA — {ns}/{pod}",
        "",
        f"- Première alerte : {alerts[0]['time']}",
        f"- Rapport : {now.isoformat(timespec='seconds')}",
        f"- Alertes : {len(alerts)} ({', '.join(rules)})",
        f"- Tactiques MITRE (tags Falco) : {', '.join(tactics) or 'aucune'}",
        "- Techniques MITRE ATT&CK (tags Falco) :",
        *[f"  - [{t}](https://attack.mitre.org/techniques/{t.replace('.', '/')}/) {MITRE_NAMES.get(t.split('.')[0], '')}" for t in ids],
        f"- Mémoire : {len(memory)} incident(s) similaire(s) passé(s)"
        + (f" ({', '.join(m['rapport'] for m in memory)})" if memory else ""),
        f"- Modèle : {body.get('model')} ({llm_s} s, {body.get('usage', {}).get('completion_tokens')} tokens)",
        "",
    ]
    (REPORT_DIR / name).write_text("\n".join(header) + analysis + "\n")
    # Faits exacts envoyés au modèle : rend le rapport rejouable et sert de jeu
    # d'entraînement LoRA (phase 5, training/export_dataset.py).
    (REPORT_DIR / f"{name}.facts.json").write_text(json.dumps(
        {"system": SYSTEM_PROMPT, "facts": facts, "answer": analysis}, ensure_ascii=False, default=str))
    entry = {
        "report": name, "namespace": ns, "pod": pod, "alerts": len(alerts), "rules": rules,
        "mitre": ids, "tactics": tactics, "first_alert": alerts[0]["time"], "reported_at": now.isoformat(),
        "time_to_report_s": round((now - first).total_seconds(), 1), "llm_seconds": llm_s,
        "model": body.get("model"), "similar": [m["rapport"] for m in memory],
    }
    with open(REPORT_DIR / "index.jsonl", "a") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    print(json.dumps({"event": "report_written", **entry}, ensure_ascii=False), flush=True)


async def worker():
    # Un incident à la fois : un seul GPU, vLLM sert déjà en lot si besoin.
    while True:
        key = await work.get()
        try:
            await investigate(key)
        except Exception as e:
            print(json.dumps({"event": "investigation_failed", "incident": "/".join(key), "error": repr(e)}), flush=True)


@app.on_event("startup")
async def start_worker():
    asyncio.create_task(worker())
