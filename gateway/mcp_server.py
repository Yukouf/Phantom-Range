"""Serveur MCP d'ORCA : les outils d'enquête, exposés à n'importe quel agent MCP.

Un agent (Claude, ou ORCA lui-même) peut appeler ces outils pour enquêter.
Tout est en LECTURE SEULE et limité au namespace range : le compte de service
orca-gateway n'a que get/list sur pods, logs et events (deploy/orca/gateway.yaml).
Aucun outil ne peut modifier le cluster.

Transport : streamable HTTP sur le port 8090, chemin /mcp.
    kubectl -n orca port-forward svc/orca-gateway 8090:8090
    claude mcp add --transport http orca http://localhost:8090/mcp
"""
import json
import os
import pathlib
import re

from kubernetes import client, config
from mcp.server.fastmcp import FastMCP

NS = os.getenv("WATCH_NAMESPACES", "range").split(",")[0].strip()
REPORT_DIR = pathlib.Path(os.getenv("REPORT_DIR", "/reports"))
SAFE_NAME = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")

config.load_incluster_config()
core = client.CoreV1Api()
mcp = FastMCP("orca", host="0.0.0.0", port=8090)


def _index() -> list[dict]:
    idx = REPORT_DIR / "index.jsonl"
    out = []
    if idx.exists():
        for line in idx.read_text().splitlines():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return out


def _check_pod(pod: str) -> None:
    if not SAFE_NAME.match(pod):
        raise ValueError("nom de pod invalide")


@mcp.tool()
def list_reports(limit: int = 10) -> list[dict]:
    """Derniers rapports d'incident ORCA (les plus récents d'abord) : pod, règles Falco, techniques MITRE, délais."""
    return list(reversed(_index()))[: max(1, min(limit, 50))]


@mcp.tool()
def read_report(name: str) -> str:
    """Contenu Markdown d'un rapport ORCA (nom tel que renvoyé par list_reports)."""
    path = REPORT_DIR / pathlib.Path(name).name  # pas de ../ : on reste dans /reports
    if not path.is_file() or path.suffix != ".md":
        raise ValueError("rapport introuvable")
    return path.read_text()[:20000]


@mcp.tool()
def search_reports(rule_or_mitre: str) -> list[dict]:
    """Rapports passés qui contiennent une règle Falco ou une technique MITRE (ex. T1552.001)."""
    q = rule_or_mitre.lower()
    return [e for e in _index()
            if any(q in r.lower() for r in e.get("rules", [])) or any(q == m.lower() for m in e.get("mitre", []))][-20:]


@mcp.tool()
def list_pods() -> list[dict]:
    """Pods du namespace surveillé, avec image, compte de service et état."""
    return [{"pod": p.metadata.name, "phase": p.status.phase, "service_account": p.spec.service_account_name,
             "images": [c.image for c in p.spec.containers],
             "privileged": any(bool(c.security_context and c.security_context.privileged) for c in p.spec.containers)}
            for p in core.list_namespaced_pod(NS).items]


@mcp.tool()
def pod_logs(pod: str, tail_lines: int = 50) -> str:
    """Dernières lignes de log d'un pod du namespace surveillé."""
    _check_pod(pod)
    return core.read_namespaced_pod_log(pod, NS, tail_lines=max(1, min(tail_lines, 500)))[-20000:]


@mcp.tool()
def recent_events(limit: int = 30) -> list[dict]:
    """Événements Kubernetes récents du namespace surveillé (redémarrages, erreurs d'image, OOM…)."""
    ev = sorted(core.list_namespaced_event(NS).items,
                key=lambda e: str(e.last_timestamp or e.event_time or ""), reverse=True)
    return [{"time": str(e.last_timestamp or e.event_time), "type": e.type, "reason": e.reason,
             "object": f"{e.involved_object.kind}/{e.involved_object.name}", "message": (e.message or "")[:300]}
            for e in ev[: max(1, min(limit, 100))]]


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
