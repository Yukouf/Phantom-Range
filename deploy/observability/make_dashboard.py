#!/usr/bin/env python3
"""Génère le tableau de bord Grafana « Phantom Range » (orca-dashboard.json).
Les noms de métriques ont été vérifiés sur /metrics de chaque service."""
import json
import pathlib

DS = {"type": "prometheus", "uid": "prom"}
panels = []


def panel(title, exprs, x, y, w=12, h=8, kind="timeseries", unit=None, legend=None, desc=""):
    p = {
        "type": kind, "title": title, "description": desc, "datasource": DS,
        "gridPos": {"x": x, "y": y, "w": w, "h": h},
        "targets": [{"refId": chr(65 + i), "expr": e, "datasource": DS,
                     **({"legendFormat": legend[i]} if legend else {})} for i, e in enumerate(exprs)],
        "fieldConfig": {"defaults": {**({"unit": unit} if unit else {})}, "overrides": []},
        "options": {},
    }
    panels.append(p)


# Ligne 1 : chiffres clés
panel("Rapports ORCA écrits", ["orca_reports_total"], 0, 0, 6, 4, "stat")
panel("Rapports avec mémoire (incident récurrent)", ["orca_reports_with_memory_total"], 6, 0, 6, 4, "stat")
panel("Délai alerte → rapport (dernier)", ["orca_time_to_report_seconds_last"], 12, 0, 6, 4, "stat", unit="s")
panel("Temps LLM moyen par rapport",
      ["orca_llm_seconds_sum / clamp_min(orca_llm_seconds_count, 1)"], 18, 0, 6, 4, "stat", unit="s")

# Ligne 2 : détection
panel("Alertes Falco par règle (syscalls)",
      ['sum by (rule_name) (increase(falcosecurity_falco_rules_matches_total{job="falco"}[5m]))'],
      0, 4, 12, 9, legend=["{{rule_name}}"])
panel("Alertes audit API par règle (k8saudit)",
      ['sum by (rule_name) (increase(falcosecurity_falco_rules_matches_total{job="falco-audit"}[5m]))'],
      12, 4, 12, 9, legend=["{{rule_name}}"])

# Ligne 3 : inférence (vLLM sur la RTX 5070)
panel("vLLM : temps jusqu'au 1er token (p50 / p95)",
      ["histogram_quantile(0.5, sum by (le) (rate(vllm:time_to_first_token_seconds_bucket[5m])))",
       "histogram_quantile(0.95, sum by (le) (rate(vllm:time_to_first_token_seconds_bucket[5m])))"],
      0, 13, 8, 8, unit="s", legend=["p50", "p95"])
panel("vLLM : débit (tokens/s)",
      ["sum(rate(vllm:generation_tokens_total[1m]))", "sum(rate(vllm:prompt_tokens_total[1m]))"],
      8, 13, 8, 8, legend=["générés", "lus (prompt)"])
panel("vLLM : requêtes et cache KV",
      ["sum(vllm:num_requests_running)", "sum(vllm:num_requests_waiting)", "100 * sum(vllm:kv_cache_usage_perc)"],
      16, 13, 8, 8, legend=["en cours", "en attente", "cache KV %"])

# Ligne 4 : santé de Falco
panel("Falco : événements noyau perdus (doit rester à 0)",
      ['sum(increase(falcosecurity_scap_n_drops_total{job="falco"}[5m]))'], 0, 21, 12, 7,
      desc="Des pertes = Falco n'a pas tout vu : un « 0 alerte » ne prouverait plus rien.")
panel("Falco : mémoire",
      ['falcosecurity_falco_memory_rss_bytes'], 12, 21, 12, 7, unit="bytes", legend=["{{job}}"])

dash = {"uid": "phantom-range", "title": "Phantom Range — ORCA", "timezone": "browser",
        "schemaVersion": 39, "refresh": "15s", "time": {"from": "now-3h", "to": "now"},
        "panels": [dict(p, id=i + 1) for i, p in enumerate(panels)], "tags": ["orca"]}
out = pathlib.Path(__file__).with_name("orca-dashboard.json")
out.write_text(json.dumps(dash, ensure_ascii=False, indent=1), encoding="utf-8")
print(out)
