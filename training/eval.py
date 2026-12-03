#!/usr/bin/env python3
"""Note plusieurs modèles servis par vLLM sur le jeu d'évaluation FIXE (jamais vu à l'entraînement).

Score = part des rapports sans aucun défaut (checks.py). Même prompt, même température
pour tous les modèles. Affiche aussi les défauts les plus fréquents.

    python3 eval.py eval.jsonl http://VLLM:8000 orca-base orca-lora-cand
"""
import json
import pathlib
import sys
import urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from checks import problems  # noqa: E402


def ask(url: str, model: str, system: str, user: str) -> str:
    body = json.dumps({"model": model, "temperature": 0.2, "max_tokens": 900, "seed": 0,
                       "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}).encode()
    req = urllib.request.Request(f"{url}/v1/chat/completions", data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=300) as r:
        return json.loads(r.read())["choices"][0]["message"]["content"]


def main(eval_file: str, url: str, *models: str) -> int:
    cases = [json.loads(l) for l in pathlib.Path(eval_file).read_text().splitlines() if l.strip()]
    result = {"cases": len(cases), "models": {}}
    for m in models:
        ok, defects = 0, {}
        for c in cases:
            bad = problems(ask(url, m, c["system"], c["user"]), c["facts"])
            ok += not bad
            for b in bad:
                k = b.split(":")[0]
                defects[k] = defects.get(k, 0) + 1
        result["models"][m] = {"sans_defaut": ok, "score": round(ok / max(len(cases), 1), 3), "defauts": defects}
        print(f"{m:<18} {ok}/{len(cases)} rapports sans défaut  {defects}", file=sys.stderr, flush=True)
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
