#!/usr/bin/env python3
"""Construit le jeu d'entraînement LoRA à partir des rapports ORCA.

Entrée : /reports/*.facts.json (faits exacts envoyés au modèle + sa réponse).
  - jeu d'ÉVALUATION FIXE : ~25 % des incidents, choisis par hachage du nom ; une fois
    écrit (eval.jsonl), il ne change plus. Ces incidents ne servent JAMAIS à l'entraînement ;
  - jeu d'ENTRAÎNEMENT : le reste, mais seulement les réponses SANS défaut (checks.py).
    C'est de l'auto-distillation filtrée : le modèle réapprend ses meilleures réponses,
    pas ses erreurs.

    python3 export_dataset.py /reports /out
"""
import hashlib
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from checks import problems  # noqa: E402


def main(src: str, out: str) -> int:
    src_p, out_p = pathlib.Path(src), pathlib.Path(out)
    out_p.mkdir(parents=True, exist_ok=True)
    eval_file = out_p / "eval.jsonl"
    fixed_eval = {json.loads(l)["id"] for l in eval_file.read_text().splitlines()} if eval_file.exists() else None
    train, new_eval, rejected = [], [], {}
    for f in sorted(src_p.glob("*.facts.json")):
        d = json.loads(f.read_text())
        rid = f.name.removesuffix(".facts.json")
        in_eval = (rid in fixed_eval) if fixed_eval is not None else int(hashlib.sha256(rid.encode()).hexdigest(), 16) % 4 == 0
        user = json.dumps(d["facts"], ensure_ascii=False, default=str)
        if in_eval:
            if fixed_eval is None:
                new_eval.append({"id": rid, "system": d["system"], "user": user, "facts": d["facts"]})
            continue
        bad = problems(d["answer"], d["facts"])
        if bad:
            for b in bad:
                key = b.split(":")[0]
                rejected[key] = rejected.get(key, 0) + 1
            continue
        train.append({"messages": [{"role": "system", "content": d["system"]},
                                   {"role": "user", "content": user},
                                   {"role": "assistant", "content": d["answer"]}]})
    if fixed_eval is None:
        eval_file.write_text("".join(json.dumps(e, ensure_ascii=False) + "\n" for e in new_eval))
    (out_p / "train.jsonl").write_text("".join(json.dumps(t, ensure_ascii=False) + "\n" for t in train))
    stats = {"train": len(train), "eval": len(fixed_eval) if fixed_eval is not None else len(new_eval),
             "rejetes_par_defaut": rejected}
    (out_p / "dataset-stats.json").write_text(json.dumps(stats, ensure_ascii=False, indent=2))
    print(json.dumps(stats, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
