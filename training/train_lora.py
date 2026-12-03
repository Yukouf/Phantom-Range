#!/usr/bin/env python3
"""Entraîne un adaptateur LoRA (QLoRA 4 bits) sur les rapports validés.

Base : Qwen/Qwen2.5-7B-Instruct (même architecture que le modèle servi, AWQ).
QLoRA : la base est chargée en 4 bits (nf4) pour tenir dans les 12 Go de la RTX 5070 ;
seules les matrices LoRA (rang 16, la limite --max-lora-rank de vLLM) sont entraînées.
La perte ne porte que sur la réponse (le rapport), pas sur le prompt.

    python3 train_lora.py /data/train.jsonl /cache/orca-lora/v3
"""
import json
import math
import pathlib
import random
import sys
import time

import torch
from peft import LoraConfig, get_peft_model, prepare_model_for_kbit_training
from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig

BASE = "Qwen/Qwen2.5-7B-Instruct"
MAX_LEN, EPOCHS, LR, ACCUM = 4096, 2, 1e-4, 4


def encode(tok, msgs):
    prompt = tok.apply_chat_template(msgs[:-1], tokenize=False, add_generation_prompt=True)
    full = prompt + msgs[-1]["content"] + tok.eos_token
    p_ids = tok(prompt, add_special_tokens=False)["input_ids"]
    ids = tok(full, add_special_tokens=False)["input_ids"][:MAX_LEN]
    labels = [-100] * min(len(p_ids), len(ids)) + ids[len(p_ids):]
    return torch.tensor([ids]), torch.tensor([labels[:len(ids)]])


def main(train_file: str, out_dir: str) -> int:
    rows = [json.loads(l) for l in pathlib.Path(train_file).read_text().splitlines() if l.strip()]
    print(f"{len(rows)} exemples d'entraînement", flush=True)
    tok = AutoTokenizer.from_pretrained(BASE)
    model = AutoModelForCausalLM.from_pretrained(
        BASE, device_map={"": 0}, torch_dtype=torch.bfloat16,
        quantization_config=BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
                                               bnb_4bit_compute_dtype=torch.bfloat16, bnb_4bit_use_double_quant=True))
    model = prepare_model_for_kbit_training(model, use_gradient_checkpointing=True)
    model = get_peft_model(model, LoraConfig(
        r=16, lora_alpha=32, lora_dropout=0.05, task_type="CAUSAL_LM",
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"]))
    model.print_trainable_parameters()
    data = [encode(tok, r["messages"]) for r in rows]
    opt = torch.optim.AdamW([p for p in model.parameters() if p.requires_grad], lr=LR)
    steps = math.ceil(len(data) * EPOCHS / ACCUM)
    sched = torch.optim.lr_scheduler.LambdaLR(opt, lambda s: min(1.0, (s + 1) / 3) * max(0.1, 1 - s / max(steps, 1)))
    model.train()
    random.seed(0)
    t0, step, losses = time.time(), 0, []
    for ep in range(EPOCHS):
        random.shuffle(data)
        for i, (ids, labels) in enumerate(data):
            loss = model(input_ids=ids.cuda(), labels=labels.cuda()).loss / ACCUM
            loss.backward()
            losses.append(loss.item() * ACCUM)
            if (i + 1) % ACCUM == 0 or i == len(data) - 1:
                torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                opt.step(); sched.step(); opt.zero_grad()
                step += 1
                print(f"époque {ep + 1} pas {step}/{steps} perte {sum(losses[-ACCUM:]) / len(losses[-ACCUM:]):.3f} "
                      f"VRAM {torch.cuda.max_memory_allocated() / 2**30:.1f} Go", flush=True)
    out = pathlib.Path(out_dir)
    model.save_pretrained(out)
    (out / "train-stats.json").write_text(json.dumps({
        "base": BASE, "examples": len(rows), "epochs": EPOCHS, "steps": step, "lr": LR, "rank": 16,
        "first_loss": round(sum(losses[:ACCUM]) / ACCUM, 3), "last_loss": round(sum(losses[-ACCUM:]) / ACCUM, 3),
        "minutes": round((time.time() - t0) / 60, 1),
        "max_vram_gb": round(torch.cuda.max_memory_allocated() / 2**30, 1)}, indent=2))
    print(f"adaptateur écrit dans {out}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
