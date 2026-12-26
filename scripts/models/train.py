"""One short QLoRA run on data/alerts/train.jsonl.

    python scripts/models/train.py qwen
    python scripts/models/train.py phi --max-length 768      # if the memory is not enough
    python scripts/models/train.py qwen --steps 5            # try only: saves nothing in results/

The adapter goes to ~/cybersoc-adapters/, outside Git. Its hash, the settings and the loss go to results/raw/.
"""
from __future__ import annotations

import argparse
import json
import tempfile
import time
from pathlib import Path
from typing import Any

from cybersoc.evaluation.raw import ALERTS, RAW, file_hash, git_commit, load_split
from cybersoc.models.local import (
    ADAPTERS,
    NAMES,
    adapter_info,
    end_token,
    hardware,
    load_model,
    load_tokenizer,
    render,
    versions,
)
from cybersoc.models.prompts import PROMPT_VERSION, build_messages, prompt_hash, shorten_alert, target_text
from cybersoc.shared.contracts import Alert, Analysis

SEED = 42
LABELS = {"qwen": "Qwen3-4B", "phi": "Phi-4-mini"}


def make_examples(tokenizer: Any, end: int, max_length: int) -> tuple[list[dict[str, list[int]]], dict[str, int]]:
    """Tokenized prompts and answers. Only the answer counts in the loss: the prompt has the label -100."""
    alerts, _, _ = load_split("train")
    targets = [Analysis(**json.loads(x)) for x in (ALERTS / "train_targets.jsonl").read_text("utf-8").splitlines()]
    examples, counts = [], {"complete": 0, "shortened": 0, "left_out": 0}

    def encode(text: str) -> list[int]:
        return tokenizer(text, add_special_tokens=False)["input_ids"]

    for alert, target in zip(alerts, targets, strict=True):
        answer = [*encode(target_text(target)), end]

        def prompt(a: Alert) -> list[int]:
            return encode(render(tokenizer, build_messages(a)))
        fitted = shorten_alert(alert, lambda a, room=max_length - len(answer): len(prompt(a)) <= room)
        counts["left_out" if fitted is None else "complete" if fitted is alert else "shortened"] += 1
        if fitted is not None:
            ids = prompt(fitted)
            examples.append({"input_ids": ids + answer, "labels": [-100] * len(ids) + answer})
    return examples, counts


def train(key: str, *, max_length: int, epochs: float, steps: int, folder: Path) -> dict[str, Any]:
    import torch
    from datasets import Dataset
    from peft import LoraConfig
    from trl import SFTConfig, SFTTrainer

    tokenizer = load_tokenizer(NAMES[key])
    model = load_model(NAMES[key], "int4")
    model.config.use_cache = False
    examples, counts = make_examples(tokenizer, end_token(model), max_length)
    bf16 = torch.cuda.is_bf16_supported(including_emulation=False)
    settings = {"method": "QLoRA, NF4", "r": 16, "lora_alpha": 32, "lora_dropout": 0.05, "target_modules": "all-linear",
                "learning_rate": 2e-4, "epochs": epochs, "max_steps": steps, "batch_size": 1,
                "gradient_accumulation": 8, "max_length": max_length, "warmup_share": 0.05, "schedule": "cosine",
                "precision": "bf16" if bf16 else "fp16", "examples": len(examples)}
    config = SFTConfig(
        output_dir=str(folder / "checkpoints"), num_train_epochs=epochs, max_steps=steps,
        per_device_train_batch_size=1, gradient_accumulation_steps=8, gradient_checkpointing=True,
        gradient_checkpointing_kwargs={"use_reentrant": False}, learning_rate=2e-4, lr_scheduler_type="cosine",
        warmup_steps=0.05, bf16=bf16, fp16=not bf16, max_length=max_length, logging_steps=1 if steps > 0 else 5,
        save_strategy="no", report_to="none", seed=SEED, data_seed=SEED)
    lora = LoraConfig(r=16, lora_alpha=32, lora_dropout=0.05, target_modules="all-linear", task_type="CAUSAL_LM")
    trainer = SFTTrainer(model=model, args=config, train_dataset=Dataset.from_list(examples),
                         processing_class=tokenizer, peft_config=lora)
    torch.cuda.reset_peak_memory_stats()
    start = time.perf_counter()
    trainer.train()
    seconds = time.perf_counter() - start
    trainer.save_model(str(folder))
    history = [{"step": h["step"], "loss": h["loss"], "learning_rate": h.get("learning_rate")}
               for h in trainer.state.log_history if "loss" in h]
    return {"label": LABELS[key], "model": NAMES[key], "seed": SEED, "config": settings, "alerts": counts,
            "steps": trainer.state.global_step, "seconds": round(seconds, 1),
            "peak_gpu_mb": round(torch.cuda.max_memory_allocated() / 2**20, 1), "history": history,
            "adapter": adapter_info(folder), "hardware": hardware(), "versions": versions()}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("model", choices=("qwen", "phi"))
    parser.add_argument("--max-length", type=int, default=1024)
    parser.add_argument("--epochs", type=float, default=2)
    parser.add_argument("--steps", type=int, default=-1, help="a short try, for example 5")
    args = parser.parse_args()
    options = {"max_length": args.max_length, "epochs": args.epochs, "steps": args.steps}
    if args.steps > 0:
        with tempfile.TemporaryDirectory() as folder:
            result = train(args.model, folder=Path(folder), **options)
        result.pop("adapter")
        print(json.dumps(result, indent=2))
        return
    folder = ADAPTERS / args.model
    if (folder / "adapter_model.safetensors").exists():
        parser.error(f"{folder} already holds an adapter. Move it away first: the results refer to its hash")
    result = train(args.model, folder=folder, **options)
    data = ALERTS / "train.jsonl", ALERTS / "train_targets.jsonl"
    result |= {"dataset": file_hash(*data), "prompt": f"{PROMPT_VERSION}:{prompt_hash()}", "git_commit": git_commit()}
    RAW.mkdir(parents=True, exist_ok=True)
    path = RAW / f"train_{args.model}.json"
    path.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    print(f"Saved {folder} and {path}. Final loss {result['history'][-1]['loss']}, peak {result['peak_gpu_mb']} MB")


if __name__ == "__main__":
    main()
