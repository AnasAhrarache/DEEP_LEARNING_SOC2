"""Run the experiments that need a GPU. Each one runs in its own process, saves after every answer and can resume.

    python experiments/run_gpu.py M1 M2
    python experiments/run_gpu.py M1 M2 M3 M4 --split validation    # to choose the final model
    python experiments/run_gpu.py K S1 S2                           # all runs whose id starts so
    python experiments/run_gpu.py P --out /kaggle/working/raw       # done by the Kaggle notebook

If one fails, its error becomes the reason for "not run", and the next one starts.
"""
from __future__ import annotations

import argparse
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from cybersoc.evaluation import gpu
from cybersoc.evaluation.plan import BY_ID, EXPERIMENTS, Experiment
from cybersoc.evaluation.raw import RAW, RESULTS, mark_not_run
from cybersoc.models.local import (
    ADAPTERS,
    LocalModel,
    adapter_info,
    hardware,
    load_tokenizer,
    render,
    short_name,
    versions,
)

IDS = tuple(e.id for e in EXPERIMENTS if e.comparison not in ("retrieval", "agents"))


class VllmModel:
    """vLLM with the same tokens as the Transformers side."""

    def __init__(self, config: dict[str, Any]) -> None:
        from vllm import LLM

        from cybersoc.models.local import model_path
        self.tokenizer = load_tokenizer(config["model"])
        self.engine = LLM(model=model_path(config["model"]), dtype="bfloat16", gpu_memory_utilization=0.75,
                          max_model_len=2048, max_num_seqs=8, enable_prefix_caching=config["prefix_cache"], seed=42)

    def reset_cache(self) -> None:
        if not self.engine.reset_prefix_cache():
            raise RuntimeError("vLLM could not empty its prefix cache")

    def generate_batch(self, batch: list[Any], *, max_tokens: int) -> Any:
        from vllm import SamplingParams

        from cybersoc.models.local import Answer
        prompts = [{"prompt_token_ids": self.tokenizer(render(self.tokenizer, m), add_special_tokens=False)["input_ids"]}
                   for m in batch]
        options = SamplingParams(temperature=0, max_tokens=max_tokens, min_tokens=max_tokens, ignore_eos=True)
        start = time.perf_counter()
        outputs = self.engine.generate(prompts, options, use_tqdm=False)
        latency = (time.perf_counter() - start) * 1000
        return Answer("", sum(len(p["prompt_token_ids"]) for p in prompts),
                      sum(len(o.outputs[0].token_ids) for o in outputs), None, latency, "length")

    def peak_gpu_mb(self) -> None:
        """vLLM reserves a fixed share of the card in advance, so its peak says nothing about its needs."""


def run_one(plan: Experiment, folder: Path, split: str, limit: int | None = None) -> None:
    config, facts = plan.config, {"hardware": hardware(), "versions": versions()}
    adapter = ADAPTERS / short_name(config["model"]) if config.get("fine_tuned") else None
    if adapter:
        facts["adapter"] = adapter_info(adapter)
    raw, alerts = gpu.open_raw(plan, folder, split, facts)
    if raw.finished:
        print(f"{plan.id}: already complete")
        return
    if config.get("engine") == "vllm":
        model: Any = VllmModel(config)
    else:
        model = LocalModel(config["model"], config["precision"], adapter=adapter, attention=config.get("attention", "sdpa"))
    gpu.run(plan, raw, model, alerts[:limit])
    (folder / f"{plan.id}.not_run.json").unlink(missing_ok=True)
    print(f"{plan.id}: complete", flush=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("ids", nargs="+", help="ids, or the start of ids, for example M or S1-vllm")
    parser.add_argument("--split", choices=("test", "validation"), default="test")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--limit", type=int, help="first alerts only, for a quick try of M or P")
    parser.add_argument("--in-process", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    wanted = {x: {x} if x in IDS else {i for i in IDS if i.startswith(x)} for x in args.ids}
    chosen = [i for i in IDS if any(i in found for found in wanted.values())]
    unknown = [x for x, found in wanted.items() if not found]
    if unknown:
        parser.error(f"Unknown: {', '.join(unknown)}. Choose from {', '.join(IDS)}")
    if args.limit and (args.out is None or args.out.resolve().is_relative_to(RESULTS.resolve())):
        parser.error("--limit is for a quick try: use it with --out, outside results/")
    if args.split == "validation" and any(BY_ID[i].comparison not in ("model", "fine_tuning") for i in chosen):
        parser.error("Only M1 to M4 run on the validation set")
    folder = args.out or (RAW / "validation" if args.split == "validation" else RAW)
    if args.in_process:
        run_one(BY_ID[chosen[0]], folder, args.split, args.limit)
        return 0
    failed = []
    for id_ in chosen:  # a new process gives all the GPU memory back
        command = [sys.executable, __file__, id_, "--in-process", "--split", args.split, "--out", str(folder)]
        command += ["--limit", str(args.limit)] if args.limit else []
        process = subprocess.Popen(command, stderr=subprocess.PIPE, text=True, errors="replace")
        last = ""
        for line in process.stderr or ():
            sys.stderr.write(line)
            last = line.strip() or last
        if process.wait():
            failed.append(id_)
            mark_not_run(folder, [id_], f"The run failed: {last[:300]}")
    print(f"Done: {len(chosen) - len(failed)} of {len(chosen)}. Failed: {', '.join(failed) or 'none'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
