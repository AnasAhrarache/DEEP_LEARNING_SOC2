"""Run a model on the GPU with Transformers, for the experiments and the server. The application never imports this.

PyTorch is imported inside the functions, so that this file can be read and tested without it.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import platform
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from importlib import metadata
from pathlib import Path
from typing import Any

from cybersoc.shared.contracts import Message

log = logging.getLogger(__name__)
# Transformers would otherwise download replacement code for some layers from the internet. That code has no fixed
# version, and it would change the speed that we compare.
os.environ.setdefault("USE_HUB_KERNELS", "NO")
MODELS = Path(os.environ.get("CYBERSOC_MODELS_DIR", Path.home() / "cybersoc-models"))
ADAPTERS = Path(os.environ.get("CYBERSOC_ADAPTERS_DIR", Path.home() / "cybersoc-adapters"))
NAMES = {"qwen": "Qwen/Qwen3-4B", "phi": "microsoft/Phi-4-mini-instruct", "small": "Qwen/Qwen3-1.7B"}
LIBRARIES = ("torch", "transformers", "bitsandbytes", "accelerate", "peft", "trl", "vllm", "xgrammar", "flash-attn")


@dataclass
class Answer:
    text: str
    prompt_tokens: int
    completion_tokens: int
    ttft_ms: float | None
    latency_ms: float
    finish_reason: str = "stop"


def short_name(model: str) -> str:
    return next((k for k, v in NAMES.items() if v == model), model.rsplit("/", 1)[-1])


def model_path(model: str) -> str:
    """The local copy of a model if there is one, else its name on Hugging Face."""
    folder = MODELS / model.rsplit("/", 1)[-1]
    return str(folder) if (folder / "config.json").exists() else model


def versions() -> dict[str, str]:
    found = {"python": platform.python_version()}
    for name in LIBRARIES:
        with contextlib.suppress(metadata.PackageNotFoundError):
            found[name] = metadata.version(name)
    return found


def hardware() -> str:
    import torch
    card = torch.cuda.get_device_properties(0)
    return f"{card.name}, {card.total_memory / 2**30:.0f} GB, {platform.system()}"


def adapter_info(folder: Path) -> dict[str, str]:
    """Where the adapter is and its hash. The adapter itself stays out of Git."""
    digest = hashlib.sha256((folder / "adapter_model.safetensors").read_bytes()).hexdigest()
    return {"location": f"~/{folder.relative_to(Path.home())}" if folder.is_relative_to(Path.home()) else str(folder),
            "sha256": digest}


def load_tokenizer(model: str) -> Any:
    from transformers import AutoTokenizer
    tokenizer = AutoTokenizer.from_pretrained(model_path(model), padding_side="left")
    if tokenizer.pad_token_id is None:
        tokenizer.pad_token = tokenizer.eos_token
    return tokenizer


def load_model(model: str, precision: str, attention: str = "sdpa") -> Any:
    """Load a model on the first GPU. precision: fp16, bf16, int8, or int4 (NF4)."""
    import torch
    from transformers import AutoModelForCausalLM, BitsAndBytesConfig
    native = torch.bfloat16 if torch.cuda.is_bf16_supported(including_emulation=False) else torch.float16
    options: dict[str, Any] = {"dtype": {"fp16": torch.float16, "bf16": torch.bfloat16}.get(precision, native)}
    if precision == "int8":
        options["quantization_config"] = BitsAndBytesConfig(load_in_8bit=True)
    elif precision == "int4":
        options["quantization_config"] = BitsAndBytesConfig(
            load_in_4bit=True, bnb_4bit_quant_type="nf4", bnb_4bit_compute_dtype=native, bnb_4bit_use_double_quant=True)
    elif precision not in ("fp16", "bf16"):
        raise ValueError(f"Unknown precision: {precision}")
    return AutoModelForCausalLM.from_pretrained(
        model_path(model), device_map={"": 0},
        attn_implementation="sdpa" if attention == "flash" else attention, **options)


def render(tokenizer: Any, messages: Sequence[Message]) -> str:
    """The prompt as text, with thinking disabled. Templates without this option ignore it."""
    return tokenizer.apply_chat_template([m.model_dump() for m in messages], tokenize=False,
                                         add_generation_prompt=True, enable_thinking=False)


def end_token(model: Any) -> int:
    """The token that ends an answer. The generation settings of both models list it first."""
    ids = model.generation_config.eos_token_id
    return ids[0] if isinstance(ids, list) else ids


class LocalModel:
    def __init__(self, model: str, precision: str = "int4", *, adapter: Path | None = None,
                 attention: str = "sdpa") -> None:
        import torch
        self.torch, self.name, self.attention = torch, model, attention
        self.tokenizer = load_tokenizer(model)
        self.model = load_model(model, precision, attention)
        if adapter:
            from peft import PeftModel
            self.model = PeftModel.from_pretrained(self.model, str(adapter))
        self.model.eval()
        self._grammars: Any = None
        torch.cuda.reset_peak_memory_stats()

    # ---------- one answer ----------
    def count(self, messages: Sequence[Message]) -> int:
        return len(self.tokenizer(render(self.tokenizer, messages), add_special_tokens=False)["input_ids"])

    def generate(self, messages: Sequence[Message], *, max_tokens: int, temperature: float = 0, top_p: float = 1,
                 seed: int = 42, use_cache: bool = True, exact_length: bool = False,
                 schema: dict[str, Any] | None = None, on_text: Callable[[str], None] | None = None) -> Answer:
        """`exact_length` always gives max_tokens tokens, for speed tests. `on_text` receives the text as it comes."""
        streamer = _Streamer(self.tokenizer, on_text)
        extra: dict[str, Any] = {"streamer": streamer}
        if schema:
            extra["logits_processor"] = self._grammar(schema)
        if temperature > 0:
            self.torch.manual_seed(seed)
        ids, new, latency = self._run([render(self.tokenizer, messages)], max_tokens, temperature, top_p, use_cache,
                                      exact_length, **extra)
        streamer.flush()
        stopped = int(new[0][-1]) in self._ends if len(new[0]) else True
        return Answer(self.tokenizer.decode(new[0], skip_special_tokens=True), ids.shape[1], len(new[0]),
                      streamer.ttft_ms, latency, "stop" if stopped else "length")

    def generate_batch(self, batch: Sequence[Sequence[Message]], *, max_tokens: int) -> Answer:
        """Speed of a batch: every answer has max_tokens tokens. The token counts are those of the whole batch."""
        ids, new, latency = self._run([render(self.tokenizer, m) for m in batch], max_tokens, 0, 1, True, True)
        return Answer("", int(ids.ne(self.tokenizer.pad_token_id).sum()), new.numel(), None, latency, "length")

    def peak_gpu_mb(self) -> float:
        return round(self.torch.cuda.max_memory_allocated() / 2**20, 1)

    @property
    def _ends(self) -> set[int]:
        ids = self.model.generation_config.eos_token_id
        return set(ids if isinstance(ids, list) else [ids])

    def _run(self, prompts: list[str], max_tokens: int, temperature: float, top_p: float, use_cache: bool,
             exact_length: bool, **extra: Any) -> tuple[Any, Any, float]:
        torch = self.torch
        inputs = self.tokenizer(prompts, return_tensors="pt", padding=len(prompts) > 1, add_special_tokens=False)
        inputs = {k: v.to(0) for k, v in inputs.items() if k in ("input_ids", "attention_mask")}
        options: dict[str, Any] = {"max_new_tokens": max_tokens, "use_cache": use_cache,
                                   "pad_token_id": self.tokenizer.pad_token_id}
        if exact_length:
            options["min_new_tokens"] = max_tokens
        # The files of Qwen ask for sampling. Greedy decoding must also clear its sampling settings.
        options |= ({"do_sample": True, "temperature": temperature, "top_p": top_p, "top_k": 0} if temperature > 0
                    else {"do_sample": False, "temperature": None, "top_p": None, "top_k": None})
        with torch.inference_mode(), self._backend():
            torch.cuda.synchronize()
            start = time.perf_counter()
            if "streamer" in extra:
                extra["streamer"].start = start
            output = self.model.generate(**inputs, **options, **extra)
            torch.cuda.synchronize()
            latency = (time.perf_counter() - start) * 1000
        return inputs["input_ids"], output[:, inputs["input_ids"].shape[1]:], latency

    def _backend(self) -> Any:
        """For "flash", force the Flash backend of PyTorch: it fails instead of falling back to another one."""
        if self.attention != "flash":
            return contextlib.nullcontext()
        from torch.nn.attention import SDPBackend, sdpa_kernel
        return sdpa_kernel([SDPBackend.FLASH_ATTENTION])

    def _grammar(self, schema: dict[str, Any]) -> list[Any]:
        """Let the model write only what the JSON schema allows. Without xgrammar the client still checks the answer."""
        try:
            import xgrammar
            from xgrammar.contrib.hf import LogitsProcessor
            if self._grammars is None:
                size = self.model.get_output_embeddings().weight.shape[0]
                self._grammars = xgrammar.GrammarCompiler(
                    xgrammar.TokenizerInfo.from_huggingface(self.tokenizer, vocab_size=size))
            return [LogitsProcessor(self._grammars.compile_json_schema(json.dumps(schema)))]
        except Exception as exc:
            log.warning("The schema is not enforced (%s: %s)", type(exc).__name__, exc)
            return []


class _Streamer:
    """Receives the tokens from generate(): notes the time of the first one and sends the text on."""

    def __init__(self, tokenizer: Any, on_text: Callable[[str], None] | None) -> None:
        self.tokenizer, self.on_text = tokenizer, on_text
        self.start = 0.0
        self.ttft_ms: float | None = None
        self.ids: list[int] = []
        self.sent = 0
        self._prompt_seen = False

    def put(self, value: Any) -> None:
        if not self._prompt_seen:  # generate() sends the prompt first
            self._prompt_seen = True
            return
        if self.ttft_ms is None:
            self.ttft_ms = (time.perf_counter() - self.start) * 1000
        self.ids.extend(value.flatten().tolist())
        self._send(final=False)

    def end(self) -> None:
        pass

    def flush(self) -> None:
        self._send(final=True)

    def _send(self, final: bool) -> None:
        if not self.on_text:
            return
        text = self.tokenizer.decode(self.ids, skip_special_tokens=True)
        if not final and text.endswith("\ufffd"):  # a character that needs one more token
            return
        if len(text) > self.sent:
            self.on_text(text[self.sent:])
            self.sent = len(text)
