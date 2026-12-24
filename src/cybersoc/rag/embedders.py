"""Embedders. The application uses MiniLM through ONNX, so it does not need PyTorch."""
from __future__ import annotations

import hashlib
import math
import re
from typing import Protocol

MINILM = "all-MiniLM-L6-v2"
TEST_HASH = "test-hash"


class Embedder(Protocol):
    name: str

    def __call__(self, texts: list[str]) -> list[list[float]]: ...


class HashEmbedder:
    """Deterministic bag of hashed words, for tests only. It knows nothing about meaning."""
    name = TEST_HASH
    size = 256

    def __call__(self, texts: list[str]) -> list[list[float]]:
        return [self._one(t) for t in texts]

    def _one(self, text: str) -> list[float]:
        vector = [0.0] * self.size
        for word in re.findall(r"[a-z0-9]+", text.lower()) or ["empty"]:
            digest = hashlib.sha256(word.encode()).digest()
            vector[int.from_bytes(digest[:4], "big") % self.size] += 1.0 if digest[4] % 2 else -1.0
        if not any(vector):
            vector[0] = 1.0
        norm = math.sqrt(sum(v * v for v in vector))
        return [v / norm for v in vector]


class MiniLMEmbedder:
    """all-MiniLM-L6-v2, 384 dimensions, run by ONNX Runtime. Reads at most 256 tokens."""
    name = MINILM

    def __init__(self) -> None:
        from chromadb.utils.embedding_functions import ONNXMiniLM_L6_V2
        self._model = ONNXMiniLM_L6_V2(preferred_providers=["CPUExecutionProvider"])

    def __call__(self, texts: list[str]) -> list[list[float]]:
        return [[float(x) for x in vector] for vector in self._model(texts)]


def create_embedder(name: str) -> Embedder:
    if name == TEST_HASH:
        return HashEmbedder()
    if name == MINILM:
        return MiniLMEmbedder()
    raise ValueError(f"Unknown EMBEDDING_MODEL {name!r}. Use {MINILM!r}, or {TEST_HASH!r} in tests.")
