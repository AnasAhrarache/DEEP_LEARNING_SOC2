"""Entry point of the model section, used by cybersoc.shared.factory when MODEL_BACKEND=real."""
from __future__ import annotations

from cybersoc.shared.factory import Settings

from .client import OpenAICompatibleClient


def create_model_client(settings: Settings) -> OpenAICompatibleClient:
    return OpenAICompatibleClient(settings)
