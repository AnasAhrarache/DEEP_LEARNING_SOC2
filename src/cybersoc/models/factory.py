"""Entry point of the model section, used by cybersoc.shared.factory when MODEL_BACKEND=real."""
from __future__ import annotations

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from cybersoc.shared.factory import Settings

from .client import OpenAICompatibleClient


class ClientLimits(BaseSettings):
    """The engine reads the same variable: with a shorter limit here, the engine would never use its own."""
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", env_prefix="CYBERSOC_", protected_namespaces=())

    model_timeout_s: float = Field(default=300, gt=0)


def create_model_client(settings: Settings) -> OpenAICompatibleClient:
    return OpenAICompatibleClient(settings, timeout_s=ClientLimits().model_timeout_s)
