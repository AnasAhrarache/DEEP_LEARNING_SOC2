"""Settings used only by the application. They live in the same .env as the shared settings."""
from __future__ import annotations

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class PlatformSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", env_prefix="PLATFORM_")

    port: int = 8000  # the address is always 127.0.0.1
    cors_origins: list[str] = ["http://127.0.0.1:5173", "http://localhost:5173"]
    session_hours: float = Field(default=8, gt=0, le=24)
    approval_minutes: float = Field(default=15, gt=0, le=1440)
    workers: int = Field(default=1, ge=1, le=4)
    max_queue: int = Field(default=50, ge=1)
    sandbox_timeout_s: float = Field(default=30, gt=0, le=300)
    security_results_path: str = "evaluation/security/results_pipeline/summary.json"  # the final test
    security_questions_results_path: str = "evaluation/security/results_questions/summary.json"
    frontend_dist: str = "frontend/dist"
