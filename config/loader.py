"""Configuration and .env loader helpers for soc-agent."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SETTINGS_PATH = PROJECT_ROOT / "config" / "settings.yaml"
DEFAULT_ENV_PATH = PROJECT_ROOT / ".env"


class Settings(BaseModel):
    """Frozen runtime parameters loaded from config/settings.yaml."""

    model_config = ConfigDict(extra="forbid")

    t_login_minutes: int = Field(..., gt=0)
    t_chain_minutes: int = Field(..., gt=0)
    delta_clock_seconds: int = Field(..., ge=0)
    max_tool_rounds: int = Field(..., gt=0)
    max_repair_rounds: int = Field(..., ge=0)
    max_rows_per_tool: int = Field(..., gt=0)
    agent_temperature: float = Field(..., ge=0.0, le=2.0)
    verifier_temp_primary: float = Field(..., ge=0.0, le=2.0)
    verifier_temp_vote: float = Field(..., ge=0.0, le=2.0)
    shared_hosts: list[str]
    protected_accounts: list[str]
    llm_profile: str = "local"
    llm_timeout_sec: float = Field(default=600.0, gt=0)
    ollama_num_ctx: int = Field(default=16384, gt=0)
    ollama_num_ctx_agent: int = Field(default=16384, gt=0)
    ollama_num_ctx_triage: int = Field(default=16384, gt=0)
    ollama_num_ctx_verifier: int = Field(default=8192, gt=0)
    ollama_verifier_ctx_escalate_tokens: int = Field(default=7000, gt=0)
    ollama_use_gbnf_schema: bool = True
    ollama_num_predict_verifier: int = Field(default=256, gt=0)
    ollama_num_predict_agent: int = Field(default=1536, gt=0)
    ollama_num_predict_triage: int = Field(default=1024, gt=0)


def load_dotenv(env_path: str | Path | None = None, override: bool = False) -> dict[str, str]:
    """Load key=value pairs from a .env file into os.environ without external deps."""
    path = Path(env_path) if env_path is not None else DEFAULT_ENV_PATH
    loaded: dict[str, str] = {}
    if not path.is_file():
        return loaded

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if not key:
            continue
        loaded[key] = value
        if override or key not in os.environ:
            os.environ[key] = value

    return loaded


def load_settings(settings_path: str | Path | None = None) -> Settings:
    """Load and validate config/settings.yaml into a Settings model."""
    path = Path(settings_path) if settings_path is not None else DEFAULT_SETTINGS_PATH
    raw: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return Settings.model_validate(raw)
