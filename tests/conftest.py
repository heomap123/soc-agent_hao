"""Keep the developer's real .env out of the tests.

The code loads PROJECT_ROOT/.env on demand. On a lab machine that file holds live addresses and
keys, which made offline tests fail and could have let them reach real systems.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

import config.loader

_CONFIG_PREFIXES = (
    "ES_", "SOC_", "SOAR_", "DC01_", "LLM_", "OLLAMA_", "OPENAI_", "GEMINI_", "LOCAL_", "API_",
    "HYBRID_", "AGENT_MODEL", "VERIFIER_MODEL", "TRIAGE_MODEL", "LOG_DIR", "ORCH_API_URL",
    "REPLAY_TRACE_PATH",
)


@pytest.fixture(autouse=True)
def _isolate_from_real_env(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch):
    missing: Path = tmp_path_factory.mktemp("no_env") / ".env"
    monkeypatch.setattr(config.loader, "DEFAULT_ENV_PATH", missing)
    for key in list(os.environ):
        if key.startswith(_CONFIG_PREFIXES):
            monkeypatch.delenv(key)
    before = dict(os.environ)
    yield
    # load_dotenv() writes to os.environ directly, which monkeypatch does not undo
    for key in set(os.environ) - set(before):
        if key.startswith(_CONFIG_PREFIXES):
            del os.environ[key]
