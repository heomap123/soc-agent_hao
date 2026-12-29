"""Secure Infrastructure & Connector Settings Manager for Analyst Command Center UI.

Design invariants:
- Strictly allow-listed .env keys (blocks arbitrary env/newline injection).
- One-way secret masking: API keys & WinRM passwords are NEVER returned in plaintext.
- Atomic write + re-parse verification for all YAML and .env writes.
- Demo Sandbox isolation: in `mode == "demo"` (unless `allow_settings_write=True`),
  writes go to `logs/demo_config/` and hot-reload in-process without touching real `config/` or `.env`.
- Scientific invariants (`config/settings.yaml`, `config_hash`, `prompt_bundle_hash`) are strictly READ-ONLY.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import socket
import time
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

import httpx
import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from config.loader import PROJECT_ROOT, load_settings
from eval.harness import compute_config_hash, compute_prompt_bundle_hash, get_git_metadata
from graph.enrich import (
    DEFAULT_ASSETS_PATH,
    _DEFAULT_ASSET_CATALOG,
    _DEFAULT_DOMAIN_SUFFIXES,
    _DEFAULT_OFFLINE_THREAT_INTEL,
    get_active_assets_path,
    load_assets_config,
    reload_asset_catalog,
)
from orch.soar import (
    SOARPolicyError,
    reload_soar_policy,
    validate_block_ip_target,
)
from orch.soar.soar_block import (
    DEFAULT_SOAR_POLICY_PATH,
    _DEFAULT_GATEWAY_REGEXES,
    _DEFAULT_PROTECTED_INFRA_IPS,
    get_active_soar_policy_path,
    load_soar_policy,
)
from orch.soar.soar_disable_user import (
    _DEFAULT_ALLOWED_USER_OU,
    _DEFAULT_PROTECTED_ACCOUNTS,
    reload_soar_user_policy,
)

DEFAULT_INTEGRATIONS_PATH = PROJECT_ROOT / "config" / "integrations.yaml"
DEFAULT_DEMO_CONFIG_DIR = PROJECT_ROOT / "logs" / "demo_config"
MASK_PLACEHOLDER = "••••••••"

_SAFE_HOST_KEY_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_SAFE_SUFFIX_RE = re.compile(r"^[A-Za-z0-9.-]{1,128}$")
_SAFE_HOST_ADDR_RE = re.compile(r"^[A-Za-z0-9._:\[\]-]{1,253}$")
_SAFE_ACCOUNT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_SAFE_INTEGRATION_NAME_RE = re.compile(r"^[A-Za-z0-9._ -]{1,64}$")
_FORBIDDEN_OU_CHARS_RE = re.compile(r"[\r\n\x00;`$'\"]")
_FORBIDDEN_ENV_CHARS_RE = re.compile(r"[\r\n\x00]")

SECRET_ENV_KEYS: frozenset[str] = frozenset(
    {
        "ES_API_KEY",
        "DC01_WINRM_PASSWORD",
        "OPENAI_API_KEY",
        "GEMINI_API_KEY",
        "API_AGENT_API_KEY",
        "API_VERIFIER_API_KEY",
        "API_TRIAGE_API_KEY",
        "HYBRID_AGENT_API_KEY",
        "HYBRID_VERIFIER_API_KEY",
        "HYBRID_TRIAGE_API_KEY",
    }
)

URL_ENV_KEYS: frozenset[str] = frozenset(
    {
        "ES_URL",
        "DC01_WINRM_URL",
        "OLLAMA_BASE_URL",
        "OPENAI_BASE_URL",
        "GEMINI_BASE_URL",
        "LOCAL_AGENT_BASE_URL",
        "LOCAL_VERIFIER_BASE_URL",
        "LOCAL_TRIAGE_BASE_URL",
        "API_AGENT_BASE_URL",
        "API_VERIFIER_BASE_URL",
        "API_TRIAGE_BASE_URL",
        "HYBRID_AGENT_BASE_URL",
        "HYBRID_VERIFIER_BASE_URL",
        "HYBRID_TRIAGE_BASE_URL",
    }
)

BOOL_ENV_KEYS: frozenset[str] = frozenset(
    {
        "ES_MOCK_MODE",
        "SOAR_MOCK_MODE",
        "LLM_MOCK_MODE",
    }
)

PROVIDER_ENV_KEYS: frozenset[str] = frozenset(
    {
        "API_AGENT_PROVIDER",
        "API_VERIFIER_PROVIDER",
        "API_TRIAGE_PROVIDER",
        "HYBRID_AGENT_PROVIDER",
        "HYBRID_VERIFIER_PROVIDER",
        "HYBRID_TRIAGE_PROVIDER",
    }
)

NON_SECRET_ENV_KEYS: frozenset[str] = frozenset(
    {
        "ES_URL",
        "ES_CA_CERT",
        "ES_MOCK_MODE",
        "SOC_ASSETS_FILE",
        "SOC_SOAR_POLICY_FILE",
        "SOC_INTEGRATIONS_FILE",
        "SOAR_MOCK_MODE",
        "SOAR_NET01_SSH_HOST",
        "SOAR_NET01_SSH_KEY",
        "DC01_WINRM_URL",
        "DC01_WINRM_USER",
        "DC01_WINRM_CERT",
        "LLM_MOCK_MODE",
        "LLM_PROFILE",
        "LLM_TIMEOUT_SEC",
        "OLLAMA_BASE_URL",
        "LOCAL_AGENT_MODEL",
        "LOCAL_VERIFIER_MODEL",
        "LOCAL_TRIAGE_MODEL",
        "LOCAL_AGENT_BASE_URL",
        "LOCAL_VERIFIER_BASE_URL",
        "LOCAL_TRIAGE_BASE_URL",
        "OPENAI_BASE_URL",
        "GEMINI_BASE_URL",
        "API_AGENT_PROVIDER",
        "API_AGENT_MODEL",
        "API_AGENT_BASE_URL",
        "API_VERIFIER_PROVIDER",
        "API_VERIFIER_MODEL",
        "API_VERIFIER_BASE_URL",
        "API_TRIAGE_PROVIDER",
        "API_TRIAGE_MODEL",
        "API_TRIAGE_BASE_URL",
        "HYBRID_AGENT_PROVIDER",
        "HYBRID_AGENT_MODEL",
        "HYBRID_AGENT_BASE_URL",
        "HYBRID_VERIFIER_PROVIDER",
        "HYBRID_VERIFIER_MODEL",
        "HYBRID_VERIFIER_BASE_URL",
        "HYBRID_TRIAGE_PROVIDER",
        "HYBRID_TRIAGE_MODEL",
        "HYBRID_TRIAGE_BASE_URL",
    }
)

ALL_MANAGED_ENV_KEYS: frozenset[str] = NON_SECRET_ENV_KEYS | SECRET_ENV_KEYS


CONNECTOR_PRESETS: dict[str, dict[str, Any]] = {
    "offline_mock": {
        "label": "100% Offline Mock (Safe Demo)",
        "description": "No external SIEM, LLM, or SOAR network calls required.",
        "values": {
            "LLM_MOCK_MODE": "true",
            "ES_MOCK_MODE": "true",
            "SOAR_MOCK_MODE": "true",
            "LLM_PROFILE": "local",
            "OLLAMA_BASE_URL": "http://127.0.0.1:11434",
        },
    },
    "local_ollama": {
        "label": "Local Ollama (Single Port :11434)",
        "description": "Routes Agent, Triage, and Verifier through a single Ollama server.",
        "values": {
            "LLM_MOCK_MODE": "false",
            "LLM_PROFILE": "local",
            "OLLAMA_BASE_URL": "http://127.0.0.1:11434",
            "LOCAL_AGENT_MODEL": "qwen3.6:35b-a3b",
            "LOCAL_VERIFIER_MODEL": "gemma4:26b",
            "LOCAL_TRIAGE_MODEL": "qwen3.6:35b-a3b",
        },
    },
    "dual_llama_server": {
        "label": "Asymmetric Dual llama-server (:11435 + :11436)",
        "description": "Option B: Qwen CPU on :11435 and Gemma Vulkan iGPU on :11436 (no API key needed on localhost).",
        "values": {
            "LLM_MOCK_MODE": "false",
            "LLM_PROFILE": "api",
            "API_AGENT_PROVIDER": "openai_compat",
            "API_AGENT_MODEL": "qwen3.6:35b-a3b",
            "API_AGENT_BASE_URL": "http://127.0.0.1:11435/v1",
            "API_TRIAGE_PROVIDER": "openai_compat",
            "API_TRIAGE_MODEL": "qwen3.6:35b-a3b",
            "API_TRIAGE_BASE_URL": "http://127.0.0.1:11435/v1",
            "API_VERIFIER_PROVIDER": "openai_compat",
            "API_VERIFIER_MODEL": "gemma4:26b",
            "API_VERIFIER_BASE_URL": "http://127.0.0.1:11436/v1",
        },
    },
    "cloud_api": {
        "label": "Cloud APIs (OpenAI-Compat + Gemini)",
        "description": "Uses hosted APIs for Agent/Triage and Gemini for independent Verification (paste API keys below).",
        "values": {
            "LLM_MOCK_MODE": "false",
            "LLM_PROFILE": "api",
            "API_AGENT_PROVIDER": "openai_compat",
            "API_AGENT_MODEL": "deepseek-chat",
            "API_AGENT_BASE_URL": "https://api.deepseek.com/v1",
            "API_TRIAGE_PROVIDER": "openai_compat",
            "API_TRIAGE_MODEL": "deepseek-chat",
            "API_TRIAGE_BASE_URL": "https://api.deepseek.com/v1",
            "API_VERIFIER_PROVIDER": "gemini",
            "API_VERIFIER_MODEL": "gemini-2.5-flash",
            "API_VERIFIER_BASE_URL": "https://generativelanguage.googleapis.com/v1beta",
        },
    },
}


# ---------------------------------------------------------------------------
# Pydantic Validation Schemas
# ---------------------------------------------------------------------------


class ConnectorsUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    values: dict[str, str] = Field(default_factory=dict)
    secrets: dict[str, str] = Field(default_factory=dict)
    clear_secrets: list[str] = Field(default_factory=list)

    @field_validator("values")
    @classmethod
    def _validate_values(cls, v: dict[str, str]) -> dict[str, str]:
        cleaned: dict[str, str] = {}
        for key, raw_val in v.items():
            if key not in NON_SECRET_ENV_KEYS:
                raise ValueError(f"Unsupported or disallowed .env setting key: {key!r}")
            val = str(raw_val).strip()
            if _FORBIDDEN_ENV_CHARS_RE.search(val):
                raise ValueError(f"Control characters/newlines are not allowed in {key!r}")
            if key in URL_ENV_KEYS and val:
                parsed = urlparse(val)
                if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                    raise ValueError(f"{key} must be a valid http:// or https:// URL (got {val!r})")
            if key in BOOL_ENV_KEYS:
                low = val.lower()
                if low not in {"true", "false"}:
                    raise ValueError(f"{key} must be 'true' or 'false' (got {val!r})")
                val = low
            if key == "LLM_PROFILE" and val.lower() not in {"local", "api", "hybrid"}:
                raise ValueError("LLM_PROFILE must be one of: local, api, hybrid")
            if key in PROVIDER_ENV_KEYS and val and val.lower() not in {"ollama", "openai_compat", "gemini"}:
                raise ValueError(f"{key} must be one of: ollama, openai_compat, gemini")
            if key == "LLM_TIMEOUT_SEC" and val:
                try:
                    t = int(val)
                except ValueError as exc:
                    raise ValueError("LLM_TIMEOUT_SEC must be an integer") from exc
                if t < 10 or t > 3600:
                    raise ValueError("LLM_TIMEOUT_SEC must be between 10 and 3600 seconds")
                val = str(t)
            cleaned[key] = val
        return cleaned

    @field_validator("secrets")
    @classmethod
    def _validate_secrets(cls, v: dict[str, str]) -> dict[str, str]:
        cleaned: dict[str, str] = {}
        for key, raw_val in v.items():
            if key not in SECRET_ENV_KEYS:
                raise ValueError(f"Unsupported secret key: {key!r}")
            val = str(raw_val).strip()
            if _FORBIDDEN_ENV_CHARS_RE.search(val):
                raise ValueError(f"Control characters/newlines are not allowed in secret {key!r}")
            cleaned[key] = val
        return cleaned

    @field_validator("clear_secrets")
    @classmethod
    def _validate_clear_secrets(cls, v: list[str]) -> list[str]:
        for key in v:
            if key not in SECRET_ENV_KEYS:
                raise ValueError(f"Unsupported secret key in clear_secrets: {key!r}")
        return list(v)


class AssetEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host: str
    fqdn: str = ""
    host_role: str = "workstation"
    criticality: Literal["critical", "high", "medium", "low"] = "medium"
    ip: str | None = None
    os: str = "unknown"
    is_shared_host: bool = False

    @field_validator("host")
    @classmethod
    def _validate_host(cls, v: str) -> str:
        clean = v.strip().lower()
        if not _SAFE_HOST_KEY_RE.fullmatch(clean):
            raise ValueError(f"Invalid asset host key: {v!r}")
        return clean

    @field_validator("ip")
    @classmethod
    def _validate_ip(cls, v: str | None) -> str | None:
        if v is None or not str(v).strip():
            return None
        return str(ipaddress.ip_address(str(v).strip()))


class ThreatIntelEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ioc: str
    ioc_type: Literal["ip", "sha256", "domain", "unknown"] = "ip"
    verdict: Literal["malicious", "suspicious", "benign", "unknown"] = "malicious"
    confidence: Literal["high", "medium", "low"] = "high"
    tags: list[str] = Field(default_factory=list)
    source: str = "offline_ti_feed"

    @field_validator("ioc")
    @classmethod
    def _validate_ioc(cls, v: str) -> str:
        clean = v.strip().lower()
        if not clean or len(clean) > 256 or _FORBIDDEN_ENV_CHARS_RE.search(clean):
            raise ValueError(f"Invalid IOC value: {v!r}")
        return clean


class AssetsUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    domain_suffixes: list[str] = Field(default_factory=list)
    assets: list[AssetEntry] = Field(default_factory=list)
    threat_intel: list[ThreatIntelEntry] = Field(default_factory=list)

    @field_validator("domain_suffixes")
    @classmethod
    def _validate_suffixes(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        for s in v:
            clean = str(s).strip().lstrip(".").lower()
            if not clean:
                continue
            if not _SAFE_SUFFIX_RE.fullmatch(clean):
                raise ValueError(f"Invalid domain suffix: {s!r}")
            if clean not in out:
                out.append(clean)
        return out


class SoarPolicyUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    protected_infra_ips: list[str] = Field(default_factory=list)
    protected_gateway_regexes: list[str] = Field(default_factory=list)
    protected_accounts: list[str] = Field(default_factory=list)
    allowed_user_ou: str

    @field_validator("protected_infra_ips")
    @classmethod
    def _validate_ips(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        for item in v:
            clean = str(item).strip()
            if not clean:
                continue
            ip_str = str(ipaddress.ip_address(clean))
            if ip_str not in out:
                out.append(ip_str)
        return out

    @field_validator("protected_gateway_regexes")
    @classmethod
    def _validate_regexes(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        for pat in v:
            clean = str(pat).strip()
            if not clean:
                continue
            if len(clean) > 200:
                raise ValueError(f"Gateway regex too long (>200 chars): {clean[:40]!r}")
            try:
                re.compile(clean)
            except re.error as exc:
                raise ValueError(f"Invalid gateway regex {clean!r}: {exc}") from exc
            if clean not in out:
                out.append(clean)
        return out

    @field_validator("protected_accounts")
    @classmethod
    def _validate_accounts(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        for acc in v:
            clean = str(acc).strip().lower()
            if not clean:
                continue
            if not _SAFE_ACCOUNT_RE.fullmatch(clean):
                raise ValueError(f"Invalid protected account name: {acc!r}")
            if clean not in out:
                out.append(clean)
        return out

    @field_validator("allowed_user_ou")
    @classmethod
    def _validate_ou(cls, v: str) -> str:
        clean = v.strip()
        if not clean or len(clean) > 256:
            raise ValueError("allowed_user_ou must be 1..256 characters")
        if _FORBIDDEN_OU_CHARS_RE.search(clean):
            raise ValueError("allowed_user_ou contains forbidden characters (quotes/semicolons/newlines)")
        if "DC=" not in clean.upper():
            raise ValueError("allowed_user_ou must be a valid Distinguished Name containing DC=...")
        return clean


class IntegrationEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    type: str = "custom"
    host: str
    port: int = Field(ge=1, le=65535)
    protocol: Literal["tcp", "http", "https"] = "http"
    health_path: str = ""
    enabled: bool = True
    notes: str = ""

    @field_validator("name")
    @classmethod
    def _validate_name(cls, v: str) -> str:
        clean = v.strip()
        if not _SAFE_INTEGRATION_NAME_RE.fullmatch(clean):
            raise ValueError(f"Invalid integration name: {v!r}")
        return clean

    @field_validator("host")
    @classmethod
    def _validate_host(cls, v: str) -> str:
        clean = v.strip()
        if not _SAFE_HOST_ADDR_RE.fullmatch(clean):
            raise ValueError(f"Invalid integration host/IP: {v!r}")
        return clean

    @field_validator("health_path")
    @classmethod
    def _validate_health_path(cls, v: str) -> str:
        clean = v.strip()
        if not clean:
            return ""
        if not clean.startswith("/") or len(clean) > 128 or _FORBIDDEN_ENV_CHARS_RE.search(clean) or " " in clean:
            raise ValueError(f"health_path must start with '/' and contain no spaces: {v!r}")
        return clean


class IntegrationsUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    integrations: list[IntegrationEntry] = Field(default_factory=list)


class PortProbeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    url: str | None = None
    protocol: Literal["tcp", "http", "https"] = "tcp"
    health_path: str = ""
    timeout_sec: float = Field(default=1.5, ge=0.2, le=5.0)


class PolicyTestIpRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ip: str


class YamlBundleImportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    assets_yaml: str | None = None
    soar_policy_yaml: str | None = None
    integrations_yaml: str | None = None


# ---------------------------------------------------------------------------
# Low-level Safe File Helpers
# ---------------------------------------------------------------------------


def _atomic_write_text(path: Path, content: str, *, verify_yaml: bool = False) -> None:
    """Atomically write UTF-8 text to disk; optionally re-parse YAML before replacing."""
    if verify_yaml:
        parsed = yaml.safe_load(content)
        if not isinstance(parsed, dict):
            raise ValueError(f"Refusing to write non-mapping YAML to {path.name}")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    tmp_path.write_text(content, encoding="utf-8")
    os.replace(tmp_path, path)


def _parse_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in {"'", '"'}:
            v = v[1:-1]
        values[k] = v
    return values


def _update_env_file_atomic(
    path: Path,
    updates: dict[str, str],
    *,
    template_path: Path | None = None,
) -> None:
    """Preserve existing lines/comments in .env while updating or appending validated keys."""
    if path.is_file():
        lines = path.read_text(encoding="utf-8").splitlines()
    elif template_path is not None and template_path.is_file():
        lines = template_path.read_text(encoding="utf-8").splitlines()
    else:
        lines = ["# Generated by SOC-Agent Web Settings"]

    remaining = dict(updates)
    new_lines: list[str] = []
    for raw_line in lines:
        stripped = raw_line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            key = stripped.split("=", 1)[0].strip()
            if key in remaining:
                new_lines.append(f"{key}={remaining.pop(key)}")
                continue
        new_lines.append(raw_line)

    if remaining:
        if new_lines and new_lines[-1].strip():
            new_lines.append("")
        new_lines.append("# Updated via SOC-Agent Web Settings")
        for key, val in sorted(remaining.items()):
            new_lines.append(f"{key}={val}")

    _atomic_write_text(path, "\n".join(new_lines) + "\n", verify_yaml=False)


def probe_endpoint(req: PortProbeRequest) -> dict[str, Any]:
    """Perform a fast, bounded TCP or HTTP/HTTPS reachability probe."""
    host = req.host
    port = req.port
    protocol = req.protocol
    health_path = req.health_path

    if req.url:
        parsed = urlparse(req.url.strip())
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError(f"Invalid probe URL: {req.url!r}")
        protocol = parsed.scheme  # type: ignore[assignment]
        host = parsed.hostname
        port = parsed.port or (443 if protocol == "https" else 80)
        if not health_path:
            health_path = parsed.path or "/"

    if not host or not _SAFE_HOST_ADDR_RE.fullmatch(host.strip()):
        raise ValueError(f"Invalid probe host: {host!r}")
    if port is None:
        raise ValueError("Probe port is required when url is not specified")

    host_clean = host.strip().strip("[]")
    t0 = time.perf_counter()

    if protocol == "tcp":
        try:
            with socket.create_connection((host_clean, int(port)), timeout=req.timeout_sec):
                elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
                return {
                    "target": f"tcp://{host_clean}:{port}",
                    "reachable": True,
                    "latency_ms": elapsed,
                    "http_status": None,
                    "detail": f"TCP port {port} OPEN ({elapsed} ms)",
                }
        except OSError as exc:
            elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
            return {
                "target": f"tcp://{host_clean}:{port}",
                "reachable": False,
                "latency_ms": elapsed,
                "http_status": None,
                "detail": f"TCP port {port} unreachable ({exc.__class__.__name__})",
            }

    path_part = health_path if health_path.startswith("/") else f"/{health_path}" if health_path else "/"
    target_url = f"{protocol}://{host_clean}:{port}{path_part}"
    try:
        with httpx.Client(timeout=req.timeout_sec, verify=False, follow_redirects=False) as client:
            resp = client.get(target_url)
        elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
        return {
            "target": target_url,
            "reachable": True,
            "latency_ms": elapsed,
            "http_status": resp.status_code,
            "detail": f"HTTP {resp.status_code} ({elapsed} ms)",
        }
    except Exception as exc:
        elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
        return {
            "target": target_url,
            "reachable": False,
            "latency_ms": elapsed,
            "http_status": None,
            "detail": f"Unreachable ({exc.__class__.__name__})",
        }


# ---------------------------------------------------------------------------
# SettingsManager (Demo Sandbox vs Live Config Target)
# ---------------------------------------------------------------------------


class SettingsManager:
    """Manages safe reading, validation, atomic saving, and hot-reloading of SOC-Agent configs."""

    def __init__(
        self,
        *,
        sandbox_mode: bool = False,
        sandbox_dir: str | Path | None = None,
        custom_live_dir: str | Path | None = None,
    ) -> None:
        self.sandbox_mode = sandbox_mode
        self._sandbox_dir = Path(sandbox_dir) if sandbox_dir is not None else DEFAULT_DEMO_CONFIG_DIR
        self._custom_live_dir = Path(custom_live_dir) if custom_live_dir is not None else None
        if self.sandbox_mode:
            self._ensure_sandbox_seeded()

    @property
    def assets_path(self) -> Path:
        if self.sandbox_mode:
            return self._sandbox_dir / "assets.yaml"
        if self._custom_live_dir is not None:
            return self._custom_live_dir / "assets.yaml"
        env_p = os.getenv("SOC_ASSETS_FILE", "").strip()
        return Path(env_p) if env_p else DEFAULT_ASSETS_PATH

    @property
    def soar_policy_path(self) -> Path:
        if self.sandbox_mode:
            return self._sandbox_dir / "soar_policy.yaml"
        if self._custom_live_dir is not None:
            return self._custom_live_dir / "soar_policy.yaml"
        env_p = os.getenv("SOC_SOAR_POLICY_FILE", "").strip()
        return Path(env_p) if env_p else DEFAULT_SOAR_POLICY_PATH

    @property
    def integrations_path(self) -> Path:
        if self.sandbox_mode:
            return self._sandbox_dir / "integrations.yaml"
        if self._custom_live_dir is not None:
            return self._custom_live_dir / "integrations.yaml"
        env_p = os.getenv("SOC_INTEGRATIONS_FILE", "").strip()
        return Path(env_p) if env_p else DEFAULT_INTEGRATIONS_PATH

    @property
    def env_path(self) -> Path:
        if self.sandbox_mode:
            return self._sandbox_dir / ".env"
        if self._custom_live_dir is not None:
            return self._custom_live_dir / ".env"
        return PROJECT_ROOT / ".env"

    def _ensure_sandbox_seeded(self) -> None:
        self._sandbox_dir.mkdir(parents=True, exist_ok=True)
        for src, dst in (
            (DEFAULT_ASSETS_PATH, self._sandbox_dir / "assets.yaml"),
            (DEFAULT_SOAR_POLICY_PATH, self._sandbox_dir / "soar_policy.yaml"),
            (DEFAULT_INTEGRATIONS_PATH, self._sandbox_dir / "integrations.yaml"),
            (PROJECT_ROOT / ".env.example", self._sandbox_dir / ".env"),
        ):
            if not dst.is_file() and src.is_file():
                shutil.copyfile(src, dst)

    def load_integrations(self) -> list[dict[str, Any]]:
        path = self.integrations_path
        if not path.is_file() and DEFAULT_INTEGRATIONS_PATH.is_file():
            path = DEFAULT_INTEGRATIONS_PATH
        if not path.is_file():
            return []
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            return []
        raw_items = loaded.get("integrations")
        if not isinstance(raw_items, list):
            return []
        out: list[dict[str, Any]] = []
        for item in raw_items:
            if isinstance(item, dict):
                out.append(
                    {
                        "name": str(item.get("name", "")),
                        "type": str(item.get("type", "custom")),
                        "host": str(item.get("host", "127.0.0.1")),
                        "port": int(item.get("port", 80)),
                        "protocol": str(item.get("protocol", "http")),
                        "health_path": str(item.get("health_path", "")),
                        "enabled": bool(item.get("enabled", True)),
                        "notes": str(item.get("notes", "")),
                    }
                )
        return out

    def get_connectors_state(self) -> dict[str, Any]:
        """Return non-secret .env values + one-way masked status for secret keys (NEVER plaintext)."""
        template_vals = _parse_env_file(PROJECT_ROOT / ".env.example")
        file_vals = _parse_env_file(self.env_path)
        merged: dict[str, str] = dict(template_vals)
        merged.update(file_vals)
        if not self.sandbox_mode and self._custom_live_dir is None:
            for key in ALL_MANAGED_ENV_KEYS:
                if key in os.environ:
                    merged[key] = os.environ[key]

        non_secrets: dict[str, str] = {
            k: merged.get(k, "") for k in sorted(NON_SECRET_ENV_KEYS)
        }
        secrets_status: dict[str, dict[str, Any]] = {}
        for k in sorted(SECRET_ENV_KEYS):
            raw_val = merged.get(k, "").strip()
            # Treat obvious .env.example placeholder strings as unconfigured
            is_placeholder = raw_val.lower().startswith("your_") and raw_val.lower().endswith("_here")
            configured = bool(raw_val) and not is_placeholder
            secrets_status[k] = {
                "configured": configured,
                "masked": MASK_PLACEHOLDER if configured else "",
            }
        return {
            "env_file_exists": self.env_path.is_file(),
            "values": non_secrets,
            "secrets": secrets_status,
        }

    def get_full_state(self) -> dict[str, Any]:
        """Return the complete sanitized Settings view for all 5 UI tabs."""
        if self.sandbox_mode:
            self._ensure_sandbox_seeded()

        assets_cfg = load_assets_config(self.assets_path if self.assets_path.is_file() else None)
        soar_net = load_soar_policy(self.soar_policy_path if self.soar_policy_path.is_file() else None)
        raw_soar = soar_net.get("raw") or {}
        protected_accounts = (
            [str(a) for a in raw_soar.get("protected_accounts", [])]
            if isinstance(raw_soar.get("protected_accounts"), list)
            else sorted(reload_soar_user_policy(self.soar_policy_path if self.soar_policy_path.is_file() else None)["protected_accounts"])
        )
        allowed_user_ou = str(
            raw_soar.get("allowed_user_ou")
            or reload_soar_user_policy(self.soar_policy_path if self.soar_policy_path.is_file() else None)["allowed_user_ou"]
        )

        cfg = load_settings()
        git_meta = get_git_metadata(PROJECT_ROOT)

        return {
            "sandbox_mode": self.sandbox_mode,
            "storage_notice": (
                f"DEMO SANDBOX ACTIVE: Changes save to {self._sandbox_dir.name}/ and hot-reload in memory; "
                "real config/*.yaml and .env remain untouched."
                if self.sandbox_mode
                else "LIVE CONFIG WRITE: Changes save atomically to active YAML files and .env."
            ),
            "active_paths": {
                "assets_yaml": str(self.assets_path),
                "soar_policy_yaml": str(self.soar_policy_path),
                "integrations_yaml": str(self.integrations_path),
                "dotenv": str(self.env_path),
                "runtime_assets_loaded": get_active_assets_path(),
                "runtime_soar_loaded": get_active_soar_policy_path(),
            },
            "presets": CONNECTOR_PRESETS,
            "connectors": self.get_connectors_state(),
            "assets": {
                "domain_suffixes": assets_cfg["domain_suffixes"],
                "assets": sorted(assets_cfg["assets"].values(), key=lambda x: str(x.get("host", ""))),
                "threat_intel": sorted(assets_cfg["threat_intel"].values(), key=lambda x: str(x.get("ioc", ""))),
            },
            "soar_policy": {
                "protected_infra_ips": sorted(soar_net["protected_infra_ips"]),
                "protected_gateway_regexes": list(soar_net["protected_gateway_regexes"]),
                "protected_accounts": sorted(set(protected_accounts)),
                "allowed_user_ou": allowed_user_ou,
            },
            "integrations": self.load_integrations(),
            "invariants": {
                "readonly": True,
                "git_commit": git_meta["git_commit"],
                "git_dirty": git_meta["git_dirty"],
                "config_hash": compute_config_hash(cfg),
                "prompt_bundle_hash": compute_prompt_bundle_hash(),
                "frozen_settings": cfg.model_dump(mode="json"),
            },
        }

    def save_connectors(self, req: ConnectorsUpdateRequest) -> dict[str, Any]:
        """Atomically update allow-listed keys in .env while preserving untouched secrets."""
        if self.sandbox_mode:
            self._ensure_sandbox_seeded()

        existing = _parse_env_file(self.env_path)
        updates: dict[str, str] = dict(req.values)

        for key in req.clear_secrets:
            updates[key] = ""

        for key, val in req.secrets.items():
            # Blank or unchanged mask preserves existing secret in .env
            if not val or val == MASK_PLACEHOLDER:
                if key in existing and key not in req.clear_secrets:
                    continue
                continue
            updates[key] = val

        _update_env_file_atomic(
            self.env_path,
            updates,
            template_path=PROJECT_ROOT / ".env.example",
        )

        # In live non-sandbox mode, also sync current process env for immediate effect
        if not self.sandbox_mode and self._custom_live_dir is None:
            for k, v in updates.items():
                os.environ[k] = v

        return {
            "saved": True,
            "sandbox_mode": self.sandbox_mode,
            "updated_keys": sorted(k for k in updates if k not in SECRET_ENV_KEYS),
            "updated_secrets_count": sum(1 for k in updates if k in SECRET_ENV_KEYS and updates[k]),
            "cleared_secrets": sorted(req.clear_secrets),
            "connectors": self.get_connectors_state(),
        }

    def save_assets(self, req: AssetsUpdateRequest) -> dict[str, Any]:
        """Validate, atomically save assets.yaml, and hot-reload enrich/tools catalog."""
        if self.sandbox_mode:
            self._ensure_sandbox_seeded()

        assets_dict: dict[str, dict[str, Any]] = {}
        for item in req.assets:
            d = item.model_dump(mode="json")
            if not d["fqdn"]:
                d["fqdn"] = d["host"]
            assets_dict[item.host] = d

        ti_dict: dict[str, dict[str, Any]] = {}
        for ti in req.threat_intel:
            ti_dict[ti.ioc] = ti.model_dump(mode="json")

        payload = {
            "domain_suffixes": req.domain_suffixes,
            "assets": assets_dict,
            "threat_intel": ti_dict,
        }
        yaml_text = (
            "# Offline Asset Catalog, Domain Suffixes & Threat Intelligence for soc-agent\n"
            + yaml.safe_dump(payload, sort_keys=False, allow_unicode=True)
        )
        _atomic_write_text(self.assets_path, yaml_text, verify_yaml=True)
        reloaded = reload_asset_catalog(self.assets_path)
        return {
            "saved": True,
            "hot_reloaded": True,
            "sandbox_mode": self.sandbox_mode,
            "path": str(self.assets_path),
            "assets_count": len(reloaded["assets"]),
            "domain_suffixes": reloaded["domain_suffixes"],
            "threat_intel_count": len(reloaded["threat_intel"]),
        }

    def save_soar_policy(self, req: SoarPolicyUpdateRequest) -> dict[str, Any]:
        """Validate, atomically save soar_policy.yaml, and hot-reload K4 SOAR guardrails."""
        if self.sandbox_mode:
            self._ensure_sandbox_seeded()

        payload = {
            "protected_infra_ips": req.protected_infra_ips,
            "protected_gateway_regexes": req.protected_gateway_regexes,
            "protected_accounts": req.protected_accounts,
            "allowed_user_ou": req.allowed_user_ou,
        }
        yaml_text = (
            "# SOAR Safety Guardrails Policy for soc-agent (K4 Enforcement)\n"
            + yaml.safe_dump(payload, sort_keys=False, allow_unicode=True)
        )
        _atomic_write_text(self.soar_policy_path, yaml_text, verify_yaml=True)
        reload_soar_policy(str(self.soar_policy_path))
        return {
            "saved": True,
            "hot_reloaded": True,
            "sandbox_mode": self.sandbox_mode,
            "path": str(self.soar_policy_path),
            "protected_infra_ips_count": len(req.protected_infra_ips),
            "protected_accounts_count": len(req.protected_accounts),
            "allowed_user_ou": req.allowed_user_ou,
        }

    def save_integrations(self, req: IntegrationsUpdateRequest) -> dict[str, Any]:
        """Validate and atomically save extensible integrations.yaml."""
        if self.sandbox_mode:
            self._ensure_sandbox_seeded()

        payload = {"integrations": [item.model_dump(mode="json") for item in req.integrations]}
        yaml_text = (
            "# Extensible Custom Endpoints & Port Registry for soc-agent\n"
            + yaml.safe_dump(payload, sort_keys=False, allow_unicode=True)
        )
        _atomic_write_text(self.integrations_path, yaml_text, verify_yaml=True)
        return {
            "saved": True,
            "sandbox_mode": self.sandbox_mode,
            "path": str(self.integrations_path),
            "integrations_count": len(req.integrations),
        }

    def test_ip(self, ip: str) -> dict[str, Any]:
        """Test whether an IP is currently blocked by active K4 SOAR policy."""
        try:
            normalized = validate_block_ip_target(ip)
            return {
                "ip": normalized,
                "blocked": False,
                "reason": f"ALLOWED: '{normalized}' is not in protected infrastructure IPs or gateway regexes.",
            }
        except SOARPolicyError as exc:
            return {
                "ip": ip.strip(),
                "blocked": True,
                "reason": str(exc),
            }

    def export_yaml_bundle(self) -> dict[str, Any]:
        """Export non-secret infrastructure YAML bundle (NEVER includes .env or secrets)."""
        if self.sandbox_mode:
            self._ensure_sandbox_seeded()

        def _read_or_default(primary: Path, fallback: Path) -> str:
            if primary.is_file():
                return primary.read_text(encoding="utf-8")
            if fallback.is_file():
                return fallback.read_text(encoding="utf-8")
            return ""

        return {
            "bundle_version": "1.0",
            "includes_secrets": False,
            "assets_yaml": _read_or_default(self.assets_path, DEFAULT_ASSETS_PATH),
            "soar_policy_yaml": _read_or_default(self.soar_policy_path, DEFAULT_SOAR_POLICY_PATH),
            "integrations_yaml": _read_or_default(self.integrations_path, DEFAULT_INTEGRATIONS_PATH),
        }

    def import_yaml_bundle(self, req: YamlBundleImportRequest) -> dict[str, Any]:
        """Validate all supplied YAML documents via Pydantic before writing & hot-reloading."""
        results: dict[str, Any] = {}

        if req.assets_yaml is not None and req.assets_yaml.strip():
            raw = yaml.safe_load(req.assets_yaml)
            if not isinstance(raw, dict):
                raise ValueError("assets_yaml must be a YAML mapping")
            raw_assets = raw.get("assets") or {}
            if isinstance(raw_assets, dict):
                assets_list = [
                    AssetEntry.model_validate({"host": k, **v})
                    for k, v in raw_assets.items()
                    if isinstance(v, dict)
                ]
            elif isinstance(raw_assets, list):
                assets_list = [AssetEntry.model_validate(item) for item in raw_assets]
            else:
                raise ValueError("assets_yaml 'assets' must be a mapping or list")

            raw_ti = raw.get("threat_intel") or {}
            if isinstance(raw_ti, dict):
                ti_list = [
                    ThreatIntelEntry.model_validate({"ioc": k, **v})
                    for k, v in raw_ti.items()
                    if isinstance(v, dict)
                ]
            elif isinstance(raw_ti, list):
                ti_list = [ThreatIntelEntry.model_validate(item) for item in raw_ti]
            else:
                raise ValueError("assets_yaml 'threat_intel' must be a mapping or list")

            parsed_assets = AssetsUpdateRequest(
                domain_suffixes=list(raw.get("domain_suffixes") or []),
                assets=assets_list,
                threat_intel=ti_list,
            )
            results["assets"] = self.save_assets(parsed_assets)

        if req.soar_policy_yaml is not None and req.soar_policy_yaml.strip():
            raw = yaml.safe_load(req.soar_policy_yaml)
            if not isinstance(raw, dict):
                raise ValueError("soar_policy_yaml must be a YAML mapping")
            parsed_soar = SoarPolicyUpdateRequest(
                protected_infra_ips=list(raw.get("protected_infra_ips") or []),
                protected_gateway_regexes=list(raw.get("protected_gateway_regexes") or []),
                protected_accounts=list(raw.get("protected_accounts") or []),
                allowed_user_ou=str(raw.get("allowed_user_ou") or ""),
            )
            results["soar_policy"] = self.save_soar_policy(parsed_soar)

        if req.integrations_yaml is not None and req.integrations_yaml.strip():
            raw = yaml.safe_load(req.integrations_yaml)
            if not isinstance(raw, dict):
                raise ValueError("integrations_yaml must be a YAML mapping")
            parsed_int = IntegrationsUpdateRequest(
                integrations=[IntegrationEntry.model_validate(item) for item in (raw.get("integrations") or [])]
            )
            results["integrations"] = self.save_integrations(parsed_int)

        return {"imported": True, "sandbox_mode": self.sandbox_mode, "results": results}

    def restore_defaults(self) -> dict[str, Any]:
        """Restore canonical default assets, soar_policy, and integrations templates."""
        default_assets_req = AssetsUpdateRequest(
            domain_suffixes=list(_DEFAULT_DOMAIN_SUFFIXES),
            assets=[AssetEntry.model_validate(v) for v in _DEFAULT_ASSET_CATALOG.values()],
            threat_intel=[ThreatIntelEntry.model_validate(v) for v in _DEFAULT_OFFLINE_THREAT_INTEL.values()],
        )
        self.save_assets(default_assets_req)

        default_soar_req = SoarPolicyUpdateRequest(
            protected_infra_ips=list(_DEFAULT_PROTECTED_INFRA_IPS),
            protected_gateway_regexes=list(_DEFAULT_GATEWAY_REGEXES),
            protected_accounts=list(_DEFAULT_PROTECTED_ACCOUNTS),
            allowed_user_ou=_DEFAULT_ALLOWED_USER_OU,
        )
        self.save_soar_policy(default_soar_req)

        if self.sandbox_mode:
            for src, dst in (
                (DEFAULT_INTEGRATIONS_PATH, self.integrations_path),
                (PROJECT_ROOT / ".env.example", self.env_path),
            ):
                if src.is_file():
                    _atomic_write_text(dst, src.read_text(encoding="utf-8"), verify_yaml=dst.suffix == ".yaml")
        elif DEFAULT_INTEGRATIONS_PATH.is_file() and DEFAULT_INTEGRATIONS_PATH.resolve() != self.integrations_path.resolve():
            _atomic_write_text(
                self.integrations_path,
                DEFAULT_INTEGRATIONS_PATH.read_text(encoding="utf-8"),
                verify_yaml=True,
            )

        return {
            "restored": True,
            "sandbox_mode": self.sandbox_mode,
            "state": self.get_full_state(),
        }
