"""SOAR Network Containment Executor (Tier 2 block_ip, Tier 3 isolate_host + Rollback via NET01 SSH)."""

from __future__ import annotations

import ipaddress
import os
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from config.loader import PROJECT_ROOT, load_dotenv
from graph.enrich import lookup_asset

DEFAULT_SOAR_POLICY_PATH = PROJECT_ROOT / "config" / "soar_policy.yaml"

_DEFAULT_PROTECTED_INFRA_IPS: tuple[str, ...] = (
    "10.10.10.10",  # DC01
    "10.10.30.1",   # Management / Firewall Host
    "10.10.30.2",   # Infra reserved
    "10.10.30.10",  # LAKE01 (Elastic Stack)
    "10.10.30.20",  # ORCH01 (Command Center / SOAR)
)
_DEFAULT_GATEWAY_REGEXES: tuple[str, ...] = (r"^10\.10\.\d{1,3}\.254$",)

PROTECTED_INFRA_IPS: frozenset[str] = frozenset(_DEFAULT_PROTECTED_INFRA_IPS)
_PROTECTED_GATEWAY_RES: list[re.Pattern[str]] = [re.compile(p) for p in _DEFAULT_GATEWAY_REGEXES]
_LOADED_SOAR_POLICY_ENV: str | None = None
_ACTIVE_SOAR_POLICY_PATH: str = str(DEFAULT_SOAR_POLICY_PATH)


def _resolve_soar_policy_path(path: str | Path | None = None) -> Path:
    if path is not None:
        return Path(path)
    env_path = os.getenv("SOC_SOAR_POLICY_FILE", "").strip()
    if env_path:
        return Path(env_path)
    return DEFAULT_SOAR_POLICY_PATH


def load_soar_policy(path: str | Path | None = None) -> dict[str, Any]:
    """Load SOAR policy YAML (protected IPs, gateway regexes, protected accounts, allowed OU)."""
    target = _resolve_soar_policy_path(path)
    raw: dict[str, Any] = {}
    if target.is_file():
        loaded = yaml.safe_load(target.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            raw = loaded

    raw_ips = raw.get("protected_infra_ips")
    if isinstance(raw_ips, list):
        infra_ips = frozenset(str(ip).strip() for ip in raw_ips if str(ip).strip())
    else:
        infra_ips = frozenset(_DEFAULT_PROTECTED_INFRA_IPS)

    raw_regexes = raw.get("protected_gateway_regexes")
    if isinstance(raw_regexes, list):
        gw_patterns = [str(p).strip() for p in raw_regexes if str(p).strip()]
    else:
        gw_patterns = list(_DEFAULT_GATEWAY_REGEXES)

    return {
        "path": str(target),
        "protected_infra_ips": infra_ips,
        "protected_gateway_regexes": gw_patterns,
        "raw": raw,
    }


def reload_soar_block_policy(path: str | Path | None = None) -> dict[str, Any]:
    """Reload network containment policy in-place from YAML (or SOC_SOAR_POLICY_FILE)."""
    global PROTECTED_INFRA_IPS, _LOADED_SOAR_POLICY_ENV, _ACTIVE_SOAR_POLICY_PATH
    cfg = load_soar_policy(path)
    PROTECTED_INFRA_IPS = cfg["protected_infra_ips"]
    _PROTECTED_GATEWAY_RES[:] = [re.compile(p) for p in cfg["protected_gateway_regexes"]]
    _LOADED_SOAR_POLICY_ENV = os.getenv("SOC_SOAR_POLICY_FILE", "").strip()
    _ACTIVE_SOAR_POLICY_PATH = cfg["path"]
    return cfg


def get_active_soar_policy_path() -> str:
    _ensure_block_policy_synced()
    return _ACTIVE_SOAR_POLICY_PATH


def _ensure_block_policy_synced() -> None:
    current_env = os.getenv("SOC_SOAR_POLICY_FILE", "").strip()
    if _LOADED_SOAR_POLICY_ENV is None or current_env != _LOADED_SOAR_POLICY_ENV:
        reload_soar_block_policy()


def get_protected_infra_ips() -> frozenset[str]:
    _ensure_block_policy_synced()
    return PROTECTED_INFRA_IPS


reload_soar_block_policy()


class SOARPolicyError(ValueError):
    """Raised when a SOAR action targets a protected infrastructure IP, host, or account."""


def _is_mock_mode(mock_mode: bool | None) -> bool:
    if mock_mode is not None:
        return mock_mode
    load_dotenv(override=False)
    return os.getenv("SOAR_MOCK_MODE", "true").strip().lower() in {"1", "true", "yes", "on"}


def validate_block_ip_target(target_ip: str) -> str:
    """Validate IPv4 address and hard-block all protected infrastructure & gateway IPs."""
    _ensure_block_policy_synced()
    cleaned = target_ip.strip()
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise SOARPolicyError(f"Invalid IP address for SOAR block: {target_ip!r}") from exc

    ip_str = str(ip_obj)
    if ip_str in PROTECTED_INFRA_IPS or any(rx.fullmatch(ip_str) for rx in _PROTECTED_GATEWAY_RES):
        raise SOARPolicyError(
            f"Blocked by SOAR safety policy: '{ip_str}' is a protected infrastructure/gateway IP."
        )
    return ip_str


def _resolve_host_to_ip(host_or_ip: str) -> str:
    cleaned = host_or_ip.strip()
    try:
        ipaddress.ip_address(cleaned)
        return cleaned
    except ValueError:
        asset = lookup_asset(cleaned)
        if not asset.get("ip"):
            raise SOARPolicyError(f"Unable to resolve host '{host_or_ip}' to a known IP address.")
        return str(asset["ip"])


def _run_ssh_soar_block(action: str, ip_str: str) -> dict[str, Any]:
    ssh_host = os.getenv("SOAR_NET01_SSH_HOST", "soar-block@10.10.30.254")
    ssh_key = os.getenv("SOAR_NET01_SSH_KEY", "")
    cmd = ["ssh", "-o", "BatchMode=yes"]
    if ssh_key:
        cmd.extend(["-i", ssh_key])
    cmd.extend([ssh_host, "soar-block", action, ip_str])
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=30)
    if proc.returncode != 0:
        raise RuntimeError(f"NET01 soar-block failed ({proc.returncode}): {proc.stderr.strip()}")
    return {"stdout": proc.stdout.strip(), "returncode": proc.returncode}


def execute_block_ip(target_ip: str, *, mock_mode: bool | None = None) -> dict[str, Any]:
    """Tier 2: Block target IP on NET01 via SSH soar-block (or mock)."""
    ip_str = validate_block_ip_target(target_ip)
    use_mock = _is_mock_mode(mock_mode)
    details = (
        {"message": f"[MOCK] NET01 nftables drop rule added for {ip_str}"}
        if use_mock
        else _run_ssh_soar_block("block-ip", ip_str)
    )
    return {
        "action": "block_ip",
        "tier": 2,
        "target": ip_str,
        "status": "executed",
        "mock_mode": use_mock,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "details": details,
    }


def rollback_block_ip(target_ip: str, *, mock_mode: bool | None = None) -> dict[str, Any]:
    """Rollback Tier 2 block_ip on NET01."""
    ip_str = validate_block_ip_target(target_ip)
    use_mock = _is_mock_mode(mock_mode)
    details = (
        {"message": f"[MOCK] NET01 nftables drop rule removed for {ip_str}"}
        if use_mock
        else _run_ssh_soar_block("unblock-ip", ip_str)
    )
    return {
        "action": "rollback_block_ip",
        "tier": 2,
        "target": ip_str,
        "status": "rolled_back",
        "mock_mode": use_mock,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "details": details,
    }


def execute_isolate_host(host_or_ip: str, *, mock_mode: bool | None = None) -> dict[str, Any]:
    """Tier 3: Isolate host on NET01 via SSH soar-block (or mock)."""
    ip_str = validate_block_ip_target(_resolve_host_to_ip(host_or_ip))
    use_mock = _is_mock_mode(mock_mode)
    details = (
        {"message": f"[MOCK] NET01 host isolation enabled for {host_or_ip} ({ip_str})"}
        if use_mock
        else _run_ssh_soar_block("isolate-host", ip_str)
    )
    return {
        "action": "isolate_host",
        "tier": 3,
        "target": host_or_ip,
        "resolved_ip": ip_str,
        "status": "executed",
        "mock_mode": use_mock,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "details": details,
    }


def rollback_isolate_host(host_or_ip: str, *, mock_mode: bool | None = None) -> dict[str, Any]:
    """Rollback Tier 3 isolate_host on NET01."""
    ip_str = validate_block_ip_target(_resolve_host_to_ip(host_or_ip))
    use_mock = _is_mock_mode(mock_mode)
    details = (
        {"message": f"[MOCK] NET01 host isolation removed for {host_or_ip} ({ip_str})"}
        if use_mock
        else _run_ssh_soar_block("unisolate-host", ip_str)
    )
    return {
        "action": "rollback_isolate_host",
        "tier": 3,
        "target": host_or_ip,
        "resolved_ip": ip_str,
        "status": "rolled_back",
        "mock_mode": use_mock,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "details": details,
    }
