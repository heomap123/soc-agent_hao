"""Step 1 (Deterministic): Alert context enrichment, offline asset catalog & threat intel."""

from __future__ import annotations

from typing import Any

from collectors.alert_reader import normalize_host_name, normalize_user_name
from config.loader import Settings, load_settings
from config.schemas import NormalizedAlert

ASSET_CATALOG: dict[str, dict[str, Any]] = {
    "dc01": {
        "host": "dc01",
        "fqdn": "dc01.lab.local",
        "host_role": "domain_controller",
        "criticality": "critical",
        "ip": "10.10.10.10",
        "os": "Windows Server 2022",
        "is_shared_host": True,
    },
    "srv01": {
        "host": "srv01",
        "fqdn": "srv01.lab.local",
        "host_role": "member_server",
        "criticality": "high",
        "ip": "10.10.10.20",
        "os": "Windows Server 2022",
        "is_shared_host": True,
    },
    "ws01": {
        "host": "ws01",
        "fqdn": "ws01.lab.local",
        "host_role": "workstation",
        "criticality": "medium",
        "ip": "10.10.20.11",
        "os": "Windows 11",
        "is_shared_host": False,
    },
    "ws02": {
        "host": "ws02",
        "fqdn": "ws02.lab.local",
        "host_role": "workstation",
        "criticality": "medium",
        "ip": "10.10.20.12",
        "os": "Windows 11",
        "is_shared_host": False,
    },
    "net01": {
        "host": "net01",
        "fqdn": "net01.lab.local",
        "host_role": "router_firewall",
        "criticality": "high",
        "ip": "10.10.30.1",
        "os": "Linux",
        "is_shared_host": True,
    },
    "atk01": {
        "host": "atk01",
        "fqdn": "atk01.lab.local",
        "host_role": "external_host",
        "criticality": "low",
        "ip": "10.10.40.10",
        "os": "Kali Linux",
        "is_shared_host": False,
    },
}

IP_TO_HOST: dict[str, str] = {info["ip"]: host for host, info in ASSET_CATALOG.items()}

OFFLINE_THREAT_INTEL: dict[str, dict[str, Any]] = {
    "10.10.40.10": {
        "ioc": "10.10.40.10",
        "ioc_type": "ip",
        "verdict": "malicious",
        "confidence": "high",
        "tags": ["brute_force", "external_attacker", "lab_redteam"],
        "source": "offline_ti_feed",
    },
    "deadbeef0000111122223333444455556666777788889999aaaabbbbccccdddd": {
        "ioc": "deadbeef0000111122223333444455556666777788889999aaaabbbbccccdddd",
        "ioc_type": "sha256",
        "verdict": "malicious",
        "confidence": "high",
        "tags": ["payload", "stage2_dropper"],
        "source": "offline_ti_feed",
    },
    "evil-c2.example": {
        "ioc": "evil-c2.example",
        "ioc_type": "domain",
        "verdict": "malicious",
        "confidence": "high",
        "tags": ["c2"],
        "source": "offline_ti_feed",
    },
}

COMMON_ENTITIES: frozenset[str] = frozenset(
    {
        "system",
        "local service",
        "network service",
        "anonymous logon",
        "127.0.0.1",
        "::1",
    }
)


def lookup_asset(name: str) -> dict[str, Any]:
    """Lookup host asset metadata offline (accepts FQDN, short hostname, or IP)."""
    raw = name.strip().lower()
    if raw in IP_TO_HOST:
        raw = IP_TO_HOST[raw]
    normalized = normalize_host_name(raw)
    if normalized in ASSET_CATALOG:
        return dict(ASSET_CATALOG[normalized])
    return {
        "host": normalized,
        "fqdn": name.strip(),
        "host_role": "unknown",
        "criticality": "low",
        "ip": None,
        "os": "unknown",
        "is_shared_host": False,
    }


def lookup_threat_intel(ioc: str) -> dict[str, Any]:
    """Lookup an IOC (IP, SHA-256 hash, domain) in the offline Threat Intel table."""
    key = ioc.strip().lower()
    if key in OFFLINE_THREAT_INTEL:
        return dict(OFFLINE_THREAT_INTEL[key])
    return {
        "ioc": key,
        "ioc_type": "unknown",
        "verdict": "unknown",
        "confidence": "low",
        "tags": [],
        "source": "offline_ti_feed",
    }


def enrich_alert(
    alert: NormalizedAlert,
    settings: Settings | None = None,
) -> NormalizedAlert:
    """Enrich a NormalizedAlert with host role, shared-host flag, privilege flag, and offline TI."""
    cfg = settings or load_settings()
    shared_hosts = {h.lower() for h in cfg.shared_hosts}
    protected_accounts = {u.lower() for u in cfg.protected_accounts}

    entities = dict(alert.entities)

    raw_host = entities.get("host") or entities.get("host_raw") or ""
    host = normalize_host_name(str(raw_host)) if raw_host else ""
    if host:
        asset = lookup_asset(host)
        entities["host"] = host
        entities["host_role"] = asset["host_role"]
        entities["asset_criticality"] = asset["criticality"]
        entities["is_shared_host"] = host in shared_hosts or bool(asset["is_shared_host"])
        if asset.get("ip") and not entities.get("host_ip"):
            entities["host_ip"] = asset["ip"]
    else:
        entities.setdefault("host_role", "unknown")
        entities.setdefault("asset_criticality", "low")
        entities.setdefault("is_shared_host", False)

    raw_user = entities.get("user") or entities.get("user_raw") or ""
    user = normalize_user_name(str(raw_user)) if raw_user else ""
    if user:
        entities["user"] = user
        entities["is_privileged_user"] = (
            user in protected_accounts
            or user.startswith("adm.")
            or user.startswith("svc_")
        )
    else:
        entities.setdefault("is_privileged_user", False)

    ti_matches: list[dict[str, Any]] = []
    for field_name in ("source_ip", "destination_ip", "file_hash", "ioc"):
        val = entities.get(field_name)
        if not val:
            continue
        ti = lookup_threat_intel(str(val))
        if ti["verdict"] == "malicious":
            ti_matches.append({"field": field_name, **ti})
    entities["ti_matches"] = ti_matches

    return alert.model_copy(update={"entities": entities})


def enrich_alerts(
    alerts: list[NormalizedAlert],
    settings: Settings | None = None,
) -> list[NormalizedAlert]:
    """Enrich a list of alerts using frozen settings."""
    cfg = settings or load_settings()
    return [enrich_alert(alert, settings=cfg) for alert in alerts]
