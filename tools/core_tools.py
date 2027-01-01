"""5 Core Read-Only Investigation Tools (Phase 2)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from collectors.alert_reader import (
    TELEMETRY_INDEX_PATTERN,
    normalize_host_name,
    normalize_user_name,
)
from collectors.es_client import get_nested_field
from graph.enrich import get_domain_suffixes, lookup_asset, lookup_threat_intel


def _format_hit(hit: dict[str, Any]) -> dict[str, Any]:
    return {
        "index": str(hit.get("_index", "")),
        "log_id": str(hit.get("_id", "")),
        "source": hit.get("_source", {}),
    }


def _host_variants(host: str) -> list[str]:
    norm = normalize_host_name(host)
    variants = [host.strip()]
    candidates = [norm, norm.upper()] if norm else []
    if norm:
        for suffix in get_domain_suffixes():
            clean_suffix = suffix.strip().lstrip(".")
            if clean_suffix:
                candidates.append(f"{norm}.{clean_suffix}")
    for candidate in candidates:
        if candidate and candidate not in variants:
            variants.append(candidate)
    asset = lookup_asset(norm)
    fqdn = asset.get("fqdn")
    if fqdn and fqdn not in variants:
        variants.append(str(fqdn))
    return variants


def query_logs_by_entity(
    es_client: Any,
    *,
    entity_type: str,
    value: str,
    start_utc: datetime,
    end_utc: datetime,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """Core Tool 1: Query telemetry logs by a validated entity and time window."""
    time_filter = {
        "range": {
            "@timestamp": {
                "gte": start_utc.isoformat(),
                "lte": end_utc.isoformat(),
            }
        }
    }

    if entity_type == "host":
        entity_clause: dict[str, Any] = {"terms": {"host.name": _host_variants(value)}}
    elif entity_type == "user":
        norm_user = normalize_user_name(value)
        entity_clause = {"terms": {"user.name": list({value, norm_user})}}
    elif entity_type == "ip":
        entity_clause = {
            "bool": {
                "should": [
                    {"term": {"source.ip": value}},
                    {"term": {"destination.ip": value}},
                    {"term": {"host.ip": value}},
                ],
                "minimum_should_match": 1,
            }
        }
    elif entity_type == "process":
        entity_clause = {
            "bool": {
                "should": [
                    {"term": {"process.entity_id": value}},
                    {"term": {"process.parent.entity_id": value}},
                    {"term": {"process.name": value}},
                ],
                "minimum_should_match": 1,
            }
        }
    elif entity_type == "file_hash":
        entity_clause = {"term": {"file.hash.sha256": value.lower()}}
    elif entity_type == "logon_id":
        entity_clause = {"term": {"lab.logon_id": value.lower()}}
    else:
        raise ValueError(f"Unsupported entity_type: {entity_type}")

    resp = es_client.search(
        index=TELEMETRY_INDEX_PATTERN,
        query={"bool": {"filter": [time_filter, entity_clause]}},
        size=min(limit, 50),
        sort=[{"@timestamp": {"order": "asc"}}],
    )
    return [_format_hit(hit) for hit in resp.get("hits", {}).get("hits", [])]


def get_process_tree(
    es_client: Any,
    *,
    host: str,
    process_guid: str,
    start_utc: datetime,
    end_utc: datetime,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """Core Tool 2: Retrieve process node, parent, and child processes for a process GUID."""
    cap = min(limit, 50)
    time_filter = {
        "range": {
            "@timestamp": {
                "gte": start_utc.isoformat(),
                "lte": end_utc.isoformat(),
            }
        }
    }
    host_filter = {"terms": {"host.name": _host_variants(host)}}

    resp = es_client.search(
        index="winlogbeat-*",
        query={
            "bool": {
                "filter": [
                    time_filter,
                    host_filter,
                    {
                        "bool": {
                            "should": [
                                {"term": {"process.entity_id": process_guid}},
                                {"term": {"process.parent.entity_id": process_guid}},
                            ],
                            "minimum_should_match": 1,
                        }
                    },
                ]
            }
        },
        size=cap,
        sort=[{"@timestamp": {"order": "asc"}}],
    )
    hits = resp.get("hits", {}).get("hits", [])
    rows = [_format_hit(h) for h in hits]
    seen = {r["log_id"] for r in rows}

    # Also fetch immediate parent record if referenced and within cap (supports flat & nested ECS)
    parent_guids: set[str] = set()
    for row in rows:
        src = row.get("source", {})
        proc_eid = get_nested_field(src, "process.entity_id")
        parent_eid = get_nested_field(src, "process.parent.entity_id")
        if isinstance(proc_eid, list):
            proc_eid = proc_eid[0] if proc_eid else None
        if isinstance(parent_eid, list):
            parent_eid = parent_eid[0] if parent_eid else None
        if proc_eid == process_guid and parent_eid:
            parent_guids.add(str(parent_eid))
    if parent_guids and len(rows) < cap:
        parent_resp = es_client.search(
            index="winlogbeat-*",
            query={
                "bool": {
                    "filter": [
                        time_filter,
                        host_filter,
                        {"terms": {"process.entity_id": sorted(parent_guids)}},
                    ]
                }
            },
            size=cap - len(rows),
            sort=[{"@timestamp": {"order": "asc"}}],
        )
        for hit in parent_resp.get("hits", {}).get("hits", []):
            formatted = _format_hit(hit)
            if formatted["log_id"] not in seen:
                seen.add(formatted["log_id"])
                rows.append(formatted)

    rows.sort(key=lambda r: str(r["source"].get("@timestamp", "")))
    return rows[:cap]


def get_logon_sessions(
    es_client: Any,
    *,
    user: str | None = None,
    host: str | None = None,
    logon_id: str | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """Core Tool 3: Query authentication/logon session records by user, host, or logon_id.

    Does NOT accept start_utc or end_utc parameters (extra parameters are forbidden by ToolSandbox).
    """
    filters: list[dict[str, Any]] = [{"term": {"event.category": "authentication"}}]
    if user:
        norm_user = normalize_user_name(user)
        filters.append({"terms": {"user.name": list({user, norm_user})}})
    if host:
        filters.append({"terms": {"host.name": _host_variants(host)}})
    if logon_id:
        filters.append({"term": {"lab.logon_id": logon_id.lower()}})

    resp = es_client.search(
        index="winlogbeat-*",
        query={"bool": {"filter": filters}},
        size=min(limit, 50),
        # This tool has no time window, so an ascending query would only ever see the oldest logons.
        sort=[{"@timestamp": {"order": "desc"}}],
    )
    rows = [_format_hit(hit) for hit in resp.get("hits", {}).get("hits", [])]
    return sorted(rows, key=lambda r: str(get_nested_field(r["source"], "@timestamp") or ""))


def get_asset_info(*, name: str) -> dict[str, Any]:
    """Core Tool 4: Retrieve offline asset metadata (role, criticality, shared flag, IP)."""
    return lookup_asset(name)


def get_threat_intel(*, ioc: str) -> dict[str, Any]:
    """Core Tool 5: Retrieve offline threat intelligence verdict for an IOC."""
    return lookup_threat_intel(ioc)
