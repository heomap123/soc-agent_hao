"""3 Internal Helper Read-Only Tools (Phase 2)."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

from collectors.alert_reader import AlertReader
from graph.enrich import lookup_asset
from graph.merge import load_attack_offline


def get_alert(es_client: Any, *, alert_id: str) -> dict[str, Any]:
    """Helper Tool 6: Fetch and normalize a single alert by ID."""
    reader = AlertReader(es_client)
    alert = reader.get_alert_by_id(alert_id)
    if alert is None:
        return {"found": False, "alert_id": alert_id, "alert": None}
    return {
        "found": True,
        "alert_id": alert.alert_id,
        "alert": alert.model_dump(mode="json"),
    }


def get_network_links(
    es_client: Any,
    *,
    host_or_ip: str,
    start_utc: datetime,
    end_utc: datetime,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """Helper Tool 7: Query network flow logs from both filebeat-* and nftables-*."""
    asset = lookup_asset(host_or_ip)
    target_ip = asset.get("ip") or host_or_ip.strip()

    resp = es_client.search(
        index="filebeat-*,nftables-*",
        query={
            "bool": {
                "filter": [
                    {
                        "range": {
                            "@timestamp": {
                                "gte": start_utc.isoformat(),
                                "lte": end_utc.isoformat(),
                            }
                        }
                    },
                    {
                        "bool": {
                            "should": [
                                {"term": {"source.ip": target_ip}},
                                {"term": {"destination.ip": target_ip}},
                            ],
                            "minimum_should_match": 1,
                        }
                    },
                ]
            }
        },
        size=min(limit, 50),
        sort=[{"@timestamp": {"order": "asc"}}],
    )
    return [
        {
            "index": str(hit.get("_index", "")),
            "log_id": str(hit.get("_id", "")),
            "source": hit.get("_source", {}),
        }
        for hit in resp.get("hits", {}).get("hits", [])
    ]


def lookup_attack(
    *,
    technique_id: str,
    attack_path: str | Path | None = None,
) -> dict[str, Any]:
    """Helper Tool 8: Lookup MITRE ATT&CK technique metadata from config/attack_offline.json."""
    attack_db = load_attack_offline(attack_path)
    tid = technique_id.strip().upper()
    if tid in attack_db:
        return {"found": True, **attack_db[tid]}
    return {
        "found": False,
        "technique_id": tid,
        "name": "Unknown",
        "tactics": [],
        "description": "",
    }
