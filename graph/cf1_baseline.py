"""CF1 Baseline: Naive grouping by (host OR user) within T_chain window."""

from __future__ import annotations

from typing import Any

import networkx as nx

from collectors.alert_reader import normalize_host_name, normalize_user_name
from config.loader import Settings, load_settings
from config.schemas import NormalizedAlert


def build_cf1_chains(
    alerts: list[NormalizedAlert],
    settings: Settings | None = None,
) -> list[dict[str, Any]]:
    """Group alerts naively if they share host OR user within T_chain + delta_clock."""
    cfg = settings or load_settings()
    t_chain_sec = cfg.t_chain_minutes * 60 + cfg.delta_clock_seconds
    ordered = sorted(alerts, key=lambda a: (a.timestamp_utc, a.alert_id))
    alerts_by_id = {a.alert_id: a for a in ordered}

    graph = nx.Graph()
    for alert in ordered:
        graph.add_node(alert.alert_id)

    for i in range(len(ordered)):
        for j in range(i + 1, len(ordered)):
            a, b = ordered[i], ordered[j]
            dt_sec = abs((b.timestamp_utc - a.timestamp_utc).total_seconds())
            if dt_sec > t_chain_sec:
                continue

            host_a = normalize_host_name(str(a.entities.get("host") or ""))
            host_b = normalize_host_name(str(b.entities.get("host") or ""))
            user_a = normalize_user_name(str(a.entities.get("user") or ""))
            user_b = normalize_user_name(str(b.entities.get("user") or ""))

            if (host_a and host_b and host_a == host_b) or (
                user_a and user_b and user_a == user_b
            ):
                graph.add_edge(a.alert_id, b.alert_id)

    chains: list[dict[str, Any]] = []
    components = sorted(
        nx.connected_components(graph),
        key=lambda c: (min(alerts_by_id[aid].timestamp_utc for aid in c), min(c)),
    )
    for idx, comp in enumerate(components, start=1):
        comp_alerts = sorted(
            (alerts_by_id[aid] for aid in comp),
            key=lambda a: (a.timestamp_utc, a.alert_id),
        )
        chains.append(
            {
                "chain_id": f"CF1-CHAIN-{idx:03d}",
                "alert_ids": [a.alert_id for a in comp_alerts],
                "hosts": sorted(
                    {
                        normalize_host_name(str(a.entities.get("host") or ""))
                        for a in comp_alerts
                        if a.entities.get("host")
                    }
                ),
                "users": sorted(
                    {
                        normalize_user_name(str(a.entities.get("user") or ""))
                        for a in comp_alerts
                        if a.entities.get("user")
                    }
                ),
            }
        )

    return chains
