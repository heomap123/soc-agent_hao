"""Step 5 (Deterministic): Verified chain merging via connected components + offline MITRE map."""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Any

import networkx as nx

from config.loader import PROJECT_ROOT
from config.schemas import CandidateLink, NormalizedAlert

DEFAULT_ATTACK_OFFLINE_PATH = PROJECT_ROOT / "config" / "attack_offline.json"


def load_attack_offline(path: str | Path | None = None) -> dict[str, dict[str, Any]]:
    """Load offline MITRE ATT&CK dictionary from config/attack_offline.json."""
    target = Path(path) if path is not None else DEFAULT_ATTACK_OFFLINE_PATH
    return json.loads(target.read_text(encoding="utf-8"))


def _pair_is_mergeable(verified_links: list[CandidateLink]) -> bool:
    """Return True iff verified links satisfy >= 1 strong OR >= 2 independent medium."""
    if any(link.strength == "strong" for link in verified_links):
        return True

    medium_bases: set[str] = set()
    for link in verified_links:
        basis_strengths = link.entities.get("basis_strengths")
        if isinstance(basis_strengths, dict):
            for basis_name, strength in basis_strengths.items():
                if strength == "medium":
                    medium_bases.add(str(basis_name))
        elif link.strength == "medium":
            for basis_name in link.basis:
                medium_bases.add(str(basis_name))

    return len(medium_bases) >= 2


def build_attack_chains(
    alerts: list[NormalizedAlert],
    links: list[CandidateLink],
    *,
    attack_map: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Merge alerts into independent attack chains using only supported strong or >=2 medium links."""
    mitre_db = attack_map if attack_map is not None else load_attack_offline()
    alerts_by_id = {a.alert_id: a for a in alerts}

    graph = nx.Graph()
    for alert in alerts:
        graph.add_node(alert.alert_id)

    verified_by_pair: dict[tuple[str, str], list[CandidateLink]] = defaultdict(list)
    for link in links:
        if link.verification != "supported":
            continue
        if link.from_alert not in alerts_by_id or link.to_alert not in alerts_by_id:
            continue
        pair_key = tuple(sorted((link.from_alert, link.to_alert)))
        verified_by_pair[pair_key].append(link)

    kept_links: list[CandidateLink] = []
    for (u, v), pair_links in verified_by_pair.items():
        if _pair_is_mergeable(pair_links):
            graph.add_edge(u, v, links=[l.link_id for l in pair_links])
            kept_links.extend(pair_links)

    chains: list[dict[str, Any]] = []
    components = list(nx.connected_components(graph))

    # Sort deterministically by earliest alert timestamp, then smallest alert_id
    def _component_sort_key(comp: set[str]) -> tuple[Any, str]:
        comp_alerts = [alerts_by_id[aid] for aid in comp]
        earliest = min(a.timestamp_utc for a in comp_alerts)
        first_id = min(comp)
        return (earliest, first_id)

    for idx, comp in enumerate(sorted(components, key=_component_sort_key), start=1):
        comp_alerts = sorted(
            (alerts_by_id[aid] for aid in comp),
            key=lambda a: (a.timestamp_utc, a.alert_id),
        )
        comp_alert_ids = [a.alert_id for a in comp_alerts]
        comp_links = [
            l.link_id
            for l in kept_links
            if l.from_alert in comp and l.to_alert in comp
        ]

        techniques: list[str] = []
        for a in comp_alerts:
            for tid in a.mitre_techniques:
                if tid not in techniques:
                    techniques.append(tid)

        mitre_mappings = [
            mitre_db[tid]
            if tid in mitre_db
            else {
                "technique_id": tid,
                "name": "Unknown",
                "tactics": [],
                "description": "",
            }
            for tid in techniques
        ]

        chains.append(
            {
                "chain_id": f"CHAIN-{idx:03d}",
                "alert_ids": comp_alert_ids,
                "link_ids": sorted(set(comp_links)),
                "start_utc": comp_alerts[0].timestamp_utc.isoformat(),
                "end_utc": comp_alerts[-1].timestamp_utc.isoformat(),
                "hosts": sorted(
                    {
                        str(a.entities.get("host"))
                        for a in comp_alerts
                        if a.entities.get("host")
                    }
                ),
                "users": sorted(
                    {
                        str(a.entities.get("user"))
                        for a in comp_alerts
                        if a.entities.get("user")
                    }
                ),
                "mitre_techniques": techniques,
                "mitre_mappings": mitre_mappings,
            }
        )

    return chains
