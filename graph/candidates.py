"""Step 2 (Deterministic): In-memory NetworkX entity graph & CandidateLink generator."""

from __future__ import annotations

from typing import Any

import networkx as nx

from collectors.alert_reader import normalize_hex_logon_id
from config.loader import Settings, load_settings
from config.schemas import CandidateLink, LinkStrength, NormalizedAlert
from graph.enrich import COMMON_ENTITIES, IP_TO_HOST, enrich_alerts

_STRENGTH_ORDER: dict[LinkStrength, int] = {"weak": 0, "medium": 1, "strong": 2}
_DOWNGRADE_MAP: dict[LinkStrength, LinkStrength] = {
    "strong": "medium",
    "medium": "weak",
    "weak": "weak",
}


def _host_matches_ip(host: str, host_ip: str | None, candidate_ip: str | None) -> bool:
    if not candidate_ip:
        return False
    if host_ip and candidate_ip.lower() == host_ip.lower():
        return True
    mapped = IP_TO_HOST.get(candidate_ip.lower())
    return bool(mapped and mapped == host)


def _evidence_ids(alert: NormalizedAlert) -> list[str]:
    ids = alert.evidence_resolution.get("log_ids", [])
    return [str(x) for x in ids if x]


def _build_entity_graph(alerts: list[NormalizedAlert]) -> nx.Graph:
    """Build an in-memory bipartite/entity graph connecting alerts to normalized entities."""
    graph = nx.Graph()
    for alert in alerts:
        ent = alert.entities
        graph.add_node(
            alert.alert_id,
            node_type="alert",
            timestamp_utc=alert.timestamp_utc.isoformat(),
            rule_name=alert.rule_name,
        )
        entity_fields = [
            ("host", ent.get("host")),
            ("user", ent.get("user")),
            ("ip", ent.get("source_ip")),
            ("ip", ent.get("destination_ip")),
            ("process", ent.get("process_entity_id")),
            ("process", ent.get("process_parent_entity_id")),
            ("file_hash", ent.get("file_hash")),
            ("logon_id", ent.get("logon_id")),
        ]
        for etype, val in entity_fields:
            if not val:
                continue
            node_id = f"{etype}:{str(val).lower()}"
            if not graph.has_node(node_id):
                graph.add_node(node_id, node_type=etype, value=str(val).lower())
            graph.add_edge(alert.alert_id, node_id, relation=etype)
    return graph


def _evaluate_pair(
    a: NormalizedAlert,
    b: NormalizedAlert,
    *,
    settings: Settings,
    shared_hosts: set[str],
) -> list[dict[str, Any]]:
    """Evaluate all evidence bases between two chronologically ordered alerts (a <= b)."""
    dt_sec = abs((b.timestamp_utc - a.timestamp_utc).total_seconds())
    t_chain_sec = settings.t_chain_minutes * 60 + settings.delta_clock_seconds
    t_login_sec = settings.t_login_minutes * 60 + settings.delta_clock_seconds

    if dt_sec > t_chain_sec:
        return []

    ea, eb = a.entities, b.entities
    host_a = str(ea.get("host") or "").lower()
    host_b = str(eb.get("host") or "").lower()
    user_a = str(ea.get("user") or "").lower()
    user_b = str(eb.get("user") or "").lower()

    same_host = bool(host_a and host_b and host_a == host_b)
    diff_host = bool(host_a and host_b and host_a != host_b)
    same_user = bool(user_a and user_b and user_a == user_b)

    is_shared_a = bool(ea.get("is_shared_host")) or host_a in shared_hosts
    is_shared_b = bool(eb.get("is_shared_host")) or host_b in shared_hosts
    has_common_user = same_user and user_a in COMMON_ENTITIES

    findings: list[dict[str, Any]] = []

    # --- STRONG RULES ---
    # 1. Process parent-child (exempt from shared-host downgrade)
    proc_a = ea.get("process_entity_id")
    parent_a = ea.get("process_parent_entity_id")
    proc_b = eb.get("process_entity_id")
    parent_b = eb.get("process_parent_entity_id")
    if same_host and (
        (proc_a and parent_b and proc_a == parent_b)
        or (proc_b and parent_a and proc_b == parent_a)
    ):
        findings.append(
            {
                "strength": "strong",
                "basis": "process_parent_child",
                "exempt_downgrade": True,
                "entities": {"host": host_a, "parent": proc_a or proc_b, "child": parent_b or parent_a},
            }
        )

    # 2. File / hash created then executed on same host
    hash_a, hash_b = ea.get("file_hash"), eb.get("file_hash")
    if same_host and hash_a and hash_b and str(hash_a).lower() == str(hash_b).lower():
        findings.append(
            {
                "strength": "strong",
                "basis": "file_create_then_exec",
                "exempt_downgrade": False,
                "entities": {"host": host_a, "file_hash": str(hash_a).lower()},
            }
        )

    # 3. Network connection with matching process
    if (
        same_host
        and proc_a
        and proc_b
        and proc_a == proc_b
        and (ea.get("destination_ip") or eb.get("destination_ip"))
        and (
            ea.get("destination_ip") == eb.get("destination_ip")
            or ea.get("source_ip") == eb.get("source_ip")
        )
    ):
        findings.append(
            {
                "strength": "strong",
                "basis": "network_process_match",
                "exempt_downgrade": False,
                "entities": {
                    "host": host_a,
                    "process_entity_id": proc_a,
                    "destination_ip": ea.get("destination_ip") or eb.get("destination_ip"),
                },
            }
        )

    # 4. Cross-host logon session (Strong within T_login, Medium outside T_login; exempt from shared-host downgrade)
    if diff_host and same_user:
        b_from_a = _host_matches_ip(host_a, ea.get("host_ip"), eb.get("source_ip"))
        a_from_b = _host_matches_ip(host_b, eb.get("host_ip"), ea.get("source_ip"))
        dest_logon = eb.get("logon_id") if b_from_a else (ea.get("logon_id") if a_from_b else None)
        if (b_from_a or a_from_b) and dest_logon:
            if dt_sec <= t_login_sec:
                findings.append(
                    {
                        "strength": "strong",
                        "basis": "cross_host_logon_within_t_login",
                        "exempt_downgrade": True,
                        "entities": {
                            "user": user_a,
                            "from_host": host_a if b_from_a else host_b,
                            "to_host": host_b if b_from_a else host_a,
                            "logon_id": str(dest_logon).lower(),
                        },
                    }
                )
            else:
                findings.append(
                    {
                        "strength": "medium",
                        "basis": "cross_host_logon_outside_t_login",
                        "exempt_downgrade": True,
                        "entities": {
                            "user": user_a,
                            "from_host": host_a if b_from_a else host_b,
                            "to_host": host_b if b_from_a else host_a,
                            "logon_id": str(dest_logon).lower(),
                        },
                    }
                )

    # 5. Same lab.logon_id on non-shared host
    logon_a, logon_b = ea.get("logon_id"), eb.get("logon_id")
    if (
        same_host
        and logon_a
        and logon_b
        and normalize_hex_logon_id(logon_a) == normalize_hex_logon_id(logon_b)
    ):
        norm_logon = normalize_hex_logon_id(logon_a)
        if not is_shared_a:
            findings.append(
                {
                    "strength": "strong",
                    "basis": "same_logon_id_non_shared_host",
                    "exempt_downgrade": False,
                    "entities": {"host": host_a, "logon_id": norm_logon},
                }
            )
        else:
            findings.append(
                {
                    "strength": "medium",
                    "basis": "same_logon_id_shared_host",
                    "exempt_downgrade": False,
                    "entities": {"host": host_a, "logon_id": norm_logon},
                }
            )

    # --- MEDIUM RULES ---
    # 1. Same user + same host
    if same_host and same_user:
        findings.append(
            {
                "strength": "medium",
                "basis": "same_user_and_host",
                "exempt_downgrade": False,
                "entities": {"host": host_a, "user": user_a},
            }
        )

    # 2. Shared IOC (malicious TI match or shared IOC value)
    ti_a = {m["ioc"] for m in ea.get("ti_matches", []) if isinstance(m, dict) and m.get("ioc")}
    ti_b = {m["ioc"] for m in eb.get("ti_matches", []) if isinstance(m, dict) and m.get("ioc")}
    shared_ti = sorted(ti_a & ti_b)
    if shared_ti:
        findings.append(
            {
                "strength": "medium",
                "basis": "shared_ioc",
                "exempt_downgrade": True,  # Specific malicious IOC is not a generic shared host
                "entities": {"iocs": shared_ti},
            }
        )

    # --- WEAK RULE ---
    if not findings:
        findings.append(
            {
                "strength": "weak",
                "basis": "time_proximity_only",
                "exempt_downgrade": True,
                "entities": {"dt_seconds": round(dt_sec, 2)},
            }
        )

    # Apply shared-host / common-entity downgrade rule (except protected exemptions)
    adjusted: list[dict[str, Any]] = []
    for item in findings:
        strength: LinkStrength = item["strength"]
        adjustments: list[str] = []
        if not item["exempt_downgrade"]:
            if same_host and is_shared_a:
                strength = _DOWNGRADE_MAP[strength]
                adjustments.append(f"downgraded_shared_host:{host_a}")
            elif has_common_user:
                strength = _DOWNGRADE_MAP[strength]
                adjustments.append(f"downgraded_common_entity:{user_a}")
            elif diff_host and (is_shared_a or is_shared_b):
                shared_name = host_a if is_shared_a else host_b
                strength = _DOWNGRADE_MAP[strength]
                adjustments.append(f"downgraded_shared_host:{shared_name}")

        adjusted.append(
            {
                "strength": strength,
                "basis": item["basis"],
                "adjustments": adjustments,
                "entities": item["entities"],
            }
        )
    return adjusted


def build_entity_graph_and_candidates(
    alerts: list[NormalizedAlert],
    settings: Settings | None = None,
) -> tuple[nx.Graph, list[CandidateLink]]:
    """Build NetworkX entity graph and emit CandidateLinks for all alert pairs within T_chain."""
    cfg = settings or load_settings()
    enriched = enrich_alerts(alerts, settings=cfg)
    ordered = sorted(enriched, key=lambda item: (item.timestamp_utc, item.alert_id))
    shared_hosts = {h.lower() for h in cfg.shared_hosts}

    graph = _build_entity_graph(ordered)
    links: list[CandidateLink] = []
    counter = 1

    for i in range(len(ordered)):
        for j in range(i + 1, len(ordered)):
            a, b = ordered[i], ordered[j]
            pair_findings = _evaluate_pair(a, b, settings=cfg, shared_hosts=shared_hosts)
            if not pair_findings:
                continue

            best_strength: LinkStrength = max(
                (f["strength"] for f in pair_findings),
                key=lambda s: _STRENGTH_ORDER[s],
            )
            # Keep bases that contribute to the effective strength (or all non-weak bases)
            kept = [
                f for f in pair_findings if f["strength"] == best_strength or f["strength"] != "weak"
            ]
            basis = list(dict.fromkeys(f["basis"] for f in kept))
            adjustments = list(dict.fromkeys(adj for f in kept for adj in f["adjustments"]))
            merged_entities: dict[str, Any] = {}
            for f in kept:
                merged_entities.update(f["entities"])
            merged_entities["basis_strengths"] = {f["basis"]: f["strength"] for f in kept}

            evidence = list(dict.fromkeys(_evidence_ids(a) + _evidence_ids(b)))
            links.append(
                CandidateLink(
                    link_id=f"L-{counter:04d}",
                    from_alert=a.alert_id,
                    to_alert=b.alert_id,
                    strength=best_strength,
                    basis=basis,
                    adjustments=adjustments,
                    entities=merged_entities,
                    evidence=evidence,
                    verification="pending",
                )
            )
            counter += 1

    return graph, links


def generate_candidate_links(
    alerts: list[NormalizedAlert],
    settings: Settings | None = None,
) -> list[CandidateLink]:
    """Convenience wrapper returning only the CandidateLink list."""
    _, links = build_entity_graph_and_candidates(alerts, settings=settings)
    return links
