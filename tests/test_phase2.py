"""Phase 2 unit & integration tests (100% offline): I4 collectors, graph/CF1, and 8 sandboxed tools."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from collectors.alert_reader import AlertReader
from collectors.es_client import InMemoryESClient, create_es_client
from config.schemas import CandidateLink, NormalizedAlert
from graph.candidates import build_entity_graph_and_candidates, generate_candidate_links
from graph.cf1_baseline import build_cf1_chains
from graph.enrich import enrich_alert, enrich_alerts
from graph.merge import build_attack_chains
from tools.registry import ALLOWED_TOOLS, CORE_TOOL_NAMES, HELPER_TOOL_NAMES, ToolRegistry
from tools.sandbox import ToolSandbox, ToolSandboxError


@pytest.fixture(scope="module")
def es_client() -> InMemoryESClient:
    client = create_es_client(mock_mode=True)
    assert isinstance(client, InMemoryESClient)
    return client


@pytest.fixture(scope="module")
def s2_alerts(es_client: InMemoryESClient) -> list[NormalizedAlert]:
    reader = AlertReader(es_client, lookback_minutes=5)
    return reader.read_alerts()


def test_alert_reader_query_and_threshold_r8_resolution(s2_alerts: list[NormalizedAlert]) -> None:
    by_id = {a.alert_id: a for a in s2_alerts}
    assert set(by_id.keys()) == {
        "ALT-S2-A1",
        "ALT-S2-A2",
        "ALT-S2-A3",
        "ALT-S2-B1",
        "ALT-S2-B2",
        "ALT-S2-B3",
    }

    # Query rule: resolved directly from ancestors + normalized FQDN & domain user
    a1 = by_id["ALT-S2-A1"]
    assert a1.rule_type == "query"
    assert a1.evidence_resolution["method"] == "ancestors"
    assert a1.evidence_resolution["log_ids"] == ["log-a1-proc"]
    assert a1.entities["host"] == "ws01"
    assert a1.entities["user"] == "j.doe"

    # Threshold rule R8: fallback via threshold_result.terms + lookback_minutes=5
    b1 = by_id["ALT-S2-B1"]
    assert b1.rule_type == "threshold"
    assert b1.evidence_resolution["method"] == "threshold_backfill"
    assert b1.evidence_resolution["lookback_minutes"] == 5
    log_ids = set(b1.evidence_resolution["log_ids"])
    assert {"log-b1-fail-1", "log-b1-fail-2", "log-b1-nft-1"}.issubset(log_ids)
    assert b1.entities["host"] == "ws02"
    assert b1.entities["user"] == "m.smith"
    assert b1.entities["logon_id"] == "0x555aa"


def test_enrich_alert_host_role_shared_privileged_and_ti(s2_alerts: list[NormalizedAlert]) -> None:
    enriched = {a.alert_id: a for a in enrich_alerts(s2_alerts)}

    assert enriched["ALT-S2-A1"].entities["host_role"] == "workstation"
    assert enriched["ALT-S2-A1"].entities["is_shared_host"] is False
    assert enriched["ALT-S2-A1"].entities["is_privileged_user"] is False

    assert enriched["ALT-S2-A2"].entities["host_role"] == "member_server"
    assert enriched["ALT-S2-A2"].entities["is_shared_host"] is True

    # Malicious IP 10.10.40.10 matched in offline TI
    b1_ti = enriched["ALT-S2-B1"].entities["ti_matches"]
    assert any(m["ioc"] == "10.10.40.10" and m["verdict"] == "malicious" for m in b1_ti)

    # Privileged user flag check
    priv_alert = NormalizedAlert(
        alert_id="ALT-PRIV",
        rule_name="Admin Logon",
        rule_type="query",
        mitre_techniques=["T1078"],
        timestamp_utc=datetime(2026, 12, 24, 9, 0, tzinfo=timezone.utc),
        entities={"host": "DC01.lab.local", "user": "LAB\\adm.it"},
    )
    priv_enriched = enrich_alert(priv_alert)
    assert priv_enriched.entities["host"] == "dc01"
    assert priv_enriched.entities["is_shared_host"] is True
    assert priv_enriched.entities["asset_criticality"] == "critical"
    assert priv_enriched.entities["is_privileged_user"] is True


def test_s2_cf1_merges_wrongly_while_graph_and_merge_separate_two_chains(
    s2_alerts: list[NormalizedAlert],
) -> None:
    # 1. Naive CF1 merges Chain A and Chain B because both touch shared host SRV01 within T_chain
    cf1_chains = build_cf1_chains(s2_alerts)
    assert len(cf1_chains) == 1
    assert set(cf1_chains[0]["alert_ids"]) == {
        "ALT-S2-A1",
        "ALT-S2-A2",
        "ALT-S2-A3",
        "ALT-S2-B1",
        "ALT-S2-B2",
        "ALT-S2-B3",
    }

    # 2. Evidence-based entity graph + verified merge separates into exactly 2 independent chains
    graph, links = build_entity_graph_and_candidates(s2_alerts)
    assert graph.number_of_nodes() > len(s2_alerts)

    # Simulate Phase 3 verification marking candidate links as supported
    verified_links = [l.model_copy(update={"verification": "supported"}) for l in links]
    chains = build_attack_chains(s2_alerts, verified_links)

    assert len(chains) == 2
    chain_sets = [set(c["alert_ids"]) for c in chains]
    assert {"ALT-S2-A1", "ALT-S2-A2", "ALT-S2-A3"} in chain_sets
    assert {"ALT-S2-B1", "ALT-S2-B2", "ALT-S2-B3"} in chain_sets

    # Verify offline MITRE ATT&CK mapping is populated on chains
    all_mapped_ids = {
        m["technique_id"] for c in chains for m in c["mitre_mappings"] if m["name"] != "Unknown"
    }
    assert {"T1059.001", "T1021.002", "T1105", "T1110.001", "T1059.003", "T1021.001"}.issubset(
        all_mapped_ids
    )


def test_candidate_link_strength_downgrade_exemptions_and_t_login() -> None:
    t0 = datetime(2026, 12, 24, 10, 0, 0, tzinfo=timezone.utc)

    # A) Cross-host logon outside T_login (20 min, within T_chain=60 min) -> medium (S8 slow-and-low)
    slow_a = NormalizedAlert(
        alert_id="SLOW-1",
        rule_name="Exec",
        rule_type="query",
        timestamp_utc=t0,
        entities={"host": "ws01", "user": "j.doe"},
    )
    slow_b = NormalizedAlert(
        alert_id="SLOW-2",
        rule_name="Lateral",
        rule_type="query",
        timestamp_utc=t0 + timedelta(minutes=20),
        entities={"host": "srv01", "user": "j.doe", "source_ip": "10.10.20.11", "logon_id": "0xabc"},
    )
    slow_links = generate_candidate_links([slow_a, slow_b])
    assert len(slow_links) == 1
    assert slow_links[0].strength == "medium"
    assert "cross_host_logon_outside_t_login" in slow_links[0].basis

    # B) Cross-host logon at T_login + delta_clock (5m02s) -> still strong, exempt from srv01 downgrade
    edge_b = slow_b.model_copy(update={"timestamp_utc": t0 + timedelta(minutes=5, seconds=2)})
    edge_links = generate_candidate_links([slow_a, edge_b])
    assert edge_links[0].strength == "strong"
    assert "cross_host_logon_within_t_login" in edge_links[0].basis
    assert edge_links[0].adjustments == []

    # C) Process parent-child on shared host srv01 -> stays strong (exempt from downgrade)
    proc_parent = NormalizedAlert(
        alert_id="PROC-1",
        rule_name="Parent",
        rule_type="query",
        timestamp_utc=t0,
        entities={"host": "srv01", "user": "j.doe", "process_entity_id": "guid-p1"},
    )
    proc_child = NormalizedAlert(
        alert_id="PROC-2",
        rule_name="Child",
        rule_type="query",
        timestamp_utc=t0 + timedelta(seconds=10),
        entities={
            "host": "srv01",
            "user": "j.doe",
            "process_entity_id": "guid-c1",
            "process_parent_entity_id": "guid-p1",
        },
    )
    proc_links = generate_candidate_links([proc_parent, proc_child])
    assert proc_links[0].strength == "strong"
    assert "process_parent_child" in proc_links[0].basis

    # D) Same user + shared host srv01 without strong basis -> downgraded from medium to weak
    shared_1 = NormalizedAlert(
        alert_id="SH-1",
        rule_name="Alert1",
        rule_type="query",
        timestamp_utc=t0,
        entities={"host": "srv01", "user": "j.doe"},
    )
    shared_2 = NormalizedAlert(
        alert_id="SH-2",
        rule_name="Alert2",
        rule_type="query",
        timestamp_utc=t0 + timedelta(minutes=2),
        entities={"host": "srv01", "user": "j.doe"},
    )
    shared_links = generate_candidate_links([shared_1, shared_2])
    assert shared_links[0].strength == "weak"
    assert "downgraded_shared_host:srv01" in shared_links[0].adjustments

    # E) Weak link never merges even when verified supported
    supported_weak = [shared_links[0].model_copy(update={"verification": "supported"})]
    chains = build_attack_chains([shared_1, shared_2], supported_weak)
    assert len(chains) == 2

    # F) Unverified (pending) strong link never merges
    unverified_chains = build_attack_chains([proc_parent, proc_child], proc_links)
    assert len(unverified_chains) == 2


def test_sandbox_blocks_disallowed_tools_injections_limit_and_scope(
    es_client: InMemoryESClient,
) -> None:
    sandbox = ToolSandbox(
        scope_start_utc=datetime(2026, 12, 24, 7, 0, tzinfo=timezone.utc),
        scope_end_utc=datetime(2026, 12, 24, 9, 0, tzinfo=timezone.utc),
        allowed_hosts={"ws01", "srv01"},
    )
    registry = ToolRegistry(es_client, sandbox=sandbox)

    assert len(CORE_TOOL_NAMES) == 5
    assert len(HELPER_TOOL_NAMES) == 3
    assert set(registry.list_tools()) == ALLOWED_TOOLS

    # 1. Disallowed tool blocked
    with pytest.raises(ToolSandboxError, match="allow-list"):
        registry.execute("delete_index", index="winlogbeat-*")

    # 2. Lucene/KQL query injection blocked
    malicious_inputs = [
        "ws01 OR *",
        "ws01*",
        "j.doe; DROP TABLE",
        "10.10.20.11 AND host:dc01",
        "ws01?admin",
        "../secret",
    ]
    for bad in malicious_inputs:
        with pytest.raises(ToolSandboxError):
            registry.execute(
                "query_logs_by_entity",
                entity_type="host",
                value=bad,
                start_utc="2026-12-24T07:50:00Z",
                end_utc="2026-12-24T08:30:00Z",
            )

    # 3. Limit > 50 blocked
    with pytest.raises(ToolSandboxError):
        registry.execute(
            "query_logs_by_entity",
            entity_type="host",
            value="ws01",
            start_utc="2026-12-24T07:50:00Z",
            end_utc="2026-12-24T08:30:00Z",
            limit=51,
        )

    # 4. Out-of-scope host blocked
    with pytest.raises(ToolSandboxError, match="outside allowed incident scope"):
        registry.execute(
            "query_logs_by_entity",
            entity_type="host",
            value="dc01",
            start_utc="2026-12-24T07:50:00Z",
            end_utc="2026-12-24T08:30:00Z",
        )

    # 5. Out-of-scope time range blocked
    with pytest.raises(ToolSandboxError, match="outside incident scope"):
        registry.execute(
            "query_logs_by_entity",
            entity_type="host",
            value="ws01",
            start_utc="2026-12-24T06:00:00Z",
            end_utc="2026-12-24T08:30:00Z",
        )


def test_all_eight_read_only_tools_and_seen_log_ids_tracking(
    es_client: InMemoryESClient,
) -> None:
    sandbox = ToolSandbox()
    registry = ToolRegistry(es_client, sandbox=sandbox)

    # 1. query_logs_by_entity
    res_entity = registry.execute(
        "query_logs_by_entity",
        entity_type="host",
        value="ws01",
        start_utc="2026-12-24T07:55:00Z",
        end_utc="2026-12-24T08:15:00Z",
        limit=50,
    )
    assert res_entity["count"] >= 2
    assert "log-a1-proc" in sandbox.seen_log_ids

    # 2. get_process_tree
    res_proc = registry.execute(
        "get_process_tree",
        host="ws01",
        process_guid="guid-ws01-ps-1",
        start_utc="2026-12-24T07:55:00Z",
        end_utc="2026-12-24T08:05:00Z",
    )
    proc_ids = {r["log_id"] for r in res_proc["rows"]}
    assert {"log-a1-proc", "log-a1-parent"}.issubset(proc_ids)

    # 3. get_logon_sessions
    res_logon = registry.execute("get_logon_sessions", user="j.doe", host="srv01")
    assert res_logon["count"] == 1
    assert res_logon["rows"][0]["log_id"] == "log-a2-logon"

    # 4. get_asset_info
    res_asset = registry.execute("get_asset_info", name="SRV01.lab.local")
    assert res_asset["data"]["host"] == "srv01"
    assert res_asset["data"]["is_shared_host"] is True

    # 5. get_threat_intel
    res_ti = registry.execute("get_threat_intel", ioc="10.10.40.10")
    assert res_ti["data"]["verdict"] == "malicious"

    # 6. get_alert
    res_alert = registry.execute("get_alert", alert_id="ALT-S2-B1")
    assert res_alert["data"]["found"] is True
    assert res_alert["data"]["alert"]["rule_type"] == "threshold"

    # 7. get_network_links (reads both filebeat-* and nftables-*)
    res_net_filebeat = registry.execute(
        "get_network_links",
        host_or_ip="ws01",
        start_utc="2026-12-24T07:55:00Z",
        end_utc="2026-12-24T08:15:00Z",
    )
    assert any(r["index"].startswith("filebeat-") for r in res_net_filebeat["rows"])

    res_net_nft = registry.execute(
        "get_network_links",
        host_or_ip="10.10.40.10",
        start_utc="2026-12-24T07:55:00Z",
        end_utc="2026-12-24T08:15:00Z",
    )
    assert any(r["index"].startswith("nftables-") for r in res_net_nft["rows"])
    assert "log-b1-nft-1" in sandbox.seen_log_ids

    # 8. lookup_attack
    res_attack = registry.execute("lookup_attack", technique_id="T1059.001")
    assert res_attack["data"]["found"] is True
    assert "PowerShell" in res_attack["data"]["name"]


def test_sandbox_enforces_hard_cap_of_50_rows() -> None:
    # Build synthetic in-memory ES with 75 logs for ws01
    docs: list[dict[str, Any]] = [
        {
            "_index": "winlogbeat-8.19.0",
            "_id": f"bulk-log-{i:03d}",
            "_source": {
                "@timestamp": "2026-12-24T08:01:00Z",
                "host": {"name": "ws01.lab.local"},
                "user": {"name": "j.doe"},
            },
        }
        for i in range(75)
    ]
    bulk_es = InMemoryESClient(docs)
    sandbox = ToolSandbox()
    registry = ToolRegistry(bulk_es, sandbox=sandbox)

    res = registry.execute(
        "query_logs_by_entity",
        entity_type="host",
        value="ws01",
        start_utc="2026-12-24T08:00:00Z",
        end_utc="2026-12-24T08:05:00Z",
        limit=50,
    )
    assert res["count"] == 50
    assert len(sandbox.seen_log_ids) == 50
