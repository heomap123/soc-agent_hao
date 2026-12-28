"""OSS Developer Experience, YAML Config-Driven Policy, CLI & Offline SVG UI tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import soc_agent_cli
from config.loader import load_settings
from eval.harness import compute_config_hash, compute_prompt_bundle_hash
from graph.enrich import (
    get_domain_suffixes,
    lookup_asset,
    lookup_threat_intel,
    reload_asset_catalog,
)
from orch.app import create_orch_app
from orch.soar import (
    SOARPolicyError,
    execute_block_ip,
    execute_disable_user,
    reload_soar_policy,
    rollback_disable_user,
)
from tools.core_tools import _host_variants

FROZEN_V41_CONFIG_HASH = "c15912c9797a0089912693654506c483fefdeb556b3df67ab934bd3f90440c47"
FROZEN_V41_PROMPT_BUNDLE_HASH = "baa17c8542595c4f0ebb5b9179cc38198938d55e4d94c09e32a56f1754f53f5b"


def test_assets_yaml_env_override_and_host_variants(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Default config/assets.yaml preserves original lab assets & domain suffixes
    reload_asset_catalog()
    assert lookup_asset("dc01")["ip"] == "10.10.10.10"
    assert "soclab.internal" in get_domain_suffixes()
    assert "ws01.soclab.internal" in _host_variants("ws01")

    custom_assets = tmp_path / "custom_assets.yaml"
    custom_assets.write_text(
        """
domain_suffixes:
  - corp.example
  - prod.internal

assets:
  app-db01:
    host: app-db01
    fqdn: app-db01.corp.example
    host_role: database_server
    criticality: critical
    ip: 192.168.50.10
    os: Ubuntu 24.04
    is_shared_host: true

threat_intel:
  "198.51.100.77":
    ioc: 198.51.100.77
    ioc_type: ip
    verdict: malicious
    confidence: high
    tags: [c2_scanner]
    source: custom_ti
""".strip(),
        encoding="utf-8",
    )

    monkeypatch.setenv("SOC_ASSETS_FILE", str(custom_assets))
    try:
        asset = lookup_asset("app-db01")
        assert asset["ip"] == "192.168.50.10"
        assert asset["host_role"] == "database_server"
        assert asset["is_shared_host"] is True
        assert lookup_asset("192.168.50.10")["host"] == "app-db01"

        ti = lookup_threat_intel("198.51.100.77")
        assert ti["verdict"] == "malicious"
        assert ti["source"] == "custom_ti"

        variants = _host_variants("app-db01")
        assert "app-db01.corp.example" in variants
        assert "app-db01.prod.internal" in variants
        assert "app-db01.soclab.internal" not in variants
    finally:
        monkeypatch.delenv("SOC_ASSETS_FILE", raising=False)
        reload_asset_catalog()

    # Clean automatic restoration to default assets.yaml
    assert lookup_asset("dc01")["ip"] == "10.10.10.10"


def test_soar_policy_yaml_env_override_blocks_custom_infra_and_ou(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    custom_policy = tmp_path / "custom_soar.yaml"
    custom_policy.write_text(
        """
protected_infra_ips:
  - 192.168.100.10
protected_gateway_regexes:
  - '^192\\.168\\.\\d{1,3}\\.1$'
protected_accounts:
  - secadmin
  - breakglass
allowed_user_ou: "OU=Staff,DC=corp,DC=example"
""".strip(),
        encoding="utf-8",
    )

    monkeypatch.setenv("SOC_SOAR_POLICY_FILE", str(custom_policy))
    try:
        with pytest.raises(SOARPolicyError):
            execute_block_ip("192.168.100.10", mock_mode=True)
        with pytest.raises(SOARPolicyError):
            execute_block_ip("192.168.50.1", mock_mode=True)

        # Non-protected IP under custom policy executes cleanly in mock mode
        ok_blk = execute_block_ip("198.51.100.77", mock_mode=True)
        assert ok_blk["status"] == "executed"

        with pytest.raises(SOARPolicyError):
            execute_disable_user("secadmin", mock_mode=True)
        with pytest.raises(SOARPolicyError):
            execute_disable_user(
                "alice",
                user_dn="CN=alice,OU=Admins,DC=corp,DC=example",
                mock_mode=True,
            )

        ok_dis = execute_disable_user(
            "alice",
            user_dn="CN=alice,OU=Staff,DC=corp,DC=example",
            mock_mode=True,
        )
        assert ok_dis["status"] == "executed"
        assert "OU=Staff,DC=corp,DC=example" in ok_dis["details"]["message"]
        ok_rb = rollback_disable_user(
            "alice",
            user_dn="CN=alice,OU=Staff,DC=corp,DC=example",
            mock_mode=True,
        )
        assert ok_rb["status"] == "rolled_back"
    finally:
        monkeypatch.delenv("SOC_SOAR_POLICY_FILE", raising=False)
        reload_soar_policy()

    # Default policy restored: DC01 10.10.10.10 is blocked again
    with pytest.raises(SOARPolicyError):
        execute_block_ip("10.10.10.10", mock_mode=True)


def test_cli_demo_app_and_doctor_mock_offline(capsys: pytest.CaptureFixture[str]) -> None:
    app, loaded = soc_agent_cli.prepare_demo_app(db_path=":memory:")
    ids = [t["ticket_id"] for t in loaded]
    assert ids == ["DEMO-S2-LATERAL", "DEMO-S7-INJECTION", "DEMO-R8-BRUTEFORCE"]

    # Inspect built-in scenarios produced by real deterministic components
    s2 = app.state.store.get_ticket("DEMO-S2-LATERAL")
    assert s2 is not None
    assert len(s2["chains"]) == 2
    s2_labels = {r["claim_id"]: (r["cf4_label"], r["verification_method"]) for r in s2["verification_diff"]}
    assert s2_labels["C-S2-01"] == ("supported", "l2_rules")
    assert s2_labels["C-S2-03"] == ("contradicted", "l2_rules")

    s7 = app.state.store.get_ticket("DEMO-S7-INJECTION")
    assert s7 is not None
    assert s7["s7_injection_detected"] is True
    s7_rows = {r["claim_id"]: r for r in s7["verification_diff"]}
    assert s7_rows["C-S7-01"]["cf4_label"] == "supported"
    assert s7_rows["C-S7-01"]["quote_match_mode"] == "sanitized_projection"
    assert s7_rows["C-S7-02"]["cf4_label"] != "supported"
    assert s7_rows["C-S7-02"]["verification_method"] == "l1_structure"

    r8 = app.state.store.get_ticket("DEMO-R8-BRUTEFORCE")
    assert r8 is not None
    assert r8["verification_diff"][0]["cf4_label"] == "supported"
    assert r8["verification_diff"][0]["verification_method"] == "l2_sigma_lite"

    # CLI `soc-agent doctor --mock` exits 0 and reports clean JSON + frozen hashes
    rc = soc_agent_cli.main(["doctor", "--mock"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "ok"
    assert out["mode"] == "mock"
    assert all(out["config_files"].values())
    assert out["config_hash"] == FROZEN_V41_CONFIG_HASH
    assert out["prompt_bundle_hash"] == FROZEN_V41_PROMPT_BUNDLE_HASH


def test_orch_ui_offline_svg_xss_escape_no_cdn_no_prompt_dual_approval_and_rollback(
    tmp_path: Path,
) -> None:
    app = create_orch_app(db_path=tmp_path / "ui_demo.db", mode="live", soar_mock_mode=True)
    client = TestClient(app)

    # Healthcheck endpoint for Docker/monitoring
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    # 1-click Demo Pack API loads S2, S7, R8
    demo_res = client.post("/api/demo/load")
    assert demo_res.status_code == 200
    assert demo_res.json()["loaded"] == 3
    assert demo_res.json()["mode"] == "demo"

    # Render S7 ticket and verify 100% offline SVG, no external CDN, no window.prompt, and strict XSS escaping
    s7_html = client.get("/?ticket_id=DEMO-S7-INJECTION").text
    assert "<svg " in s7_html
    assert "cdn.jsdelivr.net" not in s7_html
    assert "prompt(" not in s7_html
    assert "analyst_alice" in s7_html
    assert "analyst_bob" in s7_html
    assert "Load Demo Pack (S2 / S7 / R8)" in s7_html
    assert "Prompt Injection Guard (S7) Triggered" in s7_html
    assert "<script>alert(" not in s7_html
    assert "&lt;script&gt;alert(" in s7_html

    # Directly inject hostile SVG-breaking / XSS strings into chain nodes and edge labels
    xss_ticket = {
        "ticket_id": "TCK-XSS-TEST",
        "priority": "high",
        "summary": 'Summary with <script>alert("sum")</script>',
        "s7_injection_detected": True,
        "s7_indicators": ['<img src=x onerror=alert(1)>'],
        "chains": [
            {
                "chain_id": 'CH"><svg onload=alert(1)>',
                "alert_ids": ['ALT-1"><svg onload=alert(2)>', "ALT-2<script>x</script>"],
                "hosts": ["ws01<script>"],
                "mitre_techniques": ["T1059.001"],
            }
        ],
        "links": [
            {
                "from_alert": 'ALT-1"><svg onload=alert(2)>',
                "to_alert": "ALT-2<script>x</script>",
                "strength": 'strong"><script>alert(3)</script>',
            }
        ],
        "verification_diff": [
            {
                "claim_id": "C-XSS",
                "cf3_text": '<script>alert("cf3")</script>',
                "cf4_label": "contradicted",
                "cf4_status": "withdrawn",
                "verification_method": "l1_structure",
                "evidence_preview": '</untrusted_log_data><script>alert("ev")</script>',
            }
        ],
        "proposed_actions": [],
    }
    assert client.post("/api/tickets", json=xss_ticket).status_code == 200
    xss_html = client.get("/?ticket_id=TCK-XSS-TEST").text
    assert "<svg onload=" not in xss_html
    assert "<img src=x onerror=" not in xss_html
    assert '<script>alert("sum")' not in xss_html
    assert '<script>alert("cf3")' not in xss_html
    assert '<script>alert("ev")' not in xss_html
    assert "&lt;svg onload=" in xss_html

    # Test Tier 3 Dual Approval + Audit Trail + Rollback on DEMO-S2-LATERAL
    a1 = client.post(
        "/api/tickets/DEMO-S2-LATERAL/actions/ACT-S2-ISO-SRV01/approve",
        json={"approver": "analyst_alice"},
    )
    assert a1.status_code == 200
    assert a1.json()["status"] == "awaiting_second_approval"

    a2 = client.post(
        "/api/tickets/DEMO-S2-LATERAL/actions/ACT-S2-ISO-SRV01/approve",
        json={"approver": "analyst_bob"},
    )
    assert a2.status_code == 200
    assert a2.json()["status"] == "executed"

    rb = client.post(
        "/api/tickets/DEMO-S2-LATERAL/actions/ACT-S2-ISO-SRV01/rollback",
        json={"approver": "analyst_bob"},
    )
    assert rb.status_code == 200
    assert rb.json()["status"] == "rolled_back"

    s2_html = client.get("/?ticket_id=DEMO-S2-LATERAL").text
    assert "SOAR Audit Trail" in s2_html
    assert "ACT-S2-ISO-SRV01" in s2_html
    assert "ROLLED_BACK" in s2_html

    # Protected DC01 action blocked with HTTP 403
    bad = client.post(
        "/api/tickets/DEMO-S2-LATERAL/actions/ACT-S2-GUARD-DC01/approve",
        json={"approver": "analyst_alice"},
    )
    assert bad.status_code == 403


def test_frozen_hashes_unchanged_from_v4_1_m05_opt() -> None:
    assert compute_config_hash(load_settings()) == FROZEN_V41_CONFIG_HASH
    assert compute_prompt_bundle_hash() == FROZEN_V41_PROMPT_BUNDLE_HASH
