"""Security & functional tests for the 5-tab Infrastructure & Connectors Web Settings Console."""

from __future__ import annotations

import json
import socket
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from config.loader import PROJECT_ROOT, load_settings
from eval.harness import compute_config_hash, compute_prompt_bundle_hash
from graph.enrich import DEFAULT_ASSETS_PATH, lookup_asset, reload_asset_catalog
from orch.app import create_orch_app
from orch.soar import reload_soar_policy
from orch.soar.soar_block import DEFAULT_SOAR_POLICY_PATH

FROZEN_V41_CONFIG_HASH = "c15912c9797a0089912693654506c483fefdeb556b3df67ab934bd3f90440c47"
FROZEN_V41_PROMPT_BUNDLE_HASH = "baa17c8542595c4f0ebb5b9179cc38198938d55e4d94c09e32a56f1754f53f5b"


def test_settings_page_renders_offline_with_all_5_tabs_and_dashboard_link(tmp_path: Path) -> None:
    app = create_orch_app(
        db_path=tmp_path / "tickets.db",
        mode="demo",
        soar_mock_mode=True,
        settings_sandbox_dir=tmp_path / "demo_cfg",
    )
    client = TestClient(app)

    dash_html = client.get("/").text
    assert 'href="/settings"' in dash_html

    resp = client.get("/settings")
    assert resp.status_code == 200
    html = resp.text
    assert "DEMO SANDBOX" in html
    assert "1. Connectors &amp; Ports" in html
    assert "2. Infrastructure &amp; Assets" in html
    assert "3. SOAR Guardrails (K4)" in html
    assert "4. Extensibility &amp; Bundles" in html
    assert "5. System &amp; Invariants (Read-Only)" in html
    assert "cdn.jsdelivr.net" not in html
    assert "prompt(" not in html
    # Guard against Python string unescaping breaking JS string/regex literals
    assert ".join('\\n')" in html
    assert ".split(/\\r?\\n/)" in html


def test_secret_masking_one_way_preservation_and_env_injection_blocked(tmp_path: Path) -> None:
    live_dir = tmp_path / "live_cfg"
    live_dir.mkdir(parents=True, exist_ok=True)
    env_file = live_dir / ".env"
    env_file.write_text(
        "ES_URL=https://10.10.30.10:9200\n"
        "ES_API_KEY=SUPER_SECRET_ES_KEY_999\n"
        "DC01_WINRM_PASSWORD=ULTRA_SECRET_WINRM_PW\n"
        "SOAR_MOCK_MODE=true\n",
        encoding="utf-8",
    )

    app = create_orch_app(
        db_path=tmp_path / "tickets.db",
        mode="live",
        soar_mock_mode=True,
        settings_live_dir=live_dir,
    )
    client = TestClient(app)

    # Secrets must NEVER leak into API JSON or HTML
    api_state = client.get("/api/settings").json()
    raw_json = json.dumps(api_state)
    assert "SUPER_SECRET_ES_KEY_999" not in raw_json
    assert "ULTRA_SECRET_WINRM_PW" not in raw_json
    assert api_state["connectors"]["secrets"]["ES_API_KEY"]["configured"] is True
    assert api_state["connectors"]["secrets"]["DC01_WINRM_PASSWORD"]["configured"] is True

    settings_html = client.get("/settings").text
    assert "LIVE CONFIG" in settings_html
    assert "SUPER_SECRET_ES_KEY_999" not in settings_html
    assert "ULTRA_SECRET_WINRM_PW" not in settings_html

    # Updating ES_URL without sending secrets preserves existing secrets on disk
    upd = client.post(
        "/api/settings/connectors",
        json={"values": {"ES_URL": "https://192.168.10.50:9200"}, "secrets": {}, "clear_secrets": []},
    )
    assert upd.status_code == 200
    env_text = env_file.read_text(encoding="utf-8")
    assert "ES_URL=https://192.168.10.50:9200" in env_text
    assert "ES_API_KEY=SUPER_SECRET_ES_KEY_999" in env_text
    assert "DC01_WINRM_PASSWORD=ULTRA_SECRET_WINRM_PW" in env_text

    # Explicit clear removes only requested secret
    clr = client.post(
        "/api/settings/connectors",
        json={"values": {}, "secrets": {}, "clear_secrets": ["ES_API_KEY"]},
    )
    assert clr.status_code == 200
    assert clr.json()["connectors"]["secrets"]["ES_API_KEY"]["configured"] is False
    assert clr.json()["connectors"]["secrets"]["DC01_WINRM_PASSWORD"]["configured"] is True

    # Disallowed env key (PATH), newline injection, and non-http URL must be rejected
    assert client.post("/api/settings/connectors", json={"values": {"PATH": "/tmp/evil"}}).status_code == 422
    assert (
        client.post(
            "/api/settings/connectors",
            json={"values": {"ES_URL": "https://127.0.0.1:9200\nEVIL=1"}},
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/settings/connectors",
            json={"values": {"ES_URL": "ftp://127.0.0.1:21"}},
        ).status_code
        == 422
    )


def test_non_localhost_blocked_403_and_token_required(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = create_orch_app(
        db_path=tmp_path / "tickets.db",
        mode="demo",
        soar_mock_mode=True,
        settings_sandbox_dir=tmp_path / "demo_cfg",
    )
    remote_client = TestClient(app, client=("198.51.100.42", 54321))

    # Without SOC_SETTINGS_TOKEN, all write & probe endpoints reject non-localhost with 403
    monkeypatch.delenv("SOC_SETTINGS_TOKEN", raising=False)
    assert remote_client.post("/api/settings/connectors", json={"values": {}}).status_code == 403
    assert (
        remote_client.post(
            "/api/settings/assets",
            json={"domain_suffixes": ["corp.local"], "assets": [], "threat_intel": []},
        ).status_code
        == 403
    )
    assert (
        remote_client.post(
            "/api/settings/soar-policy",
            json={
                "protected_infra_ips": ["10.10.10.10"],
                "protected_gateway_regexes": [],
                "protected_accounts": ["administrator"],
                "allowed_user_ou": "OU=Users,DC=corp,DC=local",
            },
        ).status_code
        == 403
    )
    assert remote_client.post("/api/settings/integrations", json={"integrations": []}).status_code == 403
    assert (
        remote_client.post(
            "/api/settings/probe", json={"host": "127.0.0.1", "port": 11435, "protocol": "tcp"}
        ).status_code
        == 403
    )
    assert remote_client.post("/api/settings/import", json={}).status_code == 403
    assert remote_client.post("/api/settings/reset").status_code == 403

    # With SOC_SETTINGS_TOKEN set: wrong token -> 403, exact token -> 200
    monkeypatch.setenv("SOC_SETTINGS_TOKEN", "strong-admin-token-42")
    assert (
        remote_client.post(
            "/api/settings/integrations",
            json={"integrations": []},
            headers={"X-Settings-Token": "wrong-token"},
        ).status_code
        == 403
    )
    ok = remote_client.post(
        "/api/settings/integrations",
        json={"integrations": []},
        headers={"X-Settings-Token": "strong-admin-token-42"},
    )
    assert ok.status_code == 200


def test_demo_sandbox_isolation_and_instant_hot_reload_k4_blocking(tmp_path: Path) -> None:
    real_assets_before = DEFAULT_ASSETS_PATH.read_bytes()
    real_soar_before = DEFAULT_SOAR_POLICY_PATH.read_bytes()
    sandbox_dir = tmp_path / "demo_cfg"

    try:
        app = create_orch_app(
            db_path=tmp_path / "demo.db",
            mode="demo",
            soar_mock_mode=True,
            settings_sandbox_dir=sandbox_dir,
        )
        client = TestClient(app)
        assert client.post("/api/demo/load").status_code == 200

        # Initially 10.10.40.10 is allowed
        t1 = client.post("/api/settings/test-ip", json={"ip": "10.10.40.10"}).json()
        assert t1["blocked"] is False

        # Add 10.10.40.10 to protected_infra_ips in DEMO SANDBOX -> hot-reloads immediately!
        save_soar = client.post(
            "/api/settings/soar-policy",
            json={
                "protected_infra_ips": ["10.10.10.10", "10.10.40.10"],
                "protected_gateway_regexes": [r"^10\.10\.\d{1,3}\.254$"],
                "protected_accounts": ["administrator", "krbtgt"],
                "allowed_user_ou": "OU=Users,OU=Lab,DC=soclab,DC=internal",
            },
        )
        assert save_soar.status_code == 200
        assert save_soar.json()["sandbox_mode"] is True
        assert save_soar.json()["hot_reloaded"] is True
        assert (sandbox_dir / "soar_policy.yaml").is_file()

        # Instant K4 enforcement on BOTH /api/settings/test-ip AND Dashboard SOAR approve!
        t2 = client.post("/api/settings/test-ip", json={"ip": "10.10.40.10"}).json()
        assert t2["blocked"] is True
        approve_blocked = client.post(
            "/api/tickets/DEMO-S2-LATERAL/actions/ACT-S2-BLK/approve",
            json={"approver": "analyst_alice"},
        )
        assert approve_blocked.status_code == 403

        # Hot-reload Assets in Demo Sandbox
        save_assets = client.post(
            "/api/settings/assets",
            json={
                "domain_suffixes": ["corp.example"],
                "assets": [
                    {
                        "host": "corp-app01",
                        "fqdn": "corp-app01.corp.example",
                        "host_role": "member_server",
                        "criticality": "high",
                        "ip": "192.168.77.5",
                        "os": "Ubuntu 24.04",
                        "is_shared_host": True,
                    }
                ],
                "threat_intel": [],
            },
        )
        assert save_assets.status_code == 200
        assert lookup_asset("corp-app01")["ip"] == "192.168.77.5"

        # Restore defaults inside Demo Sandbox -> 10.10.40.10 allowed again
        rst = client.post("/api/settings/reset")
        assert rst.status_code == 200
        assert client.post("/api/settings/test-ip", json={"ip": "10.10.40.10"}).json()["blocked"] is False

        # Real repository YAML files remained 100% UNTOUCHED!
        assert DEFAULT_ASSETS_PATH.read_bytes() == real_assets_before
        assert DEFAULT_SOAR_POLICY_PATH.read_bytes() == real_soar_before
    finally:
        reload_asset_catalog()
        reload_soar_policy()


def test_validation_xss_escape_yaml_bundle_and_real_tcp_probe(tmp_path: Path) -> None:
    live_dir = tmp_path / "live_cfg"
    live_dir.mkdir(parents=True, exist_ok=True)
    (live_dir / ".env").write_text("ES_API_KEY=DO_NOT_EXPORT_ME\n", encoding="utf-8")

    try:
        app = create_orch_app(
            db_path=tmp_path / "tickets.db",
            mode="live",
            soar_mock_mode=True,
            settings_live_dir=live_dir,
        )
        client = TestClient(app)

        # Invalid IP, invalid regex, PowerShell semicolon injection in OU -> 422
        assert (
            client.post(
                "/api/settings/soar-policy",
                json={
                    "protected_infra_ips": ["not-an-ip"],
                    "protected_gateway_regexes": [],
                    "protected_accounts": [],
                    "allowed_user_ou": "OU=Users,DC=corp,DC=local",
                },
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/api/settings/soar-policy",
                json={
                    "protected_infra_ips": ["10.10.10.10"],
                    "protected_gateway_regexes": ["[unclosed"],
                    "protected_accounts": [],
                    "allowed_user_ou": "OU=Users,DC=corp,DC=local",
                },
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/api/settings/soar-policy",
                json={
                    "protected_infra_ips": ["10.10.10.10"],
                    "protected_gateway_regexes": [],
                    "protected_accounts": [],
                    "allowed_user_ou": "OU=Users,DC=corp,DC=local; Remove-ADUser admin",
                },
            ).status_code
            == 422
        )

        # Save integration with script breakout attempt -> strictly JSON-escaped in HTML
        save_int = client.post(
            "/api/settings/integrations",
            json={
                "integrations": [
                    {
                        "name": "custom_siem",
                        "type": "siem",
                        "host": "127.0.0.1",
                        "port": 9200,
                        "protocol": "https",
                        "health_path": "/health",
                        "enabled": True,
                        "notes": '</script><img src=x onerror=alert(1)>',
                    }
                ]
            },
        )
        assert save_int.status_code == 200
        html = client.get("/settings").text
        assert "</script><img src=x onerror=alert(1)>" not in html
        assert "\\u003c/script\\u003e\\u003cimg" in html

        # Export bundle NEVER includes .env secrets
        bundle = client.get("/api/settings/export").json()
        assert bundle["includes_secrets"] is False
        assert "DO_NOT_EXPORT_ME" not in json.dumps(bundle)
        assert "custom_siem" in bundle["integrations_yaml"]

        # Import bundle validates & hot-reloads
        imp = client.post(
            "/api/settings/import",
            json={
                "assets_yaml": (
                    "domain_suffixes: [import.local]\n"
                    "assets:\n"
                    "  imp01:\n"
                    "    host: imp01\n"
                    "    fqdn: imp01.import.local\n"
                    "    ip: 192.168.88.9\n"
                    "    host_role: workstation\n"
                    "    criticality: medium\n"
                    "    os: Linux\n"
                    "    is_shared_host: false\n"
                    "threat_intel: {}\n"
                )
            },
        )
        assert imp.status_code == 200
        assert lookup_asset("imp01")["ip"] == "192.168.88.9"

        # Real ephemeral localhost TCP probe: open port -> reachable=True; closed port -> reachable=False
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        open_port = srv.getsockname()[1]
        try:
            probe_open = client.post(
                "/api/settings/probe",
                json={"host": "127.0.0.1", "port": open_port, "protocol": "tcp", "timeout_sec": 1.0},
            )
            assert probe_open.status_code == 200
            assert probe_open.json()["reachable"] is True
        finally:
            srv.close()

        probe_closed = client.post(
            "/api/settings/probe",
            json={"host": "127.0.0.1", "port": open_port, "protocol": "tcp", "timeout_sec": 0.5},
        )
        assert probe_closed.status_code == 200
        assert probe_closed.json()["reachable"] is False
    finally:
        reload_asset_catalog()
        reload_soar_policy()


def test_invariants_readonly_and_frozen_hashes_intact(tmp_path: Path) -> None:
    app = create_orch_app(
        db_path=tmp_path / "tickets.db",
        mode="demo",
        soar_mock_mode=True,
        settings_sandbox_dir=tmp_path / "demo_cfg",
    )
    client = TestClient(app)
    inv = client.get("/api/settings").json()["invariants"]
    assert inv["readonly"] is True
    assert inv["config_hash"] == FROZEN_V41_CONFIG_HASH
    assert inv["prompt_bundle_hash"] == FROZEN_V41_PROMPT_BUNDLE_HASH
    assert compute_config_hash(load_settings()) == FROZEN_V41_CONFIG_HASH
    assert compute_prompt_bundle_hash() == FROZEN_V41_PROMPT_BUNDLE_HASH
    assert (PROJECT_ROOT / "config" / "settings.yaml").is_file()
