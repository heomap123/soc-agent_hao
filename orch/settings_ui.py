"""100% Offline, XSS-Safe 5-Tab Infrastructure & Connectors Settings Console HTML."""

from __future__ import annotations

import json
from typing import Any

from jinja2 import Environment, select_autoescape

_JINJA_ENV = Environment(autoescape=select_autoescape(default=True, default_for_string=True))


def _safe_json_for_script(obj: Any) -> str:
    """Serialize JSON safely for embedding inside <script type='application/json'>."""
    return (
        json.dumps(obj, ensure_ascii=False)
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
    )


_SETTINGS_TEMPLATE = _JINJA_ENV.from_string(
    r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>SOC-Agent Infrastructure &amp; Connectors Settings</title>
<style>
  :root {
    --bg: #0b1120;
    --panel: #111827;
    --panel-alt: #1e293b;
    --border: #334155;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --green: #16a34a;
    --amber: #d97706;
    --red: #dc2626;
    --cyan: #0891b2;
  }
  * { box-sizing: border-box; }
  body { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; margin: 0; background: var(--bg); color: var(--text); line-height: 1.45; }
  header { padding: 12px 20px; background: #0f172a; border-bottom: 1px solid var(--border); display: flex; flex-wrap: wrap; gap: 12px; justify-content: space-between; align-items: center; }
  .brand { display: flex; align-items: center; gap: 10px; font-size: 16px; }
  .header-right { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
  .badge { display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.03em; }
  .b-sandbox { background: var(--cyan); color: #fff; }
  .b-live { background: var(--green); color: #fff; }
  .b-lock { background: #4c1d95; color: #ddd6fe; border: 1px solid #7c3aed; }
  .b-ok { background: #14532d; color: #86efac; border: 1px solid #22c55e; }
  .b-err { background: #7f1d1d; color: #fca5a5; border: 1px solid #ef4444; }
  .b-muted { background: #334155; color: #cbd5e1; }
  a.nav-btn, button { padding: 7px 13px; border: none; border-radius: 6px; cursor: pointer; font-weight: 600; font-size: 12px; text-decoration: none; display: inline-flex; align-items: center; gap: 6px; }
  a.nav-btn { background: var(--panel-alt); color: var(--text); border: 1px solid var(--border); }
  a.nav-btn:hover { border-color: var(--accent); color: var(--accent); }
  .btn-primary { background: #2563eb; color: #fff; }
  .btn-primary:hover { background: #1d4ed8; }
  .btn-green { background: var(--green); color: #fff; }
  .btn-green:hover { background: #15803d; }
  .btn-cyan { background: var(--cyan); color: #fff; }
  .btn-cyan:hover { background: #0e7490; }
  .btn-danger { background: var(--red); color: #fff; }
  .btn-danger:hover { background: #b91c1c; }
  .btn-ghost { background: var(--panel-alt); color: var(--text); border: 1px solid var(--border); }
  .btn-ghost:hover { border-color: var(--accent); }
  .wrap { max-width: 1280px; margin: 0 auto; padding: 16px; }
  .notice { padding: 10px 14px; border-radius: 8px; margin-bottom: 14px; font-size: 13px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; }
  .notice-sandbox { background: #083344; border: 1px solid #06b6d4; color: #cffafe; }
  .notice-live { background: #052e16; border: 1px solid #22c55e; color: #dcfce7; }
  .toast { padding: 10px 14px; border-radius: 8px; margin-bottom: 14px; font-size: 13px; display: none; }
  .toast.show { display: block; }
  .toast-ok { background: #052e16; border: 1px solid #22c55e; color: #bbf7d0; }
  .toast-err { background: #450a0a; border: 1px solid #ef4444; color: #fecaca; }
  .tabs { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 16px; border-bottom: 1px solid var(--border); padding-bottom: 10px; }
  .tab-btn { background: var(--panel); color: var(--muted); border: 1px solid var(--border); padding: 8px 14px; border-radius: 8px; }
  .tab-btn.active { background: #0f2942; color: var(--accent); border-color: var(--accent); }
  .tab-pane { display: none; }
  .tab-pane.active { display: block; }
  .panel { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 16px; margin-bottom: 16px; }
  .panel h3 { margin: 0 0 10px 0; font-size: 15px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; }
  .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 14px; }
  .grid-3 { display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 12px; }
  .preset-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 10px; margin-bottom: 12px; }
  .preset-card { background: var(--panel-alt); border: 1px solid var(--border); border-radius: 8px; padding: 12px; cursor: pointer; text-align: left; color: var(--text); display: block; width: 100%; }
  .preset-card:hover { border-color: var(--accent); background: #0f2942; }
  .field { margin-bottom: 10px; }
  .field label { display: block; font-size: 12px; font-weight: 600; color: var(--muted); margin-bottom: 4px; }
  input[type="text"], input[type="password"], input[type="number"], select, textarea {
    width: 100%; background: var(--bg); color: var(--text); border: 1px solid var(--border);
    border-radius: 6px; padding: 7px 9px; font-size: 13px; font-family: inherit;
  }
  textarea { font-family: ui-monospace, Consolas, monospace; font-size: 12px; min-height: 92px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { border-bottom: 1px solid var(--border); padding: 7px 6px; text-align: left; vertical-align: middle; }
  th { color: var(--muted); text-transform: uppercase; font-size: 11px; }
  .row-inline { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  .muted { color: var(--muted); font-size: 12px; }
  .probe-out { font-family: ui-monospace, Consolas, monospace; font-size: 12px; }
  .token-box { display: flex; align-items: center; gap: 6px; background: var(--panel-alt); border: 1px solid var(--border); border-radius: 6px; padding: 4px 8px; font-size: 12px; }
  .token-box input { width: 140px; padding: 4px 6px; font-size: 12px; }
  .warn-live-soar { background: #451a03; border: 1px solid #f59e0b; color: #fde68a; padding: 10px 12px; border-radius: 8px; margin-top: 8px; font-size: 12px; display: none; }
  .warn-live-soar.show { display: block; }
  code { background: #0f172a; padding: 2px 5px; border-radius: 4px; font-size: 12px; color: #7dd3fc; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <a class="nav-btn" href="/">&larr; Command Center</a>
    <strong>Infrastructure &amp; Connectors Settings</strong>
    {% if state.sandbox_mode %}
      <span class="badge b-sandbox">DEMO SANDBOX</span>
    {% else %}
      <span class="badge b-live">LIVE CONFIG</span>
    {% endif %}
  </div>
  <div class="header-right">
    <div class="token-box" title="Only required when writing from a non-localhost IP (matches SOC_SETTINGS_TOKEN)">
      <span class="muted">Remote Token:</span>
      <input id="settings-token" type="password" placeholder="localhost ok" autocomplete="off"/>
    </div>
  </div>
</header>

<div class="wrap">
  <div class="notice {% if state.sandbox_mode %}notice-sandbox{% else %}notice-live{% endif %}">
    <span>{{ state.storage_notice }}</span>
    <span class="muted">Write access restricted to <code>127.0.0.1 / ::1</code> or <code>X-Settings-Token</code></span>
  </div>

  <div id="toast" class="toast" role="status" aria-live="polite"></div>

  <nav class="tabs" aria-label="Settings Tabs">
    <button type="button" class="tab-btn active" data-tab="tab-connectors">1. Connectors &amp; Ports</button>
    <button type="button" class="tab-btn" data-tab="tab-assets">2. Infrastructure &amp; Assets</button>
    <button type="button" class="tab-btn" data-tab="tab-soar">3. SOAR Guardrails (K4)</button>
    <button type="button" class="tab-btn" data-tab="tab-ext">4. Extensibility &amp; Bundles</button>
    <button type="button" class="tab-btn" data-tab="tab-invariants">5. System &amp; Invariants (Read-Only)</button>
  </nav>

  <!-- TAB 1: CONNECTORS & PORTS -->
  <section id="tab-connectors" class="tab-pane active">
    <div class="panel">
      <h3>Quick Setup Presets <span class="muted">Click to fill fields below, then Save</span></h3>
      <div id="preset-grid" class="preset-grid"></div>
    </div>

    <div class="panel">
      <h3>
        <span>SIEM / Elasticsearch Connector</span>
        <span class="row-inline">
          <button type="button" class="btn-ghost" onclick="probeUrlField('ES_URL', 'probe-es')">Test SIEM Port</button>
          <span id="probe-es" class="probe-out muted"></span>
        </span>
      </h3>
      <div class="grid-3">
        <div class="field"><label for="env-ES_URL">ES_URL</label><input id="env-ES_URL" type="text"/></div>
        <div class="field"><label for="env-ES_CA_CERT">ES_CA_CERT</label><input id="env-ES_CA_CERT" type="text"/></div>
        <div class="field">
          <label for="env-ES_MOCK_MODE">ES_MOCK_MODE</label>
          <select id="env-ES_MOCK_MODE"><option value="true">true (Mock Fixtures)</option><option value="false">false (Live SIEM)</option></select>
        </div>
      </div>
      <div class="grid-2">
        <div class="field">
          <label for="sec-ES_API_KEY">ES_API_KEY <span id="st-ES_API_KEY" class="badge b-muted"></span></label>
          <input id="sec-ES_API_KEY" type="password" placeholder="Leave blank to keep existing secret" autocomplete="off"/>
        </div>
        <div class="field" style="display:flex; align-items:flex-end; padding-bottom:6px;">
          <label style="display:flex; align-items:center; gap:6px; cursor:pointer;">
            <input id="clr-ES_API_KEY" type="checkbox"/> Clear stored ES_API_KEY on save
          </label>
        </div>
      </div>
    </div>

    <div class="panel">
      <h3>
        <span>LLM Router &amp; Local / Cloud Endpoints</span>
        <span class="row-inline">
          <button type="button" class="btn-ghost" onclick="probeHostPort('127.0.0.1', 11434, 'http', '/api/tags', 'probe-llm')">Probe :11434</button>
          <button type="button" class="btn-ghost" onclick="probeHostPort('127.0.0.1', 11435, 'http', '/health', 'probe-llm')">Probe :11435</button>
          <button type="button" class="btn-ghost" onclick="probeHostPort('127.0.0.1', 11436, 'http', '/health', 'probe-llm')">Probe :11436</button>
          <span id="probe-llm" class="probe-out muted"></span>
        </span>
      </h3>
      <div class="grid-3">
        <div class="field">
          <label for="env-LLM_MOCK_MODE">LLM_MOCK_MODE</label>
          <select id="env-LLM_MOCK_MODE"><option value="true">true (Offline Mock)</option><option value="false">false (Live LLM)</option></select>
        </div>
        <div class="field">
          <label for="env-LLM_PROFILE">LLM_PROFILE</label>
          <select id="env-LLM_PROFILE">
            <option value="local">local (Single Ollama)</option>
            <option value="api">api (Dual llama-server / Cloud)</option>
            <option value="hybrid">hybrid (Mixed per role)</option>
          </select>
        </div>
        <div class="field"><label for="env-LLM_TIMEOUT_SEC">LLM_TIMEOUT_SEC</label><input id="env-LLM_TIMEOUT_SEC" type="number" min="10" max="3600"/></div>
      </div>
      <div class="grid-2">
        <div class="field"><label for="env-OLLAMA_BASE_URL">OLLAMA_BASE_URL (Local Profile)</label><input id="env-OLLAMA_BASE_URL" type="text"/></div>
        <div class="field"><label for="env-LOCAL_AGENT_MODEL">LOCAL_AGENT_MODEL / LOCAL_VERIFIER_MODEL</label>
          <div class="row-inline">
            <input id="env-LOCAL_AGENT_MODEL" type="text" style="flex:1;" placeholder="Agent model"/>
            <input id="env-LOCAL_VERIFIER_MODEL" type="text" style="flex:1;" placeholder="Verifier model"/>
          </div>
        </div>
      </div>
      <div class="grid-3">
        <div class="field">
          <label for="env-API_AGENT_BASE_URL">API Agent (Provider / Model / URL)</label>
          <select id="env-API_AGENT_PROVIDER" style="margin-bottom:6px;"><option value="openai_compat">openai_compat</option><option value="gemini">gemini</option><option value="ollama">ollama</option></select>
          <input id="env-API_AGENT_MODEL" type="text" placeholder="qwen3.6:35b-a3b" style="margin-bottom:6px;"/>
          <input id="env-API_AGENT_BASE_URL" type="text" placeholder="http://127.0.0.1:11435/v1"/>
        </div>
        <div class="field">
          <label for="env-API_TRIAGE_BASE_URL">API Triage (Provider / Model / URL)</label>
          <select id="env-API_TRIAGE_PROVIDER" style="margin-bottom:6px;"><option value="openai_compat">openai_compat</option><option value="gemini">gemini</option><option value="ollama">ollama</option></select>
          <input id="env-API_TRIAGE_MODEL" type="text" placeholder="qwen3.6:35b-a3b" style="margin-bottom:6px;"/>
          <input id="env-API_TRIAGE_BASE_URL" type="text" placeholder="http://127.0.0.1:11435/v1"/>
        </div>
        <div class="field">
          <label for="env-API_VERIFIER_BASE_URL">API Verifier (Provider / Model / URL)</label>
          <select id="env-API_VERIFIER_PROVIDER" style="margin-bottom:6px;"><option value="openai_compat">openai_compat</option><option value="gemini">gemini</option><option value="ollama">ollama</option></select>
          <input id="env-API_VERIFIER_MODEL" type="text" placeholder="gemma4:26b" style="margin-bottom:6px;"/>
          <input id="env-API_VERIFIER_BASE_URL" type="text" placeholder="http://127.0.0.1:11436/v1"/>
        </div>
      </div>
      <div class="grid-3">
        <div class="field">
          <label for="sec-API_AGENT_API_KEY">API_AGENT_API_KEY <span id="st-API_AGENT_API_KEY" class="badge b-muted"></span></label>
          <input id="sec-API_AGENT_API_KEY" type="password" placeholder="Not needed for 127.0.0.1" autocomplete="off"/>
        </div>
        <div class="field">
          <label for="sec-API_VERIFIER_API_KEY">API_VERIFIER_API_KEY <span id="st-API_VERIFIER_API_KEY" class="badge b-muted"></span></label>
          <input id="sec-API_VERIFIER_API_KEY" type="password" placeholder="Not needed for 127.0.0.1" autocomplete="off"/>
        </div>
        <div class="field">
          <label for="sec-OPENAI_API_KEY">OPENAI_API_KEY / GEMINI_API_KEY <span id="st-OPENAI_API_KEY" class="badge b-muted"></span></label>
          <div class="row-inline">
            <input id="sec-OPENAI_API_KEY" type="password" style="flex:1;" placeholder="OpenAI key" autocomplete="off"/>
            <input id="sec-GEMINI_API_KEY" type="password" style="flex:1;" placeholder="Gemini key" autocomplete="off"/>
          </div>
        </div>
      </div>
    </div>

    <div class="panel">
      <h3>
        <span>SOAR Containment Connectors (Firewall SSH + AD WinRM)</span>
        <span class="row-inline">
          <button type="button" class="btn-ghost" onclick="probeUrlField('DC01_WINRM_URL', 'probe-soar')">Test WinRM Port</button>
          <button type="button" class="btn-ghost" onclick="probeSshField('SOAR_NET01_SSH_HOST', 'probe-soar')">Test SSH :22</button>
          <span id="probe-soar" class="probe-out muted"></span>
        </span>
      </h3>
      <div class="grid-3">
        <div class="field">
          <label for="env-SOAR_MOCK_MODE">SOAR_MOCK_MODE</label>
          <select id="env-SOAR_MOCK_MODE" onchange="toggleSoarLiveWarn()">
            <option value="true">true (Safe Mock Containment)</option>
            <option value="false">false (LIVE Network/AD Execution)</option>
          </select>
        </div>
        <div class="field"><label for="env-SOAR_NET01_SSH_HOST">SOAR_NET01_SSH_HOST</label><input id="env-SOAR_NET01_SSH_HOST" type="text" placeholder="soar-block@10.10.30.254"/></div>
        <div class="field"><label for="env-SOAR_NET01_SSH_KEY">SOAR_NET01_SSH_KEY</label><input id="env-SOAR_NET01_SSH_KEY" type="text" placeholder="./secrets/soar_net01_id_ed25519"/></div>
      </div>
      <div class="grid-3">
        <div class="field"><label for="env-DC01_WINRM_URL">DC01_WINRM_URL</label><input id="env-DC01_WINRM_URL" type="text" placeholder="https://10.10.10.10:5986/wsman"/></div>
        <div class="field"><label for="env-DC01_WINRM_USER">DC01_WINRM_USER</label><input id="env-DC01_WINRM_USER" type="text"/></div>
        <div class="field">
          <label for="sec-DC01_WINRM_PASSWORD">DC01_WINRM_PASSWORD <span id="st-DC01_WINRM_PASSWORD" class="badge b-muted"></span></label>
          <input id="sec-DC01_WINRM_PASSWORD" type="password" placeholder="Leave blank to keep existing" autocomplete="off"/>
        </div>
      </div>
      <div class="field"><label for="env-DC01_WINRM_CERT">DC01_WINRM_CERT</label><input id="env-DC01_WINRM_CERT" type="text" placeholder="./secrets/dc01-winrm.pem"/></div>

      <div id="warn-live-soar" class="warn-live-soar">
        <strong>Safety Confirmation Required:</strong> You selected <code>SOAR_MOCK_MODE=false</code> (Live containment).
        <label style="display:flex; align-items:center; gap:6px; margin-top:6px; cursor:pointer;">
          <input id="confirm-live-soar" type="checkbox"/> I confirm this is an authorized lab/environment and K4 SOAR Guardrails have been reviewed.
        </label>
      </div>

      <div style="margin-top:12px;">
        <button type="button" class="btn-green" onclick="saveConnectors()">Save Connectors (.env)</button>
      </div>
    </div>
  </section>

  <!-- TAB 2: INFRASTRUCTURE & ASSETS -->
  <section id="tab-assets" class="tab-pane">
    <div class="panel">
      <h3>Domain Suffixes &amp; Asset Catalog <span class="muted">Hot-reloads immediately into Step 1 Enrichment, Entity Graph &amp; Core Tools</span></h3>
      <div class="field">
        <label for="assets-suffixes">Internal Domain Suffixes (one per line)</label>
        <textarea id="assets-suffixes" style="min-height:64px;"></textarea>
      </div>

      <div style="overflow-x:auto; margin-top:12px;">
        <table>
          <thead>
            <tr>
              <th>Host Key</th><th>FQDN</th><th>IP Address</th><th>Role</th><th>Criticality</th><th>OS</th><th>Shared?</th><th></th>
            </tr>
          </thead>
          <tbody id="assets-tbody"></tbody>
        </table>
      </div>
      <div class="row-inline" style="margin-top:10px;">
        <button type="button" class="btn-ghost" onclick="addAssetRow()">+ Add Asset Row</button>
      </div>
    </div>

    <div class="panel">
      <h3>Offline Threat Intelligence (IOCs)</h3>
      <div style="overflow-x:auto;">
        <table>
          <thead>
            <tr><th>IOC (IP / SHA-256 / Domain)</th><th>Type</th><th>Verdict</th><th>Confidence</th><th>Tags (comma-sep)</th><th>Source</th><th></th></tr>
          </thead>
          <tbody id="ti-tbody"></tbody>
        </table>
      </div>
      <div class="row-inline" style="margin-top:10px;">
        <button type="button" class="btn-ghost" onclick="addTiRow()">+ Add IOC Row</button>
        <button type="button" class="btn-green" onclick="saveAssets()">Save &amp; Hot-Reload Assets (assets.yaml)</button>
      </div>
    </div>
  </section>

  <!-- TAB 3: SOAR GUARDRAILS (K4) -->
  <section id="tab-soar" class="tab-pane">
    <div class="panel">
      <h3>Live K4 Policy IP Tester <span class="muted">Verify instantly whether an IP is protected</span></h3>
      <div class="row-inline">
        <input id="test-ip-input" type="text" placeholder="e.g. 10.10.10.10 or 10.10.40.10" style="max-width:280px;"/>
        <button type="button" class="btn-cyan" onclick="runK4IpTest()">Test K4 Policy</button>
        <span id="test-ip-result" class="probe-out"></span>
      </div>
    </div>

    <div class="panel">
      <h3>SOAR Safety Guardrails Policy (soar_policy.yaml) <span class="muted">Hot-reloads immediately into Tier 2/3 containment executors</span></h3>
      <div class="grid-2">
        <div class="field">
          <label for="soar-ips">Protected Infrastructure IPs (one IPv4/IPv6 per line)</label>
          <textarea id="soar-ips"></textarea>
        </div>
        <div class="field">
          <label for="soar-regexes">Protected Gateway Regexes (one Python regex per line)</label>
          <textarea id="soar-regexes"></textarea>
        </div>
      </div>
      <div class="grid-2">
        <div class="field">
          <label for="soar-accounts">Protected AD Accounts (one account per line)</label>
          <textarea id="soar-accounts"></textarea>
        </div>
        <div class="field">
          <label for="soar-ou">Allowed Active Directory User OU (DN)</label>
          <input id="soar-ou" type="text" placeholder="OU=Users,OU=Lab,DC=soclab,DC=internal"/>
          <p class="muted" style="margin-top:6px;">Only accounts inside this OU may be disabled by Tier 3 <code>disable_user</code>. Protected accounts are always hard-blocked.</p>
        </div>
      </div>
      <button type="button" class="btn-green" onclick="saveSoarPolicy()">Save &amp; Hot-Reload SOAR Policy</button>
    </div>
  </section>

  <!-- TAB 4: EXTENSIBILITY & BUNDLES -->
  <section id="tab-ext" class="tab-pane">
    <div class="panel">
      <h3>Custom Endpoints &amp; Port Registry (integrations.yaml) <span class="muted">Add extra LLM ports, SIEMs, webhooks, or firewalls and probe them live</span></h3>
      <div style="overflow-x:auto;">
        <table>
          <thead>
            <tr><th>Name</th><th>Type</th><th>Host / IP</th><th>Port</th><th>Proto</th><th>Health Path</th><th>Enabled</th><th>Notes</th><th>Probe / Del</th></tr>
          </thead>
          <tbody id="ext-tbody"></tbody>
        </table>
      </div>
      <div class="row-inline" style="margin-top:10px;">
        <button type="button" class="btn-ghost" onclick="addIntegrationRow()">+ Add Endpoint</button>
        <button type="button" class="btn-green" onclick="saveIntegrations()">Save Integrations (integrations.yaml)</button>
      </div>
    </div>

    <div class="panel">
      <h3>Active Config Paths &amp; YAML Bundle Import / Export</h3>
      <table>
        <thead><tr><th>Config Artifact</th><th>Target Path</th></tr></thead>
        <tbody id="paths-tbody"></tbody>
      </table>
      <div class="row-inline" style="margin-top:14px;">
        <button type="button" class="btn-primary" onclick="exportBundle()">Export YAML Bundle (No Secrets)</button>
        <button type="button" class="btn-danger" onclick="restoreDefaults()">Restore Default Lab Templates</button>
      </div>
      <div class="field" style="margin-top:14px;">
        <label for="bundle-json">Import YAML Bundle JSON (keys: <code>assets_yaml</code>, <code>soar_policy_yaml</code>, <code>integrations_yaml</code>)</label>
        <textarea id="bundle-json" placeholder='{"assets_yaml": "...", "soar_policy_yaml": "..."}'></textarea>
      </div>
      <button type="button" class="btn-cyan" onclick="importBundle()">Validate &amp; Import YAML Bundle</button>
    </div>
  </section>

  <!-- TAB 5: SYSTEM & SCIENTIFIC INVARIANTS (READ-ONLY) -->
  <section id="tab-invariants" class="tab-pane">
    <div class="panel">
      <h3>
        <span>Frozen Scientific Parameters &amp; Traceability</span>
        <span class="badge b-lock">READ-ONLY (config/settings.yaml)</span>
      </h3>
      <p class="muted" style="margin-top:0;">
        These parameters govern experimental fairness (<code>CF3 &equiv; CF4</code>) and reproducibility across benchmark runs.
        They are intentionally immutable from the Web UI so <code>config_hash</code> and <code>prompt_bundle_hash</code> remain frozen.
      </p>
      <table>
        <tbody>
          <tr><th style="width:240px;">git_commit</th><td><code id="inv-commit"></code></td></tr>
          <tr><th>git_dirty</th><td><code id="inv-dirty"></code></td></tr>
          <tr><th>config_hash (SHA-256)</th><td><code id="inv-cfg-hash"></code></td></tr>
          <tr><th>prompt_bundle_hash (SHA-256)</th><td><code id="inv-prompt-hash"></code></td></tr>
        </tbody>
      </table>
      <h4 style="margin:16px 0 8px 0; font-size:13px; color:var(--muted); text-transform:uppercase;">Frozen config/settings.yaml Values</h4>
      <table>
        <thead><tr><th>Parameter</th><th>Frozen Value</th></tr></thead>
        <tbody id="inv-settings-tbody"></tbody>
      </table>
    </div>
  </section>
</div>

<script id="initial-settings-json" type="application/json">{{ initial_state_json | safe }}</script>
<script>
const STATE = JSON.parse(document.getElementById('initial-settings-json').textContent);

(function initTabsAndToken() {
  const tokenInput = document.getElementById('settings-token');
  const savedTok = window.sessionStorage.getItem('soc_settings_token') || '';
  if (savedTok) tokenInput.value = savedTok;
  tokenInput.addEventListener('input', () => window.sessionStorage.setItem('soc_settings_token', tokenInput.value));

  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
      document.querySelectorAll('.tab-pane').forEach(p => p.classList.remove('active'));
      btn.classList.add('active');
      document.getElementById(btn.dataset.tab).classList.add('active');
    });
  });
})();

function apiHeaders() {
  const h = {'Content-Type': 'application/json'};
  const tok = (document.getElementById('settings-token').value || '').trim();
  if (tok) h['X-Settings-Token'] = tok;
  return h;
}

function showToast(msg, isError) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.className = 'toast show ' + (isError ? 'toast-err' : 'toast-ok');
  window.scrollTo({top: 0, behavior: 'smooth'});
}

function toggleSoarLiveWarn() {
  const sel = document.getElementById('env-SOAR_MOCK_MODE');
  const box = document.getElementById('warn-live-soar');
  if (sel.value === 'false') box.classList.add('show');
  else box.classList.remove('show');
}

function makeInput(val, type, placeholder) {
  const inp = document.createElement('input');
  inp.type = type || 'text';
  inp.value = val == null ? '' : String(val);
  if (placeholder) inp.placeholder = placeholder;
  return inp;
}

function makeSelect(options, selected) {
  const sel = document.createElement('select');
  options.forEach(opt => {
    const o = document.createElement('option');
    o.value = opt;
    o.textContent = opt;
    if (opt === selected) o.selected = true;
    sel.appendChild(o);
  });
  return sel;
}

function renderPresets() {
  const grid = document.getElementById('preset-grid');
  grid.textContent = '';
  Object.entries(STATE.presets || {}).forEach(([key, p]) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'preset-card';
    const title = document.createElement('div');
    title.style.fontWeight = '700';
    title.style.marginBottom = '4px';
    title.textContent = p.label;
    const desc = document.createElement('div');
    desc.className = 'muted';
    desc.textContent = p.description;
    btn.appendChild(title);
    btn.appendChild(desc);
    btn.addEventListener('click', () => {
      Object.entries(p.values || {}).forEach(([k, v]) => {
        const el = document.getElementById('env-' + k);
        if (el) el.value = v;
      });
      toggleSoarLiveWarn();
      showToast('Applied preset "' + p.label + '". Review fields and click Save Connectors (.env).', false);
    });
    grid.appendChild(btn);
  });
}

const CONNECTOR_FIELDS = [
  'ES_URL', 'ES_CA_CERT', 'ES_MOCK_MODE',
  'LLM_MOCK_MODE', 'LLM_PROFILE', 'LLM_TIMEOUT_SEC', 'OLLAMA_BASE_URL',
  'LOCAL_AGENT_MODEL', 'LOCAL_VERIFIER_MODEL',
  'API_AGENT_PROVIDER', 'API_AGENT_MODEL', 'API_AGENT_BASE_URL',
  'API_TRIAGE_PROVIDER', 'API_TRIAGE_MODEL', 'API_TRIAGE_BASE_URL',
  'API_VERIFIER_PROVIDER', 'API_VERIFIER_MODEL', 'API_VERIFIER_BASE_URL',
  'SOAR_MOCK_MODE', 'SOAR_NET01_SSH_HOST', 'SOAR_NET01_SSH_KEY',
  'DC01_WINRM_URL', 'DC01_WINRM_USER', 'DC01_WINRM_CERT'
];
const SECRET_FIELDS = ['ES_API_KEY', 'API_AGENT_API_KEY', 'API_VERIFIER_API_KEY', 'OPENAI_API_KEY', 'GEMINI_API_KEY', 'DC01_WINRM_PASSWORD'];

function renderConnectors() {
  const vals = (STATE.connectors && STATE.connectors.values) || {};
  CONNECTOR_FIELDS.forEach(k => {
    const el = document.getElementById('env-' + k);
    if (el && vals[k] !== undefined) el.value = vals[k];
  });
  const secs = (STATE.connectors && STATE.connectors.secrets) || {};
  SECRET_FIELDS.forEach(k => {
    const st = document.getElementById('st-' + k);
    const inp = document.getElementById('sec-' + k);
    if (inp) inp.value = '';
    if (st && secs[k]) {
      st.textContent = secs[k].configured ? 'CONFIGURED' : 'NOT SET';
      st.className = 'badge ' + (secs[k].configured ? 'b-ok' : 'b-muted');
    }
  });
  toggleSoarLiveWarn();
}

function addAssetRow(item) {
  const a = item || {host: '', fqdn: '', ip: '', host_role: 'workstation', criticality: 'medium', os: 'Linux', is_shared_host: false};
  const tr = document.createElement('tr');
  const cols = [
    makeInput(a.host, 'text', 'web01'),
    makeInput(a.fqdn, 'text', 'web01.corp.local'),
    makeInput(a.ip || '', 'text', '192.168.10.20'),
    makeSelect(['domain_controller','member_server','workstation','router_firewall','database_server','external_host','unknown'], a.host_role || 'workstation'),
    makeSelect(['critical','high','medium','low'], a.criticality || 'medium'),
    makeInput(a.os || 'unknown', 'text', 'Windows Server 2022'),
  ];
  cols.forEach(el => { const td = document.createElement('td'); td.appendChild(el); tr.appendChild(td); });
  const tdShared = document.createElement('td');
  const chk = document.createElement('input');
  chk.type = 'checkbox';
  chk.checked = Boolean(a.is_shared_host);
  tdShared.appendChild(chk);
  tr.appendChild(tdShared);
  const tdDel = document.createElement('td');
  const delBtn = document.createElement('button');
  delBtn.type = 'button'; delBtn.className = 'btn-danger'; delBtn.textContent = 'X';
  delBtn.addEventListener('click', () => tr.remove());
  tdDel.appendChild(delBtn);
  tr.appendChild(tdDel);
  document.getElementById('assets-tbody').appendChild(tr);
}

function addTiRow(item) {
  const t = item || {ioc: '', ioc_type: 'ip', verdict: 'malicious', confidence: 'high', tags: [], source: 'offline_ti_feed'};
  const tr = document.createElement('tr');
  const cols = [
    makeInput(t.ioc, 'text', '203.0.113.99'),
    makeSelect(['ip','sha256','domain','unknown'], t.ioc_type || 'ip'),
    makeSelect(['malicious','suspicious','benign','unknown'], t.verdict || 'malicious'),
    makeSelect(['high','medium','low'], t.confidence || 'high'),
    makeInput((t.tags || []).join(', '), 'text', 'c2, scanner'),
    makeInput(t.source || 'offline_ti_feed', 'text', 'offline_ti_feed'),
  ];
  cols.forEach(el => { const td = document.createElement('td'); td.appendChild(el); tr.appendChild(td); });
  const tdDel = document.createElement('td');
  const delBtn = document.createElement('button');
  delBtn.type = 'button'; delBtn.className = 'btn-danger'; delBtn.textContent = 'X';
  delBtn.addEventListener('click', () => tr.remove());
  tdDel.appendChild(delBtn);
  tr.appendChild(tdDel);
  document.getElementById('ti-tbody').appendChild(tr);
}

function renderAssets() {
  document.getElementById('assets-suffixes').value = ((STATE.assets && STATE.assets.domain_suffixes) || []).join('\n');
  const ab = document.getElementById('assets-tbody'); ab.textContent = '';
  ((STATE.assets && STATE.assets.assets) || []).forEach(addAssetRow);
  const tb = document.getElementById('ti-tbody'); tb.textContent = '';
  ((STATE.assets && STATE.assets.threat_intel) || []).forEach(addTiRow);
}

function renderSoarPolicy() {
  const sp = STATE.soar_policy || {};
  document.getElementById('soar-ips').value = (sp.protected_infra_ips || []).join('\n');
  document.getElementById('soar-regexes').value = (sp.protected_gateway_regexes || []).join('\n');
  document.getElementById('soar-accounts').value = (sp.protected_accounts || []).join('\n');
  document.getElementById('soar-ou').value = sp.allowed_user_ou || '';
}

function addIntegrationRow(item) {
  const x = item || {name: '', type: 'custom', host: '127.0.0.1', port: 8080, protocol: 'http', health_path: '/health', enabled: true, notes: ''};
  const tr = document.createElement('tr');
  const iName = makeInput(x.name, 'text', 'webhook_soc');
  const iType = makeInput(x.type, 'text', 'webhook');
  const iHost = makeInput(x.host, 'text', '127.0.0.1');
  const iPort = makeInput(x.port, 'number', '8080'); iPort.style.width = '84px';
  const iProto = makeSelect(['http','https','tcp'], x.protocol || 'http');
  const iPath = makeInput(x.health_path || '', 'text', '/health');
  const iEn = document.createElement('input'); iEn.type = 'checkbox'; iEn.checked = Boolean(x.enabled);
  const iNotes = makeInput(x.notes || '', 'text', 'Description');
  [iName, iType, iHost, iPort, iProto, iPath, iEn, iNotes].forEach(el => {
    const td = document.createElement('td'); td.appendChild(el); tr.appendChild(td);
  });
  const tdAct = document.createElement('td');
  const wrap = document.createElement('div'); wrap.className = 'row-inline';
  const outSpan = document.createElement('span'); outSpan.className = 'probe-out muted';
  const probeBtn = document.createElement('button');
  probeBtn.type = 'button'; probeBtn.className = 'btn-ghost'; probeBtn.textContent = 'Probe';
  probeBtn.addEventListener('click', () => runProbe({host: iHost.value.trim(), port: parseInt(iPort.value, 10), protocol: iProto.value, health_path: iPath.value.trim()}, outSpan));
  const delBtn = document.createElement('button');
  delBtn.type = 'button'; delBtn.className = 'btn-danger'; delBtn.textContent = 'X';
  delBtn.addEventListener('click', () => tr.remove());
  wrap.appendChild(probeBtn); wrap.appendChild(delBtn); wrap.appendChild(outSpan);
  tdAct.appendChild(wrap);
  tr.appendChild(tdAct);
  document.getElementById('ext-tbody').appendChild(tr);
}

function renderIntegrationsAndPaths() {
  const eb = document.getElementById('ext-tbody'); eb.textContent = '';
  (STATE.integrations || []).forEach(addIntegrationRow);
  const pb = document.getElementById('paths-tbody'); pb.textContent = '';
  Object.entries(STATE.active_paths || {}).forEach(([k, v]) => {
    const tr = document.createElement('tr');
    const td1 = document.createElement('td'); td1.textContent = k;
    const td2 = document.createElement('td'); const c = document.createElement('code'); c.textContent = v; td2.appendChild(c);
    tr.appendChild(td1); tr.appendChild(td2); pb.appendChild(tr);
  });
}

function renderInvariants() {
  const inv = STATE.invariants || {};
  document.getElementById('inv-commit').textContent = inv.git_commit || '(none)';
  document.getElementById('inv-dirty').textContent = String(inv.git_dirty);
  document.getElementById('inv-cfg-hash').textContent = inv.config_hash || '';
  document.getElementById('inv-prompt-hash').textContent = inv.prompt_bundle_hash || '';
  const tb = document.getElementById('inv-settings-tbody'); tb.textContent = '';
  Object.entries(inv.frozen_settings || {}).forEach(([k, v]) => {
    const tr = document.createElement('tr');
    const td1 = document.createElement('td'); td1.textContent = k;
    const td2 = document.createElement('td'); const c = document.createElement('code'); c.textContent = JSON.stringify(v); td2.appendChild(c);
    tr.appendChild(td1); tr.appendChild(td2); tb.appendChild(tr);
  });
}

async function runProbe(payload, outEl) {
  outEl.textContent = 'Probing...';
  const resp = await fetch('/api/settings/probe', {method: 'POST', headers: apiHeaders(), body: JSON.stringify(payload)});
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    outEl.textContent = 'ERR ' + resp.status + ': ' + (data.detail || 'blocked');
    outEl.style.color = '#fca5a5';
    return;
  }
  outEl.textContent = (data.reachable ? 'ONLINE: ' : 'OFFLINE: ') + data.detail;
  outEl.style.color = data.reachable ? '#86efac' : '#fca5a5';
}

function probeHostPort(host, port, protocol, health_path, elId) {
  runProbe({host, port, protocol, health_path}, document.getElementById(elId));
}

function probeUrlField(fieldKey, elId) {
  const url = (document.getElementById('env-' + fieldKey).value || '').trim();
  if (!url) { showToast(fieldKey + ' is empty.', true); return; }
  runProbe({url}, document.getElementById(elId));
}

function probeSshField(fieldKey, elId) {
  const raw = (document.getElementById('env-' + fieldKey).value || '').trim();
  const host = raw.includes('@') ? raw.split('@')[1] : raw;
  if (!host) { showToast(fieldKey + ' is empty.', true); return; }
  runProbe({host, port: 22, protocol: 'tcp'}, document.getElementById(elId));
}

async function saveConnectors() {
  if (document.getElementById('env-SOAR_MOCK_MODE').value === 'false' && !document.getElementById('confirm-live-soar').checked) {
    showToast('Please check the safety confirmation box before enabling SOAR_MOCK_MODE=false.', true);
    return;
  }
  const values = {};
  CONNECTOR_FIELDS.forEach(k => {
    const el = document.getElementById('env-' + k);
    if (el) values[k] = el.value.trim();
  });
  const secrets = {};
  SECRET_FIELDS.forEach(k => {
    const el = document.getElementById('sec-' + k);
    if (el && el.value.trim()) secrets[k] = el.value.trim();
  });
  const clear_secrets = [];
  const clrEs = document.getElementById('clr-ES_API_KEY');
  if (clrEs && clrEs.checked) clear_secrets.push('ES_API_KEY');

  const resp = await fetch('/api/settings/connectors', {method: 'POST', headers: apiHeaders(), body: JSON.stringify({values, secrets, clear_secrets})});
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) { showToast('Save failed (' + resp.status + '): ' + (data.detail || JSON.stringify(data)), true); return; }
  STATE.connectors = data.connectors;
  if (clrEs) clrEs.checked = false;
  renderConnectors();
  showToast('Connectors saved atomically (' + (data.sandbox_mode ? 'Demo Sandbox' : 'Live .env') + ').', false);
}

async function saveAssets() {
  const suffixes = document.getElementById('assets-suffixes').value.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
  const assets = [];
  document.querySelectorAll('#assets-tbody tr').forEach(tr => {
    const els = tr.querySelectorAll('input, select');
    const host = els[0].value.trim();
    if (!host) return;
    assets.push({
      host, fqdn: els[1].value.trim(), ip: els[2].value.trim() || null,
      host_role: els[3].value, criticality: els[4].value, os: els[5].value.trim() || 'unknown',
      is_shared_host: els[6].checked
    });
  });
  const threat_intel = [];
  document.querySelectorAll('#ti-tbody tr').forEach(tr => {
    const els = tr.querySelectorAll('input, select');
    const ioc = els[0].value.trim();
    if (!ioc) return;
    threat_intel.push({
      ioc, ioc_type: els[1].value, verdict: els[2].value, confidence: els[3].value,
      tags: els[4].value.split(',').map(s => s.trim()).filter(Boolean),
      source: els[5].value.trim() || 'offline_ti_feed'
    });
  });
  const resp = await fetch('/api/settings/assets', {method: 'POST', headers: apiHeaders(), body: JSON.stringify({domain_suffixes: suffixes, assets, threat_intel})});
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) { showToast('Save assets failed (' + resp.status + '): ' + (data.detail || JSON.stringify(data)), true); return; }
  showToast('Saved & hot-reloaded ' + data.assets_count + ' assets and ' + data.threat_intel_count + ' IOCs.', false);
}

async function saveSoarPolicy() {
  const payload = {
    protected_infra_ips: document.getElementById('soar-ips').value.split(/\r?\n/).map(s => s.trim()).filter(Boolean),
    protected_gateway_regexes: document.getElementById('soar-regexes').value.split(/\r?\n/).map(s => s.trim()).filter(Boolean),
    protected_accounts: document.getElementById('soar-accounts').value.split(/\r?\n/).map(s => s.trim()).filter(Boolean),
    allowed_user_ou: document.getElementById('soar-ou').value.trim(),
  };
  const resp = await fetch('/api/settings/soar-policy', {method: 'POST', headers: apiHeaders(), body: JSON.stringify(payload)});
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) { showToast('Save SOAR policy failed (' + resp.status + '): ' + (data.detail || JSON.stringify(data)), true); return; }
  showToast('Saved & hot-reloaded SOAR K4 policy (' + data.protected_infra_ips_count + ' protected IPs, ' + data.protected_accounts_count + ' accounts).', false);
}

async function runK4IpTest() {
  const ip = document.getElementById('test-ip-input').value.trim();
  const out = document.getElementById('test-ip-result');
  if (!ip) { out.textContent = 'Enter an IP first.'; return; }
  const resp = await fetch('/api/settings/test-ip', {method: 'POST', headers: apiHeaders(), body: JSON.stringify({ip})});
  const data = await resp.json().catch(() => ({}));
  out.textContent = (data.blocked ? 'BLOCKED BY K4: ' : 'ALLOWED: ') + (data.reason || '');
  out.style.color = data.blocked ? '#fca5a5' : '#86efac';
}

async function saveIntegrations() {
  const integrations = [];
  document.querySelectorAll('#ext-tbody tr').forEach(tr => {
    const els = tr.querySelectorAll('input, select');
    const name = els[0].value.trim();
    if (!name) return;
    integrations.push({
      name, type: els[1].value.trim() || 'custom', host: els[2].value.trim(),
      port: parseInt(els[3].value, 10), protocol: els[4].value, health_path: els[5].value.trim(),
      enabled: els[6].checked, notes: els[7].value.trim()
    });
  });
  const resp = await fetch('/api/settings/integrations', {method: 'POST', headers: apiHeaders(), body: JSON.stringify({integrations})});
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) { showToast('Save integrations failed (' + resp.status + '): ' + (data.detail || JSON.stringify(data)), true); return; }
  showToast('Saved ' + data.integrations_count + ' custom endpoint entries.', false);
}

async function exportBundle() {
  const resp = await fetch('/api/settings/export', {headers: apiHeaders()});
  const data = await resp.json();
  document.getElementById('bundle-json').value = JSON.stringify(data, null, 2);
  const blob = new Blob([JSON.stringify(data, null, 2)], {type: 'application/json'});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'soc-agent-infra-bundle.json';
  a.click();
  showToast('Exported YAML bundle (no secrets included).', false);
}

async function importBundle() {
  let parsed;
  try { parsed = JSON.parse(document.getElementById('bundle-json').value); }
  catch (e) { showToast('Invalid JSON in bundle textarea: ' + e.message, true); return; }
  const resp = await fetch('/api/settings/import', {
    method: 'POST', headers: apiHeaders(),
    body: JSON.stringify({
      assets_yaml: parsed.assets_yaml || null,
      soar_policy_yaml: parsed.soar_policy_yaml || null,
      integrations_yaml: parsed.integrations_yaml || null,
    })
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) { showToast('Import failed (' + resp.status + '): ' + (data.detail || JSON.stringify(data)), true); return; }
  showToast('Imported & hot-reloaded YAML bundle! Reloading view...', false);
  setTimeout(() => window.location.reload(), 600);
}

async function restoreDefaults() {
  const resp = await fetch('/api/settings/reset', {method: 'POST', headers: apiHeaders()});
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) { showToast('Restore failed (' + resp.status + '): ' + (data.detail || JSON.stringify(data)), true); return; }
  showToast('Restored default lab YAML templates! Reloading view...', false);
  setTimeout(() => window.location.reload(), 600);
}

renderPresets();
renderConnectors();
renderAssets();
renderSoarPolicy();
renderIntegrationsAndPaths();
renderInvariants();
</script>
</body>
</html>"""
)


def render_settings_html(state: dict[str, Any]) -> str:
    """Render the offline 5-tab Settings UI HTML from a sanitized SettingsManager state dict."""
    return _SETTINGS_TEMPLATE.render(
        state=state,
        initial_state_json=_safe_json_for_script(state),
    )
