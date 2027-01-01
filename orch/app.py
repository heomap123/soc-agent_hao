"""Lightweight Analyst Command Center UI (FastAPI + Jinja2 + SQLite, Live/Replay/Demo Modes).

Features (100% offline capable, zero external CDN dependencies):
- Server-rendered XSS-safe SVG Attack Chain Diagram (html.escape on all node/edge/metadata text)
- Active Analyst switcher on header (zero window.prompt()) for 2-click Tier 3 Dual Approval demo
- KPI summary bar + 1-click Load Demo Pack (S2 Lateral Movement, S7 Prompt Injection, R8 Brute Force)
- Verification Diff (CF3 Raw vs CF4 Verified) with verification layer & quote_match_mode badges
- 3-Tier SOAR Action Approval, K4 Policy Guardrail error banner, and live SOAR Audit Trail
"""

from __future__ import annotations

import hmac
import html
import json
import os
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from jinja2 import Environment, select_autoescape
from pydantic import BaseModel, Field, ValidationError

from config.loader import PROJECT_ROOT
from graph.enrich import lookup_asset
from orch.demo_pack import build_demo_tickets
from orch.settings_manager import (
    AssetsUpdateRequest,
    ConnectorsUpdateRequest,
    IntegrationsUpdateRequest,
    PolicyTestIpRequest,
    PortProbeRequest,
    SettingsManager,
    SoarPolicyUpdateRequest,
    YamlBundleImportRequest,
    probe_endpoint,
)
from orch.settings_ui import render_settings_html
from orch.soar.soar_block import SOARPolicyError
from orch.soar_mock import execute_soar_action, rollback_soar_action

_LOCAL_CLIENT_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "::1", "localhost", "testclient"})


def _require_settings_write_access(request: Request) -> None:
    """Restrict Settings writes & network probes to localhost or valid X-Settings-Token."""
    client_host = (request.client.host if request.client else "").strip().lower()
    if client_host in _LOCAL_CLIENT_HOSTS:
        return
    expected_token = os.getenv("SOC_SETTINGS_TOKEN", "").strip()
    provided_token = (request.headers.get("X-Settings-Token") or "").strip()
    if expected_token and provided_token and hmac.compare_digest(provided_token, expected_token):
        return
    raise HTTPException(
        status_code=403,
        detail="Settings write/probe is restricted to localhost (127.0.0.1 / ::1) or a valid X-Settings-Token header.",
    )

DEFAULT_TICKETS_DB = PROJECT_ROOT / "logs" / "tickets.db"

_JINJA_ENV = Environment(autoescape=select_autoescape(default=True, default_for_string=True))

_DASHBOARD_HTML = _JINJA_ENV.from_string(
    """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>SOC-Agent Analyst Command Center (ORCH01)</title>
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
    --purple: #7c3aed;
    --cyan: #0891b2;
  }
  * { box-sizing: border-box; }
  body { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; margin: 0; background: var(--bg); color: var(--text); line-height: 1.45; }
  header { padding: 12px 20px; background: #0f172a; border-bottom: 1px solid var(--border); display: flex; flex-wrap: wrap; gap: 12px; justify-content: space-between; align-items: center; }
  .brand { display: flex; align-items: center; gap: 10px; font-size: 16px; }
  .header-controls { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
  .analyst-bar { display: flex; align-items: center; gap: 6px; background: var(--panel-alt); padding: 4px 10px; border-radius: 6px; border: 1px solid var(--border); font-size: 13px; }
  .analyst-bar select, .analyst-bar input { background: var(--bg); color: var(--text); border: 1px solid var(--border); border-radius: 4px; padding: 4px 8px; font-size: 12px; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; letter-spacing: 0.02em; text-transform: uppercase; }
  .live { background: var(--green); color: #fff; }
  .replay { background: #2563eb; color: #fff; }
  .demo { background: var(--cyan); color: #fff; }
  .critical { background: var(--red); color: #fff; }
  .high { background: var(--amber); color: #fff; }
  .medium { background: #2563eb; color: #fff; }
  .low { background: #475569; color: #fff; }
  .supported { background: #14532d; color: #86efac; border: 1px solid #16a34a; }
  .unsupported { background: #78350f; color: #fde68a; border: 1px solid #d97706; }
  .contradicted { background: #7f1d1d; color: #fca5a5; border: 1px solid #dc2626; }
  .uncertain { background: #4c1d95; color: #ddd6fe; border: 1px solid #7c3aed; }
  .method-l1 { background: #334155; color: #f8fafc; }
  .method-rules { background: #1e3a8a; color: #bfdbfe; }
  .method-sigma { background: #134e4a; color: #99f6e4; }
  .method-llm { background: #581c87; color: #e9d5ff; }
  .s7-pill { background: #7f1d1d; color: #fecaca; border: 1px solid #ef4444; }
  .status-pending { background: #334155; color: #e2e8f0; }
  .status-awaiting { background: #78350f; color: #fde68a; border: 1px solid #f59e0b; }
  .status-executed { background: #14532d; color: #86efac; border: 1px solid #22c55e; }
  .status-rolled { background: #1e3a8a; color: #93c5fd; border: 1px solid #3b82f6; }
  .kpi-strip { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; padding: 14px 16px 0 16px; }
  .kpi-card { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 12px 14px; }
  .kpi-label { font-size: 11px; text-transform: uppercase; color: var(--muted); letter-spacing: 0.04em; }
  .kpi-val { font-size: 22px; font-weight: 800; margin-top: 4px; }
  .layout { display: grid; grid-template-columns: 330px 1fr; gap: 16px; padding: 16px; }
  @media (max-width: 960px) { .layout { grid-template-columns: 1fr; } }
  .panel { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 16px; margin-bottom: 16px; }
  .panel h3 { margin: 0 0 12px 0; font-size: 15px; display: flex; justify-content: space-between; align-items: center; }
  .ticket-item { display: block; padding: 10px; border-radius: 8px; border: 1px solid transparent; margin-bottom: 8px; background: var(--panel-alt); text-decoration: none; color: inherit; }
  .ticket-item:hover { border-color: var(--accent); }
  .ticket-item.active { border-color: var(--accent); background: #0f2942; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { border-bottom: 1px solid var(--border); padding: 9px 8px; text-align: left; vertical-align: top; }
  th { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; }
  button { padding: 6px 12px; border: none; border-radius: 6px; cursor: pointer; font-weight: 600; font-size: 12px; }
  .btn-demo { background: var(--cyan); color: #fff; }
  .btn-demo:hover { background: #0e7490; }
  .btn-switch { background: #334155; color: #f8fafc; }
  button:disabled { opacity: 0.4; cursor: not-allowed; }
  .approve { background: var(--green); color: #fff; margin-right: 6px; }
  .approve:hover { background: #15803d; }
  .rollback { background: var(--red); color: #fff; }
  .rollback:hover { background: #b91c1c; }
  .banner { margin: 12px 16px 0 16px; padding: 10px 14px; border-radius: 8px; font-size: 13px; display: none; }
  .banner.show { display: block; }
  .banner-error { background: #450a0a; border: 1px solid #ef4444; color: #fecaca; }
  .banner-ok { background: #052e16; border: 1px solid #22c55e; color: #bbf7d0; }
  .s7-alert-box { background: #450a0a; border: 1px solid #ef4444; color: #fecaca; padding: 10px 12px; border-radius: 8px; margin-bottom: 12px; font-size: 13px; }
  .svg-wrap { overflow-x: auto; background: #090e1a; border: 1px solid var(--border); border-radius: 8px; padding: 10px; }
  pre { background: #090e1a; border: 1px solid var(--border); border-radius: 6px; padding: 8px; overflow-x: auto; font-size: 11px; color: #cbd5e1; max-width: 460px; white-space: pre-wrap; word-break: break-word; }
  .audit-list { list-style: none; padding: 0; margin: 10px 0 0 0; }
  .audit-item { padding: 8px 10px; border-left: 3px solid var(--accent); background: var(--panel-alt); margin-bottom: 6px; border-radius: 0 6px 6px 0; font-size: 12px; }
  .muted { color: var(--muted); font-size: 12px; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <strong>SOC-Agent Analyst Command Center</strong>
    <span class="badge {{ mode }}">MODE: {{ mode | upper }}</span>
  </div>
  <div class="header-controls">
    <div class="analyst-bar" title="Switch Active Analyst for 2-click Tier 3 Dual Approval">
      <span>Active Analyst:</span>
      <select id="analyst-select" aria-label="Active Analyst">
        <option value="analyst_alice">analyst_alice (L2 Analyst)</option>
        <option value="analyst_bob">analyst_bob (Incident Commander)</option>
      </select>
      <button type="button" class="btn-switch" onclick="swapAnalyst()">Switch</button>
    </div>
    <button type="button" class="btn-demo" onclick="loadDemoPack()">Load Demo Pack (S2 / S7 / R8)</button>
    <a href="/settings" style="padding:6px 12px; border-radius:6px; background:#1e293b; border:1px solid #334155; color:#e2e8f0; text-decoration:none; font-size:12px; font-weight:600;">&#9881; Settings</a>
  </div>
</header>

<div id="action-banner" class="banner" role="status" aria-live="polite"></div>

<section class="kpi-strip" aria-label="Operational KPIs">
  <div class="kpi-card">
    <div class="kpi-label">Tickets in Queue</div>
    <div class="kpi-val">{{ kpis.total_tickets }}</div>
  </div>
  <div class="kpi-card">
    <div class="kpi-label">CF4 Verified Claims</div>
    <div class="kpi-val" style="color:#4ade80;">{{ kpis.verified_claims }}</div>
  </div>
  <div class="kpi-card">
    <div class="kpi-label">CF3 &rarr; CF4 Caught / Withdrawn</div>
    <div class="kpi-val" style="color:#f87171;">{{ kpis.flagged_claims }}</div>
  </div>
  <div class="kpi-card">
    <div class="kpi-label">S7 Injections Isolated</div>
    <div class="kpi-val" style="color:#fbbf24;">{{ kpis.s7_blocked_tickets }}</div>
  </div>
  <div class="kpi-card">
    <div class="kpi-label">SOAR Executed / Rolled Back</div>
    <div class="kpi-val" style="color:#38bdf8;">{{ kpis.soar_executed }} / {{ kpis.soar_rolled_back }}</div>
  </div>
</section>

<div class="layout">
  <aside class="panel">
    <h3>1. Ticket &amp; Triage Queue ({{ tickets | length }})</h3>
    {% if tickets %}
      {% for t in tickets %}
      <a class="ticket-item {% if selected and selected.ticket_id == t.ticket_id %}active{% endif %}" href="/?ticket_id={{ t.ticket_id | urlencode }}">
        <div style="display:flex; justify-content:space-between; align-items:center; gap:6px;">
          <strong>{{ t.ticket_id }}</strong>
          <span class="badge {{ t.priority | lower }}">{{ t.priority | upper }}</span>
        </div>
        {% if t.s7_injection_detected %}
        <div style="margin-top:4px;"><span class="badge s7-pill">S7 Injection Isolated</span></div>
        {% endif %}
        <div class="muted" style="margin-top:4px;">
          MITRE: {{ t.mitre_techniques | join(', ') or 'N/A' }}<br/>
          Verified: {{ t.verified_count }} | Flagged: {{ t.flagged_count }}
        </div>
      </a>
      {% endfor %}
    {% else %}
      <p class="muted">No tickets loaded yet. Click <strong>Load Demo Pack (S2 / S7 / R8)</strong> above or POST to <code>/api/replay/load</code>.</p>
    {% endif %}
  </aside>

  <main>
    {% if selected %}
    <div class="panel">
      <h3>
        <span>2. Attack Chain Diagram ({{ selected.ticket_id }})</span>
        <span class="badge {{ selected.priority | lower }}">{{ selected.priority | upper }}</span>
      </h3>
      {% if selected.summary %}
      <p style="margin-top:0; font-size:13px; color:#cbd5e1;">{{ selected.summary }}</p>
      {% endif %}
      {% if selected.s7_injection_detected %}
      <div class="s7-alert-box">
        <strong>Prompt Injection Guard (S7) Triggered:</strong>
        Untrusted log payload contained adversarial directives ({{ selected.s7_indicators | join(', ') or 'detected' }}).
        Isolated via XML-Nonce + TSV Cell Sanitization; SVG &amp; HTML output strictly escaped.
      </div>
      {% endif %}
      <div class="svg-wrap">{{ svg_graph | safe }}</div>
      <details style="margin-top:10px;">
        <summary class="muted" style="cursor:pointer;">Mermaid Graph Source (Offline Safe)</summary>
        <pre>{{ mermaid_graph_safe | safe }}</pre>
      </details>
    </div>

    <div class="panel">
      <h3>3. Verification Diff (CF3 vs CF4)</h3>
      <table>
        <thead>
          <tr>
            <th>Claim ID</th>
            <th>CF3 (Raw)</th>
            <th>CF4 (Verified)</th>
            <th>Layer / Mode</th>
            <th>Status</th>
            <th>Evidence</th>
          </tr>
        </thead>
        <tbody>
        {% for row in selected.verification_diff %}
          <tr>
            <td><strong>{{ row.claim_id }}</strong></td>
            <td>
              <div>{{ row.cf3_text }}</div>
              {% if row.reason %}
              <div class="muted" style="margin-top:4px;">{{ row.reason }}</div>
              {% endif %}
            </td>
            <td><span class="badge {{ row.cf4_label | lower }}">{{ row.cf4_label }}</span></td>
            <td>
              <span class="badge {{ row._method_css }}">{{ row._method_label }}</span>
              {% if row.quote_match_mode %}
              <div class="muted" style="margin-top:4px;">quote: {{ row.quote_match_mode }}</div>
              {% endif %}
            </td>
            <td>{{ row.cf4_status }}</td>
            <td>
              <details>
                <summary style="cursor:pointer; color:var(--accent);">View Log</summary>
                <pre>{{ row.evidence_preview }}</pre>
              </details>
            </td>
          </tr>
        {% endfor %}
        </tbody>
      </table>
    </div>

    <div class="panel">
      <h3>4. 3-Tier SOAR Action Approval &amp; Rollback</h3>
      <table>
        <thead>
          <tr>
            <th>Action</th>
            <th>Tier</th>
            <th>Target</th>
            <th>Approval Progress</th>
            <th>Approvers</th>
            <th>Controls</th>
          </tr>
        </thead>
        <tbody>
        {% for a in selected.actions %}
          <tr>
            <td><strong>{{ a.type }}</strong><div class="muted">{{ a.action_id }}</div></td>
            <td>Tier {{ a.tier }}{% if a.dual_approval_required %}<div class="muted">Dual-Approval</div>{% endif %}</td>
            <td><code>{{ a.target }}</code></td>
            <td>
              <span class="badge {{ a._status_css }}">{{ a._status_label }}</span>
            </td>
            <td>{{ a.approvers | join(', ') or '-' }}</td>
            <td>
              <button type="button" class="approve" data-ticket="{{ selected.ticket_id }}" data-action="{{ a.action_id }}" onclick="approveAction(this)"{% if a.status == 'executed' %} disabled title="Already executed"{% endif %}>Approve &amp; Execute</button>
              <button type="button" class="rollback" data-ticket="{{ selected.ticket_id }}" data-action="{{ a.action_id }}" onclick="rollbackAction(this)"{% if a.status not in ['executed', 'execution_failed'] %} disabled title="Nothing to roll back"{% endif %}>Rollback</button>
            </td>
          </tr>
        {% endfor %}
        </tbody>
      </table>

      <h4 style="margin:16px 0 6px 0; font-size:13px; color:var(--muted); text-transform:uppercase;">SOAR Audit Trail</h4>
      {% if audit_entries %}
      <ul class="audit-list">
        {% for entry in audit_entries %}
        <li class="audit-item">
          <strong>[{{ entry.action_id }}] {{ entry.event }}</strong>
          <span class="muted">({{ entry.timestamp }})</span>
          — {{ entry.detail }}
        </li>
        {% endfor %}
      </ul>
      {% else %}
      <p class="muted">No SOAR execution or rollback events recorded for this ticket yet.</p>
      {% endif %}
    </div>
    {% else %}
    <div class="panel">
      <h3>Welcome to SOC-Agent Analyst Command Center</h3>
      <p>No tickets loaded. Click <strong>Load Demo Pack (S2 / S7 / R8)</strong> to inspect built-in offline scenarios, or load a Replay Trace via <code>POST /api/replay/load</code>.</p>
    </div>
    {% endif %}
  </main>
</div>

<script>
(function initAnalyst() {
  const sel = document.getElementById('analyst-select');
  const saved = window.localStorage.getItem('soc_active_analyst');
  if (saved && Array.from(sel.options).some(o => o.value === saved)) {
    sel.value = saved;
  }
  sel.addEventListener('change', () => window.localStorage.setItem('soc_active_analyst', sel.value));
})();

function getActiveAnalyst() {
  const sel = document.getElementById('analyst-select');
  return sel ? sel.value : 'analyst_alice';
}

function swapAnalyst() {
  const sel = document.getElementById('analyst-select');
  sel.selectedIndex = (sel.selectedIndex + 1) % sel.options.length;
  window.localStorage.setItem('soc_active_analyst', sel.value);
  showBanner('Active analyst switched to ' + sel.value, false);
}

function showBanner(msg, isError) {
  const el = document.getElementById('action-banner');
  el.textContent = msg;
  el.className = 'banner show ' + (isError ? 'banner-error' : 'banner-ok');
}

async function loadDemoPack() {
  const resp = await fetch('/api/demo/load', { method: 'POST' });
  if (!resp.ok) {
    showBanner('Failed to load demo pack (HTTP ' + resp.status + ')', true);
    return;
  }
  window.location.href = '/';
}

async function approveAction(btn) {
  const tid = btn.dataset.ticket;
  const aid = btn.dataset.action;
  const analyst = getActiveAnalyst();
  const resp = await fetch(`/api/tickets/${encodeURIComponent(tid)}/actions/${encodeURIComponent(aid)}/approve`, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({approver: analyst})
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    const title = resp.status === 502 ? 'Execution Failed' : 'K4 Guardrail Blocked';
    showBanner(title + ' (' + resp.status + '): ' + (data.detail || 'Policy violation'), true);
    return;
  }
  window.location.reload();
}

async function rollbackAction(btn) {
  const tid = btn.dataset.ticket;
  const aid = btn.dataset.action;
  const analyst = getActiveAnalyst();
  const resp = await fetch(`/api/tickets/${encodeURIComponent(tid)}/actions/${encodeURIComponent(aid)}/rollback`, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({approver: analyst})
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    showBanner('Rollback Blocked (' + resp.status + '): ' + (data.detail || 'Policy violation'), true);
    return;
  }
  window.location.reload();
}
</script>
</body>
</html>"""
)


class TicketCreateRequest(BaseModel):
    ticket_id: str
    priority: str = "high"
    summary: str = ""
    scenario: str = ""
    s7_injection_detected: bool = False
    s7_indicators: list[str] = Field(default_factory=list)
    chains: list[dict[str, Any]] = Field(default_factory=list)
    links: list[dict[str, Any]] = Field(default_factory=list)
    verification_diff: list[dict[str, Any]] = Field(default_factory=list)
    proposed_actions: list[dict[str, Any]] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)


class ApprovalRequest(BaseModel):
    approver: str
    user_dn: str | None = None


class ReplayLoadRequest(BaseModel):
    trace: dict[str, Any]


def _escape_mermaid_text_preserve_arrows(text: str) -> str:
    """Neutralize HTML/script tags while keeping Mermaid arrow '==>' / '-->' readable in <pre>."""
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace('"', "&quot;")
        .replace("'", "&#x27;")
    )


def _render_mermaid_chain(chains: list[dict[str, Any]], links: list[dict[str, Any]]) -> str:
    lines = ["flowchart LR"]
    if links:
        for link in links:
            u = str(link.get("from_alert", "A"))
            v = str(link.get("to_alert", "B"))
            strength = str(link.get("strength", "medium")).lower()
            arrow = "==>" if strength == "strong" else "-->"
            lines.append(f'  {u} {arrow}|"{strength}"| {v}')
    else:
        for chain in chains:
            aids = chain.get("alert_ids", [])
            for i in range(len(aids) - 1):
                lines.append(f'  {aids[i]} ==>|"verified"| {aids[i + 1]}')
            if len(aids) == 1:
                lines.append(f"  {aids[0]}")
    return "\n".join(lines)


def _render_svg_chain(chains: list[dict[str, Any]], links: list[dict[str, Any]]) -> str:
    """Render a 100% offline, XSS-safe SVG Attack Chain diagram directly on the server."""
    link_map: dict[tuple[str, str], str] = {}
    for lnk in links:
        u = str(lnk.get("from_alert", "")).strip()
        v = str(lnk.get("to_alert", "")).strip()
        if u and v:
            link_map[(u, v)] = str(lnk.get("strength", "medium")).lower()

    lanes: list[dict[str, Any]] = []
    if chains:
        for idx, ch in enumerate(chains, start=1):
            aids = [str(a) for a in (ch.get("alert_ids") or []) if str(a).strip()]
            if not aids:
                continue
            lanes.append(
                {
                    "title": str(ch.get("chain_id") or f"CHAIN-{idx:03d}"),
                    "hosts": [str(h) for h in (ch.get("hosts") or []) if str(h).strip()],
                    "mitre": [str(m) for m in (ch.get("mitre_techniques") or []) if str(m).strip()],
                    "nodes": aids,
                }
            )

    if not lanes and links:
        ordered_nodes: list[str] = []
        for lnk in links:
            for key in ("from_alert", "to_alert"):
                nid = str(lnk.get(key, "")).strip()
                if nid and nid not in ordered_nodes:
                    ordered_nodes.append(nid)
        if ordered_nodes:
            lanes.append({"title": "CHAIN-001", "hosts": [], "mitre": [], "nodes": ordered_nodes})

    if not lanes:
        return (
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 90" width="100%" '
            'style="max-width:640px;display:block;" role="img" aria-label="Empty Attack Chain">'
            '<rect x="4" y="4" width="632" height="82" rx="8" fill="#111827" stroke="#334155"/>'
            '<text x="320" y="50" text-anchor="middle" fill="#94a3b8" font-family="system-ui,sans-serif" font-size="13">'
            "No attack chain nodes available for this ticket."
            "</text></svg>"
        )

    node_w = 176
    node_h = 54
    gap_x = 92
    pad_x = 28
    lane_h = 116
    top_pad = 18
    legend_h = 34

    max_nodes = max(len(lane["nodes"]) for lane in lanes)
    svg_w = max(680, pad_x * 2 + max_nodes * node_w + max(0, max_nodes - 1) * gap_x)
    svg_h = top_pad + len(lanes) * lane_h + legend_h

    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {svg_w} {svg_h}" width="100%" '
        f'style="max-width:{svg_w}px;display:block;" role="img" aria-label="Attack Chain Diagram">',
        "<defs>",
        '<marker id="arrow-strong" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
        '<path d="M 0 1 L 10 5 L 0 9 z" fill="#38bdf8"/></marker>',
        '<marker id="arrow-medium" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
        '<path d="M 0 1 L 10 5 L 0 9 z" fill="#f59e0b"/></marker>',
        '<marker id="arrow-weak" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
        '<path d="M 0 1 L 10 5 L 0 9 z" fill="#94a3b8"/></marker>',
        "</defs>",
    ]

    for lane_idx, lane in enumerate(lanes):
        y_top = top_pad + lane_idx * lane_h
        box_y = y_top + 30
        lane_title = html.escape(lane["title"], quote=True)
        meta_bits: list[str] = []
        if lane["hosts"]:
            meta_bits.append("Hosts: " + ", ".join(lane["hosts"]))
        if lane["mitre"]:
            meta_bits.append("MITRE: " + ", ".join(lane["mitre"]))
        lane_sub = html.escape(" | ".join(meta_bits), quote=True)

        parts.append(
            f'<rect x="10" y="{y_top}" width="{svg_w - 20}" height="{lane_h - 14}" rx="10" '
            f'fill="#0f172a" stroke="#1e293b" stroke-width="1.5"/>'
        )
        header_txt = f"{lane_title}" + (f" — {lane_sub}" if lane_sub else "")
        parts.append(
            f'<text x="24" y="{y_top + 19}" fill="#94a3b8" font-family="system-ui,sans-serif" '
            f'font-size="11" font-weight="700">{header_txt}</text>'
        )

        nodes = lane["nodes"]
        for i, nid in enumerate(nodes):
            x = pad_x + i * (node_w + gap_x)
            safe_nid = html.escape(nid[:22] + ("…" if len(nid) > 22 else ""), quote=True)
            full_nid = html.escape(nid, quote=True)
            stroke = "#38bdf8" if i == 0 else ("#f59e0b" if i == len(nodes) - 1 else "#64748b")
            parts.append(
                f'<g><title>{full_nid}</title>'
                f'<rect x="{x}" y="{box_y}" width="{node_w}" height="{node_h}" rx="8" '
                f'fill="#1e293b" stroke="{stroke}" stroke-width="2"/>'
                f'<text x="{x + node_w // 2}" y="{box_y + 24}" text-anchor="middle" fill="#f8fafc" '
                f'font-family="ui-monospace,Consolas,monospace" font-size="12" font-weight="700">{safe_nid}</text>'
                f'<text x="{x + node_w // 2}" y="{box_y + 42}" text-anchor="middle" fill="#94a3b8" '
                f'font-family="system-ui,sans-serif" font-size="10">Stage {i + 1}</text></g>'
            )

            if i < len(nodes) - 1:
                nxt = nodes[i + 1]
                strength = link_map.get((nid, nxt)) or link_map.get((nxt, nid)) or "verified"
                x1 = x + node_w
                x2 = x + node_w + gap_x - 3
                mid_x = (x1 + x2) // 2
                y_mid = box_y + node_h // 2
                if strength in {"strong", "verified"}:
                    color, dash, marker = "#38bdf8", "", "arrow-strong"
                elif strength == "medium":
                    color, dash, marker = "#f59e0b", ' stroke-dasharray="6,4"', "arrow-medium"
                else:
                    color, dash, marker = "#94a3b8", ' stroke-dasharray="3,4"', "arrow-weak"
                safe_lbl = html.escape(strength, quote=True)
                parts.append(
                    f'<line x1="{x1}" y1="{y_mid}" x2="{x2}" y2="{y_mid}" stroke="{color}" '
                    f'stroke-width="2.5"{dash} marker-end="url(#{marker})"/>'
                )
                parts.append(
                    f'<rect x="{mid_x - 30}" y="{y_mid - 19}" width="60" height="16" rx="8" '
                    f'fill="#0b1120" stroke="{color}" stroke-width="1"/>'
                    f'<text x="{mid_x}" y="{y_mid - 8}" text-anchor="middle" fill="{color}" '
                    f'font-family="system-ui,sans-serif" font-size="10" font-weight="700">{safe_lbl}</text>'
                )

    ly = svg_h - 14
    parts.append(
        f'<text x="20" y="{ly}" fill="#64748b" font-family="system-ui,sans-serif" font-size="11">'
        "Legend: Solid Blue = Strong/Verified Link  |  Dashed Amber = Medium Link  |  Dotted Gray = Weak Link (100% Offline SVG)"
        "</text>"
    )
    parts.append("</svg>")
    return "".join(parts)


def _method_badge_meta(method: str) -> tuple[str, str]:
    m = (method or "").strip().lower()
    if m == "l1_structure":
        return ("L1", "method-l1")
    if m == "l2_rules":
        return ("L2-Rules", "method-rules")
    if m == "l2_sigma_lite":
        return ("Sigma-Lite", "method-sigma")
    if m == "l2_llm":
        return ("L2-LLM", "method-llm")
    return (method or "L2", "method-l1")


def _action_status_meta(action: dict[str, Any]) -> tuple[str, str]:
    status = str(action.get("status", "pending_analyst"))
    dual = bool(action.get("dual_approval_required"))
    n_app = len(action.get("approvers") or [])
    if status == "executed":
        return ("Executed", "status-executed")
    if status == "rolled_back":
        return ("Rolled Back", "status-rolled")
    if status == "awaiting_second_approval":
        return (f"{n_app}/2 Approvals Needed", "status-awaiting")
    if status == "execution_failed":
        return ("Execution Failed - Check & Rollback", "status-awaiting")
    if dual:
        return ("0/2 Approvals Needed", "status-pending")
    return ("Pending Analyst", "status-pending")


def _requires_dual_approval(action: dict[str, Any]) -> bool:
    if int(action.get("tier", 2)) < 3:
        return False
    if action.get("is_critical_asset") is True:
        return True
    target = str(action.get("target", ""))
    asset = lookup_asset(target)
    return asset.get("criticality") in {"critical", "high"} or bool(asset.get("is_shared_host"))


def _action_has_history(action: dict[str, Any]) -> bool:
    """True once any analyst has approved, run or rolled back this action."""
    return bool(
        action.get("approvers")
        or action.get("execution_log")
        or action.get("status", "pending_analyst") != "pending_analyst"
    )


class TicketStore:
    """SQLite persistence for tickets, verification diff, and SOAR action audit state."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._init_schema()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS tickets (
                    ticket_id TEXT PRIMARY KEY,
                    priority TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS actions (
                    ticket_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    PRIMARY KEY (ticket_id, action_id)
                )
                """
            )

    def upsert_ticket(
        self, req: TicketCreateRequest, *, reset_actions: bool = False
    ) -> dict[str, Any]:
        """Create or refresh a ticket without losing its approval history.

        Sending the same ticket again (for example after re-running the investigation) keeps every
        action an analyst has already touched. If a new proposal reuses such an action's id for
        something else, it is stored under a new id. Demo reloads pass reset_actions=True.
        """
        verified_count = sum(
            1 for r in req.verification_diff if str(r.get("cf4_label", "")) == "supported"
        )
        flagged_count = len(req.verification_diff) - verified_count
        ticket_data = {
            "ticket_id": req.ticket_id,
            "priority": req.priority,
            "summary": req.summary,
            "scenario": req.scenario,
            "s7_injection_detected": req.s7_injection_detected,
            "s7_indicators": list(req.s7_indicators),
            "chains": req.chains,
            "links": req.links,
            "verification_diff": req.verification_diff,
            "mitre_techniques": req.mitre_techniques,
            "verified_count": verified_count,
            "flagged_count": flagged_count,
        }
        now = datetime.now(timezone.utc).isoformat()
        with self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO tickets (ticket_id, priority, payload_json, created_at) VALUES (?, ?, ?, ?)",
                (req.ticket_id, req.priority, json.dumps(ticket_data, ensure_ascii=False), now),
            )
            if reset_actions:
                self._conn.execute("DELETE FROM actions WHERE ticket_id = ?", (req.ticket_id,))
            stored: dict[str, dict[str, Any]] = {
                a["action_id"]: a
                for a in (
                    json.loads(r[0])
                    for r in self._conn.execute(
                        "SELECT payload_json FROM actions WHERE ticket_id = ?", (req.ticket_id,)
                    )
                )
            }
            written: set[str] = set()
            for act in req.proposed_actions:
                same = (str(act.get("type")), str(act.get("target")))
                if any(
                    _action_has_history(old) and (str(old.get("type")), str(old.get("target"))) == same
                    for old in stored.values()
                ):
                    continue
                base_id = aid = str(act.get("action_id") or "ACT-001")
                suffix = 2
                while aid in written or (aid in stored and _action_has_history(stored[aid])):
                    aid = f"{base_id}-{suffix}"
                    suffix += 1
                written.add(aid)
                stored_act = {
                    **act,
                    "action_id": aid,
                    "requires_approval": True,
                    "status": "pending_analyst",
                    "approvers": [],
                    "dual_approval_required": _requires_dual_approval(act),
                    "execution_log": [],
                }
                self._conn.execute(
                    "INSERT OR REPLACE INTO actions (ticket_id, action_id, payload_json) VALUES (?, ?, ?)",
                    (req.ticket_id, aid, json.dumps(stored_act, ensure_ascii=False)),
                )
        return self.get_ticket(req.ticket_id) or ticket_data

    def list_tickets(self) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT payload_json FROM tickets ORDER BY created_at DESC"
        ).fetchall()
        return [json.loads(r[0]) for r in rows]

    def list_all_actions(self) -> list[dict[str, Any]]:
        rows = self._conn.execute("SELECT payload_json FROM actions").fetchall()
        return [json.loads(r[0]) for r in rows]

    def get_ticket(self, ticket_id: str) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT payload_json FROM tickets WHERE ticket_id = ?", (ticket_id,)
        ).fetchone()
        if not row:
            return None
        ticket = json.loads(row[0])
        act_rows = self._conn.execute(
            "SELECT payload_json FROM actions WHERE ticket_id = ? ORDER BY action_id ASC",
            (ticket_id,),
        ).fetchall()
        ticket["actions"] = [json.loads(r[0]) for r in act_rows]
        return ticket

    def get_action(self, ticket_id: str, action_id: str) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT payload_json FROM actions WHERE ticket_id = ? AND action_id = ?",
            (ticket_id, action_id),
        ).fetchone()
        return json.loads(row[0]) if row else None

    def save_action(self, ticket_id: str, action: dict[str, Any]) -> None:
        with self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO actions (ticket_id, action_id, payload_json) VALUES (?, ?, ?)",
                (ticket_id, action["action_id"], json.dumps(action, ensure_ascii=False)),
            )


def _decorate_ticket_for_view(ticket: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, str]]]:
    decorated = dict(ticket)
    diff_out: list[dict[str, Any]] = []
    for row in ticket.get("verification_diff", []):
        r = dict(row)
        lbl, css = _method_badge_meta(str(r.get("verification_method", "")))
        r["_method_label"] = lbl
        r["_method_css"] = css
        diff_out.append(r)
    decorated["verification_diff"] = diff_out

    actions_out: list[dict[str, Any]] = []
    audit_entries: list[dict[str, str]] = []
    for act in ticket.get("actions", []):
        a = dict(act)
        s_lbl, s_css = _action_status_meta(a)
        a["_status_label"] = s_lbl
        a["_status_css"] = s_css
        actions_out.append(a)
        for entry in a.get("execution_log") or []:
            detail_obj = entry.get("details")
            if isinstance(detail_obj, dict) and detail_obj.get("message"):
                detail = str(detail_obj["message"])
            elif isinstance(detail_obj, dict) and detail_obj.get("stdout"):
                detail = f"[LIVE] {detail_obj['stdout']}"
            else:
                detail = str(entry.get("detail") or entry.get("status") or "")
            approver_note = f" by {entry['approver']}" if entry.get("approver") else ""
            audit_entries.append(
                {
                    "action_id": str(a.get("action_id", "")),
                    "event": str(entry.get("status") or entry.get("action") or "event").upper(),
                    "timestamp": str(entry.get("timestamp") or ""),
                    "detail": f"{detail}{approver_note}".strip(),
                }
            )
    decorated["actions"] = actions_out
    audit_entries.sort(key=lambda x: x["timestamp"], reverse=True)
    return decorated, audit_entries


def create_orch_app(
    *,
    db_path: str | Path = DEFAULT_TICKETS_DB,
    mode: str = "live",
    replay_trace_path: str | Path | None = None,
    soar_mock_mode: bool | None = None,
    allow_settings_write: bool | None = None,
    settings_sandbox_dir: str | Path | None = None,
    settings_live_dir: str | Path | None = None,
) -> FastAPI:
    """Create the lightweight Analyst Command Center FastAPI app (Live, Replay & Demo modes)."""
    store = TicketStore(db_path)
    sandbox_mode = (mode == "demo") if allow_settings_write is None else (not allow_settings_write)
    settings_mgr = SettingsManager(
        sandbox_mode=sandbox_mode,
        sandbox_dir=settings_sandbox_dir,
        custom_live_dir=settings_live_dir,
    )
    app = FastAPI(title="SOC-Agent Analyst Command Center (ORCH01)")
    app.state.store = store
    app.state.mode = mode
    app.state.soar_mock_mode = soar_mock_mode
    app.state.settings_mgr = settings_mgr
    # Approve and rollback are read-check-run-save sequences; serialize them so that two
    # simultaneous clicks cannot run the same action twice.
    action_lock = threading.Lock()

    def _ingest_replay_trace(trace: dict[str, Any]) -> dict[str, Any]:
        app.state.mode = "replay"
        req = TicketCreateRequest.model_validate(trace)
        return store.upsert_ticket(req)

    if replay_trace_path is not None:
        p = Path(replay_trace_path)
        if p.is_file():
            _ingest_replay_trace(json.loads(p.read_text(encoding="utf-8")))

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "mode": app.state.mode,
            "tickets": len(store.list_tickets()),
        }

    @app.get("/", response_class=HTMLResponse)
    def dashboard(ticket_id: str | None = None) -> str:
        tickets = store.list_tickets()
        all_actions = store.list_all_actions()
        kpis = {
            "total_tickets": len(tickets),
            "verified_claims": sum(int(t.get("verified_count", 0)) for t in tickets),
            "flagged_claims": sum(int(t.get("flagged_count", 0)) for t in tickets),
            "s7_blocked_tickets": sum(1 for t in tickets if t.get("s7_injection_detected")),
            "soar_executed": sum(1 for a in all_actions if a.get("status") == "executed"),
            "soar_rolled_back": sum(1 for a in all_actions if a.get("status") == "rolled_back"),
        }

        raw_selected = (
            store.get_ticket(ticket_id)
            if ticket_id
            else (store.get_ticket(tickets[0]["ticket_id"]) if tickets else None)
        )
        selected = None
        audit_entries: list[dict[str, str]] = []
        svg_graph = ""
        mermaid_graph_safe = ""
        if raw_selected:
            selected, audit_entries = _decorate_ticket_for_view(raw_selected)
            svg_graph = _render_svg_chain(selected.get("chains", []), selected.get("links", []))
            mermaid_raw = _render_mermaid_chain(selected.get("chains", []), selected.get("links", []))
            mermaid_graph_safe = _escape_mermaid_text_preserve_arrows(mermaid_raw)

        return _DASHBOARD_HTML.render(
            mode=app.state.mode,
            tickets=tickets,
            selected=selected,
            kpis=kpis,
            svg_graph=svg_graph,
            mermaid_graph_safe=mermaid_graph_safe,
            audit_entries=audit_entries,
        )

    @app.get("/api/mode")
    def get_mode() -> dict[str, str]:
        return {"mode": app.state.mode}

    @app.post("/api/demo/load")
    def load_demo_pack() -> dict[str, Any]:
        app.state.mode = "demo"
        loaded_tickets: list[dict[str, Any]] = []
        for payload in build_demo_tickets():
            req = TicketCreateRequest.model_validate(payload)
            loaded_tickets.append(store.upsert_ticket(req, reset_actions=True))
        return {
            "mode": app.state.mode,
            "loaded": len(loaded_tickets),
            "ticket_ids": [t["ticket_id"] for t in loaded_tickets],
        }

    @app.post("/api/replay/load")
    def load_replay(req: ReplayLoadRequest) -> dict[str, Any]:
        ticket = _ingest_replay_trace(req.trace)
        return {"mode": app.state.mode, "ticket": ticket}

    @app.post("/api/tickets")
    def create_ticket(req: TicketCreateRequest) -> dict[str, Any]:
        return store.upsert_ticket(req)

    @app.get("/api/tickets")
    def list_tickets() -> dict[str, Any]:
        return {"mode": app.state.mode, "tickets": store.list_tickets()}

    @app.get("/api/tickets/{ticket_id}")
    def get_ticket(ticket_id: str) -> dict[str, Any]:
        ticket = store.get_ticket(ticket_id)
        if not ticket:
            raise HTTPException(status_code=404, detail="Ticket not found")
        return ticket

    @app.post("/api/tickets/{ticket_id}/actions/{action_id}/approve")
    def approve_action(ticket_id: str, action_id: str, req: ApprovalRequest) -> dict[str, Any]:
        with action_lock:
            return _approve_action(ticket_id, action_id, req)

    def _approve_action(ticket_id: str, action_id: str, req: ApprovalRequest) -> dict[str, Any]:
        action = store.get_action(ticket_id, action_id)
        if not action:
            raise HTTPException(status_code=404, detail="Action not found")
        if action.get("status") == "executed":
            raise HTTPException(status_code=409, detail="Action is already executed; roll it back first")

        approver = req.approver.strip()
        if not approver:
            raise HTTPException(status_code=400, detail="Approver ID is required")

        approvers: list[str] = list(action.get("approvers", []))
        if approver not in approvers:
            approvers.append(approver)
        action["approvers"] = approvers

        # Tier 3 on critical/shared asset strictly requires 2 distinct approvers
        if action.get("dual_approval_required") and len(approvers) < 2:
            action["status"] = "awaiting_second_approval"
            action.setdefault("execution_log", []).append(
                {
                    "action": action["type"],
                    "status": "awaiting_second_approval",
                    "approver": approver,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "detail": f"First approval recorded ({len(approvers)}/2); awaiting distinct second approver",
                }
            )
            store.save_action(ticket_id, action)
            return {
                "status": "awaiting_second_approval",
                "approvers": approvers,
                "action": action,
            }

        try:
            exec_res = execute_soar_action(
                action["type"],
                action["target"],
                user_dn=req.user_dn,
                mock_mode=app.state.soar_mock_mode,
            )
        except SOARPolicyError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except Exception as exc:
            # The remote side may have changed before the error, so keep the approvers on record
            # and leave Rollback available.
            _record_failure(ticket_id, action, "execution_failed", ", ".join(approvers), exc)
            raise HTTPException(status_code=502, detail=f"Execution failed: {exc}") from exc

        action["status"] = "executed"
        action.setdefault("execution_log", []).append({"approver": ", ".join(approvers), **exec_res})
        store.save_action(ticket_id, action)
        return {"status": "executed", "result": exec_res, "action": action}

    @app.post("/api/tickets/{ticket_id}/actions/{action_id}/rollback")
    def rollback_action(ticket_id: str, action_id: str, req: ApprovalRequest) -> dict[str, Any]:
        with action_lock:
            return _rollback_action(ticket_id, action_id, req)

    def _record_failure(
        ticket_id: str, action: dict[str, Any], status: str, who: str, exc: Exception
    ) -> None:
        action["status"] = "execution_failed" if status == "execution_failed" else action["status"]
        action.setdefault("execution_log", []).append(
            {
                "action": action["type"],
                "status": status,
                "approver": who,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "detail": f"{type(exc).__name__}: {exc}"[:500],
            }
        )
        store.save_action(ticket_id, action)

    def _rollback_action(ticket_id: str, action_id: str, req: ApprovalRequest) -> dict[str, Any]:
        action = store.get_action(ticket_id, action_id)
        if not action:
            raise HTTPException(status_code=404, detail="Action not found")
        # Rolling back something SOAR never did would, for example, re-enable an account that an
        # administrator had disabled on purpose.
        if action.get("status") not in {"executed", "execution_failed"}:
            raise HTTPException(status_code=409, detail="Action has not been executed; nothing to roll back")

        try:
            rb_res = rollback_soar_action(
                action["type"],
                action["target"],
                user_dn=req.user_dn,
                mock_mode=app.state.soar_mock_mode,
            )
        except SOARPolicyError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except Exception as exc:
            _record_failure(ticket_id, action, "rollback_failed", req.approver, exc)
            raise HTTPException(status_code=502, detail=f"Rollback failed: {exc}") from exc

        action["status"] = "rolled_back"
        action["approvers"] = []  # running it again needs fresh approvals (the log keeps the old ones)
        action.setdefault("execution_log", []).append({"approver": req.approver, **rb_res})
        store.save_action(ticket_id, action)
        return {"status": "rolled_back", "result": rb_res, "action": action}

    # --- Infrastructure & Connectors Web Settings Console ---

    @app.get("/settings", response_class=HTMLResponse)
    def settings_page() -> str:
        return render_settings_html(settings_mgr.get_full_state())

    @app.get("/api/settings")
    def get_settings_state() -> dict[str, Any]:
        return settings_mgr.get_full_state()

    @app.post("/api/settings/connectors")
    def update_connectors(req: ConnectorsUpdateRequest, request: Request) -> dict[str, Any]:
        _require_settings_write_access(request)
        try:
            return settings_mgr.save_connectors(req)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/settings/assets")
    def update_assets(req: AssetsUpdateRequest, request: Request) -> dict[str, Any]:
        _require_settings_write_access(request)
        try:
            return settings_mgr.save_assets(req)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/settings/soar-policy")
    def update_soar_policy(req: SoarPolicyUpdateRequest, request: Request) -> dict[str, Any]:
        _require_settings_write_access(request)
        try:
            return settings_mgr.save_soar_policy(req)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/settings/integrations")
    def update_integrations(req: IntegrationsUpdateRequest, request: Request) -> dict[str, Any]:
        _require_settings_write_access(request)
        try:
            return settings_mgr.save_integrations(req)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/settings/probe")
    def probe_service(req: PortProbeRequest, request: Request) -> dict[str, Any]:
        _require_settings_write_access(request)
        try:
            return probe_endpoint(req)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/settings/test-ip")
    def test_soar_ip(req: PolicyTestIpRequest) -> dict[str, Any]:
        return settings_mgr.test_ip(req.ip)

    @app.get("/api/settings/export")
    def export_yaml_bundle() -> dict[str, Any]:
        return settings_mgr.export_yaml_bundle()

    @app.post("/api/settings/import")
    def import_yaml_bundle(req: YamlBundleImportRequest, request: Request) -> dict[str, Any]:
        _require_settings_write_access(request)
        try:
            return settings_mgr.import_yaml_bundle(req)
        except (ValueError, ValidationError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/settings/reset")
    def reset_settings_defaults(request: Request) -> dict[str, Any]:
        _require_settings_write_access(request)
        return settings_mgr.restore_defaults()

    return app


_env_replay = os.getenv("REPLAY_TRACE_PATH")
app = create_orch_app(
    db_path=DEFAULT_TICKETS_DB,
    mode="replay" if _env_replay else "live",
    replay_trace_path=_env_replay,
    soar_mock_mode=True,
)
