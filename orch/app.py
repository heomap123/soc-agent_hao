"""Lightweight Analyst Command Center UI (FastAPI + Jinja2 + SQLite, Live & Replay Modes)."""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from jinja2 import Template
from pydantic import BaseModel, Field

from config.loader import PROJECT_ROOT
from graph.enrich import lookup_asset
from orch.soar.soar_block import SOARPolicyError
from orch.soar_mock import execute_soar_action, rollback_soar_action

DEFAULT_TICKETS_DB = PROJECT_ROOT / "logs" / "tickets.db"

_DASHBOARD_HTML = Template(
    """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>SOC-Agent Analyst Command Center (ORCH01)</title>
<script src="https://cdn.jsdelivr.net/npm/mermaid@10/dist/mermaid.min.js"></script>
<style>
  body { font-family: system-ui, sans-serif; margin: 0; background: #0f172a; color: #e2e8f0; }
  header { padding: 12px 20px; background: #1e293b; display: flex; justify-content: space-between; align-items: center; }
  .badge { padding: 3px 8px; border-radius: 4px; font-size: 12px; font-weight: 600; }
  .live { background: #16a34a; } .replay { background: #2563eb; }
  .supported { background: #16a34a; } .unsupported { background: #d97706; }
  .contradicted { background: #dc2626; } .uncertain { background: #7c3aed; }
  .layout { display: grid; grid-template-columns: 320px 1fr; gap: 16px; padding: 16px; }
  .panel { background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 14px; margin-bottom: 16px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { border-bottom: 1px solid #334155; padding: 8px; text-align: left; }
  button { padding: 6px 12px; border: none; border-radius: 4px; cursor: pointer; font-weight: 600; margin-right: 6px; }
  .approve { background: #16a34a; color: #fff; } .rollback { background: #dc2626; color: #fff; }
  a { color: #38bdf8; text-decoration: none; }
</style>
</head>
<body>
<header>
  <strong>SOC-Agent Analyst Command Center</strong>
  <span class="badge {{ mode }}">MODE: {{ mode | upper }}</span>
</header>
<div class="layout">
  <div class="panel">
    <h3>1. Ticket &amp; Triage Queue ({{ tickets | length }})</h3>
    {% for t in tickets %}
    <div style="padding:8px; border-bottom:1px solid #334155;">
      <a href="/?ticket_id={{ t.ticket_id }}"><strong>{{ t.ticket_id }}</strong></a>
      <span class="badge">{{ t.priority | upper }}</span><br/>
      <small>MITRE: {{ t.mitre_techniques | join(', ') or 'N/A' }} | Verified: {{ t.verified_count }} | Flagged: {{ t.flagged_count }}</small>
    </div>
    {% endfor %}
  </div>
  <div>
    {% if selected %}
    <div class="panel">
      <h3>2. Attack Chain Diagram ({{ selected.ticket_id }})</h3>
      <div class="mermaid">{{ mermaid_graph }}</div>
    </div>
    <div class="panel">
      <h3>3. Verification Diff (CF3 vs CF4)</h3>
      <table>
        <thead><tr><th>Claim ID</th><th>CF3 (Raw)</th><th>CF4 (Verified)</th><th>Status</th><th>Evidence</th></tr></thead>
        <tbody>
        {% for row in selected.verification_diff %}
          <tr>
            <td>{{ row.claim_id }}</td>
            <td>{{ row.cf3_text }}</td>
            <td><span class="badge {{ row.cf4_label }}">{{ row.cf4_label }}</span></td>
            <td>{{ row.cf4_status }}</td>
            <td><details><summary>View Log</summary><pre>{{ row.evidence_preview }}</pre></details></td>
          </tr>
        {% endfor %}
        </tbody>
      </table>
    </div>
    <div class="panel">
      <h3>4. 3-Tier SOAR Action Approval &amp; Rollback</h3>
      <table>
        <thead><tr><th>Action</th><th>Tier</th><th>Target</th><th>Status</th><th>Approvers</th><th>Controls</th></tr></thead>
        <tbody>
        {% for a in selected.actions %}
          <tr>
            <td>{{ a.type }}</td><td>Tier {{ a.tier }}</td><td>{{ a.target }}</td>
            <td>{{ a.status }}</td><td>{{ a.approvers | join(', ') or '-' }}</td>
            <td>
              <button class="approve" onclick="approveAction('{{ selected.ticket_id }}','{{ a.action_id }}')">Approve &amp; Execute</button>
              <button class="rollback" onclick="rollbackAction('{{ selected.ticket_id }}','{{ a.action_id }}')">Rollback</button>
            </td>
          </tr>
        {% endfor %}
        </tbody>
      </table>
    </div>
    {% else %}
    <div class="panel">No tickets loaded. Load a Replay Trace via <code>POST /api/replay/load</code> or ingest a Live Ticket.</div>
    {% endif %}
  </div>
</div>
<script>
if (window.mermaid) { mermaid.initialize({startOnLoad: true, theme: 'dark'}); }
async function approveAction(tid, aid) {
  const analyst = prompt('Analyst ID:', 'analyst_1') || 'analyst_1';
  await fetch(`/api/tickets/${tid}/actions/${aid}/approve`, {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({approver: analyst})
  });
  window.location.reload();
}
async function rollbackAction(tid, aid) {
  const analyst = prompt('Analyst ID:', 'analyst_1') || 'analyst_1';
  await fetch(`/api/tickets/${tid}/actions/${aid}/rollback`, {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({approver: analyst})
  });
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


def _requires_dual_approval(action: dict[str, Any]) -> bool:
    if int(action.get("tier", 2)) < 3:
        return False
    if action.get("is_critical_asset") is True:
        return True
    target = str(action.get("target", ""))
    asset = lookup_asset(target)
    return asset.get("criticality") in {"critical", "high"} or bool(asset.get("is_shared_host"))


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

    def upsert_ticket(self, req: TicketCreateRequest) -> dict[str, Any]:
        verified_count = sum(
            1 for r in req.verification_diff if str(r.get("cf4_label", "")) == "supported"
        )
        flagged_count = len(req.verification_diff) - verified_count
        ticket_data = {
            "ticket_id": req.ticket_id,
            "priority": req.priority,
            "summary": req.summary,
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
            for act in req.proposed_actions:
                aid = str(act.get("action_id", "ACT-001"))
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


def create_orch_app(
    *,
    db_path: str | Path = DEFAULT_TICKETS_DB,
    mode: str = "live",
    replay_trace_path: str | Path | None = None,
    soar_mock_mode: bool | None = None,
) -> FastAPI:
    """Create the lightweight Analyst Command Center FastAPI app (Live & Deterministic Replay modes)."""
    store = TicketStore(db_path)
    app = FastAPI(title="SOC-Agent Analyst Command Center (ORCH01)")
    app.state.store = store
    app.state.mode = mode
    app.state.soar_mock_mode = soar_mock_mode

    def _ingest_replay_trace(trace: dict[str, Any]) -> dict[str, Any]:
        app.state.mode = "replay"
        req = TicketCreateRequest.model_validate(trace)
        return store.upsert_ticket(req)

    if replay_trace_path is not None:
        p = Path(replay_trace_path)
        if p.is_file():
            _ingest_replay_trace(json.loads(p.read_text(encoding="utf-8")))

    @app.get("/", response_class=HTMLResponse)
    def dashboard(ticket_id: str | None = None) -> str:
        tickets = store.list_tickets()
        selected = (
            store.get_ticket(ticket_id)
            if ticket_id
            else (store.get_ticket(tickets[0]["ticket_id"]) if tickets else None)
        )
        mermaid_graph = (
            _render_mermaid_chain(selected.get("chains", []), selected.get("links", []))
            if selected
            else ""
        )
        return _DASHBOARD_HTML.render(
            mode=app.state.mode,
            tickets=tickets,
            selected=selected,
            mermaid_graph=mermaid_graph,
        )

    @app.get("/api/mode")
    def get_mode() -> dict[str, str]:
        return {"mode": app.state.mode}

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
        action = store.get_action(ticket_id, action_id)
        if not action:
            raise HTTPException(status_code=404, detail="Action not found")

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

        action["status"] = "executed"
        action.setdefault("execution_log", []).append(exec_res)
        store.save_action(ticket_id, action)
        return {"status": "executed", "result": exec_res, "action": action}

    @app.post("/api/tickets/{ticket_id}/actions/{action_id}/rollback")
    def rollback_action(ticket_id: str, action_id: str, req: ApprovalRequest) -> dict[str, Any]:
        action = store.get_action(ticket_id, action_id)
        if not action:
            raise HTTPException(status_code=404, detail="Action not found")

        try:
            rb_res = rollback_soar_action(
                action["type"],
                action["target"],
                user_dn=req.user_dn,
                mock_mode=app.state.soar_mock_mode,
            )
        except SOARPolicyError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

        action["status"] = "rolled_back"
        action.setdefault("execution_log", []).append({"approver": req.approver, **rb_res})
        store.save_action(ticket_id, action)
        return {"status": "rolled_back", "result": rb_res, "action": action}

    return app


_env_replay = os.getenv("REPLAY_TRACE_PATH")
app = create_orch_app(
    db_path=DEFAULT_TICKETS_DB,
    mode="replay" if _env_replay else "live",
    replay_trace_path=_env_replay,
    soar_mock_mode=True,
)
