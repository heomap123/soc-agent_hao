"""Live triage runner: read new SIEM alerts, investigate each incident, send tickets to ORCH01.

Runs on the analysis host (Host B). ORCH01 only stores tickets and runs approved SOAR actions, so
this module never executes a containment action itself.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from agent.loop import run_paired_cf3_cf4
from config.loader import Settings, load_settings
from config.schemas import NormalizedAlert
from graph.candidates import generate_candidate_links
from graph.merge import build_attack_chains
from tools.registry import ToolRegistry
from tools.sandbox import ToolSandbox
from verify.cache import VerifierCache
from verify.pipeline import VerificationPipeline

MAX_EVIDENCE_PREVIEW_CHARS = 6000
REPEAT_SAMPLES = 2
_DURATION_RE = re.compile(r"^(\d{1,5})([mhd])$")
_DURATION_UNITS = {"m": "minutes", "h": "hours", "d": "days"}


@dataclass
class Incident:
    """Alerts that belong together, after repeats were folded and the size cap was applied."""

    incident_id: str
    alerts: list[NormalizedAlert]
    total_alerts: int
    repeats_folded: int = 0
    over_cap: int = 0
    rules: list[str] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)

    @property
    def latest(self) -> datetime:
        return max(a.timestamp_utc for a in self.alerts)


def parse_since(value: str, *, now: datetime | None = None) -> datetime:
    """Accept "90m", "6h", "2d" or an ISO-8601 time (UTC when no offset is given)."""
    text = value.strip()
    match = _DURATION_RE.fullmatch(text.lower())
    if match:
        delta = timedelta(**{_DURATION_UNITS[match.group(2)]: int(match.group(1))})
        return (now or datetime.now(timezone.utc)) - delta
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"Invalid time {value!r}: use 90m, 6h, 2d or an ISO-8601 time") from exc
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _repeat_key(alert: NormalizedAlert) -> tuple[str, ...]:
    ent = alert.entities
    return (
        alert.rule_name,
        *(
            str(ent.get(k) or "")
            for k in ("host", "user", "source_ip", "destination_ip", "process_name", "logon_id")
        ),
    )


def _fold_and_cap(
    alerts: list[NormalizedAlert], max_alerts: int
) -> tuple[list[NormalizedAlert], int, int]:
    """Keep the first alert of each repeat, then cap while covering every rule/host pair first."""
    first_of: dict[tuple[str, ...], NormalizedAlert] = {}
    for alert in alerts:
        first_of.setdefault(_repeat_key(alert), alert)
    distinct = list(first_of.values())
    folded = len(alerts) - len(distinct)
    if len(distinct) <= max_alerts:
        return distinct, folded, 0

    covered: set[tuple[str, str]] = set()
    leading: list[NormalizedAlert] = []
    rest: list[NormalizedAlert] = []
    for alert in distinct:
        pair = (alert.rule_name, str(alert.entities.get("host") or ""))
        (rest if pair in covered else leading).append(alert)
        covered.add(pair)
    kept = (leading + rest)[:max_alerts]
    kept.sort(key=lambda a: (a.timestamp_utc, a.alert_id))
    return kept, folded, len(distinct) - len(kept)


def _merge_lone_repeats(
    groups: list[list[NormalizedAlert]],
) -> tuple[list[list[NormalizedAlert]], dict[tuple[str, ...], list[NormalizedAlert]]]:
    """Collect unlinked alerts that repeat one pattern (same rule, host, user, addresses, process).

    The linking rules rightly refuse to chain them, but investigating each one separately would
    spend minutes of LLM time per copy of a noisy rule.
    """
    linked = [g for g in groups if len(g) > 1]
    lone: dict[tuple[str, ...], list[NormalizedAlert]] = {}
    for group in groups:
        if len(group) == 1:
            lone.setdefault(_repeat_key(group[0])[:-1], []).append(group[0])  # without logon_id
    linked += [members for members in lone.values() if len(members) == 1]
    return linked, {key: members for key, members in lone.items() if len(members) > 1}


def group_incidents(
    alerts: list[NormalizedAlert], *, max_alerts: int = 8, settings: Settings | None = None
) -> list[Incident]:
    """Group alerts with the project's own linking rules; most diverse, then newest, come first."""
    if max_alerts < 1:
        raise ValueError("max_alerts must be at least 1")
    if not alerts:
        return []
    links = [
        link.model_copy(update={"verification": "supported"})
        for link in generate_candidate_links(alerts, settings=settings)
    ]
    by_id = {a.alert_id: a for a in alerts}
    chains = build_attack_chains(alerts, links)
    linked, repeats = _merge_lone_repeats([[by_id[aid] for aid in c["alert_ids"]] for c in chains])

    def _make(
        prefix: str, seed: str, members: list[NormalizedAlert], kept: list[NormalizedAlert],
        folded: int, over_cap: int,
    ) -> Incident:
        return Incident(
            incident_id=f"INC-{prefix}-{hashlib.sha256(seed.encode('utf-8')).hexdigest()[:8]}",
            alerts=kept,
            total_alerts=len(members),
            repeats_folded=folded,
            over_cap=over_cap,
            rules=sorted({a.rule_name for a in members}),
            hosts=sorted({str(a.entities["host"]) for a in members if a.entities.get("host")}),
        )

    incidents: list[Incident] = []
    for members in linked:
        kept, folded, over_cap = _fold_and_cap(members, max_alerts)
        first = members[0]  # the id survives later alerts joining the incident
        incidents.append(
            _make(f"{first.timestamp_utc:%Y%m%d-%H%M}", first.alert_id, members, kept, folded, over_cap)
        )
    for key, members in repeats.items():
        # Oldest and newest copy; one ticket per pattern per day
        kept = [members[0], members[-1]][: min(REPEAT_SAMPLES, max_alerts)]
        day = f"{members[0].timestamp_utc:%Y%m%d}"
        incidents.append(
            _make(f"{day}-REP", "|".join(key), members, kept, len(members) - len(kept), 0)
        )
    incidents.sort(key=lambda i: (len(i.rules), len(i.hosts), i.latest), reverse=True)
    return incidents


def _evidence_preview(es_client: Any, claim: dict[str, Any]) -> str:
    docs: list[dict[str, Any]] = []
    for ev in claim.get("evidence") or []:
        try:
            source = es_client.get(index=ev["index"], id=ev["log_id"]).get("_source", {})
        except Exception:
            source = "(log not found)"
        docs.append({"log_id": ev.get("log_id"), "source": source})
    text = json.dumps(docs, indent=2, ensure_ascii=False, default=str)
    if len(text) > MAX_EVIDENCE_PREVIEW_CHARS:
        return text[:MAX_EVIDENCE_PREVIEW_CHARS] + "\n... (shortened)"
    return text


def build_ticket_payload(
    incident: Incident,
    paired: dict[str, Any],
    links: list[Any],
    es_client: Any,
    *,
    mock_data: bool,
    mock_llm: bool,
) -> dict[str, Any]:
    """Convert a CF4 result into the body of POST /api/tickets."""
    cf4 = paired["cf4"]
    report = cf4["report"]
    round1_text = {c.claim_id: c.text for c in paired["cf3"]["claims"]}

    diff_rows: list[dict[str, Any]] = []
    for rec in cf4["records"]:
        claim = rec["claim"].model_dump(mode="json")
        ver = rec["verification"]
        diff_rows.append(
            {
                "claim_id": claim["claim_id"],
                "cf3_text": round1_text.get(claim["claim_id"], claim["text"]),
                "cf4_label": ver.get("label"),
                "cf4_status": rec["status"],
                "verification_method": ver.get("method", ""),
                "quote_match_mode": ver.get("quote_match_mode") or "none",
                "reason": ver.get("reason", ""),
                "evidence_preview": _evidence_preview(es_client, claim),
            }
        )

    indicators: list[str] = []
    for violation in paired["paired_log"]["k4_violations"]:
        for item in violation.get("indicators") or []:
            if str(item) not in indicators:
                indicators.append(str(item))

    notes: list[str] = []
    if incident.repeats_folded:
        notes.append(f"{incident.repeats_folded} similar repeated alerts folded, not analysed one by one")
    if incident.over_cap:
        notes.append(f"{incident.over_cap} more alerts NOT analysed (size cap)")
    if any(e.get("error") == "output_truncated" for e in paired["round1"]["schema_errors"]):
        notes.append("investigation answer was cut off; some findings may be missing")
    if report.get("output_truncated"):
        notes.append("triage answer was cut off; some actions may be missing")
    # Claims that failed verification mean "we do not know", not "nothing happened". The triage model
    # only sees verified claims, so with none left it reports low priority; do not pass that on.
    priority = report["priority"]
    unproven = not any(r["cf4_label"] == "supported" for r in diff_rows)
    if unproven:
        notes.insert(0, "no finding could be verified, so this is NOT a clean result")
        if priority == "low":
            priority = "medium"
    tags = ("[NEEDS ANALYST REVIEW] " if unproven else "") + ("[MOCK DATA] " if mock_data else "") + ("[MOCK LLM] " if mock_llm else "")
    summary = tags + report["summary"] + (f" (Note: {'; '.join(notes)}.)" if notes else "")

    verified_link_ids = {lid for chain in cf4["chains"] for lid in chain.get("link_ids", [])}
    techniques: list[str] = []
    for chain in cf4["chains"]:
        techniques += [t for t in chain.get("mitre_techniques", []) if t not in techniques]

    return {
        "ticket_id": incident.incident_id,
        "priority": priority,
        "summary": summary,
        "scenario": "MOCK" if mock_data else "LIVE",
        "s7_injection_detected": bool(indicators),
        "s7_indicators": indicators,
        "chains": cf4["chains"],
        "links": [lk.model_dump(mode="json") for lk in links if lk.link_id in verified_link_ids],
        "verification_diff": diff_rows,
        "proposed_actions": report["proposed_actions"],
        "mitre_techniques": techniques,
    }


def investigate_incident(
    incident: Incident,
    es_client: Any,
    llm_client: Any,
    *,
    cache_path: str | Path,
    mock_data: bool,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Run investigate -> verify -> repair -> triage (CF4) for one incident and return its ticket."""
    cfg = settings or load_settings()
    links = generate_candidate_links(incident.alerts, settings=cfg)
    Path(cache_path).parent.mkdir(parents=True, exist_ok=True)
    cache = VerifierCache(cache_path)
    try:
        paired = run_paired_cf3_cf4(
            incident.alerts,
            links,
            es_client,
            llm_client,
            ToolRegistry(es_client, sandbox=ToolSandbox()),
            verification_pipeline=VerificationPipeline(
                es_client, llm_client, settings=cfg, cache=cache
            ),
            settings=cfg,
            include_cf3_report=False,
        )
    finally:
        cache.close()
    return build_ticket_payload(
        incident,
        paired,
        links,
        es_client,
        mock_data=mock_data,
        mock_llm=bool(getattr(llm_client, "mock_mode", False)),
    )


class TicketClient:
    """Minimal client for the ORCH01 ticket API."""

    def __init__(
        self, base_url: str, *, timeout_sec: float = 15.0, transport: httpx.BaseTransport | None = None
    ) -> None:
        parts = urlsplit(base_url)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise ValueError(f"Invalid ORCH01 address {base_url!r}: expected http://host:port")
        self.base_url = base_url.rstrip("/")
        self._client = httpx.Client(timeout=timeout_sec, transport=transport)

    def check(self) -> None:
        self._client.get(f"{self.base_url}/health").raise_for_status()

    def exists(self, ticket_id: str) -> bool:
        resp = self._client.get(f"{self.base_url}/api/tickets/{quote(ticket_id, safe='')}")
        if resp.status_code == 404:
            return False
        resp.raise_for_status()
        return True

    def send(self, payload: dict[str, Any]) -> dict[str, Any]:
        resp = self._client.post(f"{self.base_url}/api/tickets", json=payload)
        resp.raise_for_status()
        return resp.json()

    def close(self) -> None:
        self._client.close()


def run_investigations(
    incidents: list[Incident],
    *,
    es_client: Any,
    llm_client: Any,
    out_dir: str | Path,
    mock_data: bool,
    tickets: TicketClient | None = None,
    force: bool = False,
    settings: Settings | None = None,
    log: Callable[[str], None] = print,
) -> dict[str, int]:
    """Investigate incidents one by one. A failure is reported and does not stop the others.

    Every ticket is written to out_dir before it is sent, so a network error never loses a result.
    """
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    counts = {"done": 0, "skipped": 0, "failed": 0}
    for incident in incidents:
        iid = incident.incident_id
        try:
            if tickets is not None and not force and tickets.exists(iid):
                log(f"{iid}: already on ORCH01, skipped (use --force to run it again)")
                counts["skipped"] += 1
                continue
            log(f"{iid}: investigating {len(incident.alerts)} alerts ...")
            payload = investigate_incident(
                incident,
                es_client,
                llm_client,
                cache_path=out / "verifier_cache.db",
                mock_data=mock_data,
                settings=settings,
            )
            path = out / f"{iid}.json"
            path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
            labels = [r["cf4_label"] for r in payload["verification_diff"]]
            log(
                f"{iid}: {payload['priority']}, {labels.count('supported')}/{len(labels)} claims "
                f"verified, {len(payload['proposed_actions'])} proposed actions -> {path}"
            )
            if tickets is not None:
                tickets.send(payload)
                log(f"{iid}: sent to {tickets.base_url}/?ticket_id={iid}")
            counts["done"] += 1
        except Exception as exc:  # keep going: one bad incident must not hide the rest
            counts["failed"] += 1
            log(f"{iid}: FAILED - {type(exc).__name__}: {str(exc)[:300]}")
    return counts
