"""Layer 2 Deterministic Rules Verifier (L2-Rules, 0 LLM tokens, absolute priority)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from collectors.alert_reader import normalize_host_name, normalize_user_name
from collectors.es_client import get_nested_field
from config.loader import Settings, load_settings
from config.schemas import Claim, NormalizedAlert
from graph.enrich import IP_TO_HOST

STRUCTURED_SUBTYPES: frozenset[str] = frozenset(
    {
        "process_execution",
        "logon",
        "network_connection",
        "file_event",
        "time_order",
        "same_chain",
    }
)

_FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "host": ("host.name", "host"),
    "host.name": ("host.name", "host"),
    "user": ("user.name", "user"),
    "user.name": ("user.name", "user"),
    "logon_id": ("lab.logon_id", "logon_id"),
    "lab.logon_id": ("lab.logon_id", "logon_id"),
    "source_ip": ("source.ip", "source_ip"),
    "source.ip": ("source.ip", "source_ip"),
    "destination_ip": ("destination.ip", "destination_ip"),
    "destination.ip": ("destination.ip", "destination_ip"),
    "file_hash": ("file.hash.sha256", "file_hash"),
    "file.hash.sha256": ("file.hash.sha256", "file_hash"),
    "timestamp": ("@timestamp", "timestamp"),
    "@timestamp": ("@timestamp", "timestamp"),
}


def normalize_hex_logon_id(value: Any) -> str:
    """Normalize hexadecimal logon ID: lowercase, strip 0x prefix and leading zeros."""
    text = str(value).strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    text = text.lstrip("0") or "0"
    return f"0x{text}"


def normalize_ip(value: Any) -> str:
    return str(value).strip().lower()


def _parse_iso_dt(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _compare_values(
    field_name: str,
    claimed: Any,
    actual: Any,
    *,
    delta_clock_seconds: int,
) -> bool:
    if actual is None:
        return False
    if isinstance(actual, list):
        return any(
            _compare_values(field_name, claimed, item, delta_clock_seconds=delta_clock_seconds)
            for item in actual
        )

    lower_field = field_name.lower()
    if lower_field in {"host", "host.name"}:
        return normalize_host_name(str(claimed)) == normalize_host_name(str(actual))
    if lower_field in {"user", "user.name"}:
        return normalize_user_name(str(claimed)) == normalize_user_name(str(actual))
    if lower_field in {"lab.logon_id", "logon_id"}:
        return normalize_hex_logon_id(claimed) == normalize_hex_logon_id(actual)
    if lower_field.endswith(".ip") or lower_field.endswith("_ip"):
        return normalize_ip(claimed) == normalize_ip(actual)
    if lower_field in {"@timestamp", "timestamp", "timestamp_utc"}:
        dt_claimed = _parse_iso_dt(claimed)
        dt_actual = _parse_iso_dt(actual)
        if dt_claimed is None or dt_actual is None:
            return False
        return abs((dt_claimed - dt_actual).total_seconds()) <= delta_clock_seconds

    return " ".join(str(claimed).strip().lower().split()) == " ".join(
        str(actual).strip().lower().split()
    )


def _lookup_field_in_source(source: dict[str, Any], field_name: str) -> Any:
    candidates = _FIELD_ALIASES.get(field_name, (field_name,))
    for path in candidates:
        val = get_nested_field(source, path)
        if val is not None:
            return val
    return None


def _verify_structured_fields(
    claim: Claim,
    evidence_docs: list[dict[str, Any]],
    delta_clock_seconds: int,
) -> dict[str, Any]:
    if not claim.fields:
        return {
            "label": "unsupported",
            "method": "l2_rules",
            "reason": f"Claim subtype '{claim.subtype}' has no fields to verify.",
            "actual_values": {},
            "tokens_used": 0,
            "cache_hit": False,
            "votes": None,
        }

    contradictions: dict[str, Any] = {}
    missing_fields: list[str] = []

    for field_name, claimed_val in claim.fields.items():
        found_actuals: list[Any] = []
        matched = False
        for doc in evidence_docs:
            actual = _lookup_field_in_source(doc.get("_source", {}), field_name)
            if actual is not None:
                found_actuals.append(actual)
                if _compare_values(
                    field_name,
                    claimed_val,
                    actual,
                    delta_clock_seconds=delta_clock_seconds,
                ):
                    matched = True
                    break

        if matched:
            continue
        if found_actuals:
            contradictions[field_name] = found_actuals[0]
        else:
            missing_fields.append(field_name)

    if contradictions:
        details = ", ".join(
            f"{k}: claimed={claim.fields[k]!r} vs actual={v!r}"
            for k, v in contradictions.items()
        )
        return {
            "label": "contradicted",
            "method": "l2_rules",
            "reason": f"L2-Rules contradiction in {claim.subtype}: {details}.",
            "actual_values": contradictions,
            "tokens_used": 0,
            "cache_hit": False,
            "votes": None,
        }

    if missing_fields:
        return {
            "label": "unsupported",
            "method": "l2_rules",
            "reason": f"L2-Rules missing required fields in evidence: {', '.join(missing_fields)}.",
            "actual_values": {f: None for f in missing_fields},
            "tokens_used": 0,
            "cache_hit": False,
            "votes": None,
        }

    return {
        "label": "supported",
        "method": "l2_rules",
        "reason": f"All {len(claim.fields)} fields verified deterministically by L2-Rules.",
        "actual_values": {},
        "tokens_used": 0,
        "cache_hit": False,
        "votes": None,
    }


def _verify_time_order(
    claim: Claim,
    evidence_docs: list[dict[str, Any]],
    delta_clock_seconds: int,
) -> dict[str, Any]:
    if len(evidence_docs) < 2:
        return {
            "label": "unsupported",
            "method": "l2_rules",
            "reason": "time_order claim requires at least 2 evidence logs.",
            "actual_values": {},
            "tokens_used": 0,
            "cache_hit": False,
            "votes": None,
        }

    docs_by_id = {str(d.get("_id")): d for d in evidence_docs}
    first_id = str(claim.fields.get("first_log_id") or evidence_docs[0].get("_id"))
    second_id = str(claim.fields.get("second_log_id") or evidence_docs[1].get("_id"))

    doc1 = docs_by_id.get(first_id, evidence_docs[0])
    doc2 = docs_by_id.get(second_id, evidence_docs[1])

    ts1_raw = get_nested_field(doc1.get("_source", {}), "@timestamp")
    ts2_raw = get_nested_field(doc2.get("_source", {}), "@timestamp")
    t1 = _parse_iso_dt(ts1_raw)
    t2 = _parse_iso_dt(ts2_raw)
    if t1 is None or t2 is None:
        return {
            "label": "unsupported",
            "method": "l2_rules",
            "reason": "Missing or invalid @timestamp in cited logs for time_order.",
            "actual_values": {"first_timestamp": ts1_raw, "second_timestamp": ts2_raw},
            "tokens_used": 0,
            "cache_hit": False,
            "votes": None,
        }

    # t1 happened before or within +-delta_clock_seconds of t2
    diff_sec = (t2 - t1).total_seconds()
    if diff_sec >= -delta_clock_seconds:
        return {
            "label": "supported",
            "method": "l2_rules",
            "reason": f"Temporal order verified within +-delta_clock ({delta_clock_seconds}s); dt={diff_sec:.2f}s.",
            "actual_values": {"first_timestamp": ts1_raw, "second_timestamp": ts2_raw},
            "tokens_used": 0,
            "cache_hit": False,
            "votes": None,
        }

    return {
        "label": "contradicted",
        "method": "l2_rules",
        "reason": f"Temporal order violated: {first_id} ({ts1_raw}) occurred after {second_id} ({ts2_raw}) beyond {delta_clock_seconds}s tolerance.",
        "actual_values": {"first_timestamp": ts1_raw, "second_timestamp": ts2_raw},
        "tokens_used": 0,
        "cache_hit": False,
        "votes": None,
    }


def _verify_same_chain(
    claim: Claim,
    evidence_docs: list[dict[str, Any]],
    settings: Settings,
) -> dict[str, Any]:
    if len(evidence_docs) < 2:
        return {
            "label": "unsupported",
            "method": "l2_rules",
            "reason": "same_chain claim requires at least 2 evidence logs.",
            "actual_values": {},
            "tokens_used": 0,
            "cache_hit": False,
            "votes": None,
        }

    s1 = evidence_docs[0].get("_source", {})
    s2 = evidence_docs[1].get("_source", {})

    host1 = normalize_host_name(str(get_nested_field(s1, "host.name") or ""))
    host2 = normalize_host_name(str(get_nested_field(s2, "host.name") or ""))
    user1 = normalize_user_name(str(get_nested_field(s1, "user.name") or ""))
    user2 = normalize_user_name(str(get_nested_field(s2, "user.name") or ""))

    proc1 = get_nested_field(s1, "process.entity_id")
    parent1 = get_nested_field(s1, "process.parent.entity_id")
    proc2 = get_nested_field(s2, "process.entity_id")
    parent2 = get_nested_field(s2, "process.parent.entity_id")

    logon1 = get_nested_field(s1, "lab.logon_id")
    logon2 = get_nested_field(s2, "lab.logon_id")

    hash1 = get_nested_field(s1, "file.hash.sha256")
    hash2 = get_nested_field(s2, "file.hash.sha256")

    src_ip2 = normalize_ip(get_nested_field(s2, "source.ip") or "")
    host1_ips = get_nested_field(s1, "host.ip") or []
    if isinstance(host1_ips, str):
        host1_ips = [host1_ips]
    host1_ip_set = {normalize_ip(ip) for ip in host1_ips}

    matched_bases: list[str] = []
    same_host = bool(host1 and host2 and host1 == host2)
    diff_host = bool(host1 and host2 and host1 != host2)
    same_user = bool(user1 and user2 and user1 == user2)

    if same_host and ((proc1 and parent2 and proc1 == parent2) or (proc2 and parent1 and proc2 == parent1)):
        matched_bases.append("process_parent_child")

    if same_host and hash1 and hash2 and str(hash1).lower() == str(hash2).lower():
        matched_bases.append("file_create_then_exec")

    if same_host and logon1 and logon2 and normalize_hex_logon_id(logon1) == normalize_hex_logon_id(logon2):
        matched_bases.append("same_logon_id")

    if diff_host and same_user and src_ip2 and logon2:
        src_host = IP_TO_HOST.get(src_ip2, "")
        if src_ip2 in host1_ip_set or src_host == host1:
            matched_bases.append("cross_host_logon")

    if same_host and same_user:
        shared_hosts = {h.lower() for h in settings.shared_hosts}
        if host1 not in shared_hosts:
            matched_bases.append("same_user_and_host")

    requested_basis = claim.fields.get("link_basis")
    actual_summary = {
        "host_1": host1,
        "host_2": host2,
        "user_1": user1,
        "user_2": user2,
        "matched_bases": matched_bases,
    }

    if requested_basis:
        req = str(requested_basis).strip().lower()
        if any(req in b for b in matched_bases):
            return {
                "label": "supported",
                "method": "l2_rules",
                "reason": f"same_chain link basis '{requested_basis}' verified by L2-Rules.",
                "actual_values": actual_summary,
                "tokens_used": 0,
                "cache_hit": False,
                "votes": None,
            }
        return {
            "label": "contradicted",
            "method": "l2_rules",
            "reason": f"Claimed same_chain basis '{requested_basis}' does not hold in evidence.",
            "actual_values": actual_summary,
            "tokens_used": 0,
            "cache_hit": False,
            "votes": None,
        }

    if matched_bases:
        return {
            "label": "supported",
            "method": "l2_rules",
            "reason": f"same_chain supported by deterministic bases: {', '.join(matched_bases)}.",
            "actual_values": actual_summary,
            "tokens_used": 0,
            "cache_hit": False,
            "votes": None,
        }

    return {
        "label": "unsupported",
        "method": "l2_rules",
        "reason": "No strong or valid entity link condition holds between the cited logs.",
        "actual_values": actual_summary,
        "tokens_used": 0,
        "cache_hit": False,
        "votes": None,
    }


def verify_claim_l2_rules(
    claim: Claim,
    evidence_docs: list[dict[str, Any]],
    *,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Deterministic L2-Rules verification for structured claim subtypes (0 LLM tokens)."""
    cfg = settings or load_settings()

    if claim.subtype in {"process_execution", "logon", "network_connection", "file_event"}:
        return _verify_structured_fields(claim, evidence_docs, cfg.delta_clock_seconds)

    if claim.subtype == "time_order":
        return _verify_time_order(claim, evidence_docs, cfg.delta_clock_seconds)

    if claim.subtype == "same_chain":
        return _verify_same_chain(claim, evidence_docs, cfg)

    raise ValueError(f"Subtype '{claim.subtype}' is not handled by L2-Rules")


LSASS_BENIGN_SOURCE_IMAGES: frozenset[str] = frozenset(
    {
        "msmpeng.exe",
        "svchost.exe",
        "csrss.exe",
        "wininit.exe",
        "wmiprvse.exe",
        "vmtoolsd.exe",
        "lsass.exe",
        "taskmgr.exe",
    }
)


def _extract_doc_source(doc: dict[str, Any]) -> dict[str, Any]:
    if isinstance(doc.get("_source"), dict):
        return doc["_source"]
    if isinstance(doc.get("source"), dict):
        return doc["source"]
    return doc


def _extract_technique_id(fields: dict[str, Any]) -> str | None:
    for key in ("technique_id", "mitre_technique", "threat.technique.id", "technique"):
        val = fields.get(key)
        if val:
            return str(val).strip().upper()
    return None


def _image_basename(path_val: Any) -> str:
    text = str(path_val or "").strip().lower()
    if not text:
        return ""
    return text.replace("/", "\\").rsplit("\\", 1)[-1]


def _normalize_threshold_terms(raw_terms: Any) -> dict[str, Any]:
    """Normalize threshold terms from either Elastic 8.x list[{field, value}] or dict format."""
    terms: dict[str, Any] = {}
    if isinstance(raw_terms, dict):
        for k, v in raw_terms.items():
            key = str(k).strip()
            if key and v is not None:
                terms[key] = v
    elif isinstance(raw_terms, list):
        for item in raw_terms:
            if not isinstance(item, dict):
                continue
            key = str(item.get("field", "")).strip()
            val = item.get("value")
            if key and val is not None:
                terms[key] = val
    return terms


def build_alert_metadata(
    alerts: NormalizedAlert | list[NormalizedAlert] | None,
) -> list[dict[str, Any]]:
    """Build canonical, immutable alert_metadata summary list for VerificationPipeline & Sigma-Lite."""
    if alerts is None:
        return []
    alerts_list = [alerts] if isinstance(alerts, NormalizedAlert) else list(alerts)
    summary: list[dict[str, Any]] = []
    for alert in alerts_list:
        ev_res = alert.evidence_resolution if isinstance(alert.evidence_resolution, dict) else {}
        log_ids = ev_res.get("log_ids") if isinstance(ev_res.get("log_ids"), list) else []
        backfill_count = len(log_ids)

        raw_tcount = ev_res.get("threshold_count")
        if isinstance(raw_tcount, int) and not isinstance(raw_tcount, bool):
            threshold_count: int | None = raw_tcount
        elif alert.rule_type == "threshold" and backfill_count > 0:
            threshold_count = backfill_count
        else:
            threshold_count = None

        raw_terms = ev_res.get("threshold_terms")
        if not raw_terms:
            raw_terms = ev_res.get("terms")
        threshold_terms = _normalize_threshold_terms(raw_terms)

        summary.append(
            {
                "alert_id": alert.alert_id,
                "rule_type": alert.rule_type,
                "rule_name": alert.rule_name,
                "threshold_count": threshold_count,
                "threshold_terms": threshold_terms,
                "backfill_log_count": backfill_count,
            }
        )
    return summary


def _extract_alert_threshold_count(alert_metadata: dict[str, Any] | None) -> int:
    """Extract matched event count from a single alert metadata entry (e.g. R8 threshold_result)."""
    if not isinstance(alert_metadata, dict):
        return 0

    candidates: list[Any] = [
        alert_metadata.get("threshold_count"),
        alert_metadata.get("backfill_log_count"),
        alert_metadata.get("event_count"),
        alert_metadata.get("count"),
        alert_metadata.get("matched_events"),
        get_nested_field(alert_metadata, "kibana.alert.threshold_result.count"),
    ]
    tr = alert_metadata.get("threshold_result")
    if isinstance(tr, dict):
        candidates.extend([tr.get("count"), tr.get("cardinality"), tr.get("value")])
    elif isinstance(tr, int) and not isinstance(tr, bool):
        candidates.append(tr)

    best = 0
    for val in candidates:
        if isinstance(val, bool):
            continue
        if isinstance(val, int) and val > best:
            best = val

    ev_res = alert_metadata.get("evidence_resolution")
    if isinstance(ev_res, dict):
        raw_tc = ev_res.get("threshold_count")
        if isinstance(raw_tc, int) and not isinstance(raw_tc, bool) and raw_tc > best:
            best = raw_tc
        lids = ev_res.get("log_ids")
        if isinstance(lids, list) and len(lids) > best:
            best = len(lids)
    return best


def _extract_entry_terms(entry: dict[str, Any]) -> dict[str, Any]:
    for candidate in (
        entry.get("threshold_terms"),
        entry.get("terms"),
        (entry.get("threshold_result") or {}).get("terms")
        if isinstance(entry.get("threshold_result"), dict)
        else None,
        get_nested_field(entry, "kibana.alert.threshold_result.terms"),
        (entry.get("evidence_resolution") or {}).get("threshold_terms")
        if isinstance(entry.get("evidence_resolution"), dict)
        else None,
        (entry.get("evidence_resolution") or {}).get("terms")
        if isinstance(entry.get("evidence_resolution"), dict)
        else None,
    ):
        normalized = _normalize_threshold_terms(candidate)
        if normalized:
            return normalized
    return {}


def _match_scoped_threshold_alert(
    alert_metadata: dict[str, Any] | list[dict[str, Any]] | None,
    auth_fail_records: list[dict[str, str]],
) -> tuple[int, str, str | None] | None:
    """Scoped Alert-Evidence Binding for T1110: returns (count, matched_ip, alert_id) or None."""
    if not alert_metadata or not auth_fail_records:
        return None

    # List form (canonical build_alert_metadata output): enforce strict scoped entity binding
    if isinstance(alert_metadata, list):
        for entry in alert_metadata:
            if not isinstance(entry, dict):
                continue
            if str(entry.get("rule_type") or "").strip().lower() != "threshold":
                continue
            t_count = _extract_alert_threshold_count(entry)
            if t_count < 5:
                continue
            terms = _extract_entry_terms(entry)
            term_ip = normalize_ip(terms["source.ip"]) if terms.get("source.ip") else ""
            if not term_ip:
                continue
            term_user = (
                normalize_user_name(str(terms["user.name"])) if terms.get("user.name") else ""
            )
            term_host = (
                normalize_host_name(str(terms["host.name"])) if terms.get("host.name") else ""
            )

            for rec in auth_fail_records:
                if rec["source_ip"] != term_ip:
                    continue
                if term_user and rec["user_name"] and rec["user_name"] != term_user:
                    continue
                if term_host and rec["host_name"] and rec["host_name"] != term_host:
                    continue
                return t_count, term_ip, str(entry.get("alert_id") or "") or None
        return None

    # Single dict form: enforce scoped binding whenever rule_type or terms are present;
    # retain backward compatibility for minimal legacy dict {"threshold_result": {"count": 45}}.
    if isinstance(alert_metadata, dict):
        rule_type = str(alert_metadata.get("rule_type") or "").strip().lower()
        if rule_type and rule_type != "threshold":
            return None
        t_count = _extract_alert_threshold_count(alert_metadata)
        if t_count < 5:
            return None
        terms = _extract_entry_terms(alert_metadata)
        if terms:
            term_ip = normalize_ip(terms["source.ip"]) if terms.get("source.ip") else ""
            term_user = (
                normalize_user_name(str(terms["user.name"])) if terms.get("user.name") else ""
            )
            term_host = (
                normalize_host_name(str(terms["host.name"])) if terms.get("host.name") else ""
            )
            for rec in auth_fail_records:
                if term_ip and rec["source_ip"] != term_ip:
                    continue
                if term_user and rec["user_name"] and rec["user_name"] != term_user:
                    continue
                if term_host and rec["host_name"] and rec["host_name"] != term_host:
                    continue
                matched_ip = term_ip or rec["source_ip"]
                if matched_ip:
                    return t_count, matched_ip, str(alert_metadata.get("alert_id") or "") or None
            return None

        ips = sorted({r["source_ip"] for r in auth_fail_records if r["source_ip"]})
        if ips:
            return t_count, ips[0], str(alert_metadata.get("alert_id") or "") or None

    return None


def verify_technique_sigma_lite(
    claim: Claim,
    evidence_docs: list[dict[str, Any]],
    *,
    alert_metadata: dict[str, Any] | list[dict[str, Any]] | None = None,
) -> dict[str, Any] | None:
    """Phase 7 C.1: 0-token Neuro-Symbolic Sigma-Lite Pre-Verifier & Negative Filter for techniques.

    Returns a verification dict with method='l2_sigma_lite' when a high-confidence negative filter
    or unmistakable positive signature matches; returns None to delegate ambiguous cases to L2-LLM.
    """
    if claim.subtype != "technique" or not evidence_docs:
        return None

    tid = _extract_technique_id(claim.fields)
    if not tid:
        return None

    sources = [_extract_doc_source(d) for d in evidence_docs]
    event_codes = [str(get_nested_field(s, "event.code") or "").strip() for s in sources]

    def _combined_text(src: dict[str, Any]) -> str:
        parts = [
            get_nested_field(src, "process.name"),
            get_nested_field(src, "process.parent.name"),
            get_nested_field(src, "process.command_line"),
            get_nested_field(src, "winlog.event_data.TargetImage"),
            get_nested_field(src, "winlog.event_data.SourceImage"),
            get_nested_field(src, "winlog.event_data.ScriptBlockText"),
        ]
        return " ".join(str(p) for p in parts if p is not None).lower()

    texts = [_combined_text(s) for s in sources]

    # --- 1. T1059.001 (PowerShell) Negative Filter ---
    if tid == "T1059.001":
        has_ps = any(
            ("powershell" in txt or "pwsh" in txt or code == "4104")
            for txt, code in zip(texts, event_codes)
        )
        if not has_ps:
            return {
                "label": "contradicted",
                "method": "l2_sigma_lite",
                "reason": "Sigma-Lite negative filter: T1059.001 claimed but no cited log references powershell/pwsh or EID 4104.",
                "actual_values": {"event_codes": event_codes},
                "tokens_used": 0,
                "cache_hit": False,
                "votes": None,
            }
        return None

    # --- 2. T1003.001 (LSASS Memory Dumping) Negative Filter + Positive Fast-Confirm ---
    if tid == "T1003.001":
        has_lsass_signal = any(
            (
                "lsass" in txt
                or "procdump" in txt
                or "sekurlsa" in txt
                or code == "10"
            )
            for txt, code in zip(texts, event_codes)
        )
        if not has_lsass_signal:
            return {
                "label": "contradicted",
                "method": "l2_sigma_lite",
                "reason": "Sigma-Lite negative filter: T1003.001 claimed but no cited log contains lsass/procdump/sekurlsa or Sysmon EID 10.",
                "actual_values": {"event_codes": event_codes},
                "tokens_used": 0,
                "cache_hit": False,
                "votes": None,
            }

        for src, code in zip(sources, event_codes):
            if code != "10":
                continue
            target_img = str(get_nested_field(src, "winlog.event_data.TargetImage") or "").lower()
            source_img = (
                get_nested_field(src, "winlog.event_data.SourceImage")
                or get_nested_field(src, "process.name")
            )
            src_base = _image_basename(source_img)
            if "lsass.exe" in target_img and src_base and src_base not in LSASS_BENIGN_SOURCE_IMAGES:
                return {
                    "label": "supported",
                    "method": "l2_sigma_lite",
                    "reason": (
                        f"Sigma-Lite positive confirm: Sysmon EID 10 targeting lsass.exe "
                        f"from non-whitelisted process '{src_base}'."
                    ),
                    "actual_values": {
                        "event.code": "10",
                        "TargetImage": target_img,
                        "SourceImage": str(source_img),
                    },
                    "tokens_used": 0,
                    "cache_hit": False,
                    "votes": None,
                }
        return None

    # --- 3. T1110 / T1110.* (Brute Force) Negative Filter + Positive Fast-Confirm ---
    if tid == "T1110" or tid.startswith("T1110."):
        has_auth_fail = any(code in {"4625", "4776"} for code in event_codes)
        if not has_auth_fail:
            return {
                "label": "contradicted",
                "method": "l2_sigma_lite",
                "reason": "Sigma-Lite negative filter: T1110 claimed but no cited log contains failed logon EID 4625 or 4776.",
                "actual_values": {"event_codes": event_codes},
                "tokens_used": 0,
                "cache_hit": False,
                "votes": None,
            }

        fail_ips: dict[str, int] = {}
        success_ips: set[str] = set()
        auth_fail_records: list[dict[str, str]] = []
        for src, code in zip(sources, event_codes):
            sip = normalize_ip(get_nested_field(src, "source.ip") or "")
            if code in {"4625", "4776"}:
                auth_fail_records.append(
                    {
                        "source_ip": sip,
                        "user_name": normalize_user_name(
                            str(get_nested_field(src, "user.name") or "")
                        ),
                        "host_name": normalize_host_name(
                            str(get_nested_field(src, "host.name") or "")
                        ),
                    }
                )
            if not sip:
                continue
            if code == "4625":
                raw_cnt = src.get("count")
                inc = int(raw_cnt) if isinstance(raw_cnt, int) and raw_cnt > 0 else 1
                fail_ips[sip] = fail_ips.get(sip, 0) + inc
            elif code == "4624":
                success_ips.add(sip)

        overlap_ips = sorted(set(fail_ips.keys()) & success_ips)
        if overlap_ips:
            return {
                "label": "supported",
                "method": "l2_sigma_lite",
                "reason": (
                    f"Sigma-Lite positive confirm: failed logon (4625) followed by success (4624) "
                    f"from same source.ip '{overlap_ips[0]}'."
                ),
                "actual_values": {"source.ip": overlap_ips[0], "fail_count": fail_ips[overlap_ips[0]]},
                "tokens_used": 0,
                "cache_hit": False,
                "votes": None,
            }

        high_vol_ips = sorted(ip for ip, cnt in fail_ips.items() if cnt >= 5)
        if high_vol_ips:
            return {
                "label": "supported",
                "method": "l2_sigma_lite",
                "reason": (
                    f"Sigma-Lite positive confirm: >=5 failed logons (4625) from source.ip '{high_vol_ips[0]}' "
                    f"(count={fail_ips[high_vol_ips[0]]})."
                ),
                "actual_values": {"source.ip": high_vol_ips[0], "fail_count": fail_ips[high_vol_ips[0]]},
                "tokens_used": 0,
                "cache_hit": False,
                "votes": None,
            }

        bound_match = _match_scoped_threshold_alert(alert_metadata, auth_fail_records)
        if bound_match is not None:
            alert_count, matched_ip, matched_alert_id = bound_match
            actual_meta: dict[str, Any] = {
                "source.ip": matched_ip,
                "cited_fail_count": fail_ips.get(matched_ip, len(auth_fail_records)),
                "alert_event_count": alert_count,
            }
            if matched_alert_id:
                actual_meta["alert_id"] = matched_alert_id
            return {
                "label": "supported",
                "method": "l2_sigma_lite",
                "reason": (
                    f"Sigma-Lite positive confirm: scoped threshold alert reports {alert_count} failed logon "
                    f"events bound to cited 4625/4776 sample(s) from source.ip '{matched_ip}'."
                ),
                "actual_values": actual_meta,
                "tokens_used": 0,
                "cache_hit": False,
                "votes": None,
            }

    return None
