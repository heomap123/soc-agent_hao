"""I4 Alert reader and normalizer supporting Query Rules (ancestors) and Threshold Rules (R8)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from collectors.es_client import get_nested_field
from config.schemas import NormalizedAlert

ALERT_INDEX_PATTERN = ".alerts-security.alerts-*"
TELEMETRY_INDEX_PATTERN = "winlogbeat-*,filebeat-*,nftables-*"


def normalize_host_name(host: str | None) -> str:
    """Normalize host name by stripping FQDN and lowercasing."""
    if not host:
        return ""
    return host.strip().split(".")[0].lower()


def normalize_user_name(user: str | None) -> str:
    """Normalize username by stripping domain prefix/UPN suffix and lowercasing."""
    if not user:
        return ""
    cleaned = user.strip()
    if "\\" in cleaned:
        cleaned = cleaned.split("\\")[-1]
    if "@" in cleaned:
        cleaned = cleaned.split("@")[0]
    return cleaned.lower()


def _parse_timestamp(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _extract_mitre_techniques(source: dict[str, Any]) -> list[str]:
    techniques: list[str] = []
    threat_entries = get_nested_field(source, "kibana.alert.rule.threat") or []
    if isinstance(threat_entries, list):
        for entry in threat_entries:
            if not isinstance(entry, dict):
                continue
            for tech in entry.get("technique", []) or []:
                if isinstance(tech, dict) and tech.get("id"):
                    tid = str(tech["id"]).strip().upper()
                    if tid not in techniques:
                        techniques.append(tid)

    direct = get_nested_field(source, "threat.technique.id")
    if isinstance(direct, str) and direct.strip():
        tid = direct.strip().upper()
        if tid not in techniques:
            techniques.append(tid)
    elif isinstance(direct, list):
        for item in direct:
            tid = str(item).strip().upper()
            if tid and tid not in techniques:
                techniques.append(tid)
    return techniques


def _first_scalar(value: Any) -> Any:
    """Safely unwrap ECS multi-value list fields into their first non-empty scalar."""
    if isinstance(value, list):
        for item in value:
            if item is not None and str(item).strip() != "":
                return item
        return None
    return value


def normalize_hex_logon_id(value: Any) -> str:
    """Normalize hexadecimal logon ID: lowercase, strip 0x prefix and leading zeros."""
    text = str(value).strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    text = text.lstrip("0") or "0"
    return f"0x{text}"


def _extract_entities_from_source(source: dict[str, Any]) -> dict[str, Any]:
    entities: dict[str, Any] = {}

    raw_host = _first_scalar(get_nested_field(source, "host.name"))
    if raw_host:
        entities["host_raw"] = str(raw_host)
        entities["host"] = normalize_host_name(str(raw_host))

    host_ip = _first_scalar(get_nested_field(source, "host.ip"))
    if host_ip:
        entities["host_ip"] = str(host_ip)

    raw_user = _first_scalar(get_nested_field(source, "user.name"))
    if raw_user:
        entities["user_raw"] = str(raw_user)
        entities["user"] = normalize_user_name(str(raw_user))

    source_ip = _first_scalar(get_nested_field(source, "source.ip"))
    if source_ip:
        entities["source_ip"] = str(source_ip)

    dest_ip = _first_scalar(get_nested_field(source, "destination.ip"))
    if dest_ip:
        entities["destination_ip"] = str(dest_ip)

    proc_id = _first_scalar(get_nested_field(source, "process.entity_id"))
    if proc_id:
        entities["process_entity_id"] = str(proc_id)

    parent_proc_id = _first_scalar(get_nested_field(source, "process.parent.entity_id"))
    if parent_proc_id:
        entities["process_parent_entity_id"] = str(parent_proc_id)

    proc_name = _first_scalar(get_nested_field(source, "process.name"))
    if proc_name:
        entities["process_name"] = str(proc_name).lower()

    file_hash = _first_scalar(get_nested_field(source, "file.hash.sha256"))
    if file_hash:
        entities["file_hash"] = str(file_hash).lower()

    file_path = _first_scalar(get_nested_field(source, "file.path"))
    if file_path:
        entities["file_path"] = str(file_path)

    logon_id = _first_scalar(get_nested_field(source, "lab.logon_id"))
    if logon_id:
        entities["logon_id"] = normalize_hex_logon_id(logon_id)

    return entities


class AlertReader:
    """Reads and normalizes Elastic Security alerts (Query Rules + Threshold Rule R8)."""

    def __init__(
        self,
        es_client: Any,
        *,
        lookback_minutes: int = 5,
        delta_clock_seconds: int = 2,
    ) -> None:
        self.es_client = es_client
        self.lookback_minutes = lookback_minutes
        self.delta_clock_seconds = delta_clock_seconds

    def read_alerts(
        self,
        *,
        index: str = ALERT_INDEX_PATTERN,
        size: int = 100,
        since_utc: datetime | None = None,
        until_utc: datetime | None = None,
        open_only: bool = False,
    ) -> list[NormalizedAlert]:
        """Read the newest `size` alerts (optionally in a time window), returned oldest first.

        Sorting newest first in the query matters: once the index holds more than `size` alerts,
        an ascending query would return the same oldest alerts forever and never the new ones.
        """
        bounds: dict[str, str] = {}
        if since_utc is not None:
            bounds["gte"] = _parse_timestamp(since_utc).isoformat()
        if until_utc is not None:
            bounds["lte"] = _parse_timestamp(until_utc).isoformat()

        bool_query: dict[str, Any] = {}
        if bounds:
            bool_query["filter"] = [{"range": {"@timestamp": bounds}}]
        if open_only:
            bool_query["must_not"] = [{"term": {"kibana.alert.workflow_status": "closed"}}]

        resp = self.es_client.search(
            index=index,
            query={"bool": bool_query} if bool_query else {"match_all": {}},
            size=size,
            sort=[{"@timestamp": {"order": "desc"}}],
        )
        hits = resp.get("hits", {}).get("hits", [])
        alerts = [self.normalize_alert(hit) for hit in hits]
        return sorted(alerts, key=lambda a: (a.timestamp_utc, a.alert_id))

    def get_alert_by_id(
        self,
        alert_id: str,
        *,
        index: str = ALERT_INDEX_PATTERN,
    ) -> NormalizedAlert | None:
        resp = self.es_client.search(
            index=index,
            query={
                "bool": {
                    "should": [
                        {"term": {"_id": alert_id}},
                        {"term": {"kibana.alert.uuid": alert_id}},
                    ],
                    "minimum_should_match": 1,
                }
            },
            size=1,
        )
        hits = resp.get("hits", {}).get("hits", [])
        if not hits:
            return None
        return self.normalize_alert(hits[0])

    def normalize_alert(self, hit: dict[str, Any]) -> NormalizedAlert:
        source = hit.get("_source", {})
        alert_id = str(get_nested_field(source, "kibana.alert.uuid") or hit.get("_id", ""))
        rule_name = str(get_nested_field(source, "kibana.alert.rule.name") or "unknown_rule")

        raw_rule_type = str(get_nested_field(source, "kibana.alert.rule.type") or "").lower()
        ancestors = get_nested_field(source, "kibana.alert.ancestors") or []
        threshold_result = get_nested_field(source, "kibana.alert.threshold_result") or {}

        if raw_rule_type == "threshold" or (not ancestors and threshold_result):
            rule_type = "threshold"
        else:
            rule_type = "query"

        ts_raw = get_nested_field(source, "@timestamp") or get_nested_field(
            source, "kibana.alert.start"
        )
        timestamp_utc = _parse_timestamp(ts_raw)
        mitre_techniques = _extract_mitre_techniques(source)
        entities = _extract_entities_from_source(source)

        if ancestors:
            evidence_resolution = self._resolve_from_ancestors(ancestors, entities)
        elif rule_type == "threshold" and threshold_result:
            evidence_resolution = self._resolve_threshold_backfill(
                threshold_result=threshold_result,
                timestamp_utc=timestamp_utc,
                entities=entities,
            )
        else:
            evidence_resolution = {
                "method": "unresolved",
                "refs": [],
                "log_ids": [],
            }

        return NormalizedAlert(
            alert_id=alert_id,
            rule_name=rule_name,
            rule_type=rule_type,
            mitre_techniques=mitre_techniques,
            timestamp_utc=timestamp_utc,
            entities=entities,
            evidence_resolution=evidence_resolution,
        )

    def _resolve_from_ancestors(
        self,
        ancestors: list[dict[str, Any]],
        entities: dict[str, Any],
    ) -> dict[str, Any]:
        refs: list[dict[str, str]] = []
        log_ids: list[str] = []

        for anc in ancestors:
            idx = str(anc.get("index", ""))
            doc_id = str(anc.get("id", ""))
            if not idx or not doc_id:
                continue
            refs.append({"index": idx, "log_id": doc_id})
            log_ids.append(doc_id)

            try:
                doc = self.es_client.get(index=idx, id=doc_id)
                anc_entities = _extract_entities_from_source(doc.get("_source", {}))
                for key, val in anc_entities.items():
                    entities.setdefault(key, val)
            except Exception:
                # Ancestor reference is still preserved even if backing index doc is unavailable
                pass

        return {
            "method": "ancestors",
            "refs": refs,
            "log_ids": log_ids,
        }

    def _resolve_threshold_backfill(
        self,
        *,
        threshold_result: dict[str, Any],
        timestamp_utc: datetime,
        entities: dict[str, Any],
    ) -> dict[str, Any]:
        raw_terms = threshold_result.get("terms") or []
        start_utc = timestamp_utc - timedelta(minutes=self.lookback_minutes)
        end_utc = timestamp_utc + timedelta(seconds=self.delta_clock_seconds)

        filters: list[dict[str, Any]] = [
            {
                "range": {
                    "@timestamp": {
                        "gte": start_utc.isoformat(),
                        "lte": end_utc.isoformat(),
                    }
                }
            }
        ]

        parsed_terms: list[dict[str, Any]] = []
        threshold_terms: dict[str, Any] = {}

        if isinstance(raw_terms, dict):
            term_pairs = [(str(k).strip(), v) for k, v in raw_terms.items()]
        elif isinstance(raw_terms, list):
            term_pairs = [
                (str(item.get("field", "")).strip(), item.get("value"))
                for item in raw_terms
                if isinstance(item, dict)
            ]
        else:
            term_pairs = []

        for field, value in term_pairs:
            if field and value is not None:
                scalar_val = _first_scalar(value)
                if scalar_val is None:
                    continue
                parsed_terms.append({"field": field, "value": scalar_val})
                threshold_terms[field] = scalar_val
                filters.append({"term": {field: scalar_val}})
                if field == "host.name":
                    entities.setdefault("host", normalize_host_name(str(scalar_val)))
                elif field == "user.name":
                    entities.setdefault("user", normalize_user_name(str(scalar_val)))
                elif field == "source.ip":
                    entities.setdefault("source_ip", str(scalar_val))

        # Query winlogbeat/filebeat/nftables with all terms first; if nftables lacks user.name,
        # also backfill network logs matching source.ip so R8 collects both auth and firewall logs.
        refs: list[dict[str, str]] = []
        seen_ids: set[str] = set()

        def _collect(query_filters: list[dict[str, Any]], index_pattern: str) -> None:
            resp = self.es_client.search(
                index=index_pattern,
                query={"bool": {"filter": query_filters}},
                size=50,
                sort=[{"@timestamp": {"order": "asc"}}],
            )
            for hit in resp.get("hits", {}).get("hits", []):
                doc_id = str(hit.get("_id", ""))
                if not doc_id or doc_id in seen_ids:
                    continue
                seen_ids.add(doc_id)
                refs.append({"index": str(hit.get("_index", "")), "log_id": doc_id})
                doc_entities = _extract_entities_from_source(hit.get("_source", {}))
                for key, val in doc_entities.items():
                    entities.setdefault(key, val)

        _collect(filters, TELEMETRY_INDEX_PATTERN)

        source_ip_terms = [t for t in parsed_terms if t["field"] == "source.ip"]
        if source_ip_terms:
            net_filters = [
                filters[0],
                {"term": {"source.ip": source_ip_terms[0]["value"]}},
            ]
            _collect(net_filters, "filebeat-*,nftables-*")

        raw_count = threshold_result.get("count")
        if not isinstance(raw_count, int) or isinstance(raw_count, bool):
            raw_count = threshold_result.get("cardinality")
        if isinstance(raw_count, int) and not isinstance(raw_count, bool):
            threshold_count: int | None = raw_count
        else:
            threshold_count = len(refs) if refs else None

        return {
            "method": "threshold_backfill",
            "lookback_minutes": self.lookback_minutes,
            "terms": parsed_terms,
            "threshold_count": threshold_count,
            "threshold_terms": threshold_terms,
            "refs": refs,
            "log_ids": [r["log_id"] for r in refs],
        }
