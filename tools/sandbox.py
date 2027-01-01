"""Tool Sandbox: strict allow-list, Pydantic/regex parameter validation, row cap, and seen_log_ids tracking."""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from agent.security import sanitize_tsv_cell
from collectors.alert_reader import normalize_host_name
from collectors.es_client import get_nested_field
from config.loader import load_settings
from config.schemas import Claim

CORE_ECS_FIELDS: tuple[str, ...] = (
    "_id",
    "@timestamp",
    "event.code",
    "event.action",
    "host.name",
    "lab.host_key",
    "lab.host_role",
    "lab.logon_id",
    "lab.subject_logon_id",
    "user.name",
    "source.ip",
    "source.port",
    "destination.ip",
    "destination.port",
    "process.name",
    "process.parent.name",
    "process.entity_id",
    "process.parent.entity_id",
    "process.command_line",
    "winlog.logon.type",
    "winlog.event_data.TargetImage",
    "winlog.event_data.GrantedAccess",
    "network.community_id",
)


def project_ecs_record(
    record: dict[str, Any],
    *,
    fields: tuple[str, ...] = CORE_ECS_FIELDS,
) -> dict[str, Any]:
    """Project an ECS log record down to core investigation fields without mutating any kept value.

    Supports both formatted tool rows ({index, log_id, source}), raw ES hits ({_index, _id, _source}),
    and flat/nested _source dicts. Preserves exact original values for L1 verbatim citation verification.
    """
    if "source" in record and isinstance(record["source"], dict):
        src = record["source"]
        projected_src = _project_source_dict(src, fields=fields)
        out = {
            "index": record.get("index", ""),
            "log_id": record.get("log_id", ""),
            "source": projected_src,
        }
        if "_id" in record:
            out["_id"] = record["_id"]
        return out

    if "_source" in record and isinstance(record["_source"], dict):
        projected_src = _project_source_dict(record["_source"], fields=fields)
        return {
            "_index": record.get("_index", ""),
            "_id": record.get("_id", ""),
            "_source": projected_src,
        }

    return _project_source_dict(record, fields=fields)


def _project_source_dict(
    source: dict[str, Any],
    *,
    fields: tuple[str, ...] = CORE_ECS_FIELDS,
) -> dict[str, Any]:
    projected: dict[str, Any] = {}
    for field in fields:
        val = get_nested_field(source, field)
        if val is not None:
            projected[field] = val
    return projected


def project_ecs_records(
    records: list[dict[str, Any]],
    *,
    fields: tuple[str, ...] = CORE_ECS_FIELDS,
) -> list[dict[str, Any]]:
    """Apply lossless ECS Field Projection to a list of log records."""
    return [project_ecs_record(rec, fields=fields) for rec in records]


def resolve_log_id_aliases(
    claims: list[dict[str, Any] | Claim],
    alias_to_real: dict[str, str],
    real_to_index: dict[str, str] | None = None,
) -> list[Any]:
    """Translate short session aliases (e.g. L01) back to real ES _ids before L1 verification.

    Unknown or fabricated IDs (e.g. L99 not in alias_to_real) are left untouched so L1 rejects them.

    With real_to_index, the index name is also filled in from the record that was actually fetched.
    The log tables shown to the model have no index column, and live names such as
    ".ds-winlogbeat-8.19.26-2026.12.19-000001" are easily miscopied, which made L1 reject correct
    claims as "log does not exist". Ids that were never fetched keep whatever the model wrote.
    """
    index_of = real_to_index or {}
    resolved: list[Any] = []
    for item in claims:
        if isinstance(item, Claim):
            new_ev = [
                ev.model_copy(
                    update={
                        "log_id": (rid := alias_to_real.get(ev.log_id, ev.log_id)),
                        "index": index_of.get(rid, ev.index),
                    }
                )
                for ev in item.evidence
            ]
            resolved.append(item.model_copy(update={"evidence": new_ev}))
        elif isinstance(item, dict):
            copy_item = dict(item)
            raw_ev = copy_item.get("evidence")
            if isinstance(raw_ev, list):
                new_ev_dicts: list[Any] = []
                for ev in raw_ev:
                    if isinstance(ev, dict):
                        ev_copy = dict(ev)
                        lid = str(ev_copy.get("log_id", ""))
                        rid = alias_to_real.get(lid, lid)
                        ev_copy["log_id"] = rid
                        if rid in index_of:
                            ev_copy["index"] = index_of[rid]
                        new_ev_dicts.append(ev_copy)
                    else:
                        new_ev_dicts.append(ev)
                copy_item["evidence"] = new_ev_dicts
            resolved.append(copy_item)
        else:
            resolved.append(item)
    return resolved


def _extract_row_id_and_source(row: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    if "source" in row and isinstance(row["source"], dict):
        src = row["source"]
        real_id = str(row.get("log_id") or row.get("_id") or src.get("_id") or "")
        return real_id, src
    if "_source" in row and isinstance(row["_source"], dict):
        src = row["_source"]
        real_id = str(row.get("_id") or src.get("_id") or "")
        return real_id, src
    real_id = str(row.get("log_id") or row.get("_id") or "")
    return real_id, row


FOLDABLE_EVENT_CODES: frozenset[str] = frozenset({"4625", "4776", "5156", "5140"})
FOLDABLE_EVENT_DATASETS: frozenset[str] = frozenset({"nftables", "suricata.eve"})
DEFAULT_FOLD_SAMPLE_IDS: int = 5


def _is_foldable_event(raw_src: dict[str, Any], projected_src: dict[str, Any]) -> bool:
    """Only fold noisy/repetitive auth or network events without distinct command/file payloads."""
    event_code = str(
        projected_src.get("event.code") or get_nested_field(raw_src, "event.code") or ""
    ).strip().lower()
    event_dataset = str(get_nested_field(raw_src, "event.dataset") or "").strip().lower()

    if event_code not in FOLDABLE_EVENT_CODES and event_dataset not in FOLDABLE_EVENT_DATASETS:
        return False

    # Never fold events carrying distinct process command lines or file paths
    has_payload = bool(
        projected_src.get("process.command_line")
        or get_nested_field(raw_src, "process.command_line")
        or get_nested_field(raw_src, "file.path")
        or get_nested_field(raw_src, "target.filename")
        or get_nested_field(raw_src, "winlog.event_data.TargetFilename")
    )
    return not has_payload


def _folding_key(projected_src: dict[str, Any]) -> tuple[str, ...]:
    event_code = str(projected_src.get("event.code") or "").strip().lower()
    host_key = str(
        projected_src.get("lab.host_key")
        or normalize_host_name(str(projected_src.get("host.name") or ""))
    ).strip().lower()
    user_name = str(projected_src.get("user.name") or "").strip().lower()
    src_ip = str(projected_src.get("source.ip") or "").strip().lower()
    dst_ip = str(projected_src.get("destination.ip") or "").strip().lower()
    dst_port = str(projected_src.get("destination.port") or "").strip().lower()
    proc_name = str(projected_src.get("process.name") or "").strip().lower()
    return (event_code, host_key, user_name, src_ip, dst_ip, dst_port, proc_name)


def fold_similar_events(
    rows: list[dict[str, Any]],
    alias_fn: Callable[[str], str],
    *,
    seen_log_ids: set[str] | None = None,
    min_sample_ids: int = DEFAULT_FOLD_SAMPLE_IDS,
) -> list[dict[str, Any]]:
    """Fold repeated noisy auth/network events into 1 representative row with count/first_ts/last_ts/sample_log_ids.

    Process, script, and file events (e.g. Sysmon 1/11, Security 4688, PowerShell 4104) are never folded.
    Folded groups retain at least `min_sample_ids` (default 5) representative IDs registered via `alias_fn`.
    """
    groups: dict[tuple[str, ...], list[tuple[str, dict[str, Any]]]] = {}
    group_order: list[tuple[str, ...]] = []

    for idx, row in enumerate(rows):
        _, raw_src = _extract_row_id_and_source(row)
        projected = project_ecs_record(row)
        real_id, src = _extract_row_id_and_source(projected)
        if seen_log_ids is not None and real_id:
            seen_log_ids.add(real_id)

        if _is_foldable_event(raw_src, src):
            key = _folding_key(src)
        else:
            key = ("__unfolded__", str(idx), real_id)

        if key not in groups:
            groups[key] = []
            group_order.append(key)
        groups[key].append((real_id, src))

    sample_cap = max(1, int(min_sample_ids))
    folded: list[dict[str, Any]] = []
    for key in group_order:
        items = groups[key]
        first_id, first_src = items[0]
        first_alias = alias_fn(first_id) if first_id else ""

        if len(items) == 1:
            entry = {"log_id": first_alias}
            for k, v in first_src.items():
                if k != "_id":
                    entry[k] = v
            folded.append(entry)
            continue

        timestamps = [
            str(s.get("@timestamp"))
            for _, s in items
            if s.get("@timestamp") is not None and str(s.get("@timestamp")).strip() != ""
        ]
        first_ts = min(timestamps) if timestamps else ""
        last_ts = max(timestamps) if timestamps else ""

        if len(items) <= sample_cap:
            sample_items = items
        else:
            sample_items = items[: sample_cap - 1] + [items[-1]]

        sample_aliases: list[str] = []
        for sid, _ in sample_items:
            if not sid:
                continue
            if seen_log_ids is not None:
                seen_log_ids.add(sid)
            salias = alias_fn(sid)
            if salias and salias not in sample_aliases:
                sample_aliases.append(salias)

        entry = {"log_id": first_alias}
        for k, v in first_src.items():
            if k != "_id":
                entry[k] = v
        entry["count"] = len(items)
        entry["first_ts"] = first_ts
        entry["last_ts"] = last_ts
        entry["sample_log_ids"] = sample_aliases
        folded.append(entry)

    return folded


def _format_cell(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, list):
        raw = ",".join(str(x) for x in val if x is not None)
    else:
        raw = str(val)
    return sanitize_tsv_cell(raw)


def format_logs_compact_table(
    rows: list[dict[str, Any]],
    alias_fn: Callable[[str], str],
    *,
    fold: bool = True,
    seen_log_ids: set[str] | None = None,
) -> str:
    """Format projected logs as a compact header-once TSV table with Short Log ID Aliasing & Event Folding."""
    if not rows:
        return "(no matching log rows)"

    if fold:
        prepared = fold_similar_events(rows, alias_fn, seen_log_ids=seen_log_ids)
    else:
        prepared = []
        for row in rows:
            projected = project_ecs_record(row)
            real_id, src = _extract_row_id_and_source(projected)
            if seen_log_ids is not None and real_id:
                seen_log_ids.add(real_id)
            entry = {"log_id": alias_fn(real_id) if real_id else ""}
            for k, v in src.items():
                if k != "_id":
                    entry[k] = v
            prepared.append(entry)

    # Determine non-empty columns across the entire batch in deterministic order
    candidate_cols = ["log_id"] + [f for f in CORE_ECS_FIELDS if f != "_id"] + [
        "count",
        "first_ts",
        "last_ts",
        "sample_log_ids",
    ]
    active_cols: list[str] = []
    for col in candidate_cols:
        if any(
            col in r and r[col] is not None and _format_cell(r[col]) != ""
            for r in prepared
        ):
            active_cols.append(col)

    lines: list[str] = ["\t".join(active_cols)]
    for entry in prepared:
        lines.append("\t".join(_format_cell(entry.get(col)) for col in active_cols))

    lines.append(
        "NOTE: For evidence[].quotes, cite ONLY verbatim values from real ECS columns "
        "(NEVER cite count, first_ts, last_ts, or sample_log_ids)."
    )
    return "\n".join(lines)

CORE_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "query_logs_by_entity",
        "get_process_tree",
        "get_logon_sessions",
        "get_asset_info",
        "get_threat_intel",
    }
)

HELPER_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "get_alert",
        "get_network_links",
        "lookup_attack",
    }
)

ALLOWED_TOOLS: frozenset[str] = CORE_TOOL_NAMES | HELPER_TOOL_NAMES

_FORBIDDEN_QUERY_RE = re.compile(
    r"(\*|\?|\(|\)|\[|\]|\{|\}|\"|'|;|\||&|~|\^|!|\+|=|<|>|`|\$|\r|\n|\t|\b(?:AND|OR|NOT)\b)",
    re.IGNORECASE,
)
_SAFE_ENTITY_VALUE_RE = re.compile(r"^[A-Za-z0-9._:@\\/-]{1,128}$")
_SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_SAFE_GUID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_SAFE_LOGON_ID_RE = re.compile(r"^(0x)?[0-9A-Fa-f]{1,32}$")
_SAFE_ALERT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_SAFE_TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$", re.IGNORECASE)


class ToolSandboxError(ValueError):
    """Raised when a tool call violates allow-list, parameter regex/schema, or incident scope."""


def _ensure_safe_string(value: str, pattern: re.Pattern[str], field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} must not be empty")
    if _FORBIDDEN_QUERY_RE.search(cleaned):
        raise ValueError(f"{field_name} contains forbidden Lucene/KQL query characters or operators")
    if ".." in cleaned:
        raise ValueError(f"{field_name} must not contain path traversal sequence '..'")
    if not pattern.fullmatch(cleaned):
        raise ValueError(f"{field_name} does not match allowed format")
    return cleaned


def _ensure_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


class QueryLogsByEntityParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entity_type: Literal["host", "user", "ip", "process", "file_hash", "logon_id"]
    value: str
    start_utc: datetime
    end_utc: datetime
    limit: int = Field(default=50, ge=1, le=50)

    @field_validator("value")
    @classmethod
    def _validate_value(cls, v: str) -> str:
        return _ensure_safe_string(v, _SAFE_ENTITY_VALUE_RE, "value")

    @model_validator(mode="after")
    def _validate_range(self) -> QueryLogsByEntityParams:
        self.start_utc = _ensure_utc(self.start_utc)
        self.end_utc = _ensure_utc(self.end_utc)
        if self.start_utc > self.end_utc:
            raise ValueError("start_utc must be <= end_utc")
        return self


class GetProcessTreeParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host: str
    process_guid: str
    start_utc: datetime
    end_utc: datetime
    limit: int = Field(default=50, ge=1, le=50)

    @field_validator("host")
    @classmethod
    def _validate_host(cls, v: str) -> str:
        return _ensure_safe_string(v, _SAFE_HOST_RE, "host")

    @field_validator("process_guid")
    @classmethod
    def _validate_guid(cls, v: str) -> str:
        return _ensure_safe_string(v, _SAFE_GUID_RE, "process_guid")

    @model_validator(mode="after")
    def _validate_range(self) -> GetProcessTreeParams:
        self.start_utc = _ensure_utc(self.start_utc)
        self.end_utc = _ensure_utc(self.end_utc)
        if self.start_utc > self.end_utc:
            raise ValueError("start_utc must be <= end_utc")
        return self


class GetLogonSessionsParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user: str | None = None
    host: str | None = None
    logon_id: str | None = None
    limit: int = Field(default=50, ge=1, le=50)

    @field_validator("user")
    @classmethod
    def _validate_user(cls, v: str | None) -> str | None:
        return _ensure_safe_string(v, _SAFE_ENTITY_VALUE_RE, "user") if v is not None else None

    @field_validator("host")
    @classmethod
    def _validate_host(cls, v: str | None) -> str | None:
        return _ensure_safe_string(v, _SAFE_HOST_RE, "host") if v is not None else None

    @field_validator("logon_id")
    @classmethod
    def _validate_logon_id(cls, v: str | None) -> str | None:
        return _ensure_safe_string(v, _SAFE_LOGON_ID_RE, "logon_id") if v is not None else None

    @model_validator(mode="after")
    def _require_at_least_one(self) -> GetLogonSessionsParams:
        if not (self.user or self.host or self.logon_id):
            raise ValueError("At least one of user, host, or logon_id must be provided")
        return self


class GetAssetInfoParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str

    @field_validator("name")
    @classmethod
    def _validate_name(cls, v: str) -> str:
        return _ensure_safe_string(v, _SAFE_HOST_RE, "name")


class GetThreatIntelParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ioc: str

    @field_validator("ioc")
    @classmethod
    def _validate_ioc(cls, v: str) -> str:
        return _ensure_safe_string(v, _SAFE_ENTITY_VALUE_RE, "ioc")


class GetAlertParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alert_id: str

    @field_validator("alert_id")
    @classmethod
    def _validate_alert_id(cls, v: str) -> str:
        return _ensure_safe_string(v, _SAFE_ALERT_ID_RE, "alert_id")


class GetNetworkLinksParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host_or_ip: str
    start_utc: datetime
    end_utc: datetime
    limit: int = Field(default=50, ge=1, le=50)

    @field_validator("host_or_ip")
    @classmethod
    def _validate_host_or_ip(cls, v: str) -> str:
        return _ensure_safe_string(v, _SAFE_HOST_RE, "host_or_ip")

    @model_validator(mode="after")
    def _validate_range(self) -> GetNetworkLinksParams:
        self.start_utc = _ensure_utc(self.start_utc)
        self.end_utc = _ensure_utc(self.end_utc)
        if self.start_utc > self.end_utc:
            raise ValueError("start_utc must be <= end_utc")
        return self


class LookupAttackParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    technique_id: str

    @field_validator("technique_id")
    @classmethod
    def _validate_technique_id(cls, v: str) -> str:
        return _ensure_safe_string(v, _SAFE_TECHNIQUE_RE, "technique_id").upper()


TOOL_PARAM_SCHEMAS: dict[str, type[BaseModel]] = {
    "query_logs_by_entity": QueryLogsByEntityParams,
    "get_process_tree": GetProcessTreeParams,
    "get_logon_sessions": GetLogonSessionsParams,
    "get_asset_info": GetAssetInfoParams,
    "get_threat_intel": GetThreatIntelParams,
    "get_alert": GetAlertParams,
    "get_network_links": GetNetworkLinksParams,
    "lookup_attack": LookupAttackParams,
}


class ToolSandbox:
    """Enforces allow-list, Pydantic/regex validation, incident scope, row cap, and seen_log_ids."""

    def __init__(
        self,
        *,
        max_rows_per_tool: int | None = None,
        scope_start_utc: datetime | None = None,
        scope_end_utc: datetime | None = None,
        allowed_hosts: set[str] | None = None,
    ) -> None:
        settings = load_settings()
        self.max_rows_per_tool: int = min(
            max_rows_per_tool or settings.max_rows_per_tool,
            50,
        )
        self.scope_start_utc: datetime | None = (
            _ensure_utc(scope_start_utc) if scope_start_utc else None
        )
        self.scope_end_utc: datetime | None = (
            _ensure_utc(scope_end_utc) if scope_end_utc else None
        )
        self.allowed_hosts: set[str] | None = (
            {normalize_host_name(h) for h in allowed_hosts} if allowed_hosts else None
        )
        self.seen_log_ids: set[str] = set()
        self.real_to_alias: dict[str, str] = {}
        self.alias_to_real: dict[str, str] = {}
        self.real_to_index: dict[str, str] = {}
        # {real log id: {cell text as shown to the model: full value}}, see agent/context_budget.py
        self.shortened_cells: dict[str, dict[str, str]] = {}
        self._next_alias_num: int = 1

    def register_alias(self, real_id: str) -> str:
        """Assign an idempotent short session alias (L01, L02, ...) and record real_id in seen_log_ids."""
        rid = str(real_id).strip()
        if not rid:
            return ""
        self.seen_log_ids.add(rid)
        existing = self.real_to_alias.get(rid)
        if existing is not None:
            return existing
        alias = f"L{self._next_alias_num:02d}"
        self._next_alias_num += 1
        self.real_to_alias[rid] = alias
        self.alias_to_real[alias] = rid
        return alias

    def register_index(self, row: dict[str, Any]) -> None:
        """Remember which index a fetched log came from."""
        log_id = str(row.get("log_id") or row.get("_id") or "").strip()
        index = str(row.get("index") or row.get("_index") or "").strip()
        if log_id and index:
            self.real_to_index[log_id] = index

    def forget(self, real_ids: set[str]) -> None:
        """Unregister logs that were fetched but not shown, so a guessed alias cannot pass L1."""
        for rid in real_ids:
            self.seen_log_ids.discard(rid)
            self.real_to_index.pop(rid, None)
            alias = self.real_to_alias.pop(rid, None)
            if alias is not None:
                self.alias_to_real.pop(alias, None)

    def validate_call(self, tool_name: str, params: dict[str, Any]) -> BaseModel:
        """Validate tool allow-list, parameter schema/regex, and optional incident scope."""
        if tool_name not in ALLOWED_TOOLS:
            raise ToolSandboxError(f"Tool '{tool_name}' is not in the read-only allow-list")

        schema_cls = TOOL_PARAM_SCHEMAS[tool_name]
        try:
            validated = schema_cls.model_validate(params)
        except ValidationError as exc:
            raise ToolSandboxError(f"Invalid parameters for '{tool_name}': {exc}") from exc

        if hasattr(validated, "limit") and getattr(validated, "limit") > self.max_rows_per_tool:
            raise ToolSandboxError(
                f"Requested limit exceeds sandbox cap ({self.max_rows_per_tool})"
            )

        self._check_incident_scope(tool_name, validated)
        return validated

    def _check_incident_scope(self, tool_name: str, validated: BaseModel) -> None:
        if self.scope_start_utc and hasattr(validated, "start_utc"):
            if getattr(validated, "start_utc") < self.scope_start_utc:
                raise ToolSandboxError(
                    f"Tool '{tool_name}' start_utc is outside incident scope"
                )
        if self.scope_end_utc and hasattr(validated, "end_utc"):
            if getattr(validated, "end_utc") > self.scope_end_utc:
                raise ToolSandboxError(
                    f"Tool '{tool_name}' end_utc is outside incident scope"
                )
        if self.allowed_hosts is not None:
            host_candidate: str | None = None
            if hasattr(validated, "host") and getattr(validated, "host"):
                host_candidate = str(getattr(validated, "host"))
            elif (
                tool_name == "query_logs_by_entity"
                and getattr(validated, "entity_type", None) == "host"
            ):
                host_candidate = str(getattr(validated, "value"))

            if host_candidate and normalize_host_name(host_candidate) not in self.allowed_hosts:
                raise ToolSandboxError(
                    f"Host '{host_candidate}' is outside allowed incident scope"
                )

    def record_rows(
        self,
        rows: list[dict[str, Any]],
        *,
        project_ecs: bool = True,
    ) -> list[dict[str, Any]]:
        """Cap rows to max_rows_per_tool, record seen_log_ids + aliases for L1, and apply ECS Field Projection."""
        capped = rows[: self.max_rows_per_tool]
        for row in capped:
            self.register_index(row)
            log_id = row.get("log_id") or row.get("_id")
            if log_id:
                self.register_alias(str(log_id))
        return project_ecs_records(capped) if project_ecs else capped
