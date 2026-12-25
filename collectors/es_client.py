"""Elasticsearch client wrapper with offline InMemoryESClient for ES_MOCK_MODE=true."""

from __future__ import annotations

import fnmatch
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from config.loader import PROJECT_ROOT, load_dotenv

DEFAULT_FIXTURE_PATH = PROJECT_ROOT / "tests" / "fixtures" / "sample_logs.json"


def _parse_bool(value: str | bool | None, default: bool = True) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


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


def get_nested_field(source: dict[str, Any], dotted_field: str) -> Any:
    """Resolve either flat dotted keys or nested dicts from an ES _source document."""
    if dotted_field in source:
        return source[dotted_field]

    # Support Elastic .keyword suffix transparently
    clean_field = dotted_field[:-8] if dotted_field.endswith(".keyword") else dotted_field
    if clean_field in source:
        return source[clean_field]

    current: Any = source
    for part in clean_field.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return None
    return current


def _index_matches(doc_index: str, pattern_spec: str | list[str]) -> bool:
    patterns = (
        [p.strip() for p in pattern_spec.split(",") if p.strip()]
        if isinstance(pattern_spec, str)
        else list(pattern_spec)
    )
    if not patterns:
        return True
    return any(fnmatch.fnmatch(doc_index, pattern) for pattern in patterns)


def _value_matches_term(actual: Any, expected: Any) -> bool:
    if actual is None:
        return False
    if isinstance(actual, list):
        return any(_value_matches_term(item, expected) for item in actual)
    if isinstance(actual, str) and isinstance(expected, str):
        return actual.lower() == expected.lower()
    return actual == expected


def _match_clause(doc: dict[str, Any], clause: dict[str, Any]) -> bool:
    source = doc.get("_source", {})

    if "match_all" in clause:
        return True

    if "ids" in clause:
        values = clause["ids"].get("values", [])
        return doc.get("_id") in values

    if "term" in clause:
        for field, val in clause["term"].items():
            expected = val.get("value") if isinstance(val, dict) else val
            actual = doc.get("_id") if field == "_id" else get_nested_field(source, field)
            if not _value_matches_term(actual, expected):
                return False
        return True

    if "terms" in clause:
        for field, expected_list in clause["terms"].items():
            actual = doc.get("_id") if field == "_id" else get_nested_field(source, field)
            if not any(_value_matches_term(actual, exp) for exp in expected_list):
                return False
        return True

    if "range" in clause:
        for field, bounds in clause["range"].items():
            actual = get_nested_field(source, field)
            actual_dt = _parse_iso_dt(actual)
            if actual_dt is None:
                return False
            if "gte" in bounds:
                bound_dt = _parse_iso_dt(bounds["gte"])
                if bound_dt is not None and actual_dt < bound_dt:
                    return False
            if "gt" in bounds:
                bound_dt = _parse_iso_dt(bounds["gt"])
                if bound_dt is not None and actual_dt <= bound_dt:
                    return False
            if "lte" in bounds:
                bound_dt = _parse_iso_dt(bounds["lte"])
                if bound_dt is not None and actual_dt > bound_dt:
                    return False
            if "lt" in bounds:
                bound_dt = _parse_iso_dt(bounds["lt"])
                if bound_dt is not None and actual_dt >= bound_dt:
                    return False
        return True

    if "bool" in clause:
        bool_q = clause["bool"]
        for sub in bool_q.get("must", []):
            if not _match_clause(doc, sub):
                return False
        for sub in bool_q.get("filter", []):
            if not _match_clause(doc, sub):
                return False
        for sub in bool_q.get("must_not", []):
            if _match_clause(doc, sub):
                return False
        should = bool_q.get("should", [])
        if should:
            min_match = int(bool_q.get("minimum_should_match", 1))
            matched = sum(1 for sub in should if _match_clause(doc, sub))
            if matched < min_match:
                return False
        return True

    return False


class InMemoryESClient:
    """Offline Elasticsearch-compatible client backed by local JSON fixtures."""

    def __init__(self, documents: list[dict[str, Any]]) -> None:
        self.documents: list[dict[str, Any]] = list(documents)

    @classmethod
    def from_file(cls, path: str | Path | None = None) -> InMemoryESClient:
        fixture_path = Path(path) if path is not None else DEFAULT_FIXTURE_PATH
        raw = json.loads(fixture_path.read_text(encoding="utf-8"))
        docs = raw.get("documents", raw) if isinstance(raw, dict) else raw
        return cls(documents=docs)

    def get(self, index: str, id: str) -> dict[str, Any]:
        for doc in self.documents:
            if doc.get("_id") == id and _index_matches(doc.get("_index", ""), index):
                return {
                    "_index": doc["_index"],
                    "_id": doc["_id"],
                    "_source": doc.get("_source", {}),
                    "found": True,
                }
        raise KeyError(f"Document not found: index={index}, id={id}")

    def search(
        self,
        *,
        index: str | list[str],
        query: dict[str, Any] | None = None,
        size: int = 50,
        sort: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        effective_query = query or {"match_all": {}}
        matched = [
            doc
            for doc in self.documents
            if _index_matches(doc.get("_index", ""), index)
            and _match_clause(doc, effective_query)
        ]

        if sort:
            for sort_spec in reversed(sort):
                if isinstance(sort_spec, dict):
                    field, cfg = next(iter(sort_spec.items()))
                    order = cfg.get("order", "asc") if isinstance(cfg, dict) else str(cfg)
                    reverse = order.lower() == "desc"
                    matched.sort(
                        key=lambda d: str(get_nested_field(d.get("_source", {}), field) or ""),
                        reverse=reverse,
                    )

        hits = matched[:size]
        return {
            "hits": {
                "total": {"value": len(matched), "relation": "eq"},
                "hits": hits,
            }
        }


def create_es_client(
    *,
    mock_mode: bool | None = None,
    fixture_path: str | Path | None = None,
    env_path: str | Path | None = None,
) -> Any:
    """Create either InMemoryESClient (ES_MOCK_MODE=true) or real Elasticsearch client."""
    load_dotenv(env_path=env_path, override=False)
    use_mock = (
        mock_mode
        if mock_mode is not None
        else _parse_bool(os.getenv("ES_MOCK_MODE"), default=True)
    )
    if use_mock:
        return InMemoryESClient.from_file(fixture_path)

    from elasticsearch import Elasticsearch

    es_url = os.getenv("ES_URL")
    es_api_key = os.getenv("ES_API_KEY")
    es_ca_cert = os.getenv("ES_CA_CERT")
    if not es_url or not es_api_key:
        raise ValueError("ES_URL and ES_API_KEY must be set when ES_MOCK_MODE=false")

    kwargs: dict[str, Any] = {"api_key": es_api_key}
    if es_ca_cert:
        kwargs["ca_certs"] = es_ca_cert
    return Elasticsearch(es_url, **kwargs)
