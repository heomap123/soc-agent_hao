"""Deterministic SQLite cache for L2-LLM Verifier (SHA-256 keyed, K1 hit/miss tracking)."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from config.schemas import Claim


def canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def normalize_claim_for_cache(claim: Claim) -> str:
    """Produce a deterministic canonical representation of a Claim (excluding volatile verification field)."""
    payload = {
        "type": claim.type,
        "subtype": claim.subtype,
        "text": " ".join(claim.text.strip().lower().split()),
        "fields": claim.fields,
        "evidence": [
            {
                "index": ev.index,
                "log_id": ev.log_id,
                "quotes": ev.quotes,
            }
            for ev in sorted(claim.evidence, key=lambda e: (e.index, e.log_id))
        ],
    }
    return canonical_json(payload)


def hash_evidence_docs(evidence_docs: list[dict[str, Any]]) -> str:
    """Compute SHA-256 content hash over the cited evidence documents."""
    ordered = sorted(
        evidence_docs,
        key=lambda d: (str(d.get("_index", "")), str(d.get("_id", ""))),
    )
    raw = canonical_json(ordered).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def compute_artifact_hash(
    *,
    prompt_ver: str,
    verifier_prompt: str,
    provider: str,
    model: str,
    use_gbnf_schema: bool,
    mitre_entry: dict[str, Any] | None = None,
) -> str:
    """Compute SHA-256 hash over verifier prompt, provider/model, GBNF toggle, and scoped MITRE entry."""
    payload = {
        "prompt_ver": str(prompt_ver),
        "verifier_prompt": str(verifier_prompt),
        "provider": str(provider).strip().lower(),
        "model": str(model).strip(),
        "use_gbnf_schema": bool(use_gbnf_schema),
        "mitre_entry": mitre_entry if mitre_entry is not None else None,
    }
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def build_cache_key(
    *,
    claim_normalized: str,
    evidence_log_ids: list[str],
    evidence_content_hash: str,
    verifier_prompt_version: str,
    artifact_hash: str | None = None,
) -> str:
    """SHA-256(claim_normalized + evidence_log_id + evidence_content_hash + verifier_prompt_version [+ artifact_hash])."""
    joined_ids = ",".join(sorted(str(lid) for lid in evidence_log_ids))
    material = f"{claim_normalized}|{joined_ids}|{evidence_content_hash}|{verifier_prompt_version}"
    if artifact_hash:
        material = f"{material}|{artifact_hash}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


class VerifierCache:
    """SQLite-backed deterministic cache for L2-LLM verification verdicts."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path: str = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path)
        self._init_table()
        self.cache_hits: int = 0
        self.cache_misses: int = 0

    def _init_table(self) -> None:
        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS verifier_cache (
                    cache_key TEXT PRIMARY KEY,
                    result_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )

    def get(self, cache_key: str) -> dict[str, Any] | None:
        cursor = self._conn.execute(
            "SELECT result_json FROM verifier_cache WHERE cache_key = ?",
            (cache_key,),
        )
        row = cursor.fetchone()
        if row is None:
            self.cache_misses += 1
            return None
        self.cache_hits += 1
        return json.loads(row[0])

    def set(self, cache_key: str, result: dict[str, Any]) -> None:
        created_at = datetime.now(timezone.utc).isoformat()
        with self._conn:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO verifier_cache (cache_key, result_json, created_at)
                VALUES (?, ?, ?)
                """,
                (cache_key, json.dumps(result, ensure_ascii=False), created_at),
            )

    def stats(self) -> dict[str, int]:
        return {
            "cache_hits": self.cache_hits,
            "cache_misses": self.cache_misses,
        }

    def close(self) -> None:
        self._conn.close()
