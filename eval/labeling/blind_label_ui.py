"""Lightweight Blind Labeling Tool (FastAPI + Jinja2 + SQLite) with 1/2/3 hotkeys & Cohen's kappa."""

from __future__ import annotations

import csv
import io
import json
import random
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse, PlainTextResponse
from jinja2 import Template
from pydantic import BaseModel

from config.loader import PROJECT_ROOT
from eval.metrics.claim_metrics import cohens_kappa

DEFAULT_DB_PATH = PROJECT_ROOT / "logs" / "labeling.db"
STRIPPED_BLIND_KEYS: frozenset[str] = frozenset(
    {
        "config",
        "branch",
        "run_id",
        "verifier_label",
        "verifier_status",
        "verifier_rejected",
        "verifier_repaired",
    }
)

_BLIND_HTML_TEMPLATE = Template(
    """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>SOC-Agent Blind Labeling Tool</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 0; background: #0f172a; color: #e2e8f0; }
  header { padding: 12px 20px; background: #1e293b; display: flex; justify-content: space-between; align-items: center; }
  .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; padding: 16px; }
  .card { background: #1e293b; border-radius: 8px; padding: 16px; border: 1px solid #334155; }
  pre { background: #0b1120; padding: 12px; border-radius: 6px; overflow-x: auto; font-size: 13px; }
  mark { background: #facc15; color: #0f172a; padding: 0 3px; border-radius: 3px; }
  .controls { padding: 0 16px 16px; display: flex; gap: 10px; }
  button { padding: 10px 16px; border: none; border-radius: 6px; cursor: pointer; font-weight: 600; }
  .btn-sup { background: #16a34a; color: #fff; }
  .btn-uns { background: #d97706; color: #fff; }
  .btn-con { background: #dc2626; color: #fff; }
</style>
</head>
<body>
<header>
  <strong>SOC-Agent Blind Labeling Tool (Config &amp; Run Hidden)</strong>
  <div>Annotator: <strong>{{ annotator }}</strong> | Remaining: {{ remaining }} / {{ total }}</div>
</header>
{% if item %}
<div class="grid">
  <div class="card">
    <h3>Atomic Claim ({{ item.item_id }})</h3>
    <p><strong>Type:</strong> {{ item.claim.type }} | <strong>Subtype:</strong> {{ item.claim.subtype }}</p>
    <p><strong>Text:</strong> {{ item.claim.text }}</p>
    <h4>Claim Fields</h4>
    <pre>{{ claim_fields_json }}</pre>
  </div>
  <div class="card">
    <h3>Source Log Evidence (Matched Fields Highlighted)</h3>
    {% for log_html in highlighted_logs %}
    <pre>{{ log_html | safe }}</pre>
    {% endfor %}
  </div>
</div>
<div class="controls">
  <button class="btn-sup" onclick="submitLabel('supported')">[1] Supported</button>
  <button class="btn-uns" onclick="submitLabel('unsupported')">[2] Unsupported</button>
  <button class="btn-con" onclick="submitLabel('contradicted')">[3] Contradicted</button>
</div>
<script>
async function submitLabel(label) {
  await fetch('/api/labels', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({item_id: '{{ item.item_id }}', annotator: '{{ annotator }}', label})
  });
  window.location.reload();
}
document.addEventListener('keydown', (e) => {
  if (e.key === '1') submitLabel('supported');
  if (e.key === '2') submitLabel('unsupported');
  if (e.key === '3') submitLabel('contradicted');
});
</script>
{% else %}
<div style="padding: 24px;">All items labeled for {{ annotator }}. Check <a style="color:#38bdf8" href="/api/kappa">/api/kappa</a>.</div>
{% endif %}
</body>
</html>"""
)


class LabelSubmission(BaseModel):
    item_id: str
    annotator: str
    label: Literal["supported", "unsupported", "contradicted"]
    notes: str = ""


class LoadItemsRequest(BaseModel):
    items: list[dict[str, Any]]
    seed: int = 2026


def _sanitize_blind_item(raw: dict[str, Any]) -> dict[str, Any]:
    cleaned = {k: v for k, v in raw.items() if k not in STRIPPED_BLIND_KEYS}
    if isinstance(cleaned.get("claim"), dict):
        claim_copy = dict(cleaned["claim"])
        claim_copy.pop("verification", None)
        cleaned["claim"] = claim_copy
    return cleaned


def _highlight_log_json(log_obj: dict[str, Any], claim_fields: dict[str, Any]) -> str:
    rendered = json.dumps(log_obj, indent=2, ensure_ascii=False)
    for val in claim_fields.values():
        sval = str(val).strip()
        if len(sval) >= 2:
            rendered = rendered.replace(sval, f"<mark>{sval}</mark>")
    return rendered


class LabelingStore:
    """SQLite storage for blind labeling items and M1/M2 annotations."""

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
                CREATE TABLE IF NOT EXISTS blind_items (
                    seq_order INTEGER NOT NULL,
                    item_id TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS labels (
                    item_id TEXT NOT NULL,
                    annotator TEXT NOT NULL,
                    label TEXT NOT NULL,
                    notes TEXT DEFAULT '',
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (item_id, annotator)
                )
                """
            )

    def load_items(self, items: list[dict[str, Any]], *, seed: int = 2026) -> int:
        sanitized = [_sanitize_blind_item(it) for it in items]
        rng = random.Random(seed)
        rng.shuffle(sanitized)
        with self._conn:
            for seq, item in enumerate(sanitized, start=1):
                item_id = str(item["item_id"])
                self._conn.execute(
                    "INSERT OR REPLACE INTO blind_items (seq_order, item_id, payload_json) VALUES (?, ?, ?)",
                    (seq, item_id, json.dumps(item, ensure_ascii=False)),
                )
        return len(sanitized)

    def load_jsonl_file(self, path: str | Path, *, seed: int = 2026) -> int:
        p = Path(path)
        if not p.is_file():
            return 0
        items = [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]
        return self.load_items(items, seed=seed)

    def get_next_unlabeled(self, annotator: str) -> tuple[dict[str, Any] | None, int, int]:
        total = int(self._conn.execute("SELECT COUNT(*) FROM blind_items").fetchone()[0])
        labeled = int(
            self._conn.execute(
                "SELECT COUNT(*) FROM labels WHERE annotator = ?", (annotator,)
            ).fetchone()[0]
        )
        row = self._conn.execute(
            """
            SELECT b.payload_json FROM blind_items b
            LEFT JOIN labels l ON b.item_id = l.item_id AND l.annotator = ?
            WHERE l.item_id IS NULL
            ORDER BY b.seq_order ASC
            LIMIT 1
            """,
            (annotator,),
        ).fetchone()
        item = json.loads(row[0]) if row else None
        return item, max(0, total - labeled), total

    def save_label(self, sub: LabelSubmission) -> None:
        exists = self._conn.execute(
            "SELECT 1 FROM blind_items WHERE item_id = ?", (sub.item_id,)
        ).fetchone()
        if exists is None:
            raise KeyError(f"Unknown item_id: {sub.item_id}")
        now = datetime.now(timezone.utc).isoformat()
        with self._conn:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO labels (item_id, annotator, label, notes, updated_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (sub.item_id, sub.annotator, sub.label, sub.notes, now),
            )

    def get_paired_annotations(self, annotator_a: str, annotator_b: str) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            """
            SELECT a.item_id, a.label, b.label, bi.payload_json
            FROM labels a
            JOIN labels b ON a.item_id = b.item_id
            JOIN blind_items bi ON a.item_id = bi.item_id
            WHERE a.annotator = ? AND b.annotator = ?
            ORDER BY bi.seq_order ASC
            """,
            (annotator_a, annotator_b),
        ).fetchall()
        results: list[dict[str, Any]] = []
        for item_id, lbl_a, lbl_b, payload_json in rows:
            payload = json.loads(payload_json)
            results.append(
                {
                    "item_id": item_id,
                    "claim_text": payload.get("claim", {}).get("text", ""),
                    annotator_a: lbl_a,
                    annotator_b: lbl_b,
                }
            )
        return results


def create_blind_label_app(
    *,
    db_path: str | Path = DEFAULT_DB_PATH,
    package_path: str | Path | None = None,
) -> FastAPI:
    """Create the FastAPI Blind Labeling Tool application."""
    store = LabelingStore(db_path)
    if package_path is not None:
        store.load_jsonl_file(package_path)

    app = FastAPI(title="SOC-Agent Blind Labeling Tool")
    app.state.store = store

    @app.get("/", response_class=HTMLResponse)
    def index(annotator: str = Query(default="M1")) -> str:
        item, remaining, total = store.get_next_unlabeled(annotator)
        highlighted_logs: list[str] = []
        claim_fields_json = "{}"
        if item:
            fields = item.get("claim", {}).get("fields", {})
            claim_fields_json = json.dumps(fields, indent=2, ensure_ascii=False)
            for log_entry in item.get("evidence_logs", []):
                highlighted_logs.append(_highlight_log_json(log_entry, fields))
        return _BLIND_HTML_TEMPLATE.render(
            annotator=annotator,
            item=item,
            remaining=remaining,
            total=total,
            claim_fields_json=claim_fields_json,
            highlighted_logs=highlighted_logs,
        )

    @app.post("/api/items/load")
    def load_items(req: LoadItemsRequest) -> dict[str, Any]:
        count = store.load_items(req.items, seed=req.seed)
        return {"loaded": count}

    @app.get("/api/next")
    def next_item(annotator: str = Query(default="M1")) -> dict[str, Any]:
        item, remaining, total = store.get_next_unlabeled(annotator)
        return {"item": item, "remaining": remaining, "total": total}

    @app.post("/api/labels")
    def submit_label(sub: LabelSubmission) -> dict[str, Any]:
        try:
            store.save_label(sub)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return {"status": "saved", "item_id": sub.item_id, "annotator": sub.annotator, "label": sub.label}

    @app.get("/api/kappa")
    def compute_kappa(
        annotator_a: str = Query(default="M1"),
        annotator_b: str = Query(default="M2"),
    ) -> dict[str, Any]:
        paired = store.get_paired_annotations(annotator_a, annotator_b)
        labels_a = [row[annotator_a] for row in paired]
        labels_b = [row[annotator_b] for row in paired]
        kappa = cohens_kappa(labels_a, labels_b) if paired else 0.0
        disagreements = [r for r in paired if r[annotator_a] != r[annotator_b]]
        return {
            "annotator_a": annotator_a,
            "annotator_b": annotator_b,
            "paired_count": len(paired),
            "cohens_kappa": round(kappa, 4),
            "disagreement_count": len(disagreements),
        }

    @app.get("/api/disagreements")
    def get_disagreements(
        annotator_a: str = Query(default="M1"),
        annotator_b: str = Query(default="M2"),
        format: Literal["json", "csv"] = Query(default="json"),
    ) -> Any:
        paired = store.get_paired_annotations(annotator_a, annotator_b)
        disagreements = [r for r in paired if r[annotator_a] != r[annotator_b]]
        if format == "csv":
            buf = io.StringIO()
            writer = csv.DictWriter(
                buf, fieldnames=["item_id", "claim_text", annotator_a, annotator_b]
            )
            writer.writeheader()
            writer.writerows(disagreements)
            return PlainTextResponse(buf.getvalue(), media_type="text/csv")
        return {"count": len(disagreements), "disagreements": disagreements}

    return app


app = create_blind_label_app(db_path=":memory:")
