"""Keep tool output inside the model's context window.

Real lab logs are far larger than the sample fixtures: one encoded PowerShell command line can take
thousands of characters, and three queries of 50 rows once produced a 24,360-token prompt for a
16,384-token model. Nothing here changes a prompt that already fits.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from config.schemas import Claim

# Measured on real Winlogbeat rows with Qwen: about 1.9 characters per token. Slightly pessimistic.
CHARS_PER_TOKEN = 1.8
CONTEXT_MARGIN_TOKENS = 256
# Prefill runs at roughly 33 tokens/s on the M05 CPU, so this also caps the added wait per round.
MAX_TOOL_CHARS_PER_ROUND = 8000
# Below this much free room another query is pointless; the model is told to conclude instead.
MIN_TOOL_CHARS = 1500
MAX_SEED_CHARS = 9000
# Models miscopy long opaque strings (an encoded command of 1,200 characters came back with a few
# wrong letters, so a correct finding was rejected) and waste their whole answer on them. Cells above
# VERY_LONG_CELL_CHARS are therefore always shortened; the full value is put back by
# restore_shortened_values(). When space is short, a tighter limit applies.
VERY_LONG_CELL_CHARS = 400
VERY_LONG_KEEP_CHARS = 200
LONG_CELL_CHARS = 120
CUT_MARK = "...[cut]"


def prompt_char_budget(
    llm_client: Any, role: str, default_num_ctx: int, chars_per_token: float = CHARS_PER_TOKEN
) -> int:
    """Characters a prompt may use while leaving room for the answer and one enlarged retry."""
    num_ctx = default_num_ctx
    if hasattr(llm_client, "num_ctx_by_role"):
        num_ctx = llm_client.num_ctx_by_role.get(role, default_num_ctx)
    answer = 2048
    if hasattr(llm_client, "resolve_num_predict"):
        answer = llm_client.resolve_num_predict(role=role)
    return max(0, int((num_ctx - 2 * answer - CONTEXT_MARGIN_TOKENS) * chars_per_token))


def messages_chars(messages: list[dict[str, Any]]) -> int:
    return sum(len(str(m.get("content", ""))) for m in messages)


@dataclass
class ShrunkTable:
    """A log table that fits the budget, plus what was changed to make it fit."""

    text: str
    rows_dropped: bool = False
    visible_ids: set[str] = field(default_factory=set)
    # {log id as shown: {shortened cell text: full cell text}}
    shortened: dict[str, dict[str, str]] = field(default_factory=dict)


def shrink_log_table(table: str, max_chars: int) -> ShrunkTable:
    """Shorten very long cells, then fit the table into max_chars by dropping later rows if needed."""
    first = _shorten_cells(table, VERY_LONG_CELL_CHARS, VERY_LONG_KEEP_CHARS)
    if len(first.text) <= max_chars:
        return first
    return _shorten_cells(table, LONG_CELL_CHARS, LONG_CELL_CHARS, max_chars)


def _shorten_cells(
    table: str, longer_than: int, keep: int, max_chars: int | None = None
) -> ShrunkTable:
    lines = table.split("\n")
    if len(lines) < 3:  # "(no matching log rows)"
        return ShrunkTable(table)
    header, body, footer = lines[0], lines[1:-1], lines[-1]
    columns = header.split("\t")
    id_columns = [i for i, c in enumerate(columns) if c in {"log_id", "sample_log_ids"}]

    log_id_column = columns.index("log_id") if "log_id" in columns else None
    shortened: dict[str, dict[str, str]] = {}
    rows: list[str] = []
    for line in body:
        cells = line.split("\t")
        for i, cell in enumerate(cells):
            if len(cell) > longer_than:
                cells[i] = cell[:keep] + CUT_MARK
                owner = cells[log_id_column].strip() if log_id_column is not None else ""
                # The model may leave our mark out; the exact visible part is just as unambiguous
                shortened.setdefault(owner, {}).update({cells[i]: cell, cell[:keep]: cell})
        rows.append("\t".join(cells))

    used = len(header) + len(footer) + 260  # room for the two notes below
    kept: list[str] = []
    for row in rows:
        if max_chars is not None and kept and used + len(row) + 1 > max_chars:
            break
        kept.append(row)
        used += len(row) + 1

    notes: list[str] = []
    if len(kept) < len(rows):
        notes.append(
            f"NOTE: {len(rows) - len(kept)} later rows are not shown. "
            "Use a narrower time window or a more specific entity to see them."
        )
    if shortened:
        notes.append(
            f"NOTE: Values ending in {CUT_MARK} are shortened. Prefer quoting other fields; "
            "if you must quote one, copy it exactly as shown."
        )

    visible: set[str] = set()
    for row in kept:
        cells = row.split("\t")
        for i in id_columns:
            if i < len(cells):
                visible.update(x.strip() for x in cells[i].split(",") if x.strip())
    return ShrunkTable(
        "\n".join([header, *kept, *notes, footer]), len(kept) < len(rows), visible, shortened
    )


def restore_shortened_values(
    claims: list[Claim], shortened: dict[str, dict[str, str]]
) -> list[Claim]:
    """Put back the full value wherever a claim quotes a cell that we shortened ourselves.

    The match must be exact and belong to the cited log, so this cannot repair an invented quote.
    Call it after log aliases were resolved; `shortened` is keyed by real log id.
    """
    if not shortened:
        return claims
    restored: list[Claim] = []
    for claim in claims:
        known: dict[str, str] = {}
        evidence = []
        for ev in claim.evidence:
            cells = shortened.get(ev.log_id, {})
            known.update(cells)
            quotes = {k: cells.get(v, v) if isinstance(v, str) else v for k, v in ev.quotes.items()}
            evidence.append(ev.model_copy(update={"quotes": quotes}))
        fields = {k: known.get(v, v) if isinstance(v, str) else v for k, v in claim.fields.items()}
        restored.append(claim.model_copy(update={"evidence": evidence, "fields": fields}))
    return restored


def share_budget(sizes: list[int], max_chars: int) -> list[int]:
    """Split max_chars between blocks; small blocks keep their full size, large ones share the rest."""
    limits = [0] * len(sizes)
    left = max(0, max_chars)
    order = sorted(range(len(sizes)), key=lambda i: sizes[i])
    for pos, i in enumerate(order):
        limits[i] = min(sizes[i], left // (len(order) - pos))
        left -= limits[i]
    return limits
