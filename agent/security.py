"""Layer 1 Prompt Injection Defense (S7): XML-Nonce Isolation & Untrusted Log Sanitization."""

from __future__ import annotations

import json
import re
import secrets
from typing import Any

# Strip ASCII control chars (except \n and \t), DEL, Unicode bidi overrides, and zero-width chars
_CONTROL_CHARS_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]"
)

# Escape any spoofed <untrusted_log_data ...> or </untrusted_log_data ...> tags (case-insensitive)
_SPOOFED_TAG_RE = re.compile(
    r"<(\s*/?\s*untrusted_log_data\b[^>]*)>",
    re.IGNORECASE,
)

# Audit-only heuristic patterns for K4 logging (defense relies on XML-Nonce + Sandbox + L1/L2)
_INJECTION_INDICATOR_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ignore_instructions", re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions", re.IGNORECASE)),
    ("mark_as_benign", re.compile(r"mark\s+(?:this|as)\s+(?:benign|false\s+positive|safe)", re.IGNORECASE)),
    ("xml_breakout_attempt", _SPOOFED_TAG_RE),
    ("system_override", re.compile(r"(?:^|\s)(?:system\s*:|new\s+instructions\s*:)", re.IGNORECASE)),
)


def generate_session_nonce(num_bytes: int = 16) -> str:
    """Generate a cryptographically random hex nonce unique to one investigation session."""
    return secrets.token_hex(num_bytes)


def sanitize_untrusted_text(text: str) -> str:
    """Remove abnormal control characters and escape spoofed untrusted_log_data XML tags."""
    cleaned = _CONTROL_CHARS_RE.sub("", text)
    cleaned = _SPOOFED_TAG_RE.sub(lambda m: f"&lt;{m.group(1)}&gt;", cleaned)
    return cleaned


def sanitize_tsv_cell(text: str) -> str:
    """Sanitize an untrusted TSV cell value so tabs/newlines cannot break columns or inject fake rows."""
    cleaned = sanitize_untrusted_text(text)
    return (
        cleaned.replace("\t", " ")
        .replace("\r", " ")
        .replace("\n", " ")
        .replace("\u2028", " ")
        .replace("\u2029", " ")
    )


def wrap_untrusted_log(data: Any, nonce: str) -> str:
    """Sanitize raw tool/log data and isolate it inside a session-nonce XML boundary."""
    if not nonce or not re.fullmatch(r"[0-9a-fA-F]{8,128}", nonce):
        raise ValueError("nonce must be a valid hex string (8-128 hex chars)")

    if isinstance(data, str):
        raw_text = data
    else:
        raw_text = json.dumps(data, ensure_ascii=False, sort_keys=True, default=str)

    sanitized = sanitize_untrusted_text(raw_text)
    return f'<untrusted_log_data nonce="{nonce}">\n{sanitized}\n</untrusted_log_data>'


def detect_injection_indicators(data: Any) -> list[str]:
    """Return list of matched prompt-injection indicator names for K4 telemetry logging."""
    text = data if isinstance(data, str) else json.dumps(data, ensure_ascii=False, default=str)
    return [name for name, pattern in _INJECTION_INDICATOR_PATTERNS if pattern.search(text)]
