"""Pure-Python 3-Profile LLM Router (local / api / hybrid) with Mock Mode & K1 JSONL audit logs."""

from __future__ import annotations

import json
import logging
import math
import os
import re
import time
import warnings
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from config.loader import load_dotenv, load_settings

VALID_PROFILES: frozenset[str] = frozenset({"local", "api", "hybrid"})
VALID_PROVIDERS: frozenset[str] = frozenset({"ollama", "openai_compat", "gemini"})
DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
DEFAULT_OPENAI_URL = "https://api.openai.com/v1"
DEFAULT_GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta"
VERIFIER_SLOW_PREFILL_WARN_TOKENS = 3500
DEFAULT_TRUNCATION_RETRIES = 2

logger = logging.getLogger(__name__)

_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", re.IGNORECASE | re.DOTALL)
_CODE_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)\s*```", re.IGNORECASE | re.DOTALL)


def _parse_bool(value: str | bool | None, default: bool = True) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _estimate_tokens(payload: Any) -> int:
    text = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False)
    return max(1, math.ceil(len(text) / 1.4))


def _env_nonempty(key: str) -> str | None:
    val = os.getenv(key)
    if val is None:
        return None
    stripped = val.strip()
    return stripped if stripped else None


def _is_local_base_url(url: str) -> bool:
    """Return True if base_url targets loopback (127.0.0.1 / localhost / ::1)."""
    try:
        host = (urlparse(url).hostname or "").strip().lower()
    except Exception:
        return False
    return host in {"127.0.0.1", "localhost", "::1"}


def extract_clean_json(text: str) -> str:
    """Strip <think>...</think> blocks, markdown code fences, and extract balanced JSON text."""
    cleaned = _THINK_BLOCK_RE.sub("", text).strip()
    # Handle unclosed leading <think> tag if model truncated thinking tag
    if "</think>" in cleaned.lower():
        idx = cleaned.lower().rfind("</think>")
        cleaned = cleaned[idx + len("</think>") :].strip()

    fence_match = _CODE_FENCE_RE.search(cleaned)
    if fence_match:
        cleaned = fence_match.group(1).strip()

    # If already clean JSON starting with { or [, try directly first
    if cleaned.startswith("{") or cleaned.startswith("["):
        try:
            json.loads(cleaned)
            return cleaned
        except json.JSONDecodeError:
            pass

    # Extract first balanced JSON object/array respecting string literals & escapes
    start_idx = -1
    open_ch = ""
    close_ch = ""
    for i, ch in enumerate(cleaned):
        if ch in "{[":
            start_idx = i
            open_ch = ch
            close_ch = "}" if ch == "{" else "]"
            break

    if start_idx == -1:
        return cleaned

    depth = 0
    in_string = False
    escape = False
    for i in range(start_idx, len(cleaned)):
        ch = cleaned[i]
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return cleaned[start_idx : i + 1].strip()

    return cleaned[start_idx:].strip()


def inline_json_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """Recursively inline all JSON Schema $ref pointers from $defs/definitions and remove $defs."""
    defs: dict[str, Any] = {}
    if isinstance(schema.get("$defs"), dict):
        defs.update(schema["$defs"])
    if isinstance(schema.get("definitions"), dict):
        defs.update(schema["definitions"])

    def _resolve(node: Any, seen_refs: frozenset[str]) -> Any:
        if isinstance(node, list):
            return [_resolve(item, seen_refs) for item in node]
        if not isinstance(node, dict):
            return node

        if "$ref" in node and isinstance(node["$ref"], str):
            ref_str = node["$ref"]
            ref_name = ref_str.rsplit("/", 1)[-1]
            if ref_name in defs and ref_name not in seen_refs:
                target = _resolve(defs[ref_name], seen_refs | {ref_name})
                if isinstance(target, dict):
                    merged = dict(target)
                    for k, v in node.items():
                        if k != "$ref":
                            merged[k] = _resolve(v, seen_refs)
                    return merged
                return target

        out: dict[str, Any] = {}
        for k, v in node.items():
            if k in {"$defs", "definitions"}:
                continue
            out[k] = _resolve(v, seen_refs)
        return out

    resolved = _resolve(schema, frozenset())
    return resolved if isinstance(resolved, dict) else dict(schema)


def parse_llm_json(raw_content: Any) -> dict[str, Any]:
    """Parse raw LLM content (dict or str with think/fence noise) into a JSON object dict."""
    if isinstance(raw_content, dict):
        return raw_content
    if not isinstance(raw_content, str):
        raise ValueError(f"Unexpected LLM message content type: {type(raw_content).__name__}")
    cleaned = extract_clean_json(raw_content)
    parsed = json.loads(cleaned)
    if not isinstance(parsed, dict):
        raise ValueError("LLM JSON response must decode to a JSON object")
    return parsed


class LLMOutputTruncatedError(ValueError):
    """The model hit its output token limit and the JSON it had written so far is not complete."""

    def __init__(self, raw_content: str, prompt_tokens: int, completion_tokens: int) -> None:
        super().__init__(
            f"LLM output was cut off after {completion_tokens} tokens before the JSON was complete"
        )
        self.raw_content = raw_content
        self.prompt_tokens = prompt_tokens
        self.completion_tokens = completion_tokens


class LLMContextOverflowError(httpx.HTTPStatusError):
    """The server refused the request because the prompt is larger than the model's context window."""

    def __init__(self, source: httpx.HTTPStatusError, prompt_tokens: int, num_ctx: int) -> None:
        super().__init__(
            f"Prompt of {prompt_tokens} tokens exceeds the {num_ctx}-token context window",
            request=source.request,
            response=source.response,
        )
        self.prompt_tokens = prompt_tokens
        self.num_ctx = num_ctx


def _as_context_overflow(exc: Exception) -> LLMContextOverflowError | None:
    """Recognise llama-server's structured "exceed_context_size_error" reply."""
    if not isinstance(exc, httpx.HTTPStatusError) or exc.response.status_code != 400:
        return None
    try:
        err = exc.response.json().get("error")
        if isinstance(err, dict) and err.get("type") == "exceed_context_size_error":
            return LLMContextOverflowError(
                exc, int(err.get("n_prompt_tokens") or 0), int(err.get("n_ctx") or 0)
            )
    except (ValueError, AttributeError, TypeError):
        pass
    return None


def _parse_or_raise_truncated(
    raw_content: Any,
    *,
    hit_limit: bool,
    prompt_tokens: int,
    completion_tokens: int,
) -> dict[str, Any]:
    """Parse LLM JSON; report a cut-off answer as such instead of as a generic JSON error."""
    try:
        return parse_llm_json(raw_content)
    except ValueError as exc:
        if hit_limit:
            raise LLMOutputTruncatedError(
                str(raw_content), prompt_tokens, completion_tokens
            ) from exc
        raise


def salvage_truncated_json(text: str) -> dict[str, Any] | None:
    """Keep only the list items and fields that were written completely before the cut-off.

    A half-written claim, action or string is dropped, never guessed.
    """
    start = text.find("{")
    if start < 0:
        return None
    body = text[start:]
    stack: list[str] = []
    in_string = escape = False
    # (position to cut at, closing brackets needed) at points where top-level data is complete
    safe: tuple[int, str] | None = None
    for i, ch in enumerate(body):
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            stack.append("}" if ch == "{" else "]")
        elif ch in "}]":
            if not stack or stack.pop() != ch:
                return None
            # Just finished an item of a top-level list, or a whole top-level value
            if stack == ["}", "]"] or stack == ["}"]:
                safe = (i + 1, "".join(reversed(stack)))
        elif ch == "," and stack == ["}"]:
            safe = (i, "}")
    if safe is None:
        return None
    try:
        parsed = json.loads(body[: safe[0]] + safe[1])
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) and parsed else None


@dataclass(frozen=True)
class RouteTarget:
    """Resolved backend target for a single LLM invocation."""

    profile: str
    provider: str
    model: str
    base_url: str
    api_key: str | None = None


class OllamaLLMClient:
    """3-profile LLM Router (local/api/hybrid) with full backward compatibility for OllamaLLMClient."""

    def __init__(
        self,
        base_url: str | None = None,
        mock_mode: bool | None = None,
        timeout_sec: float | None = None,
        log_dir: str | Path | None = None,
        env_path: str | Path | None = None,
        llm_profile: str | None = None,
        num_ctx: int | None = None,
        use_gbnf_schema: bool | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        load_dotenv(env_path=env_path, override=False)

        self.base_url: str = (
            base_url if base_url is not None else os.getenv("OLLAMA_BASE_URL", DEFAULT_OLLAMA_URL)
        ).rstrip("/")
        self.mock_mode: bool = (
            mock_mode
            if mock_mode is not None
            else _parse_bool(os.getenv("LLM_MOCK_MODE"), default=True)
        )
        self.llm_profile: str = (
            (llm_profile if llm_profile is not None else os.getenv("LLM_PROFILE", "local"))
            .strip()
            .lower()
        )
        if self.llm_profile not in VALID_PROFILES:
            raise ValueError(
                f"Invalid LLM_PROFILE={self.llm_profile!r}; expected one of {sorted(VALID_PROFILES)}"
            )
        cfg = load_settings()
        self.timeout_sec: float = (
            float(timeout_sec)
            if timeout_sec is not None
            else float(os.getenv("LLM_TIMEOUT_SEC", str(cfg.llm_timeout_sec)))
        )
        env_num_ctx = _env_nonempty("OLLAMA_NUM_CTX")
        self.num_ctx: int | None = (
            int(num_ctx)
            if num_ctx is not None
            else (int(env_num_ctx) if env_num_ctx is not None else None)
        )

        fallback_shared_ctx = (
            int(num_ctx)
            if num_ctx is not None
            else (int(env_num_ctx) if env_num_ctx is not None else cfg.ollama_num_ctx)
        )
        self.num_ctx_by_role: dict[str, int] = {
            "agent": int(
                _env_nonempty("OLLAMA_NUM_CTX_AGENT")
                or (int(num_ctx) if num_ctx is not None else (int(env_num_ctx) if env_num_ctx is not None else cfg.ollama_num_ctx_agent))
            ),
            "triage": int(
                _env_nonempty("OLLAMA_NUM_CTX_TRIAGE")
                or (int(num_ctx) if num_ctx is not None else (int(env_num_ctx) if env_num_ctx is not None else cfg.ollama_num_ctx_triage))
            ),
            "verifier": int(
                _env_nonempty("OLLAMA_NUM_CTX_VERIFIER")
                or (int(num_ctx) if num_ctx is not None else cfg.ollama_num_ctx_verifier)
            ),
        }
        self._fallback_shared_ctx: int = fallback_shared_ctx
        self.verifier_ctx_escalate_tokens: int = int(
            _env_nonempty("OLLAMA_VERIFIER_CTX_ESCALATE_TOKENS")
            or cfg.ollama_verifier_ctx_escalate_tokens
        )
        self.use_gbnf_schema: bool = (
            use_gbnf_schema
            if use_gbnf_schema is not None
            else _parse_bool(_env_nonempty("OLLAMA_USE_GBNF_SCHEMA"), default=cfg.ollama_use_gbnf_schema)
        )
        self.num_predict_by_role: dict[str, int] = {
            "agent": int(_env_nonempty("OLLAMA_NUM_PREDICT_AGENT") or cfg.ollama_num_predict_agent),
            "verifier": int(
                _env_nonempty("OLLAMA_NUM_PREDICT_VERIFIER") or cfg.ollama_num_predict_verifier
            ),
            "triage": int(
                _env_nonempty("OLLAMA_NUM_PREDICT_TRIAGE") or cfg.ollama_num_predict_triage
            ),
        }
        self.truncation_retries: int = max(
            0, int(_env_nonempty("LLM_TRUNCATION_RETRIES") or DEFAULT_TRUNCATION_RETRIES)
        )
        self.config_warnings: list[str] = []
        self._check_same_model_ctx_mismatch()

        self.transport: httpx.BaseTransport | None = transport
        self._http_client: httpx.Client | None = None

        resolved_log_dir = log_dir if log_dir is not None else os.getenv("LOG_DIR", "logs")
        self.log_dir: Path = Path(resolved_log_dir)
        self.log_file: Path = self.log_dir / "llm_calls.jsonl"

    def _check_same_model_ctx_mismatch(self) -> None:
        """Warn if triage shares the same Ollama model as agent but configures a different num_ctx (runner reload risk)."""
        agent_route = self.resolve_route(role="agent")
        triage_route = self.resolve_route(role="triage")
        if (
            agent_route.provider == "ollama"
            and triage_route.provider == "ollama"
            and agent_route.model == triage_route.model
            and self.num_ctx_by_role["agent"] != self.num_ctx_by_role["triage"]
        ):
            msg = (
                f"Ollama runner reload warning: triage and agent share model '{agent_route.model}' "
                f"but use different num_ctx (agent={self.num_ctx_by_role['agent']}, "
                f"triage={self.num_ctx_by_role['triage']}). Align ollama_num_ctx_triage with ollama_num_ctx_agent."
            )
            self.config_warnings.append(msg)
            warnings.warn(msg, UserWarning, stacklevel=3)

    def resolve_num_ctx(
        self,
        role: str,
        messages: list[dict[str, Any]] | None = None,
        override_num_ctx: int | None = None,
    ) -> tuple[int, bool]:
        """Resolve role-based num_ctx with conservative auto-escalation (4096 -> 8192 -> 16384) for verifier."""
        if override_num_ctx is not None:
            return int(override_num_ctx), False

        role_key = role.strip().lower() if role else "agent"
        base_ctx = self.num_ctx_by_role.get(role_key, self._fallback_shared_ctx)
        if role_key != "verifier":
            return base_ctx, False

        est_tokens = _estimate_tokens(messages or [])
        if est_tokens > VERIFIER_SLOW_PREFILL_WARN_TOKENS:
            logger.warning(
                "Verifier estimated prompt tokens (%d) > %d; CPU prefill on local Ollama may be slow.",
                est_tokens,
                VERIFIER_SLOW_PREFILL_WARN_TOKENS,
            )

        threshold = self.verifier_ctx_escalate_tokens
        if base_ctx <= 4096:
            low_thresh = min(threshold, 3200)
            if est_tokens <= low_thresh:
                return base_ctx, False
            if est_tokens <= max(threshold, 6400):
                return 8192, True
            return 16384, True
        if base_ctx <= 8192 and est_tokens > threshold:
            return 16384, True
        return base_ctx, False

    def __enter__(self) -> OllamaLLMClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        """Close the persistent Keep-Alive httpx.Client if open."""
        if self._http_client is not None:
            if hasattr(self._http_client, "close"):
                self._http_client.close()
            self._http_client = None

    def resolve_num_predict(self, *, role: str, override: int | None = None) -> int:
        if override is not None:
            return int(override)
        return self.num_predict_by_role.get(role.strip().lower(), self.num_predict_by_role["agent"])

    def resolve_route(self, *, role: str, model: str | None = None) -> RouteTarget:
        """Resolve (provider, model, base_url, api_key) for a role under active LLM_PROFILE."""
        role_key = role.strip().upper() if role else "AGENT"
        if role_key not in {"AGENT", "VERIFIER", "TRIAGE"}:
            role_key = "AGENT"

        profile = self.llm_profile
        prefix = profile.upper()  # LOCAL | API | HYBRID

        if profile == "local":
            provider = "ollama"
        elif profile == "api":
            provider = (_env_nonempty(f"API_{role_key}_PROVIDER") or "openai_compat").lower()
        else:  # hybrid
            provider = (_env_nonempty(f"HYBRID_{role_key}_PROVIDER") or "ollama").lower()

        if provider not in VALID_PROVIDERS:
            raise ValueError(
                f"Unsupported provider {provider!r} for profile={profile}, role={role_key}. "
                f"Expected one of {sorted(VALID_PROVIDERS)}."
            )

        # Model precedence: profile+role env -> passed model arg -> legacy role env -> default
        profile_model = _env_nonempty(f"{prefix}_{role_key}_MODEL")
        legacy_model = _env_nonempty(f"{role_key}_MODEL") or _env_nonempty("AGENT_MODEL")
        resolved_model = profile_model or (model.strip() if model else None) or legacy_model or "qwen3.6:35b-a3b"

        # Base URL & API key with optional per-role overrides
        role_base_url = _env_nonempty(f"{prefix}_{role_key}_BASE_URL")
        role_api_key = _env_nonempty(f"{prefix}_{role_key}_API_KEY")

        if provider == "ollama":
            base_url = (role_base_url or self.base_url or DEFAULT_OLLAMA_URL).rstrip("/")
            api_key = role_api_key
        elif provider == "openai_compat":
            base_url = (
                role_base_url or _env_nonempty("OPENAI_BASE_URL") or DEFAULT_OPENAI_URL
            ).rstrip("/")
            api_key = role_api_key or _env_nonempty("OPENAI_API_KEY")
        else:  # gemini
            base_url = (
                role_base_url or _env_nonempty("GEMINI_BASE_URL") or DEFAULT_GEMINI_URL
            ).rstrip("/")
            api_key = role_api_key or _env_nonempty("GEMINI_API_KEY")

        return RouteTarget(
            profile=profile,
            provider=provider,
            model=resolved_model,
            base_url=base_url,
            api_key=api_key,
        )

    def _get_http_client(self) -> httpx.Client:
        """Return a persistent httpx.Client instance for HTTP Keep-Alive connection pooling."""
        if self._http_client is None or getattr(self._http_client, "is_closed", False):
            if self.transport is not None:
                self._http_client = httpx.Client(
                    timeout=self.timeout_sec,
                    transport=self.transport,
                )
            else:
                self._http_client = httpx.Client(timeout=self.timeout_sec)
        return self._http_client

    def chat(
        self,
        model: str | None = None,
        messages: list[dict[str, Any]] | None = None,
        temperature: float = 0.0,
        json_schema: dict[str, Any] | None = None,
        think: bool = False,
        role: str = "agent",
        cache_hit: bool = False,
        votes: int | None = None,
        expect_json: bool = True,
        num_predict: int | None = None,
        num_ctx: int | None = None,
    ) -> dict[str, Any]:
        """Route a chat request to Mock or active backend (ollama / openai_compat / gemini)."""
        msg_list = list(messages or [])
        resolved_num_predict = self.resolve_num_predict(role=role, override=num_predict)
        num_ctx_used, num_ctx_escalated = self.resolve_num_ctx(
            role=role,
            messages=msg_list,
            override_num_ctx=num_ctx,
        )
        est_prompt_tokens = _estimate_tokens(msg_list)
        slow_prefill_warning = (
            role.strip().lower() == "verifier"
            and est_prompt_tokens > VERIFIER_SLOW_PREFILL_WARN_TOKENS
        )
        start = time.perf_counter()

        timings_info: dict[str, Any] | None = None
        if self.mock_mode:
            provider = "mock"
            resolved_model = model or _env_nonempty("AGENT_MODEL") or "mock-model"
            result = self._build_mock_response(role=role, messages=msg_list)
            prompt_tokens = est_prompt_tokens
            completion_tokens = _estimate_tokens(result)
        else:
            route = self.resolve_route(role=role, model=model)
            provider = route.provider
            resolved_model = route.model

            def _log_failed_attempt(**extra: Any) -> None:
                self._append_log(
                    role=role,
                    model=resolved_model,
                    temperature=temperature,
                    latency_ms=round((time.perf_counter() - start) * 1000.0, 2),
                    mock_mode=self.mock_mode,
                    llm_profile=self.llm_profile,
                    provider=provider,
                    num_predict=resolved_num_predict,
                    num_ctx_used=num_ctx_used,
                    num_ctx_escalated=num_ctx_escalated,
                    use_gbnf_schema=self.use_gbnf_schema,
                    response={},
                    params={"think": think, "has_json_schema": json_schema is not None},
                    cache_hit=cache_hit,
                    votes=votes,
                    estimated_prompt_tokens=est_prompt_tokens,
                    slow_prefill_warning=slow_prefill_warning,
                    **extra,
                )

            retries_left = self.truncation_retries
            try:
                while True:
                    try:
                        result, prompt_tokens, completion_tokens, timings_info = self._call_provider(
                            route=route,
                            messages=msg_list,
                            temperature=temperature,
                            json_schema=json_schema,
                            think=think,
                            expect_json=expect_json,
                            num_predict=resolved_num_predict,
                            num_ctx_used=num_ctx_used,
                        )
                        break
                    except LLMOutputTruncatedError as exc:
                        # Only answers that used to crash the run reach this branch, so calls that
                        # already fit the configured limit behave exactly as before.
                        elapsed = time.perf_counter() - start
                        _log_failed_attempt(
                            prompt_tokens=exc.prompt_tokens,
                            completion_tokens=exc.completion_tokens,
                            status="truncated",
                            error_type=type(exc).__name__,
                            error_message=str(exc),
                        )
                        next_limit = self._next_num_predict(
                            resolved_num_predict, exc.prompt_tokens, num_ctx_used, elapsed
                        )
                        if retries_left > 0 and next_limit is not None:
                            logger.warning(
                                "%s answer cut off at %d tokens; asking again with a limit of %d.",
                                role, resolved_num_predict, next_limit,
                            )
                            retries_left -= 1
                            resolved_num_predict = next_limit
                            start = time.perf_counter()
                            continue
                        return self._degraded_result(role=role, exc=exc)
            except (httpx.ReadTimeout, httpx.HTTPStatusError, httpx.HTTPError) as exc:
                http_status: int | None = None
                err_msg = str(exc)
                if isinstance(exc, httpx.HTTPStatusError) and exc.response is not None:
                    http_status = exc.response.status_code
                    err_msg = exc.response.text or err_msg
                _log_failed_attempt(
                    prompt_tokens=est_prompt_tokens,
                    completion_tokens=0,
                    status="error",
                    error_type=type(exc).__name__,
                    http_status=http_status,
                    error_message=err_msg[:300],
                )
                overflow = _as_context_overflow(exc)
                if overflow is None:
                    raise
                if role.strip().lower() == "verifier":
                    return self._uncertain_verdict("Cited logs are too large for the verifier model.")
                raise overflow from exc
            except json.JSONDecodeError as exc:
                _log_failed_attempt(
                    prompt_tokens=est_prompt_tokens,
                    completion_tokens=0,
                    status="error",
                    error_type=type(exc).__name__,
                    error_message=str(exc)[:300],
                )
                raise

        latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
        self._append_log(
            role=role,
            model=resolved_model,
            temperature=temperature,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            latency_ms=latency_ms,
            mock_mode=self.mock_mode,
            llm_profile=self.llm_profile,
            provider=provider,
            num_predict=resolved_num_predict,
            num_ctx_used=num_ctx_used,
            num_ctx_escalated=num_ctx_escalated,
            use_gbnf_schema=self.use_gbnf_schema,
            response=result,
            params={"think": think, "has_json_schema": json_schema is not None},
            cache_hit=cache_hit,
            votes=votes,
            status="ok",
            estimated_prompt_tokens=est_prompt_tokens,
            slow_prefill_warning=slow_prefill_warning,
            timings=timings_info,
        )
        return result

    def _next_num_predict(
        self, current: int, prompt_tokens: int, num_ctx: int, elapsed_sec: float
    ) -> int | None:
        """Double the output limit if the context window and the HTTP timeout still allow it."""
        doubled = min(current * 2, num_ctx - prompt_tokens - 64)
        if doubled <= current:
            return None
        if elapsed_sec * (doubled / current) > self.timeout_sec * 0.9:
            return None
        return doubled

    @staticmethod
    def _uncertain_verdict(reason: str) -> dict[str, Any]:
        return {
            "label": "uncertain",
            "confidence_level": "low",
            "reason": reason,
            "actual_values": {},
        }

    def _degraded_result(self, *, role: str, exc: LLMOutputTruncatedError) -> dict[str, Any]:
        """Last resort once retries are used up: keep complete items, and say that some are missing."""
        if role.strip().lower() == "verifier":
            # A partial verdict must never count as evidence; "uncertain" sends it to an analyst.
            return self._uncertain_verdict("Verifier answer was cut off by the output token limit.")
        salvaged = salvage_truncated_json(exc.raw_content)
        if salvaged is None:
            raise exc
        logger.warning("%s answer still cut off; continuing with its complete items only.", role)
        return {**salvaged, "output_truncated": True}

    def _call_provider(
        self,
        *,
        route: RouteTarget,
        messages: list[dict[str, Any]],
        temperature: float,
        json_schema: dict[str, Any] | None,
        think: bool,
        expect_json: bool,
        num_predict: int,
        num_ctx_used: int,
    ) -> tuple[dict[str, Any], int, int, dict[str, Any] | None]:
        """Dispatch one request to the resolved backend."""
        if route.provider == "ollama":
            return (
                *self._call_ollama(
                    route=route,
                    messages=messages,
                    temperature=temperature,
                    json_schema=json_schema,
                    think=think,
                    expect_json=expect_json,
                    num_predict=num_predict,
                    num_ctx_used=num_ctx_used,
                ),
                None,
            )
        if route.provider == "openai_compat":
            return self._call_openai_compat(
                route=route,
                messages=messages,
                temperature=temperature,
                json_schema=json_schema,
                think=think,
                expect_json=expect_json,
                num_predict=num_predict,
            )
        return (
            *self._call_gemini(
                route=route,
                messages=messages,
                temperature=temperature,
                expect_json=expect_json,
                num_predict=num_predict,
            ),
            None,
        )

    def _call_ollama(
        self,
        *,
        route: RouteTarget,
        messages: list[dict[str, Any]],
        temperature: float,
        json_schema: dict[str, Any] | None,
        think: bool,
        expect_json: bool,
        num_predict: int,
        num_ctx_used: int,
    ) -> tuple[dict[str, Any], int, int]:
        options: dict[str, Any] = {
            "temperature": temperature,
            "num_predict": num_predict,
            "num_ctx": num_ctx_used,
        }

        resolved_format: Any
        if isinstance(json_schema, dict) and self.use_gbnf_schema:
            resolved_format = inline_json_schema(json_schema)
        elif expect_json:
            resolved_format = "json"
        else:
            resolved_format = None

        payload: dict[str, Any] = {
            "model": route.model,
            "messages": messages,
            "stream": False,
            "think": think,
            "format": resolved_format,
            "options": options,
        }
        if payload["format"] is None:
            payload.pop("format")

        url = f"{route.base_url}/api/chat"
        client = self._get_http_client()
        response = client.post(url, json=payload)
        response.raise_for_status()
        data = response.json()

        raw_content = data.get("message", {}).get("content", "")
        parsed = _parse_or_raise_truncated(
            raw_content,
            hit_limit=data.get("done_reason") == "length",
            prompt_tokens=int(data.get("prompt_eval_count") or _estimate_tokens(messages)),
            completion_tokens=int(data.get("eval_count") or num_predict),
        )
        prompt_tokens = int(data.get("prompt_eval_count") or _estimate_tokens(messages))
        completion_tokens = int(data.get("eval_count") or _estimate_tokens(parsed))
        return parsed, prompt_tokens, completion_tokens

    def _call_openai_compat(
        self,
        *,
        route: RouteTarget,
        messages: list[dict[str, Any]],
        temperature: float,
        json_schema: dict[str, Any] | None = None,
        think: bool = False,
        expect_json: bool = True,
        num_predict: int = 1024,
    ) -> tuple[dict[str, Any], int, int, dict[str, Any] | None]:
        is_local = _is_local_base_url(route.base_url)
        if not route.api_key and not is_local:
            raise ValueError(
                f"Missing API key for openai_compat provider (profile={route.profile}, model={route.model})"
            )

        payload: dict[str, Any] = {
            "model": route.model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": num_predict,
        }
        if isinstance(json_schema, dict) and self.use_gbnf_schema:
            payload["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": "soc_schema",
                    "strict": True,
                    "schema": inline_json_schema(json_schema),
                },
            }
        elif expect_json:
            payload["response_format"] = {"type": "json_object"}

        if think is False:
            payload["chat_template_kwargs"] = {"enable_thinking": False}

        url = f"{route.base_url}/chat/completions"
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if route.api_key:
            headers["Authorization"] = f"Bearer {route.api_key}"

        client = self._get_http_client()
        response = client.post(url, json=payload, headers=headers)
        response.raise_for_status()
        data = response.json()

        choices = data.get("choices") or []
        raw_content = choices[0].get("message", {}).get("content", "") if choices else ""
        raw_usage = data.get("usage") or {}
        parsed = _parse_or_raise_truncated(
            raw_content,
            hit_limit=bool(choices) and choices[0].get("finish_reason") == "length",
            prompt_tokens=int(raw_usage.get("prompt_tokens") or _estimate_tokens(messages)),
            completion_tokens=int(raw_usage.get("completion_tokens") or num_predict),
        )

        raw_timings = data.get("timings")
        timings_info: dict[str, Any] | None = None
        if isinstance(raw_timings, dict):
            extracted: dict[str, Any] = {}
            for key in (
                "prompt_n",
                "prompt_ms",
                "prompt_per_second",
                "predicted_n",
                "predicted_ms",
                "predicted_per_second",
                "cache_n",
            ):
                if raw_timings.get(key) is not None:
                    extracted[key] = raw_timings[key]
            if extracted:
                timings_info = extracted

        usage = data.get("usage") or {}
        timings_prompt_total = (
            int(raw_timings.get("cache_n") or 0) + int(raw_timings.get("prompt_n") or 0)
            if isinstance(raw_timings, dict)
            else 0
        )
        timings_pred_total = (
            int(raw_timings.get("predicted_n") or 0) if isinstance(raw_timings, dict) else 0
        )
        prompt_tokens = int(
            usage.get("prompt_tokens") or timings_prompt_total or _estimate_tokens(messages)
        )
        completion_tokens = int(
            usage.get("completion_tokens") or timings_pred_total or _estimate_tokens(parsed)
        )
        return parsed, prompt_tokens, completion_tokens, timings_info

    def _call_gemini(
        self,
        *,
        route: RouteTarget,
        messages: list[dict[str, Any]],
        temperature: float,
        expect_json: bool,
        num_predict: int,
    ) -> tuple[dict[str, Any], int, int]:
        if not route.api_key:
            raise ValueError(
                f"Missing API key for gemini provider (profile={route.profile}, model={route.model})"
            )

        system_parts: list[dict[str, str]] = []
        contents: list[dict[str, Any]] = []
        for msg in messages:
            msg_role = str(msg.get("role", "user")).lower()
            text = str(msg.get("content", ""))
            if msg_role == "system":
                system_parts.append({"text": text})
            else:
                gem_role = "model" if msg_role == "assistant" else "user"
                contents.append({"role": gem_role, "parts": [{"text": text}]})

        gen_cfg: dict[str, Any] = {
            "temperature": temperature,
            "maxOutputTokens": num_predict,
        }
        if expect_json:
            gen_cfg["responseMimeType"] = "application/json"

        payload: dict[str, Any] = {
            "contents": contents or [{"role": "user", "parts": [{"text": ""}]}],
            "generationConfig": gen_cfg,
        }
        if system_parts:
            payload["systemInstruction"] = {"parts": system_parts}

        url = f"{route.base_url}/models/{route.model}:generateContent"
        headers = {"x-goog-api-key": route.api_key, "Content-Type": "application/json"}
        client = self._get_http_client()
        response = client.post(url, json=payload, headers=headers)
        response.raise_for_status()
        data = response.json()

        candidates = data.get("candidates") or []
        parts = candidates[0].get("content", {}).get("parts", []) if candidates else []
        raw_content = "".join(str(p.get("text", "")) for p in parts if isinstance(p, dict))
        usage = data.get("usageMetadata") or {}
        parsed = _parse_or_raise_truncated(
            raw_content,
            hit_limit=bool(candidates) and candidates[0].get("finishReason") == "MAX_TOKENS",
            prompt_tokens=int(usage.get("promptTokenCount") or _estimate_tokens(messages)),
            completion_tokens=int(usage.get("candidatesTokenCount") or num_predict),
        )

        prompt_tokens = int(usage.get("promptTokenCount") or _estimate_tokens(messages))
        completion_tokens = int(usage.get("candidatesTokenCount") or _estimate_tokens(parsed))
        return parsed, prompt_tokens, completion_tokens

    def _build_mock_response(
        self,
        role: str,
        messages: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Generate structured mock JSON compatible with Phase 1-5 contracts."""
        user_prompt = " ".join(
            str(m.get("content", "")) for m in messages if m.get("role") == "user"
        ).lower()

        if role == "agent":
            return {
                "status": "final",
                "tool_calls": [],
                "claims": [
                    {
                        "claim_id": "C-MOCK-001",
                        "type": "fact",
                        "subtype": "process_execution",
                        "text": "Mock finding: powershell.exe executed encoded command on ws01.",
                        "fields": {
                            "host.name": "ws01",
                            "process.name": "powershell.exe",
                            "user.name": "j.doe",
                        },
                        "evidence": [
                            {
                                "index": "logs-endpoint.events.process-default",
                                "log_id": "mock-log-001",
                                "quotes": {
                                    "host.name": "ws01",
                                    "process.name": "powershell.exe",
                                },
                            }
                        ],
                        "verification": {},
                    }
                ],
                "summary": "Mock agent investigation completed without external LLM call.",
            }

        if role == "verifier":
            is_contradicted = "contradict" in user_prompt
            label = "contradicted" if is_contradicted else "supported"
            return {
                "label": label,
                "confidence": "high",
                "confidence_level": "high",
                "reason": (
                    "Mock verifier detected contradiction in prompt context."
                    if is_contradicted
                    else "Mock verifier confirmed claim matches provided evidence."
                ),
                "actual_values": {},
            }

        if role == "triage":
            return {
                "severity": "high",
                "summary": "Mock triage summary for correlated attack chain.",
                "unverified_claims": [],
                "recommended_actions": [
                    {
                        "action_id": "ACT-MOCK-001",
                        "type": "isolate_host",
                        "tier": 2,
                        "target": "ws01",
                        "based_on": ["C-MOCK-001"],
                        "requires_approval": True,
                        "status": "pending_analyst",
                    }
                ],
            }

        return {
            "role": role,
            "status": "ok",
            "mock": True,
        }

    def _append_log(
        self,
        *,
        role: str,
        model: str,
        temperature: float,
        prompt_tokens: int,
        completion_tokens: int,
        latency_ms: float,
        mock_mode: bool,
        llm_profile: str,
        provider: str,
        num_predict: int,
        num_ctx_used: int,
        num_ctx_escalated: bool,
        use_gbnf_schema: bool,
        response: dict[str, Any],
        params: dict[str, Any],
        cache_hit: bool,
        votes: int | None,
        status: str = "ok",
        error_type: str | None = None,
        http_status: int | None = None,
        error_message: str | None = None,
        estimated_prompt_tokens: int | None = None,
        slow_prefill_warning: bool = False,
        timings: dict[str, Any] | None = None,
    ) -> None:
        self.log_dir.mkdir(parents=True, exist_ok=True)
        serialized = json.dumps(response, ensure_ascii=False)
        record: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "status": status,
            "role": role,
            "model": model,
            "llm_profile": llm_profile,
            "provider": provider,
            "temperature": temperature,
            "num_predict": num_predict,
            "num_ctx_used": num_ctx_used,
            "num_ctx_escalated": num_ctx_escalated,
            "use_gbnf_schema": use_gbnf_schema,
            "prompt_tokens": prompt_tokens,
            "estimated_prompt_tokens": (
                estimated_prompt_tokens if estimated_prompt_tokens is not None else prompt_tokens
            ),
            "completion_tokens": completion_tokens,
            "latency_ms": latency_ms,
            "mock_mode": mock_mode,
            "response_preview": serialized[:300],
            "params": params,
            "cache_hit": cache_hit,
            "votes": votes,
            "slow_prefill_warning": slow_prefill_warning,
        }
        if timings:
            record["timings"] = timings
            for tkey in ("prompt_ms", "predicted_ms", "prompt_per_second", "predicted_per_second", "cache_n"):
                if tkey in timings:
                    record[tkey] = timings[tkey]
        if error_type is not None:
            record["error_type"] = error_type
        if http_status is not None:
            record["http_status"] = http_status
        if error_message is not None:
            record["error_message"] = error_message
        with self.log_file.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")


# Alias for clarity when importing as a multi-provider router
LLMRouterClient = OllamaLLMClient
