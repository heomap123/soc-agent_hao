# Implementation Report — Phase 09 (Role-based `num_ctx`, Artifact-Hashed Cache, GBNF Switch & K1 Telemetry)

> **Ngày lập báo cáo:** 2026-12-25  
> **Phạm vi:** `F-02` (P0), `F-04` / `EVO-13a` (P1), `F-08` / `EVO-13b` (P2), `EVO-12` (modified), `EVO-14` (chỉ phần telemetry; KHÔNG thêm rule Sigma-Lite mới)  
> **Trạng thái xác minh tổng quát:** `VERIFIED_MOCK` (**69 passed, 0 failed** offline; các chỉ số hiệu năng/RAM thực tế trên ASUS NUC 13 Pro là `UNMEASURED`).

---

## 1. Tóm tắt Hạng mục đã Triển khai

1. **Cấu hình `num_ctx` theo vai trò & Công tắc GBNF (`config/settings.yaml`, `config/loader.py`, `.env.example`):**
   - Giữ nguyên `ollama_num_ctx: 16384`.
   - Bổ sung: `ollama_num_ctx_agent: 16384`, `ollama_num_ctx_triage: 16384` (bằng `agent` để tránh Ollama reload runner giữa Bước 3 và Bước 6 khi dùng chung `qwen3.6:35b-a3b`), `ollama_num_ctx_verifier: 4096`, `ollama_verifier_ctx_escalate_tokens: 3200`, `ollama_use_gbnf_schema: true`.
2. **Role-based `num_ctx`, Auto-Escalation & Logging K1 (`agent/llm_client.py`):**
   - Bổ sung `resolve_num_ctx(role, messages, override_num_ctx=None) -> tuple[int, bool]`: giữ nguyên `agent=16384`, `triage=16384`; tự động nâng bảo thủ cho `verifier` (`4096 -> 8192 -> 16384`) khi prompt ước lượng vượt `ollama_verifier_ctx_escalate_tokens` (`3200` / `6400`).
   - Bổ sung `_check_same_model_ctx_mismatch()` phát `UserWarning` (và lưu `self.config_warnings`) nếu `triage` trùng model Ollama với `agent` nhưng khác `num_ctx`.
   - Tôn trọng `self.use_gbnf_schema` (`ollama_use_gbnf_schema`): khi `False` fallback sang `format="json"` ngay cả khi có `json_schema`.
   - Ghi thêm 3 trường vào `logs/llm_calls.jsonl`: `num_ctx_used`, `num_ctx_escalated`, `use_gbnf_schema`.
3. **Artifact-Hashed SQLite Cache Key (`verify/cache.py`, `verify/l2_llm.py` — `F-04` / `EVO-13a`):**
   - Thêm `compute_artifact_hash(prompt_ver, verifier_prompt, provider, model, use_gbnf_schema, mitre_entry)` đưa vào khóa SHA-256 của `build_cache_key()`.
   - Sửa đổi 1 mục MITRE (ví dụ `T1059.001`) chỉ làm miss cache cho kỹ thuật đó trong khi các kỹ thuật khác (`T1003.001`) vẫn hit cache; giữ nguyên lược đồ bảng `verifier_cache` để mở an toàn các tệp `verifier_cache.db` cũ.
4. **Telemetry K1 Cold vs. Warm & Sigma-Lite / Quote Match Mode (`eval/metrics/chain_metrics.py`, `agent/loop.py`, `eval/harness.py` — `EVO-14` telemetry only):**
   - Trong `compute_cost_metrics_K1()`: tách `cold_run_latency_ms` vs `warm_cache_latency_ms`; bổ sung `sigma_lite_stats` (`technique_claims_total`, `sigma_lite_handled`, `sigma_lite_supported`, `sigma_lite_contradicted`, `sigma_lite_coverage`, `sigma_lite_abstention_rate`) và `quote_match_mode_counts` (`raw`, `sanitized_projection`, `none`).
   - Ghi `quote_match_mode` vào `paired_log["verified_claims_cf4"]` và xuất `sigma_lite_stats` + `quote_match_mode_counts` trong kết quả tóm tắt của `eval/harness.py` (không đụng `blind_labeling_package.jsonl`).
5. **Đồng bộ `scripts/bench_ollama_nuc.py` (`F-02`):**
   - Đọc mặc định `agent_num_ctx=16384` và `verifier_num_ctx=4096` trực tiếp từ `config/loader.py::load_settings()`.
   - Hỗ trợ `--agent-num-ctx`, `--verifier-num-ctx`, `--threads` (vd: `4,6,8,12`), `--compare-gbnf` / `--no-compare-gbnf`, `--dry-run`.

---

## 2. Danh sách File Sửa đổi / Tạo mới & `git diff --stat`

```text
 .env.example                  |   5 +
 agent/llm_client.py           | 104 +++++++++++++++++++-
 agent/loop.py                 |   1 +
 config/loader.py              |   5 +
 config/settings.yaml          |   5 +
 eval/harness.py               |  12 +++
 eval/metrics/chain_metrics.py |  97 ++++++++++++++++++-
 scripts/bench_ollama_nuc.py   | 218 +++++++++++++++++++++++++++++++++---------
 verify/cache.py               |  26 ++++-
 verify/l2_llm.py              |  24 +++++
 10 files changed, 443 insertions(+), 54 deletions(-)
```
*Tệp tạo mới:* `tests/test_phase9.py`, `docs/project-evolution/implementation-reports/PHASE_09_REPORT.md`.  
*Tệp giữ nguyên tuyệt đối (không chạm):* `verify/l2_rules.py`, `agent/prompts.py`, `tools/sandbox.py`, `config/attack_offline.json`, `eval/labeling/blind_label_ui.py`.

---

## 3. Bảng Đối chiếu Acceptance Criteria

| AC | Tiêu chí | Kết quả | Nhãn xác minh | Test kiểm chứng |
| :---: | :--- | :---: | :---: | :--- |
| AC-1 | `num_ctx` theo vai trò (`agent=16384`, `triage=16384`, `verifier=4096`) + auto-escalation (`4096 -> 8192 -> 16384`) qua `httpx.MockTransport` và ghi log `num_ctx_used`, `num_ctx_escalated`. | **PASS** | `VERIFIED_MOCK` | `test_role_based_num_ctx_and_verifier_auto_escalation_via_mock_transport` |
| AC-2 | Cảnh báo `UserWarning` khi `triage` trùng model Ollama với `agent` nhưng khác `num_ctx`; không cảnh báo khi đồng nhất `16384`. | **PASS** | `VERIFIED_MOCK` | `test_same_model_triage_agent_num_ctx_mismatch_emits_warning` |
| AC-3 | Công tắc `ollama_use_gbnf_schema` điều khiển `format` (inlined JSON Schema vs `"json"`) và ghi `use_gbnf_schema` vào K1 JSONL. | **PASS** | `VERIFIED_MOCK` | `test_gbnf_schema_toggle_controls_ollama_format_and_k1_log` |
| AC-4 | Artifact-hashed SQLite cache invalidate đúng phạm vi theo MITRE entry, prompt, provider, model, GBNF và mở an toàn `verifier_cache.db` cũ. | **PASS** | `VERIFIED_MOCK` | `test_artifact_hashed_cache_scoped_mitre_prompt_provider_model_and_legacy_db_compat` |
| AC-5 | K1 tách `cold_run_latency_ms` vs `warm_cache_latency_ms`; thống kê đủ `sigma_lite_stats` và `quote_match_mode_counts`; không thêm rule Sigma-Lite mới. | **PASS** | `VERIFIED_MOCK` | `test_k1_cold_vs_warm_latency_and_sigma_lite_and_quote_match_mode_telemetry` |
| AC-6 | `bench_ollama_nuc.py --dry-run` đọc mặc định `16384`/`4096` từ `settings.yaml`, hỗ trợ `--threads`, `--compare-gbnf`, toàn bộ `pytest -v` pass 100%. | **PASS** | `VERIFIED_MOCK` | `test_bench_ollama_nuc_reads_settings_defaults_and_supports_threads_and_compare_gbnf` + 69/69 tests |

---

## 4. Output Thực tế các Lệnh Kiểm chứng

### 4.1 `.\.venv\Scripts\python.exe scripts/bench_ollama_nuc.py --dry-run`
```json
{
  "dry_run": true,
  "base_url": "http://127.0.0.1:11434",
  "agent_model": "qwen3.6:35b-a3b",
  "verifier_model": "gemma4:26b",
  "num_ctx": 16384,
  "agent_num_ctx": 16384,
  "verifier_num_ctx": 4096,
  "interleaved": {
    "agent": {
      "prompt_eval_count": 256,
      "eval_count": 64,
      "prompt_eval_duration_ms": 150.0,
      "eval_duration_ms": 2800.0,
      "total_duration_ms": 2980.0,
      "wall_ms": 1.0,
      "prompt_eval_rate_tok_s": 1706.67,
      "eval_rate_tok_s": 22.86,
      "num_ctx": 16384
    },
    "verifier": {
      "prompt_eval_count": 256,
      "eval_count": 64,
      "prompt_eval_duration_ms": 150.0,
      "eval_duration_ms": 2800.0,
      "total_duration_ms": 2980.0,
      "wall_ms": 1.0,
      "prompt_eval_rate_tok_s": 1706.67,
      "eval_rate_tok_s": 22.86,
      "num_ctx": 4096
    }
  },
  "thread_sweep": [],
  "format_comparison": {
    "enabled": true,
    "schema_checks": {
      "has_anyOf": true,
      "has_additionalProperties_false": true,
      "has_defs_or_ref": false
    },
    "format_json": {
      "prompt_eval_count": 256,
      "eval_count": 64,
      "prompt_eval_duration_ms": 150.0,
      "eval_duration_ms": 2800.0,
      "total_duration_ms": 2980.0,
      "wall_ms": 1.0,
      "prompt_eval_rate_tok_s": 1706.67,
      "eval_rate_tok_s": 22.86,
      "num_ctx": 16384
    },
    "inline_json_schema_gbnf": {
      "prompt_eval_count": 256,
      "eval_count": 64,
      "prompt_eval_duration_ms": 180.0,
      "eval_duration_ms": 3200.0,
      "total_duration_ms": 3400.0,
      "wall_ms": 1.0,
      "prompt_eval_rate_tok_s": 1422.22,
      "eval_rate_tok_s": 20.0,
      "num_ctx": 16384
    },
    "gbnf_vs_json_eval_rate_ratio": 0.875
  }
}
```
*(Lưu ý: số liệu `--dry-run` là tổng hợp nội bộ để kiểm tra cú pháp/cấu trúc payload, không phải kết quả đo thật.)*

### 4.2 `pytest -v`
- `.\.venv\Scripts\pytest.exe tests/test_phase9.py -v`: **7 passed in 3.30s** (`0 failed`).
- `.\.venv\Scripts\pytest.exe -v`: **69 passed, 1 warning in 8.06s** (`0 failed`).

---

## 5. Hạng mục `UNMEASURED` (Cần đo thật trên ASUS NUC 13 Pro)

- **RAM RSS thực tế & swap** khi giữ đồng thời `qwen3.6:35b-a3b` (`num_ctx=16384`) và `gemma4:26b` (`num_ctx=4096`) với `OLLAMA_MAX_LOADED_MODELS=2` trên 64 GB DDR4.
- **`gbnf_vs_json_eval_rate_ratio`** thực tế tại `num_ctx=16384` với schema có `anyOf` + `additionalProperties: false` trên backend GBNF của Ollama.
- **Tối ưu `OLLAMA_NUM_THREAD` (`4` / `6` / `8` / `12`)** và `eval_rate_tok_s` thực tế cho Agent & Verifier.
- **Tần suất tự động nâng `num_ctx_escalated`** và `max(prompt_eval_count)` của Verifier trên log thật `LAKE01`.

---

## 6. Exact Keys & Telemetry Exposed for Phase 10

1. **Khóa `Settings` (`config/settings.yaml` & `config/loader.py`):**
   - `llm_profile`, `llm_timeout_sec`, `ollama_num_ctx` (`16384`), `ollama_num_ctx_agent` (`16384`), `ollama_num_ctx_triage` (`16384`), `ollama_num_ctx_verifier` (`4096`), `ollama_verifier_ctx_escalate_tokens` (`3200`), `ollama_use_gbnf_schema` (`True`), `ollama_num_predict_verifier` (`256`), `ollama_num_predict_agent` (`1536`), `ollama_num_predict_triage` (`1024`).
   - `compute_config_hash(settings)` ở Phase 10 băm toàn bộ `settings.model_dump(mode="json")` để tự động phản ánh mọi thay đổi các khóa mới này.
   - `run_manifest.json` đọc trực tiếp: `llm_profile = cfg.llm_profile`, `ollama_use_gbnf_schema = cfg.ollama_use_gbnf_schema`, `num_ctx_by_role = {"agent": cfg.ollama_num_ctx_agent, "triage": cfg.ollama_num_ctx_triage, "verifier": cfg.ollama_num_ctx_verifier}`.
2. **Khóa log trong `logs/llm_calls.jsonl`:**
   - Thêm: `num_ctx_used` (`int`), `num_ctx_escalated` (`bool`), `use_gbnf_schema` (`bool`).
3. **Khóa telemetry trong `eval/metrics/chain_metrics.py::compute_cost_metrics_K1()` & `eval/harness.py`:**
   - `cold_run_latency_ms`, `warm_cache_latency_ms`, `sigma_lite_stats` (`technique_claims_total`, `sigma_lite_handled`, `sigma_lite_supported`, `sigma_lite_contradicted`, `sigma_lite_coverage`, `sigma_lite_abstention_rate`), `quote_match_mode_counts` (`raw`, `sanitized_projection`, `none`).
4. **Output của `scripts/bench_ollama_nuc.py`:**
   - `agent_num_ctx`, `verifier_num_ctx`, `interleaved.agent.eval_rate_tok_s`, `interleaved.verifier.eval_rate_tok_s`, `format_comparison.gbnf_vs_json_eval_rate_ratio`, `thread_sweep`.
