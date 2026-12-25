# CURRENT STATE — `soc-agent` (V4 Pre-Live Release Candidate)

> **Ngày cập nhật snapshot:** 2026-12-25  
> **Môi trường kiểm chứng:** Máy C (`d:/soc-agent/`, Windows, Python 3.14.2, `.venv`, 100% offline).  
> **Trạng thái phát hành:** `READY FOR LIVE SMOKE-TEST & BENCHMARK DATA COLLECTION (V4)` (`v4.0-rc-pre-live`).

---

## 1. Trạng thái Kiểm thử & Git Traceability

- **Bộ kiểm thử (`.\.venv\Scripts\pytest.exe -v`):** **73 passed, 0 failed** (1 `StarletteDeprecationWarning` từ `fastapi.testclient`).
  - Phase 1 → Phase 7 + LLM Router: 50 tests
  - Phase 7.1 (`tests/test_phase7_fixes.py`): 6 tests
  - Phase 08 (`tests/test_phase8.py`): 6 tests
  - Phase 09 (`tests/test_phase9.py`): 7 tests
  - Phase 10 (`tests/test_phase10.py`): 4 tests
- **Các lệnh CLI offline đã xác minh (`exit code 0`):**
  - `.\.venv\Scripts\python.exe scripts/bench_ollama_nuc.py --dry-run` (`agent_num_ctx=16384`, `verifier_num_ctx=4096`)
  - `.\.venv\Scripts\python.exe scripts/smoke_live_check.py --mock` (`overall_status="UNMEASURED"` — 4 PASS mock safety, 12 UNMEASURED live hardware/lab, 0 FAIL)
  - `.\.venv\Scripts\python.exe -m eval.harness --mock --n-runs 2 --stage-wise` (xuất `eval_runs.jsonl`, `blind_labeling_package.jsonl`, `blind_key_map_private.jsonl`, `run_manifest.json`)
- **Trạng thái Git:** Đã khởi tạo nhánh `main`, `.gitignore` chặn tuyệt đối `.env`, `*.pem`, `*.crt`, `*.key`, `.venv/`, `logs/`, `*.db*`, `blind_key_map_private.jsonl` (giữ nguyên `tests/fixtures/`), đánh mốc từ `chore: baseline v3.0-pre-p08` → `phase-08` → `phase-09` → `phase-10` + tag **`v4.0-rc-pre-live`**.

---

## 2. Cờ Cấu hình Mặc định (`.env.example` & `config/settings.yaml`)

| Cờ / Tham số | Giá trị mặc định | Ghi chú |
| :--- | :--- | :--- |
| `ES_MOCK_MODE` | `true` | Chuyển `false` khi kết nối `LAKE01` (`10.10.30.10:9200`). |
| `SOAR_MOCK_MODE` | `true` | Chuyển `false` khi thử SOAR thật trên `ORCH01`. |
| `LLM_MOCK_MODE` | `true` | Chuyển `false` khi kết nối Ollama NUC 13 Pro / API. |
| `LLM_PROFILE` | `local` | Định tuyến 3 vai trò qua Ollama (`local` \| `api` \| `hybrid`). |
| `ollama_num_ctx` / `ollama_num_ctx_agent` / `ollama_num_ctx_triage` | `16384` | Đồng nhất `agent == triage` tránh reload runner Ollama. |
| `ollama_num_ctx_verifier` | `4096` | Tự nâng bảo thủ `4096 -> 8192 -> 16384` theo ngưỡng `3200` token. |
| `ollama_use_gbnf_schema` | `true` | Chuyển `false` nếu smoke-test đo `gbnf_vs_json_eval_rate_ratio < 0.70`. |

---

## 3. Phân tách `VERIFIED_MOCK` vs `UNMEASURED` vs `DEFERRED`

- **`VERIFIED_MOCK` (73/73 PASS offline):** Toàn bộ pipeline 6 bước, tất cả Blocker P0/P1/P2 của Review V3 (`F-01`, `F-02`, `F-03`/`EVO-11`, `F-04`/`EVO-13a`, `F-05`, `F-06`, `F-07`, `F-08`/`EVO-13b`, `F-10`, `EVO-12` modified, phần telemetry `EVO-14`), Git traceability (`run_manifest.json` tách biệt tuyệt đối khỏi `blind_labeling_package.jsonl`), và khung cổng nghiệm thu `scripts/smoke_live_check.py`.
- **`UNMEASURED` (phải đo trực tiếp trên Laptop B + `LAKE01` + ASUS NUC 13 Pro):**
  1. RAM RSS 2 model song song & swap trên 64 GB DDR4 (`qwen3.6:35b-a3b` 16K + `gemma4:26b` 4K).
  2. `eval_rate_tok_s`, `gbnf_vs_json_eval_rate_ratio`, và quét `OLLAMA_NUM_THREAD ∈ {4, 6, 8, 12}`.
  3. Độ khớp trường ECS thật trên `LAKE01` (Elastic 8.19.x), bao gồm cấu trúc `threshold_result` của R8.
  4. Độ trễ `cold_run_latency_ms` thực tế, tỉ lệ `uncertain`, `num_ctx_escalated`, `sanitized_projection` trên S2 & S7 live.
  5. Thực thi SOAR thật + Rollback qua SSH `NET01` & WinRM HTTPS `DC01` (`pywinrm`).
- **`DEFERRED`:** Mọi rule negative filter Sigma-Lite mới (phần rule của `EVO-14`) chỉ được xem xét sau khi soi log thật từ `LAKE01`.

---

## 4. Checklist Chuyển sang Laptop B & ASUS NUC 13 Pro

1. Sao chép repo sạch (tag `v4.0-rc-pre-live`), tạo `.env` từ `.env.example` (tuyệt đối không commit `.env`).
2. Trên ASUS NUC 13 Pro: đặt `OLLAMA_MAX_LOADED_MODELS=2`, `OLLAMA_KEEP_ALIVE=-1`, `OLLAMA_FLASH_ATTENTION=1`, `OLLAMA_KV_CACHE_TYPE=q8_0`, chạy `.\.venv\Scripts\python.exe scripts/bench_ollama_nuc.py --threads 4,6,8,12 --compare-gbnf`.
3. Chốt `OLLAMA_NUM_THREAD` và `ollama_use_gbnf_schema` theo ma trận Pass/Fail (`scripts/smoke_live_check.py --evaluate-logs ...`).
4. Bật `ES_MOCK_MODE=false` để chạy `--check-es` đọc 1 Query Alert (S2) + 1 Threshold Alert (R8) thật từ `LAKE01`.
5. Bật `LLM_MOCK_MODE=false`, chạy 1 sự cố S2 + 1 sự cố S7 thật, kiểm tra `logs/llm_calls.jsonl` & `run_manifest.json` qua `scripts/smoke_live_check.py`.
6. Bật `SOAR_MOCK_MODE=false` kiểm thử Tier 2 `block_ip` (`ATK01`) + Tier 3 `disable_user` (tài khoản test trong OU cho phép) + Rollback.
