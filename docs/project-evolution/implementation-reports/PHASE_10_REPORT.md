# Implementation Report — Phase 10 (Git Traceability, Live Smoke-Test Gate Kit & Handoff V4)

> **Ngày lập báo cáo:** 2026-12-25  
> **Phạm vi:** `F-05` (P1), `F-09` (doc note), `scripts/smoke_live_check.py`, đồng bộ toàn bộ tài liệu V4 và tag `v4.0-rc-pre-live`.  
> **Trạng thái xác minh tổng quát:** `VERIFIED_MOCK` (**73 passed, 0 failed** offline; toàn bộ phép đo hạ tầng lab thật giữ nhãn `UNMEASURED`).

---

## 1. Tóm tắt Hạng mục đã Triển khai

1. **Git Traceability & `run_manifest.json` (`F-05`, `eval/harness.py`, `.gitignore`):**
   - `.gitignore` (hoàn thiện từ Bước 0) chặn đầy đủ `.env`, `*.pem`, `*.crt`, `*.key`, `.venv/`, `__pycache__/`, `.pytest_cache/`, `logs/`, `*.db`, `*.db-wal`, `*.db-shm`, `blind_key_map_private.jsonl` (giữ nguyên `tests/fixtures/`).
   - `eval/harness.py`: bổ sung `get_git_metadata(repo_root)` (trả `git_commit`, `git_dirty`, fallback an toàn `None` ngoài Git repo) và `compute_config_hash(settings)` (SHA-256 trên toàn bộ `Settings` bao gồm các khóa `ollama_num_ctx_*` và `ollama_use_gbnf_schema`).
   - Mỗi lần chạy `run_evaluation_harness()` xuất thêm `run_manifest.json` (`timestamp_utc`, `git_commit`, `git_dirty`, `config_hash`, `llm_profile`, `ollama_use_gbnf_schema`, `num_ctx_by_role`, `seed`, `n_runs`, `stage_wise`, `configs_executed`, `sigma_lite_stats`, `quote_match_mode_counts`) — tách biệt hoàn toàn và **không rò rỉ** bất kỳ khóa nào vào `blind_labeling_package.jsonl`.
2. **Live Smoke-Test Gate Kit (`scripts/smoke_live_check.py`):**
   - Mã hóa đầy đủ 16 ngưỡng Pass/Fail định lượng từ `ARCHITECTURE_REVIEW_V3.md` trong `evaluate_smoke_thresholds(metrics)` (thiếu dữ liệu -> `UNMEASURED`, không bao giờ tự gán `PASS`; bất kỳ vi phạm nào -> `FAIL`).
   - Hỗ trợ `--mock` (100% offline), `--evaluate-logs <path>` (đọc JSON bench/metrics hoặc `llm_calls.jsonl`), và các cờ tùy chọn chỉ chạy khi bật tường minh (`--check-es`, `--check-ollama`, `--check-soar`).
3. **Đồng bộ Bộ Tài liệu V4 & `F-09` (*Threats to Validity*):**
   - Cập nhật `PROJECT_MASTER.md` (bổ sung Mục 4 *Threats to Validity* — `F-09`), `ARCHITECTURE.md`, `EVOLUTION_HISTORY.md` (giữ nguyên lịch sử cũ, bổ sung `F-01`..`F-10` & `EVO-11`..`EVO-14`), `CURRENT_STATE.md`.
   - Xuất tài liệu bàn giao tự chủ `docs/project-evolution/handoffs/PROJECT_HANDOFF_CONTEXT_V4.md`.

---

## 2. Danh sách File Sửa đổi / Tạo mới

- **Code & Test:**
  - `eval/harness.py` (sửa đổi: `+82/-3` dòng — `get_git_metadata`, `compute_config_hash`, `run_manifest.json`).
  - `scripts/smoke_live_check.py` (tạo mới).
  - `tests/test_phase10.py` (tạo mới: 4 tests).
- **Tài liệu V4:**
  - `docs/project-evolution/PROJECT_MASTER.md` (cập nhật)
  - `docs/project-evolution/ARCHITECTURE.md` (cập nhật)
  - `docs/project-evolution/EVOLUTION_HISTORY.md` (cập nhật)
  - `docs/project-evolution/CURRENT_STATE.md` (cập nhật)
  - `docs/project-evolution/implementation-reports/PHASE_10_REPORT.md` (tạo mới)
  - `docs/project-evolution/handoffs/PROJECT_HANDOFF_CONTEXT_V4.md` (tạo mới)
- **Tệp giữ nguyên tuyệt đối (không chạm ở Phase 10):** `config/settings.yaml`, `verify/*`, `tools/*`, `agent/*`, `orch/*`.

---

## 3. Bảng Đối chiếu Acceptance Criteria

| AC | Tiêu chí | Kết quả | Nhãn xác minh | Test / Lệnh kiểm chứng |
| :---: | :--- | :---: | :---: | :--- |
| AC-1 | `get_git_metadata()` đọc đúng `git_commit`/`git_dirty` trên repo và fallback `(None, None)` ngoài Git repo. | **PASS** | `VERIFIED_MOCK` | `test_git_metadata_reads_repo_and_falls_back_safely_outside_git` |
| AC-2 | `run_evaluation_harness()` xuất `run_manifest.json` đủ khóa truy vết và `blind_labeling_package.jsonl` sạch 100% metadata cấu hình/Git/branch/verifier. | **PASS** | `VERIFIED_MOCK` | `test_harness_writes_run_manifest_and_keeps_blind_package_100_percent_clean` |
| AC-3 | `evaluate_smoke_thresholds()` phân biệt chính xác `PASS` / `FAIL` / `UNMEASURED` (không tự gán `PASS` khi thiếu số liệu). | **PASS** | `VERIFIED_MOCK` | `test_evaluate_smoke_thresholds_pass_fail_and_unmeasured` |
| AC-4 | `scripts/smoke_live_check.py --mock` và `--evaluate-logs` chạy offline exit code 0; toàn bộ 73 tests PASS. | **PASS** | `VERIFIED_MOCK` | `test_smoke_live_check_cli_mock_and_evaluate_logs_offline` + `pytest -v` |
| AC-5 | Đồng bộ 4 file lõi `docs/project-evolution/` + `PHASE_10_REPORT.md` + `PROJECT_HANDOFF_CONTEXT_V4.md`, repo sạch và gắn tag `v4.0-rc-pre-live`. | **PASS** | `VERIFIED_MOCK` | Kiểm tra `git status` & `git log --decorate` |

---

## 4. Output Thực tế các Lệnh Kiểm chứng

- `.\.venv\Scripts\pytest.exe tests/test_phase10.py -v`: **4 passed in 7.59s** (`0 failed`).
- `.\.venv\Scripts\pytest.exe -v`: **73 passed, 0 failed** (1 `StarletteDeprecationWarning`).
- `.\.venv\Scripts\python.exe scripts/smoke_live_check.py --mock`: exit code `0`, `overall_status: "UNMEASURED"` (`pass: 4, fail: 0, unmeasured: 12, total: 16`), `config_hash: "6e60ec9968da15b33ae2f343f8458ddc93649dec87301c4d0ff59447004cc00c"`.
- `.\.venv\Scripts\python.exe -m eval.harness --mock --n-runs 2 --stage-wise`: exit code `0`, sinh đầy đủ `eval_runs.jsonl`, `blind_labeling_package.jsonl`, `blind_key_map_private.jsonl`, `run_manifest.json` (`total_run_records: 7`, `total_blind_items: 4`).
- `.\.venv\Scripts\python.exe scripts/bench_ollama_nuc.py --dry-run`: exit code `0`, `agent_num_ctx: 16384`, `verifier_num_ctx: 4096`.

---

## 5. Hạng mục `UNMEASURED` (Chờ Dữ liệu Lab Thật)

- Kết quả chạy thật `scripts/smoke_live_check.py --check-ollama --check-es --check-soar` trên Laptop B + `LAKE01` + `ORCH01` + ASUS NUC 13 Pro.
- Chỉ số thực nghiệm đầy đủ `CF1`–`CF4` (S1–S8, Blind Labeling Cohen's kappa, Cluster Bootstrap 95% CI).
