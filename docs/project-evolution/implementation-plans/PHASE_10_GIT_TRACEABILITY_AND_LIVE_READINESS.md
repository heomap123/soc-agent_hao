# PHASE 10 — GIT TRACEABILITY, LIVE SMOKE-TEST GATE KIT & HANDOFF V4

> **Mã phát hiện / đề xuất xử lý:** `F-05` (P1), `F-09` (doc note), khung nghiệm thu Live Smoke-Test 15 phút  
> **Phụ thuộc:** Phase 08 và Phase 09 đã hoàn tất  
> **Chế độ thực thi:** 100% offline trên `d:/soc-agent/`  
> **Căn chỉnh Cổng 9→10 (2026-12-25):** Git repo (`main`) và `.gitignore` chuẩn đã được khởi tạo từ Bước 0 (`731ebba`). Đối chiếu `PHASE_09_REPORT.md` — `run_manifest.json` sử dụng trực tiếp các khóa thực tế của `Settings` (`llm_profile`, `ollama_use_gbnf_schema`, `num_ctx_by_role={"agent": ollama_num_ctx_agent, "triage": ollama_num_ctx_triage, "verifier": ollama_num_ctx_verifier}`), `compute_config_hash(settings)` băm toàn bộ `settings.model_dump(mode="json")`, và `scripts/smoke_live_check.py` đọc trực tiếp cấu trúc `logs/llm_calls.jsonl` (có `num_ctx_used`, `num_ctx_escalated`, `use_gbnf_schema`) và output `scripts/bench_ollama_nuc.py`.

---

## 1. Mục tiêu Phase
1. Khởi tạo **Git repository** sạch tại `d:/soc-agent/`, xác minh `.gitignore` chặn tuyệt đối `.env`, `*.db*`, `logs/`, `.venv/`, key/cert; gắn `git_commit`, `git_dirty`, `config_hash` vào `run_manifest.json` của `eval/harness.py` (`F-05`).
2. Tạo **`scripts/smoke_live_check.py`** mã hóa ma trận Pass/Fail định lượng từ Review V3 (có `--mock` chạy 100% offline).
3. Đồng bộ 4 file lõi trong `docs/project-evolution/` (bổ sung *Threats to Validity* `F-09` vào `PROJECT_MASTER.md`), tạo `PHASE_10_REPORT.md` và **`handoffs/PROJECT_HANDOFF_CONTEXT_V4.md`**, commit và gắn tag `v4.0-rc-pre-live`.

## 2. Prompt Thực thi Độc lập cho Antigravity

```text
Bạn là Senior Python, DevOps & Technical Documentation Engineer thực hiện **Phase 10 (Git Traceability, Live Smoke-Test Gate Kit & Handoff V4)** tại `d:/soc-agent/` (100% offline).

1. Đọc `MASTER_IMPLEMENTATION_PLAN.md`, `PHASE_10_GIT_TRACEABILITY_AND_LIVE_READINESS.md`, `PHASE_08_REPORT.md`, `PHASE_09_REPORT.md`, `.gitignore`, `eval/harness.py`, và 4 file lõi trong `docs/project-evolution/`.
2. Triển khai đúng phạm vi:
   - **Git Traceability (`F-05`):** rà `.gitignore` chặn `.env`, `*.pem`, `*.crt`, `*.key`, `.venv/`, `__pycache__/`, `.pytest_cache/`, `logs/`, `*.db*`, `blind_key_map_private.jsonl` (giữ `tests/fixtures/`). Nếu chưa có `.git`, chạy `git init` và `git branch -M main`. Trong `eval/harness.py`, thêm `get_git_metadata(repo_root)` và `compute_config_hash(settings)`, xuất `run_manifest.json` (tuyệt đối KHÔNG thêm các khóa này vào `blind_labeling_package.jsonl`).
   - **Live Smoke-Test Gate Kit (`scripts/smoke_live_check.py`):** viết `evaluate_smoke_thresholds(metrics)` đúng ngưỡng Review V3 (thiếu dữ liệu -> `UNMEASURED`, không tự gán `PASS`); hỗ trợ `--mock`, `--evaluate-logs <path>`, và các cờ tùy chọn live (`--check-es`, `--check-ollama`, `--check-soar`).
   - **Kiểm thử:** tạo `tests/test_phase10.py` kiểm chứng `get_git_metadata()`, `run_manifest.json` + tính mù `blind_labeling_package.jsonl`, `evaluate_smoke_thresholds()` (`PASS`/`FAIL`/`UNMEASURED`), và `smoke_live_check.py --mock`.
   - **Tài liệu V4:** cập nhật `PROJECT_MASTER.md` (*Threats to Validity* `F-09`), `ARCHITECTURE.md`, `EVOLUTION_HISTORY.md` (giữ nguyên lịch sử cũ, bổ sung `F-01`..`F-10` và `EVO-11`..`EVO-14`), `CURRENT_STATE.md`; tạo `docs/project-evolution/implementation-reports/PHASE_10_REPORT.md` và `docs/project-evolution/handoffs/PROJECT_HANDOFF_CONTEXT_V4.md`.
3. Chạy `.\.venv\Scripts\pytest.exe -v`, `.\.venv\Scripts\python.exe scripts/smoke_live_check.py --mock`, và `.\.venv\Scripts\python.exe -m eval.harness --mock --n-runs 2` (100% pass, `0 failed`).
4. Kiểm tra staged files không chứa secret/DB/venv/.env rồi commit và gắn tag `v4.0-rc-pre-live`.
5. Báo cáo ngắn gọn danh sách file tạo/cập nhật, kết quả `pytest -v`, `git status`, `git log -n 2 --oneline --decorate`, và xác nhận sẵn sàng chuyển sang Laptop B.
```