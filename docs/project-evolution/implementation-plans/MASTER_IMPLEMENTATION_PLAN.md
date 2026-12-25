# MASTER IMPLEMENTATION PLAN — V3 → V4 (`soc-agent` Pre-Live Hardening)

> **Cơ sở đầu vào:** `docs/project-evolution/reviews/ARCHITECTURE_REVIEW_V3.md` (2026-12-25)  
> **Trạng thái nền trước kế hoạch:** Phase 1 → Phase 7.1, `56/56 pytest` PASS offline (`VERIFIED_MOCK`), chưa phải Git repository, chưa có phép đo live trên `LAKE01` / `ORCH01` / ASUS NUC 13 Pro 64 GB DDR4.  
> **Mục tiêu phát hành:** Chuyển trạng thái từ `CONDITIONAL GO (Smoke-Test)` sang `READY FOR LIVE SMOKE-TEST & BENCHMARK DATA COLLECTION (V4)`.

---

## 1. Mục tiêu Kỹ thuật Tổng thể

1. Đóng toàn bộ **Blocker P0** (`F-01`, `F-02`) và các rủi ro **P1/P2** (`F-03`, `F-04`, `F-05`, `F-06`, `F-07`, `F-08`, `F-10`) trước khi mang mã nguồn sang Laptop B kết nối lab thật.
2. Bảo toàn tuyệt đối các bất biến khoa học & an toàn của đồ án IAP491:
   - Thiết kế cặp **`CF3 ≡ CF4`** ở Bước 3 (cùng `messages[0]` tĩnh, cùng 8 tool, chạy Bước 3 đúng 1 lần duy nhất).
   - Thứ tự ưu tiên kiểm chứng **Deterministic-First**: `L1 > L2-Rules > Sigma-Lite > L2-LLM`.
   - Tính mù của Blind Labeling UI (`eval/labeling/blind_label_ui.py`).
   - An toàn **K4 / S7** (XML-Nonce, allow-list 8 tool, `requires_approval=True`, duyệt 2 người Tier 3 trên tài sản trọng yếu, Rollback).
3. Triển khai các cải tiến có kiểm soát từ B (`EVO-11`, `EVO-12` đã điều chỉnh tránh runner thrashing, `EVO-13`, phần telemetry của `EVO-14`) bằng **thuần Python, 0 thư viện ngoài mới**, giữ nguyên 100% tương thích offline (`LLM_MOCK_MODE=true`, `ES_MOCK_MODE=true`, `SOAR_MOCK_MODE=true`).
4. Chuẩn bị bộ công cụ truy vết phiên bản (Git commit hash) và khung nghiệm thu Smoke-Test 15 phút định lượng để thu dữ liệu thật chốt `V4`.

---

## 2. Quyết định Sàng lọc Đề xuất từ Review V3 (B → A)

| Mã | Mức | Quyết định A | Phạm vi triển khai |
| :--- | :---: | :--- | :--- |
| `F-01` | P0 | `ACCEPT` | Phase 08: Nối `alert_metadata` + `threshold_count`/`threshold_terms` (hỗ trợ dict & list Elastic 8.x) + Scoped Alert-Evidence Binding cho `T1110` ở đủ 4 điểm gọi + Bước 6. |
| `F-02` | P0 | `ACCEPT` | Phase 09: `scripts/bench_ollama_nuc.py` lấy mặc định `num_ctx` từ `config/settings.yaml` (`16384`), bổ sung quét `NUM_THREAD`, GBNF vs JSON và vai trò `num_ctx`. |
| `F-03` / `EVO-11` | P1 | `MODIFY` | Phase 08: Sanitized-Projection Equivalence Check tại L1 — **chỉ** fallback khi `sanitize_tsv_cell(raw) != raw` (không mở theo `detect_injection_indicators`), ghi `quote_match_mode`. |
| `F-04` / `EVO-13a` | P1 | `MODIFY` | Phase 09: Khóa cache SHA-256 tự động băm `VERIFIER_SYSTEM_PROMPT` + `verifier_provider` + `verifier_model` + `ollama_use_gbnf_schema` + canonical JSON của mục MITRE tương ứng. |
| `F-05` | P1 | `ACCEPT` | Bước 0 khuyến nghị (`git init` mốc `v3.0-pre-p08`) & Phase 10 (gắn `git_commit`, `git_dirty` vào manifest `eval_runs.jsonl`). |
| `F-06` | P1 | `ACCEPT` | Phase 08: Loại `"4624"` khỏi `FOLDABLE_EVENT_CODES` ngay lập tức để bảo toàn `lab.logon_id` và `LogonType`. |
| `F-07` | P2 | `ACCEPT` | Phase 08: Thay `str.replace()` bằng regex alternation một lượt quét có boundary `(?<![A-Za-z0-9_-])...(?![A-Za-z0-9_-])`. |
| `F-08` / `EVO-13b` | P2 | `ACCEPT` | Phase 09: Thêm cờ `ollama_use_gbnf_schema: true` vào `config/settings.yaml`, log vào `logs/llm_calls.jsonl`, đóng băng đồng đều giữa CF2–CF4. |
| `F-09` | P2 | `GIỮ NGUYÊN CODE` | Phase 10: Ghi minh bạch trong mục *Threats to Validity* của `PROJECT_MASTER.md` và `PROJECT_HANDOFF_CONTEXT_V4.md`. |
| `F-10` | P2 | `ACCEPT` | Phase 08: Xác minh và chuẩn hóa nhánh tái kiểm chứng ở `triage/report.py` (dùng `_id` thật + truyền `alert_metadata`). |
| `EVO-12` | — | `MODIFY` | Phase 09: `agent=16384`, **`triage=16384`** (bằng `agent` khi dùng chung model `qwen3.6:35b-a3b` để tránh Ollama reload runner giữa Bước 3–6), `verifier=4096` (tự động nâng `4096 -> 8192 -> 16384` khi ước lượng token vượt ngưỡng). |
| `EVO-14` | — | `SPLIT` | Phase 09: **Triển khai telemetry** (`sigma_lite_coverage`, `sigma_lite_abstention_rate`, `quote_match_mode`, tách **Cold vs Warm latency** trong K1). **Hoãn** mọi rule negative filter mới cho tới khi soi log thật `LAKE01`. |

### Các hạng mục GIỮ NGUYÊN (không sửa)
- Kiến trúc Pure-Python + `httpx` (không thêm LangChain/LangGraph/CrewAI).
- Thiết kế cặp `CF3 ≡ CF4`, đồ thị NetworkX Bước 1/2/5, phòng thủ S7 3 lớp, chính sách SOAR K4 3 bậc + duyệt 2 người.
- Blind Labeling Tool, Pre-registered Stratified Sampling (`seed=2026`), bộ độ đo thuần Python & Cluster Bootstrap 95% CI.
- Bộ tối ưu nền Phase 6–7 (ECS Projection 23 trường, Short Alias `L01..`, Duplicate Call Guard, Evidence-First `Claim`, Shared Log Prefix Caching, Early-Stopping SC `1->2->3`, 5 Micro-Playbooks).
- Single-Pass Repair (tối đa 1 lượt sửa/claim, tối đa 2 vòng tool).

---

## 3. Danh sách Phase, Phụ thuộc & Thứ tự Thực thi

| Thứ tự | File Phase | Nội dung trọng tâm | Phụ thuộc | Rủi ro |
| :---: | :--- | :--- | :--- | :---: |
| **1** | `PHASE_08_WIRING_INTEGRITY_AND_SAFETY.md` | `F-01`, `F-03`/`EVO-11`, `F-06`, `F-07`, `F-10` — Khép kín toàn vẹn dây nối `alert_metadata`, an toàn S7/L1, bỏ fold `4624`, regex boundary cho Repair, xác minh Bước 6. | Nền V3 (56/56 test) | Trung bình |
| **2** | `PHASE_09_CPU_CTX_CACHE_AND_TELEMETRY.md` | `F-02`, `F-04`/`EVO-13`, `F-08`, `EVO-12` (modified), `EVO-14` (telemetry), tách Cold vs Warm latency trong K1, nâng cấp `bench_ollama_nuc.py`. | Phase 08 | Trung bình |
| **3** | `PHASE_10_GIT_TRACEABILITY_AND_LIVE_READINESS.md` | `F-05`, `F-09` (doc), gắn `git_commit` vào harness, tạo `scripts/smoke_live_check.py` kiểm định ma trận Pass/Fail 15 phút, xuất `PHASE_10_REPORT.md` & `PROJECT_HANDOFF_CONTEXT_V4.md`. | Phase 08 & Phase 09 | Thấp |

---

## 4. Hợp đồng Xuyên Phase & Tiêu chí Hoàn thành V3 → V4

1. **Hợp đồng `alert_metadata`:** `build_alert_metadata(alerts)` trả `list[dict[str, Any]]` gồm `alert_id`, `rule_type`, `rule_name`, `threshold_count`, `threshold_terms`, `backfill_log_count` — dùng chung cho CF4 R1, CF4 Repair re-verify, Stage-wise Stage 2 & Stage 4, và Bước 6 `triage/report.py`.
2. **Hợp đồng `quote_match_mode`:** `"raw" | "sanitized_projection" | None`.
3. **Hợp đồng Cấu hình:** giữ `ollama_num_ctx: 16384`; bổ sung `ollama_num_ctx_agent: 16384`, `ollama_num_ctx_triage: 16384`, `ollama_num_ctx_verifier: 4096`, `ollama_verifier_ctx_escalate_tokens: 3200`, `ollama_use_gbnf_schema: true`.
4. **Tiêu chí hoàn thành:** Cả 3 Phase có report trong `implementation-reports/`, `pytest -v` pass 100% (`0 failed`), repo Git sạch có tag `v4.0-rc-pre-live`, `bench_ollama_nuc.py --dry-run` và `smoke_live_check.py --mock` thoát mã `0`, `PROJECT_HANDOFF_CONTEXT_V4.md` đã xuất.