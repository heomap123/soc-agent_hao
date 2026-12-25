# PHASE 08 — WIRING INTEGRITY, S7/L1 EQUIVALENCE & SAFETY HARDENING

> **Mã phát hiện / đề xuất xử lý:** `F-01` (P0), `F-03` / `EVO-11` (P1), `F-06` (P1), `F-07` (P2), `F-10` (P2)  
> **Phụ thuộc:** Nền V3 (Phase 1–7.1, 56/56 `pytest` PASS offline)  
> **Chế độ thực thi:** 100% offline trên `d:/soc-agent/` (không kết nối lab thật, không tải model LLM)

---

## 1. Mục tiêu Phase
1. Nối end-to-end `alert_metadata` (gồm `threshold_count` và `threshold_terms` gốc của Elastic) kèm **Scoped Alert-Evidence Binding** cho Sigma-Lite `T1110` ở đủ 4 điểm gọi và Bước 6.
2. Vá đánh đổi S7 vs. tỉ lệ rút nhầm (`W`) tại L1 bằng **Sanitized-Projection Equivalence Check** (`EVO-11`, chỉ fallback khi `sanitize_tsv_cell(raw) != raw`).
3. Loại `"4624"` khỏi `FOLDABLE_EVENT_CODES` để bảo toàn `lab.logon_id` và `winlog.logon.type`.
4. Vá rủi ro thay thế chuỗi con / thay thế kép trong `mask_real_ids_with_aliases()` bằng regex alternation một lượt quét.

## 2. Thiết kế Kỹ thuật
- **`F-01` (`collectors/alert_reader.py`, `verify/l2_rules.py`, `agent/loop.py`, `eval/harness.py`, `triage/report.py`):**
  - `_resolve_threshold_backfill()` lưu thêm `threshold_count` (`int | None`) và `threshold_terms` (`dict`, chuẩn hóa cả dạng `dict` lẫn `list[{"field": ..., "value": ...}]` của Elastic 8.x).
  - Thêm `build_alert_metadata(alerts)` trong `verify/l2_rules.py`.
  - Nối `alert_metadata` xuống cả 4 điểm gọi `v_pipe.verify_claim()` (CF4 R1, CF4 Repair re-verify, Stage-wise Stage 2 & Stage 4) và `triage/report.py` (`F-10`, dùng `_id` thật).
  - Scoped Alert-Evidence Binding cho `T1110`: chỉ fast-confirm qua `alert_metadata` khi có ít nhất 1 log `4625`/`4776`, có alert `rule_type == "threshold"` với `threshold_count >= 5`, VÀ thực thể `source.ip` (cùng `user.name`/`host.name` nếu có) khớp sau chuẩn hóa.
- **`F-03` / `EVO-11` (`verify/l1_structure.py`, `verify/pipeline.py`):**
  - Luôn khớp `raw` trước (`quote_match_mode = "raw"`).
  - Chỉ fallback sang `sanitize_tsv_cell(raw_val)` khi khớp `raw` thất bại VÀ `sanitize_tsv_cell(raw_val) != str(raw_val)` (`quote_match_mode = "sanitized_projection"`). Không mở fallback khi `S(x) == x`.
- **`F-06` (`tools/sandbox.py`):** Loại `"4624"` khỏi `FOLDABLE_EVENT_CODES` -> `{"4625", "4776", "5156", "5140"}`.
- **`F-07` (`verify/repair.py`):** Dùng 1 lần quét regex alternation sắp xếp độ dài giảm dần với boundary `(?<![A-Za-z0-9_-])...(?![A-Za-z0-9_-])`, bỏ qua khóa rỗng.

## 3. Kiểm thử & Nghiệm thu (`tests/test_phase8.py`)
1. `_resolve_threshold_backfill()` lưu `threshold_count` (>50) và parse cả `dict` lẫn `list` của Elastic 8.x; `run_paired_cf3_cf4()` và `_run_stage_wise_cf3_cf4()` truyền đủ `alert_metadata`; adversarial cross-chain `T1110` khác `source.ip` không ăn ké metadata.
2. Log S7 bị sanitize pass L1 với `quote_match_mode == "sanitized_projection"`; log `S(x) == x` và sửa đổi ngữ nghĩa vẫn fail L1.
3. 2 phiên `4624` khác `lab.logon_id` không bị gộp; `4625` vẫn gộp với `sample_log_ids >= 5`.
4. `mask_real_ids_with_aliases()` pass test ID ngắn & chuỗi con; `real_to_alias = {}` không lỗi.
5. `triage/report.py` tái kiểm chứng `extra_claims` bằng `_id` thật + `alert_metadata`.
6. Bất biến `cf3["system_prompt"] == cf4["system_prompt"]` và `.\.venv\Scripts\pytest.exe -v` pass 100% (`0 failed`).

## 4. Prompt Thực thi Độc lập cho Antigravity

```text
Bạn là Senior Python & Security Engineer thực hiện **Phase 08 (Wiring Integrity, S7/L1 Equivalence & Safety Hardening)** tại `d:/soc-agent/` (100% offline).

1. Đọc `docs/project-evolution/CURRENT_STATE.md`, `MASTER_IMPLEMENTATION_PLAN.md`, và `PHASE_08_WIRING_INTEGRITY_AND_SAFETY.md`.
2. Kiểm tra trực tiếp: `collectors/alert_reader.py`, `config/schemas.py`, `tools/sandbox.py`, `agent/security.py`, `verify/l1_structure.py`, `verify/l2_rules.py`, `verify/pipeline.py`, `verify/repair.py`, `agent/loop.py`, `eval/harness.py`, `triage/report.py`.
3. Triển khai đúng 4 mục:
   - `F-01`: lưu `threshold_count` + `threshold_terms` (hỗ trợ cả `dict` lẫn `list` Elastic 8.x) trong `_resolve_threshold_backfill()`; thêm `build_alert_metadata(alerts)` trong `verify/l2_rules.py`; nối `alert_metadata` vào cả 4 điểm gọi `verify_claim()` (`run_paired_cf3_cf4` R1 + re-verify, `_run_stage_wise_cf3_cf4` Stage 2 + Stage 4) và `triage/report.py` (`F-10`, dùng `_id` thật); áp dụng Scoped Alert-Evidence Binding cho nhánh `T1110`.
   - `F-03` / `EVO-11`: trong `verify/l1_structure.py`, khớp `raw` trước (`quote_match_mode="raw"`); CHỈ fallback sang `sanitize_tsv_cell(raw_val)` khi `sanitize_tsv_cell(raw_val) != str(raw_val)` (`quote_match_mode="sanitized_projection"`).
   - `F-06`: loại `"4624"` khỏi `FOLDABLE_EVENT_CODES` trong `tools/sandbox.py`.
   - `F-07`: đổi `mask_real_ids_with_aliases()` sang regex alternation 1 lượt quét có boundary `(?<![A-Za-z0-9_-])...(?![A-Za-z0-9_-])`.
4. Không sửa `agent/prompts.py`, `eval/labeling/blind_label_ui.py`, `orch/soar/*`, `config/attack_offline.json`, không thêm package mới.
5. Tạo `tests/test_phase8.py` kiểm chứng đủ 6 nhóm test, chạy `.\.venv\Scripts\pytest.exe -v` và `.\.venv\Scripts\python.exe -m eval.harness --mock --n-runs 2 --stage-wise` (100% pass, `0 failed`).
6. Xuất `docs/project-evolution/implementation-reports/PHASE_08_REPORT.md` và báo cáo ngắn gọn.
```