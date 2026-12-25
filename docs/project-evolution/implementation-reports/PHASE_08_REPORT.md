# Implementation Report — Phase 08 (Wiring Integrity, S7/L1 Equivalence & Safety Hardening)

> **Ngày lập báo cáo:** 2026-12-25  
> **Phạm vi:** `F-01` (P0), `F-03` / `EVO-11` (P1), `F-06` (P1), `F-07` (P2), `F-10` (P2)  
> **Trạng thái xác minh tổng quát:** `VERIFIED_MOCK` (**62 passed, 0 failed** offline; chưa chạy `VERIFIED_LIVE` trên `LAKE01` / `ORCH01` / ASUS NUC 13 Pro).

---

## 1. Tóm tắt Hạng mục đã Triển khai

1. **`F-01` — Nối `alert_metadata` + `threshold_count`/`threshold_terms` + Scoped Alert-Evidence Binding:**
   - `collectors/alert_reader.py::_resolve_threshold_backfill()`: chuẩn hóa cả 2 định dạng `threshold_result.terms` (`dict` và `list[{"field": ..., "value": ...}]` của Elastic 8.x), lưu thêm `"threshold_count"` (`int | None`, giữ số đếm gốc kể cả `> 50`) và `"threshold_terms"` (`dict[str, Any]`) vào `evidence_resolution`.
   - `verify/l2_rules.py`: bổ sung `build_alert_metadata(alerts)` trả `list[dict[str, Any]]` và `_match_scoped_threshold_alert()` ràng buộc thực thể (`rule_type == "threshold"`, `threshold_count >= 5`, khớp `source.ip` cùng `user.name`/`host.name` nếu có) để chặn claim khác chuỗi ăn ké metadata R8.
   - Nối đủ 4 điểm gọi `v_pipe.verify_claim(..., alert_metadata=...)`: `agent/loop.py::run_paired_cf3_cf4()` (R1 + repair re-verify) và `eval/harness.py::_run_stage_wise_cf3_cf4()` (Stage 2 + Stage 4).
2. **`F-10` — Tái kiểm chứng Bước 6 (`triage/report.py`):**
   - `generate_triage_report()` nhận thêm `alert_metadata` và `alias_to_real`; chuẩn hóa giải mã alias sang ES `_id` thật (giữ nguyên mã bịa `L99` để L1 chặn) và truyền `alert_metadata` vào `verification_pipeline.verify_claim()` cho `extra_claims`. Cả `agent/loop.py` lẫn `eval/harness.py` đều truyền đủ `alert_metadata` và `alias_to_real`.
3. **`F-03` / `EVO-11` — Sanitized-Projection Equivalence Check tại L1 (`verify/l1_structure.py`, `verify/pipeline.py`):**
   - L1 luôn khớp `raw` trước (`quote_match_mode = "raw"`).
   - **Chỉ** fallback sang `sanitize_tsv_cell(raw_val)` khi khớp `raw` thất bại **VÀ** `sanitize_tsv_cell(raw_val) != str(raw_val)` (`quote_match_mode = "sanitized_projection"`). Tuyệt đối không mở fallback theo `detect_injection_indicators` hay khi `S(x) == x`.
   - `VerificationPipeline.verify_claim()` giữ nguyên trường `quote_match_mode` ở mọi nhánh trả về (`l1_structure`, `l2_rules`, `l2_sigma_lite`, `l2_llm`).
4. **`F-06` — Loại `"4624"` khỏi `FOLDABLE_EVENT_CODES` (`tools/sandbox.py`):**
   - `FOLDABLE_EVENT_CODES` đổi thành `frozenset({"4625", "4776", "5156", "5140"})` để bảo toàn tuyệt đối mọi `lab.logon_id` và `winlog.logon.type` trên log đăng nhập thành công `4624`.
5. **`F-07` — Regex Alternation Một Lượt Quét có Boundary (`verify/repair.py`):**
   - Thay vòng lặp `str.replace()` bằng 1 regex alternation sắp xếp khóa độ dài giảm dần kèm `(?<![A-Za-z0-9_-])...(?![A-Za-z0-9_-])`, bỏ qua khóa rỗng, tránh clobber chuỗi con và tránh thay thế kép.

---

## 2. Danh sách File Sửa đổi / Tạo mới & `git diff --stat`

```text
 agent/loop.py              |   8 +-
 collectors/alert_reader.py |  45 +++++++---
 eval/harness.py            |  22 ++++-
 tools/sandbox.py           |   2 +-
 triage/report.py           |  20 ++++-
 verify/l1_structure.py     |  54 ++++++++++--
 verify/l2_rules.py         | 206 +++++++++++++++++++++++++++++++++++++++++----
 verify/pipeline.py         |   9 +-
 verify/repair.py           |  30 ++++---
 9 files changed, 340 insertions(+), 56 deletions(-)
```
*Tệp tạo mới:* `tests/test_phase8.py`, `docs/project-evolution/implementation-reports/PHASE_08_REPORT.md`.  
*Tệp giữ nguyên tuyệt đối (không chạm):* `agent/prompts.py`, `eval/labeling/blind_label_ui.py`, `orch/soar/*`, `config/attack_offline.json`.

---

## 3. Bảng Đối chiếu Acceptance Criteria

| AC | Tiêu chí | Kết quả | Nhãn xác minh | Test kiểm chứng |
| :---: | :--- | :---: | :---: | :--- |
| AC-1 | `_resolve_threshold_backfill()` lưu `threshold_count` (>50), parse cả `dict` & `list` Elastic 8.x; nối `alert_metadata` đủ 4 điểm gọi (`run_paired_cf3_cf4` & `_run_stage_wise_cf3_cf4`); chặn cross-chain `T1110` khác `source.ip`. | **PASS** | `VERIFIED_MOCK` | `test_f01_threshold_backfill_count_both_term_formats_wiring_and_scoped_binding` |
| AC-2 | Log S7 bị sanitize pass L1 với `quote_match_mode == "sanitized_projection"`; log sạch `S(x)==x` trả `"raw"`; sửa đổi 1 ký tự ngữ nghĩa đều fail L1. | **PASS** | `VERIFIED_MOCK` | `test_f03_evo11_sanitized_projection_equivalence_and_strict_semantic_guard` |
| AC-3 | 2 phiên `4624` khác `lab.logon_id` không bị gộp (`"4624" not in FOLDABLE_EVENT_CODES`); `4625` vẫn gộp với `sample_log_ids >= 5`. | **PASS** | `VERIFIED_MOCK` | `test_f06_4624_not_folded_preserves_logon_ids_while_4625_still_folds_with_5_samples` |
| AC-4 | `mask_real_ids_with_aliases()` pass test ID ngắn, chuỗi con, không thay thế kép, và xử lý `real_to_alias = {}` / khóa rỗng. | **PASS** | `VERIFIED_MOCK` | `test_f07_mask_real_ids_single_pass_regex_boundary_and_empty_map` |
| AC-5 | `triage/report.py` tái kiểm chứng `extra_claims` dùng `_id` thật + truyền `alert_metadata` (và chặn mã bịa `L99`). | **PASS** | `VERIFIED_MOCK` | `test_f10_step6_triage_reverification_uses_real_ids_and_alert_metadata` |
| AC-6 | Bất biến `cf3["system_prompt"] == cf4["system_prompt"] == AGENT_SYSTEM_PROMPT`; toàn bộ `pytest -v` và `--stage-wise` pass 100%. | **PASS** | `VERIFIED_MOCK` | `test_phase8_cf3_cf4_prompt_invariance_preserved` + toàn bộ 62 tests |

---

## 4. Output Thực tế các Lệnh Kiểm chứng

- `.\.venv\Scripts\pytest.exe tests/test_phase8.py -v`: **6 passed in 2.14s** (`0 failed`).
- `.\.venv\Scripts\pytest.exe -v`: **62 passed, 1 warning in 5.94s** (`0 failed`).
- `.\.venv\Scripts\python.exe -m eval.harness --mock --n-runs 2 --stage-wise`:
```json
{
  "runs_path": "D:\\soc-agent\\logs\\eval_runs\\eval_runs.jsonl",
  "blind_package_path": "D:\\soc-agent\\logs\\eval_runs\\blind_labeling_package.jsonl",
  "key_map_path": "D:\\soc-agent\\logs\\eval_runs\\blind_key_map_private.jsonl",
  "total_run_records": 7,
  "total_blind_items": 4,
  "configs_executed": ["CF1", "CF2", "CF3", "CF4"],
  "stage_wise": true,
  "stage_order": [
    "stage1_agent_round1",
    "stage2_verifier",
    "stage3_agent_repair",
    "stage4_reverify_merge_triage"
  ]
}
```

---

## 5. Deviations & Exact Interfaces Exposed for Phase 09

1. **Khóa `quote_match_mode` trong kết quả kiểm chứng:**
   - Có mặt trực tiếp ở top-level dict trả về từ `verify_claim_l1(...)` và `VerificationPipeline.verify_claim(...)` với giá trị `"raw" | "sanitized_projection" | None`.
   - Khi lưu vào `Claim.verification` trong `cf4_records` / `eval_runs.jsonl`, telemetry Phase 09 (`quote_match_mode_counts`) đọc trực tiếp từ `claim["verification"]["quote_match_mode"]` (hoặc `ver.get("quote_match_mode")`).
   - *Lưu ý cho `eval/harness.py` và `agent/loop.py`:* Trong `paired_log["verified_claims_cf4"]` hiện tại có 6 trường (`claim_id`, `label`, `repaired`, `withdrawn`, `status`, `method`), còn `quote_match_mode` đã nằm đầy đủ trong `claims[*]["verification"]["quote_match_mode"]` của từng bản ghi `CF4` trong `eval_runs.jsonl` (Phase 09 có thể đọc từ `claims[*]["verification"]` và/hoặc bổ sung `quote_match_mode` vào `verified_claims_cf4`).
2. **Hợp đồng `alert_metadata` & `build_alert_metadata(alerts)`:**
   - Xuất khẩu tại `verify/l2_rules.py::build_alert_metadata(alerts)` -> `list[dict[str, Any]]` với các khóa chính xác: `alert_id`, `rule_type`, `rule_name`, `threshold_count`, `threshold_terms`, `backfill_log_count`.
   - `VerificationPipeline.verify_claim(claim, seen_log_ids, *, is_critical_asset=None, alias_to_real=None, alert_metadata=None)` chấp nhận cả `list[dict[str, Any]]` (chuẩn Phase 08) lẫn `dict[str, Any]` (tương thích ngược với `test_phase7_fixes.py`).
3. **Vị trí ghi `method="l2_sigma_lite"`:**
   - Nằm tại `verification["method"] == "l2_sigma_lite"` cho cả phán quyết `supported` lẫn `contradicted` của Sigma-Lite, trong khi các ca Sigma-Lite trả `None` (abstain) đi tiếp sang `verification["method"] == "l2_llm"` cho các claim có `subtype == "technique"`.
   - Do đó Phase 09 (`EVO-14` telemetry) tính chính xác trên các claim `subtype == "technique"` đã pass L1:
     - `sigma_lite_coverage` = tỉ lệ claim `technique` có `method == "l2_sigma_lite"`.
     - `sigma_lite_abstention_rate` = tỉ lệ claim `technique` chuyển xuống `method == "l2_llm"` (`1 - sigma_lite_coverage` trên tập `technique` pass L1).
4. **Hạng mục `UNMEASURED` sau Phase 08:**
   - Cấu trúc trường `kibana.alert.threshold_result` thật trên `LAKE01` (Elastic 8.19.x) và tỉ lệ `sanitized_projection` thực tế trên kịch bản S7 live.
