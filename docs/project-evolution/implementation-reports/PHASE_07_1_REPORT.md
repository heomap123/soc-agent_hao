# Implementation Report — Phase 7.1 (Pre-Live Real-World Edge-Case Fixes)

> **Ngày lập báo cáo:** 2026-12-25  
> **Phạm vi:** Vá 5 điểm góc cạnh trước khi chuyển mã nguồn `soc-agent` sang lab thực tế (Laptop B / `LAKE01` / `ORCH01` / ASUS NUC 13 Pro).  
> **Trạng thái xác minh tổng quát:** `VERIFIED_MOCK` (56/56 `pytest` PASS offline; chưa chạy `VERIFIED_LIVE` trên `LAKE01` hay ASUS NUC 13 Pro).

---

## 1. Tóm tắt 5 Hạng mục Phase 7.1 đã Triển khai

1. **Khóa Event Folding bằng Allow-list + `min_sample_ids=5` + `alert_metadata` cho Sigma-Lite `T1110`:**
   - `tools/sandbox.py`: Định nghĩa `FOLDABLE_EVENT_CODES = frozenset({"4625", "4624", "4776", "5156", "5140"})` và `FOLDABLE_EVENT_DATASETS = frozenset({"nftables", "suricata.eve"})`, `DEFAULT_FOLD_SAMPLE_IDS = 5`. Hàm `_is_foldable_event()` từ chối gộp mọi sự kiện ngoài allow-list hoặc có mang payload lệnh/tệp (`process.command_line`, `file.path`, `target.filename`, `winlog.event_data.TargetFilename`). Các nhóm được gộp giữ tối thiểu 5 ID mẫu (`sample_log_ids`) và đăng ký toàn bộ qua `alias_fn` vào `seen_log_ids` + `alias_to_real`.
   - `verify/l2_rules.py` & `verify/pipeline.py`: Thêm `_extract_alert_threshold_count()` và tham số tùy chọn `alert_metadata: dict[str, Any] | None = None` vào `verify_technique_sigma_lite()` và `VerificationPipeline.verify_claim()` để fast-confirm `T1110` (0 token) khi alert R8 có `threshold_result.count >= 5` (hoặc `event_count`/`count`/`matched_events`/`evidence_resolution.log_ids >= 5`) ngay cả khi Agent chỉ trích dẫn 2–3 mẫu `4625`.
2. **Chống lệch cột TSV do `\t` / `\r` / `\n` trong payload Prompt Injection S7:**
   - `agent/security.py`: Thêm `sanitize_tsv_cell()` chạy `sanitize_untrusted_text()` trước rồi thay thế `\t`, `\r`, `\n`, `\u2028`, `\u2029` thành khoảng trắng đơn `" "`.
   - `tools/sandbox.py`: `_format_cell()` áp dụng `sanitize_tsv_cell()` cho cả giá trị scalar lẫn `list` trước khi ghép dòng TSV trong `format_logs_compact_table()`.
3. **Nhất quán Short Alias (`L01..`) trong vòng Repair:**
   - `verify/repair.py`: Thêm `mask_real_ids_with_aliases()`, `alias_repair_message()`, `alias_claim_log_ids()` và hỗ trợ tham số `real_to_alias` trong `build_repair_message()` / `RepairManager.request_repair()`.
   - `agent/loop.py`: `run_repair_turn()` luôn ánh xạ ngược toàn bộ ES `_id` thật trong `rejected_claims` và `repair_messages` (`reason`, `actual_values`) sang `L01..` qua `tool_registry.sandbox.real_to_alias` trước khi đưa vào prompt sửa của Agent; `run_paired_cf3_cf4()` cũng truyền `real_to_alias` khi gọi `repair_manager.request_repair()`.
4. **Checklist hành vi MITRE ngắn gọn cho L2-LLM:**
   - `config/attack_offline.json`: Bổ sung `required_observables` (`list[str]`) và `negative_indicators` (`list[str]`) cho toàn bộ **23 kỹ thuật MITRE** (19 kỹ thuật sẵn có + bổ sung 4 kỹ thuật S1–S8: `T1098`, `T1204.002`, `T1543.003`, `T1558.003`).
   - `verify/l2_llm.py`: Cập nhật `VERIFIER_SYSTEM_PROMPT` và `build_independent_verifier_messages()` để đưa `mitre_behavioral_checklist` (`required_observables`, `negative_indicators`) vào prompt khi kiểm chứng `subtype == "technique"`.
5. **Script Smoke-Test & Benchmark Ollama cho Laptop B / NUC 13 Pro:**
   - `scripts/bench_ollama_nuc.py` *(tạo mới)*: Hỗ trợ `--dry-run` (100% offline), chạy test xen kẽ 1 request Agent + 1 request Verifier (đo `prompt_eval_duration_ms`, `eval_duration_ms`, `eval_rate_tok_s`) và so sánh `format="json"` vs `inline_json_schema(...)` (schema có chứa `anyOf` và `additionalProperties: false`).

---

## 2. Danh sách File Tạo mới / Sửa đổi

> **Ghi chú Git:** Thư mục `d:/soc-agent/` hiện không phải là Git repository (`fatal: not a git repository`), do đó không có đầu ra `git diff --stat`. Danh sách dưới đây đối chiếu trực tiếp các tệp đã tạo/sửa trong Phase 7.1:

| Tệp | Hành động | Tóm tắt thay đổi |
| :--- | :--- | :--- |
| `tools/sandbox.py` | Sửa đổi | Thêm `FOLDABLE_EVENT_CODES`, `FOLDABLE_EVENT_DATASETS`, `DEFAULT_FOLD_SAMPLE_IDS = 5`, `_is_foldable_event()`, cập nhật `fold_similar_events()` và `_format_cell()`. |
| `agent/security.py` | Sửa đổi | Thêm `sanitize_tsv_cell()`. |
| `verify/l2_rules.py` | Sửa đổi | Thêm `_extract_alert_threshold_count()` và nhánh `alert_metadata` trong `verify_technique_sigma_lite()`. |
| `verify/pipeline.py` | Sửa đổi | Thêm tham số tùy chọn `alert_metadata` vào `VerificationPipeline.verify_claim()` và chuyển xuống `verify_technique_sigma_lite()`. |
| `verify/repair.py` | Sửa đổi | Thêm `mask_real_ids_with_aliases()`, `alias_repair_message()`, `alias_claim_log_ids()`, tham số `real_to_alias`. |
| `agent/loop.py` | Sửa đổi | Mask ngược `rejected_claims` và `repair_messages` bằng `real_to_alias` trong `run_repair_turn()` và `run_paired_cf3_cf4()`. |
| `config/attack_offline.json` | Sửa đổi | Mở rộng lên 23 kỹ thuật MITRE, đủ `required_observables` và `negative_indicators`. |
| `verify/l2_llm.py` | Sửa đổi | Đưa `mitre_behavioral_checklist` vào `build_independent_verifier_messages()` và hướng dẫn trong `VERIFIER_SYSTEM_PROMPT`. |
| `scripts/bench_ollama_nuc.py` | Tạo mới | Script smoke-test & benchmark Ollama (interleaved Agent/Verifier + JSON vs GBNF `inline_json_schema`, có `--dry-run`). |
| `tests/test_phase7_fixes.py` | Tạo mới | 6 bài test nghiệm thu toàn bộ 6 tiêu chí Phase 7.1. |
| `tests/test_phase7.py` | Sửa đổi | Cập nhật 1 assertion `sample_log_ids` từ 2 mẫu lên 5 mẫu theo quy chuẩn Phase 7.1. |

---

## 3. Bảng Đối chiếu Acceptance Criteria

| # | Tiêu chí Nghiệm thu | Kết quả | Nhãn xác minh | Ghi chú thực tế |
| :--- | :--- | :---: | :---: | :--- |
| AC-1 | 3 lệnh `powershell.exe` khác `process.command_line` trên cùng host/user KHÔNG bị Event Folding gộp mất lệnh. | **PASS** | `VERIFIED_MOCK` | `test_event_folding_never_folds_distinct_process_commands_on_same_host_user` PASS. |
| AC-2 | 45 dòng `4625` trùng mẫu được gộp với `sample_log_ids >= 5`, đăng ký đủ vào `seen_log_ids` + `alias_to_real`, Sigma-Lite fast-confirm đúng `T1110` (cả 5 mẫu lẫn 2 mẫu + `alert_metadata`). | **PARTIAL** *(Unit PASS, Caller chưa nối `alert_metadata`)* | `VERIFIED_MOCK` | Unit test & `VerificationPipeline.verify_claim(..., alert_metadata=...)` PASS; tuy nhiên `agent/loop.py::run_paired_cf3_cf4` và `eval/harness.py` hiện chưa truyền `alert_metadata` xuống `verify_claim()` (xem Mục 5.1). |
| AC-3 | Payload S7 chứa `\t`, `\n`, `</untrusted_log_data>`, `L99\t...` trong `command_line` (cả scalar & list) không làm lệch số cột bảng TSV. | **PASS** | `VERIFIED_MOCK` | `test_tsv_compact_table_blocks_s7_tab_newline_and_fake_l99_row_injection` PASS. |
| AC-4 | `RepairMessage` và `rejected_claims` trong `run_repair_turn()` chỉ chứa mã alias `L01..`, không rò rỉ `_id` 20 ký tự thật của ES. | **PASS** | `VERIFIED_MOCK` | `test_repair_turn_masks_real_es_ids_with_short_aliases_no_leak` PASS. |
| AC-5 | `config/attack_offline.json` có đủ `required_observables` / `negative_indicators` (23 kỹ thuật, đủ nhóm S1–S8) và được đưa vào prompt L2-LLM. | **PASS** | `VERIFIED_MOCK` | `test_attack_offline_behavioral_checklists_injected_into_l2_llm_prompt` PASS. |
| AC-6 | `scripts/bench_ollama_nuc.py --dry-run` chạy thành công 100% offline. | **PASS** | `VERIFIED_MOCK` | Exit code 0; `test_bench_ollama_nuc_script_dry_run_succeeds` PASS. |
| AC-7 | `.\.venv\Scripts\pytest.exe -v` pass 100% (50 test cũ + 6 test mới Phase 7.1, 0 failed). | **PASS** | `VERIFIED_MOCK` | **56 passed, 0 failed** trong 3.31s. |

---

## 4. Output Thực tế các Lệnh Kiểm chứng

### 4.1 `.\.venv\Scripts\python.exe scripts/bench_ollama_nuc.py --dry-run`
```json
{
  "dry_run": true,
  "base_url": "http://127.0.0.1:11434",
  "agent_model": "qwen3.6:35b-a3b",
  "verifier_model": "gemma4:26b",
  "num_ctx": 8192,
  "interleaved": {
    "agent": {
      "prompt_eval_count": 256,
      "eval_count": 64,
      "prompt_eval_duration_ms": 150.0,
      "eval_duration_ms": 2800.0,
      "total_duration_ms": 2980.0,
      "wall_ms": 1.0,
      "prompt_eval_rate_tok_s": 1706.67,
      "eval_rate_tok_s": 22.86
    },
    "verifier": {
      "prompt_eval_count": 256,
      "eval_count": 64,
      "prompt_eval_duration_ms": 150.0,
      "eval_duration_ms": 2800.0,
      "total_duration_ms": 2980.0,
      "wall_ms": 1.0,
      "prompt_eval_rate_tok_s": 1706.67,
      "eval_rate_tok_s": 22.86
    }
  },
  "format_comparison": {
    "format_json": {
      "prompt_eval_count": 256,
      "eval_count": 64,
      "prompt_eval_duration_ms": 150.0,
      "eval_duration_ms": 2800.0,
      "total_duration_ms": 2980.0,
      "wall_ms": 1.0,
      "prompt_eval_rate_tok_s": 1706.67,
      "eval_rate_tok_s": 22.86
    },
    "inline_json_schema_gbnf": {
      "prompt_eval_count": 256,
      "eval_count": 64,
      "prompt_eval_duration_ms": 180.0,
      "eval_duration_ms": 3200.0,
      "total_duration_ms": 3400.0,
      "wall_ms": 1.0,
      "prompt_eval_rate_tok_s": 1422.22,
      "eval_rate_tok_s": 20.0
    },
    "gbnf_vs_json_eval_rate_ratio": 0.875,
    "schema_checks": {
      "has_anyOf": true,
      "has_additionalProperties_false": true,
      "has_defs_or_ref": false
    }
  }
}
```
*(Lưu ý: các số liệu tốc độ trên là số liệu tổng hợp nội bộ của chế độ `--dry-run`, hoàn toàn KHÔNG phải kết quả đo trên NUC 13 Pro.)*

### 4.2 `.\.venv\Scripts\pytest.exe -v`
```text
============================= test session starts =============================
platform win32 -- Python 3.14.2, pytest-9.2.0, pluggy-1.7.0 -- D:\soc-agent\.venv\Scripts\python.exe
cachedir: .pytest_cache
rootdir: D:\soc-agent
configfile: pytest.ini
testpaths: tests
plugins: anyio-4.16.0
collecting ... collected 56 items
...
tests/test_phase7_fixes.py::test_event_folding_never_folds_distinct_process_commands_on_same_host_user PASSED [ 91%]
tests/test_phase7_fixes.py::test_event_folding_45_4625_keeps_at_least_5_samples_and_sigma_lite_confirms_t1110 PASSED [ 92%]
tests/test_phase7_fixes.py::test_tsv_compact_table_blocks_s7_tab_newline_and_fake_l99_row_injection PASSED [ 94%]
tests/test_phase7_fixes.py::test_repair_turn_masks_real_es_ids_with_short_aliases_no_leak PASSED [ 96%]
tests/test_phase7_fixes.py::test_attack_offline_behavioral_checklists_injected_into_l2_llm_prompt PASSED [ 98%]
tests/test_phase7_fixes.py::test_bench_ollama_nuc_script_dry_run_succeeds PASSED [100%]

======================== 56 passed, 1 warning in 3.31s ========================
```

---

## 5. Open Checks & Known Risks

### 5.1 Kết quả 3 Kiểm tra Chỉ-đọc Điểm nối Phase 7.1
1. **Điểm nối `alert_metadata` từ `agent/loop.py` & `eval/harness.py` -> `VerificationPipeline.verify_claim()` (`CHƯA NỐI HOÀN TOÀN`):**
   - `VerificationPipeline.verify_claim()` và `verify_technique_sigma_lite()` đã hỗ trợ `alert_metadata` và pass unit test.
   - Tuy nhiên, cả `agent/loop.py::run_paired_cf3_cf4()` (các dòng gọi `v_pipe.verify_claim(claim, seen_log_ids)` và `v_pipe.verify_claim(revised, seen_log_ids)`) lẫn `eval/harness.py::_run_stage_wise_cf3_cf4()` **chưa truyền `alert_metadata` của alert R8** vào `verify_claim()`.
   - Ngoài ra, `collectors/alert_reader.py::_resolve_threshold_backfill()` hiện lưu `evidence_resolution` (`method`, `lookback_minutes`, `terms`, `refs`, `log_ids`) nhưng chưa lưu lại trực tiếp `threshold_result.count` gốc của Elastic Security khi số event gốc vượt quá giới hạn backfill 50.
   - *Ảnh hưởng thực tế:* Nếu Agent trích dẫn đủ 5 `sample_log_ids` từ dòng gộp `4625`, nhánh `>= 5` bản ghi trong `evidence_docs` vẫn tự động fast-confirm `T1110`; nhưng nếu Agent chỉ trích dẫn 2–3 mẫu thì fallback `alert_metadata` sẽ chưa được kích hoạt trong đường chạy `run_paired_cf3_cf4` / `eval.harness` cho tới khi nối thêm tham số này.
2. **Đệ quy & thứ tự độ dài giảm dần trong `verify/repair.py` (`ĐẠT — VERIFIED_MOCK`):**
   - `mask_real_ids_with_aliases()` sắp xếp các cặp `(real_id, alias)` theo `len(real_id)` giảm dần (`reverse=True`) trước khi thay thế trong chuỗi `reason`, tránh ID ngắn đè lên phần đầu/giữa của ID dài.
   - Hàm duyệt đệ quy đầy đủ `str`, `list`, `tuple`, và cả khóa + giá trị của `dict` lồng nhau trong `actual_values`.
   - `eval/harness.py::_run_stage_wise_cf3_cf4()` không truyền `real_to_alias` ở bước `request_repair()`, nhưng `run_repair_turn()` ở Stage 3 luôn tự động lấy `item["registry"].sandbox.real_to_alias` để mask toàn bộ `rejected_claims` và `repair_messages` nên không xảy ra rò rỉ `_id` thật.
   - *Rủi ro biên nhỏ:* Thay thế chuỗi con (`text.replace(real_id, alias)`) không kiểm tra ranh giới từ (`\b`), an toàn với ES `_id` thật 20 ký tự nhưng cần lưu ý nếu có ID thử nghiệm quá ngắn.
3. **Thứ tự `sanitize_tsv_cell()` vs XML-Nonce & tương thích `quotes` của L1 (`ĐẠT VỚI KHOẢNG TRẮNG — CÓ RỦI RO BIÊN KHI ESCAPE TAG`):**
   - **Thứ tự gọi:** `sanitize_tsv_cell()` được gọi trong `format_logs_compact_table()` **trước** khi chuỗi bảng TSV được đưa vào `wrap_untrusted_log(table, nonce)`.
   - **Khớp `quotes` khi log gốc chứa `\t` / `\r` / `\n`:** Trong `verify/l1_structure.py`, `_normalize_quote_text()` thực hiện `" ".join(str(value).strip().lower().split())`. Vì `str.split()` tự động quy chuẩn mọi ký tự khoảng trắng (`\t`, `\r`, `\n`, `\u2028`, `\u2029`) về 1 khoảng trắng đơn, nên **L1 vẫn khớp chính xác** khi Agent trích dẫn chuỗi đã phẳng hóa từ bảng TSV.
   - **Rủi ro biên:** Nếu log gốc chứa thẻ `<untrusted_log_data>` (bị escape thành `&lt;untrusted_log_data&gt;`) hoặc ký tự điều khiển bị xóa (`\x00-\x08`, bidi/zero-width), và Agent trích dẫn nguyên văn chuỗi đã bị escape/xóa vào `quotes`, L1 so với `_source` gốc trong ES sẽ báo không khớp (`contradicted`) vì `_normalize_quote_text()` không giải mã HTML entity hay lọc ký tự điều khiển.

### 5.2 Các Hạng mục `UNMEASURED` cần đo trên Lab Thật
- Tốc độ thực tế (`eval_rate_tok_s`, `prompt_eval_duration_ms`, `eval_duration_ms`) của Ollama trên **ASUS NUC 13 Pro** khi bật `inline_json_schema(...)` có `anyOf` + `additionalProperties: false` so với `format="json"`.
- Quét thông số `OLLAMA_NUM_THREAD` (`4` / `6` / `8` / `12`) trên NUC 13 Pro và mức sử dụng RAM khi giữ đồng thời 2 model (`qwen3.6:35b-a3b` + `gemma4:26b`, `OLLAMA_MAX_LOADED_MODELS=2`).
- Cấu trúc trường ECS thực tế của Winlogbeat/Sysmon/Suricata/`nftables` trên `LAKE01` (Elastic Stack 8.19.x), đặc biệt alert Threshold R8 và các trường `event.dataset` / `winlog.event_data.*`.
- Độ trễ đầu-cuối (end-to-end latency) và tỷ lệ `uncertain` / repair thật của các kịch bản S2, S7, S8 trên mô hình LLM local thật.
