# PHASE 7: TỐI ƯU NÂNG CAO CHO LOCAL LLM (NHÓM A, B, C)

## Mục tiêu
Triển khai trọn bộ các kỹ thuật nâng cao từ 3 nhóm (Local Inference, Context Engineering, Neuro-Symbolic Verification) vào `d:/soc-agent/` để triệt tiêu lỗi typo ID/schema của model local, giảm mạnh token prefill và số lần gọi L2-LLM trên **ASUS NUC 13 Pro (64 GB DDR4, thuần CPU)** mà vẫn **giữ nguyên 100% tính nghiêm ngặt L1/L2, tính bất biến CF3 ≡ CF4 và 43 test hiện có**.

## Ràng buộc bắt buộc
1. Chạy **100% offline** trên máy C (`LLM_MOCK_MODE=true`, `ES_MOCK_MODE=true`, `SOAR_MOCK_MODE=true`, dùng `httpx.MockTransport` và `InMemoryESClient`).
2. Không tải model LLM, không cài dịch vụ hệ thống, không phá vỡ 43 test cũ (`tests/test_phase1.py` đến `tests/test_phase6.py` và `tests/test_llm_router.py`).
3. Mọi tối ưu format log (`Compact Table`, `Event Folding`, `Short Log ID Aliasing`) phải áp dụng **đồng đều cho cả CF2, CF3 và CF4** để bảo toàn tính công bằng thực nghiệm.

---

## Nhóm A — Tối ưu tầng Local Inference

### A.1 Tài liệu hóa cấu hình Ollama (`.env.example`)
Bổ sung khối chú thích cấu hình khuyến nghị cho Mini PC 64 GB DDR4 trong `.env.example` (không ghi đè logic hiện có):
```env
# Khuyến nghị đặt trên ASUS NUC 13 Pro (64 GB DDR4, thuần CPU):
# OLLAMA_MAX_LOADED_MODELS=2
# OLLAMA_KEEP_ALIVE=-1
# OLLAMA_FLASH_ATTENTION=1
# OLLAMA_KV_CACHE_TYPE=q8_0
# OLLAMA_NUM_THREAD=8   # 6 hoặc 8 cho i5/i7; 4 cho i3
# VERIFIER_MODEL=gemma4:26b (ưu tiên MoE thay vì Dense 24B)
```

### A.2 Early-Stopping Self-Consistency (`verify/l2_llm.py`)
Khi phiếu 1 (`temp=0.0`) cần kích hoạt bỏ phiếu (`label == "uncertain"`, `confidence_level != "high"`, hoặc `is_critical_asset == True`):
- Gọi tuần tự **phiếu 2 (`temp=0.2`)** trước.
- Nếu `vote_2.label == vote_1.label`: **dừng ngay lập tức** (đã đạt đa số 2/3, không gọi phiếu 3), ghi `early_stopped: True` và `votes` gồm 2 phần tử.
- Chỉ gọi **phiếu 3 (`temp=0.2`)** khi `vote_2.label != vote_1.label`:
  - Nếu có nhãn đạt >= 2/3 -> chốt nhãn đó.
  - Nếu 3 phiếu phân tán khác nhau -> trả `label="uncertain"`, `needs_analyst=True`.

### A.3 Optional Stage-wise Batching (`eval/harness.py`)
- Thêm cờ CLI tùy chọn `--stage-wise` (mặc định `False` để giữ nguyên hành vi cũ).
- Khi bật `--stage-wise`: thực thi theo đúng 4 pha cho toàn batch sự cố:
  1. **Pha 1 (Agent):** Chạy Bước 3 (lần 1) cho toàn bộ sự cố CF3/CF4 -> lưu cache đầu ra lần 1.
  2. **Pha 2 (Verifier):** Chạy Bước 4 (L1 + L2-Rules + L2-LLM) cho toàn bộ sự cố.
  3. **Pha 3 (Agent Repair):** Gom tất cả sự cố có claim bị từ chối chạy lượt sửa 1 lần.
  4. **Pha 4 (Re-verify + Merge/Triage):** Kiểm chứng lại các claim đã sửa -> Bước 5 & 6.

---

## Nhóm B — Context Engineering & Chống lỗi Local LLM từ gốc

### B.1 Session Short Log ID Aliasing (`tools/sandbox.py`, `agent/loop.py`, `verify/l1_structure.py`)
- Trong `ToolSandbox`:
  - Thêm 2 dict theo phiên: `real_to_alias: dict[str, str]` và `alias_to_real: dict[str, str]`.
  - Thêm hàm `register_alias(real_id: str) -> str`: gán tuần tự `L01`, `L02`, `L03`, ... (định dạng `f"L{idx:02d}"` hoặc `L100` nếu > 99).
  - Thêm hàm `resolve_log_id_aliases(claims: list[dict | Claim], alias_to_real: dict[str, str]) -> list`: dịch ngược `evidence[i].log_id` từ `L04` về ES `_id` thật trước khi đưa vào `VerificationPipeline` (L1).
  - **Ràng buộc an toàn:** Nếu LLM bịa mã như `L99` không tồn tại trong `alias_to_real`, giữ nguyên `"L99"` để L1 chặn bình thường (`seen_log_ids` / tồn tại ES đều fail).

### B.2 Evidence-First Structured Decoding (`config/schemas.py`, `agent/llm_client.py`)
- Trong `config/schemas.py`, sắp xếp lại thứ tự field trong model `Claim` theo chiều **bằng chứng trước, kết luận sau**:
  1. `claim_id`
  2. `evidence` (`list[EvidenceRef]`)
  3. `fields` (`dict[str, Any]`)
  4. `type`
  5. `subtype`
  6. `text`
  7. `verification`
- Trong `agent/llm_client.py`, thêm hàm `inline_json_schema(schema: dict) -> dict`:
  - Đệ quy thay thế toàn bộ `$ref` trỏ vào `$defs` bằng nội dung schema thật và xóa khóa `$defs` ở gốc (tránh lỗi GBNF parser của Ollama khi gặp `$ref` lồng nhau).
  - Cho phép truyền dict JSON Schema đã làm phẳng vào `format` của payload `/api/chat` khi gọi `ollama` (vẫn giữ tương thích ngược với `format="json"` và `extract_clean_json()`).

### B.3 Compact Table + Event Folding (`tools/sandbox.py`, `agent/loop.py`)
- Thêm hàm `fold_similar_events(rows: list[dict], alias_fn) -> list[dict]`:
  - Nhóm các bản ghi trùng khóa `(event.code, lab.host_key, user.name, source.ip, destination.ip, destination.port, process.name)`.
  - Nhóm có >= 2 bản ghi được gộp thành 1 dòng đại diện kèm: `count`, `first_ts`, `last_ts`, `sample_log_ids` (tối đa 2 mã alias đầu và cuối, ví dụ `["L05", "L46"]`), đồng thời đăng ký đầy đủ các `_id` vào `seen_log_ids`.
- Thêm hàm `format_logs_compact_table(rows: list[dict], alias_fn) -> str`:
  - Xuất bảng TSV/Markdown siêu gọn: dòng đầu là header gồm duy nhất các cột có giá trị (bỏ qua cột `null`/`""` trong batch).
  - Thay `_id` dài bằng mã ngắn `L01`, `L02`..., giữ **nguyên văn** giá trị của các cột còn lại để L1 đối chiếu `quotes` chính xác 100%.
- Áp dụng đồng đều `fold_similar_events` + `format_logs_compact_table` cho kết quả tool ở Bước 3 (CF3/CF4) và đầu vào log của `CF2`.

---

## Nhóm C — Neuro-Symbolic Verification

### C.1 Sigma-Lite Pre-Verifier & Negative Filter (`verify/l2_rules.py`, `verify/pipeline.py`)
Thêm hàm `verify_technique_sigma_lite(claim, evidence_docs) -> dict | None` chạy **0 token** ngay trước `verify/l2_llm.py` cho `subtype == "technique"`:
- **Negative Filter (chặn ngược nhanh -> `contradicted`, 0 token):**
  - `T1059.001` (PowerShell) nhưng toàn bộ log trích dẫn không chứa `powershell`, `pwsh`, hay `event.code == "4104"`.
  - `T1003.001` (LSASS Dumping) nhưng không có `lsass` trong `TargetImage`/`command_line` và không có `event.code == "10"`.
  - `T1110` (Brute Force) nhưng không có `event.code` trong `("4625", "4776")` trong các log trích dẫn.
- **Positive Fast-Confirm (chỉ chữ ký hiển nhiên -> `supported`, 0 token):**
  - `T1003.001`: Sysmon `event.code == "10"` và `TargetImage` chứa `lsass.exe` từ `SourceImage` ngoài danh sách hệ thống (`msmpeng.exe`, `svchost.exe`, `csrss.exe`, `wininit.exe`, `wmiprvse.exe`, `vmtoolsd.exe`, `lsass.exe`, `taskmgr.exe`).
  - `T1110`: Tập log trích dẫn chứa `event.code == "4625"` (hoặc dòng gộp có `count >= 5`) kèm `source.ip` cụ thể.
- **Minh bạch thực nghiệm:** Khi Sigma-Lite ra quyết định, bắt buộc gán `"method": "l2_sigma_lite"` (tách biệt hoàn toàn với `"method": "l2_llm"`). Nếu không khớp cả negative lẫn positive thì trả `None` để đẩy sang `l2_llm.py` như bình thường.

### C.2 Shared Log Prefix Caching (`verify/l2_llm.py`)
- Sắp xếp cố định các bản ghi log trích dẫn theo `log_id` tăng dần.
- Đặt toàn bộ khối dữ liệu log trích dẫn ở **đầu** User Prompt, và đặt nội dung câu hỏi/claim cần chấm ở **cuối** User Prompt để Ollama tái sử dụng KV Cache giữa các claim trích dẫn chung một nhóm log trong cùng sự cố.

---

## Tiêu chí hoàn thành Phase 7
Tạo file `tests/test_phase7.py` (100% offline) kiểm chứng đủ 7 mục:
1. **Short Log ID Aliasing:** Ánh xạ `L01`, `L02`..., dịch ngược đúng về `_id` thật, và chặn mã bịa `L99` tại L1.
2. **Evidence-First Schema & `inline_json_schema`:** `Claim.model_json_schema()` đặt `evidence` trước `text`; `inline_json_schema()` loại sạch `$defs` và `$ref`.
3. **Compact Table + Event Folding:** Gộp đúng kịch bản ồn Brute Force (`count`, `first_ts`, `last_ts`, `sample_log_ids`), bỏ cột null/rỗng, và giữ nguyên văn giá trị để L1 pass.
4. **Early-Stopping Self-Consistency:** Dừng ngay sau 2 phiếu khi `vote_2 == vote_1` (`early_stopped=True`); chỉ gọi phiếu 3 khi `vote_2 != vote_1`.
5. **Sigma-Lite Pre-Verifier:** Chặn nhanh `T1059.001` không có PowerShell (`contradicted`, `method="l2_sigma_lite"`, 0 token), xác nhận nhanh `T1003.001` LSASS rõ ràng (`supported`, `method="l2_sigma_lite"`), và trả `None` (đẩy sang L2-LLM) với ca mơ hồ.
6. **Shared Log Prefix Caching:** 2 claim trích cùng tập log có phần đầu User Prompt giống hệt nhau từng byte (cùng prefix log đã sort).
7. **Stage-wise Batching:** `eval/harness.py` chạy `--stage-wise` thành công ở chế độ `--mock` và sinh đủ kết quả `CF1–CF4`.

Nghiệm thu:
- Chạy `.\.venv\Scripts\pytest.exe -v` pass 100% (0 failed).
- Báo cáo ngắn gọn: danh sách file tạo/cập nhật, kết quả `pytest -v`, và tỉ lệ giảm byte/token của `Compact Table + Event Folding` so với JSON 23 trường cũ.