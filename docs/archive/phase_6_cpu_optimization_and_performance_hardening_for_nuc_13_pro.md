# PHASE 6: TỐI ƯU HÓA HIỆU NĂNG & ĐỘ THÔNG MINH CHO MINI PC (ASUS NUC 13 PRO, 64 GB DDR4, THUẦN CPU)

## Mục tiêu
Tối ưu hóa toàn bộ luồng gọi LLM và xử lý dữ liệu của `soc-agent` để giảm 3–5x độ trễ trên phần cứng thuần CPU (ASUS NUC 13 Pro 64 GB DDR4), chống lặp token/gọi tool thừa, đồng thời **giữ nguyên 100% tính toàn vẹn kiểm chứng L1/L2 và tính công bằng khoa học giữa CF2, CF3, CF4**.

## Ràng buộc bất biến (phải kiểm tra trước khi sửa)
1. Không làm hỏng bất kỳ test nào trong 38 test hiện có (`tests/test_phase1.py` đến `tests/test_phase5.py` và `tests/test_llm_router.py`).
2. **Cam kết bất biến Prompt Bước 3:** Prompt hệ thống của `CF3` và `CF4` vẫn phải giống hệt nhau 100% từng ký tự và tuyệt đối không nhắc tới L1/L2 hay cơ chế sửa một lần.
3. **Công bằng thực nghiệm:** Mọi tối ưu (ECS Field Projection, KV Cache Prefix, `num_predict`, HTTP Keep-Alive) phải áp dụng đồng đều cho cả `CF2`, `CF3` và `CF4`.
4. **Chạy 100% offline** trên máy C (`LLM_MOCK_MODE=true`, `ES_MOCK_MODE=true`, `SOAR_MOCK_MODE=true`).

---

## Nhiệm vụ chi tiết

### 6.1 Nén log bằng ECS Field Projection (`tools/sandbox.py`)
- Thêm hàm `project_ecs_record(record: dict) -> dict` và `project_ecs_records(records: list[dict]) -> list[dict]` trong `tools/sandbox.py` (chạy trước khi trả kết quả công cụ về Agent và trước bước bọc XML-Nonce).
- Chỉ giữ lại tập trường điều tra cốt lõi (hỗ trợ cả khóa phẳng `"host.name"` lẫn dict lồng nhau `{"host": {"name": ...}}`):
  ```python
  CORE_ECS_FIELDS = (
      "_id",
      "@timestamp",
      "event.code",
      "event.action",
      "host.name",
      "lab.host_key",
      "lab.host_role",
      "lab.logon_id",
      "lab.subject_logon_id",
      "user.name",
      "source.ip",
      "source.port",
      "destination.ip",
      "destination.port",
      "process.name",
      "process.parent.name",
      "process.entity_id",
      "process.parent.entity_id",
      "process.command_line",
      "winlog.logon.type",
      "winlog.event_data.TargetImage",
      "winlog.event_data.GrantedAccess",
      "network.community_id",
  )
  ```
- **Bảo toàn L1:** Tuyệt đối **không sửa, không cắt ngắn, không tóm tắt** giá trị của các trường được giữ lại — chỉ loại bỏ các trường kỹ thuật thừa (`agent.ephemeral_id`, `ecs.version`, `host.mac`, `winlog.opcode`, ...).
- Áp dụng cùng hàm `project_ecs_records` cho cả nhánh `CF2` (trong `agent/loop.py`) khi đưa log trực tiếp vào context để so sánh công bằng với `CF3`/`CF4`.
- Đảm bảo `seen_log_ids` vẫn ghi đầy đủ `_id` trước/sau khi project.

### 6.2 Khóa chặt KV Cache Prefix (`agent/prompts.py` & `agent/loop.py`)
- **System prompt tĩnh 100%:** Kiểm tra `AGENT_SYSTEM_PROMPT` (và mô tả 8 công cụ) tuyệt đối không chứa `session_nonce`, timestamp động, hay ID sự cố.
- **Đưa dữ liệu động xuống `messages[1]`:** Đặt `session_nonce` (và hướng dẫn ranh giới `<untrusted_log_data nonce="...">`), thông tin sự cố và Incident Briefing vào tin nhắn `user` đầu tiên (`messages[1]`).
- **Append-only conversation:** Trong `agent/loop.py`, mọi lượt phản hồi của model và kết quả tool mới chỉ được `.append(...)` vào cuối danh sách `messages`; tuyệt đối không chỉnh sửa nội dung các phần tử cũ trong `messages`.

### 6.3 Incident Briefing cô đọng ở Lượt 1 (`agent/loop.py` / `graph/`)
- Thêm hàm `build_incident_briefing(enriched_alert, candidate_links) -> str` để tóm tắt ngắn gọn thông tin có sẵn từ Bước 1 & 2 (mã cảnh báo, host/role, user, tài sản trọng yếu, `is_shared_host`, danh sách `CandidateLink` kèm mức `strong`/`medium`/`weak` và thực thể chung).
- Nạp bản briefing này ngay vào `messages[1]` của lượt đầu tiên để Agent không tốn vòng 1–2 gọi lại `get_alert` hay `get_asset_info`, mà đi thẳng vào truy vấn bằng chứng sâu (`get_process_tree`, `get_logon_sessions`, `get_network_links`).

### 6.4 Chặn gọi công cụ trùng lặp — Duplicate Call Guard (`agent/loop.py`)
- Duy trì tập `called_tool_hashes: set[str]` trong mỗi phiên điều tra.
- Tính khóa chuẩn hóa: `SHA-256(f"{tool_name}:{json.dumps(canonical_args, sort_keys=True)}")`.
- Nếu Agent gọi lại đúng `(tool_name, canonical_args)` đã thực hiện trước đó:
  - Không thực thi lại truy vấn ES và không nhét lại 50 dòng log vào ngữ cảnh.
  - Trả về 1 dòng thông báo ngắn: `{"status": "duplicate_call", "message": "Tool call identical to a previous turn; reuse prior output from context."}`
  - Ghi nhận bộ đếm `duplicate_calls_blocked` vào metadata của lượt chạy.

### 6.5 Trần token `num_predict` theo vai trò & HTTP Keep-Alive (`agent/llm_client.py`, `config/settings.yaml`)
- Thêm tham số mặc định trong `config/settings.yaml`:
  - `ollama_num_predict_verifier: 256`
  - `ollama_num_predict_agent: 1536`
  - `ollama_num_predict_triage: 1024`
  - `llm_timeout_sec: 240` (cập nhật gợi ý trong `.env.example` cho NUC 13 Pro thuần CPU)
- Trong `OllamaLLMClient`:
  - Dùng chung một phiên `httpx.Client` (connection pooling / HTTP Keep-Alive) trong suốt vòng đời instance thay vì khởi tạo client mới ở mỗi lời gọi; bổ sung phương thức `close()` (và hỗ trợ context manager `__enter__`/`__exit__`).
  - Với provider `ollama`, tự động truyền `"num_predict"` vào `"options"` theo `role` (`agent`, `verifier`, `triage`), đồng thời cho phép override trực tiếp khi gọi `chat(..., num_predict=...)`.
  - Ghi thêm `num_predict` vào `logs/llm_calls.jsonl` để tiện đối chiếu độ đo K1.

### 6.6 Kiểm tra lớp 0-token & Persistence cho `verifier_cache`
- Xác nhận `verify/cache.py` giữ nguyên file SQLite `verifier_cache` xuyên suốt nhiều lượt chạy lặp (không xóa/ghi đè bảng khi khởi tạo lại `VerificationPipeline`).
- Xác nhận toàn bộ `fact`, `time_order`, `same_chain` vẫn đi qua `verify/l2_rules.py` (0 token) trước khi chạm `verify/l2_llm.py`.

---

## Tiêu chí hoàn thành Phase 6
Tạo `tests/test_phase6_optimization.py` (100% offline, dùng `httpx.MockTransport` và `InMemoryESClient`) kiểm thử đủ 6 điểm:
1. `project_ecs_record` loại bỏ đúng các trường rác (`agent.ephemeral_id`, `ecs.version`, `host.mac`, ...), giữ nguyên văn giá trị của các trường cốt lõi (kể cả `lab.logon_id`, `process.command_line`), và khẳng định trích dẫn từ bản ghi đã project vẫn `PASS` kiểm chứng L1.
2. `AGENT_SYSTEM_PROMPT` tĩnh 100% qua 2 phiên điều tra với `nonce` khác nhau; `messages[1]` chứa `nonce` + Incident Briefing; lịch sử `messages` theo đúng cơ chế append-only.
3. `Duplicate Call Guard` chặn đúng lời gọi `(tool_name, args)` lặp lại, trả 1 dòng thông báo ngắn và tăng `duplicate_calls_blocked`.
4. `OllamaLLMClient` gửi đúng `options.num_predict` theo từng vai trò (`verifier=256`, `agent=1536`, `triage=1024`) và tái sử dụng cùng 1 instance `httpx.Client` (Keep-Alive).
5. `verifier_cache` SQLite giữ nguyên dữ liệu (cache hit) khi khởi tạo lại `VerificationPipeline` ở lượt chạy mới.
6. Chạy toàn bộ test dự án `.\.venv\Scripts\pytest.exe -v` đạt 100% pass (0 failed).