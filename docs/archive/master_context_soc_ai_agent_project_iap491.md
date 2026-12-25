# MASTER CONTEXT: SOC AI AGENT (IAP491 - FPTU - Nhóm 05)

## 1. Mục tiêu đồ án
Xây dựng pipeline **liên kết cảnh báo dựa trên bằng chứng** kết hợp **kiểm chứng bằng chứng hai lớp (L1/L2)** nhằm giảm kết luận thiếu căn cứ (ảo giác) của LLM agent trong phân tích attack chain và triage cảnh báo tại SOC doanh nghiệp.

## 2. Kiến trúc triển khai vật lý
- **Máy A (Lab & Mạng, 32 GB RAM):** NET01 (router/nftables/Suricata), DC01 (`10.10.10.10`), SRV01 (`10.10.10.20`), WS01 (`10.10.20.11`), WS02 (`10.10.20.12`), ATK01 (`10.10.40.10`, tùy chọn). Đã hoàn tất G2.
- **Máy B (SOC & Agent, 32 GB RAM):**
  - VM `LAKE01` (`10.10.30.10`): Elastic Stack 8.19.x (Logstash :5044, Elasticsearch :9200, Kibana :5601).
  - VM `ORCH01` (`10.10.30.20`): Ticket, Analyst Command Center UI siêu nhẹ (:8000), SOAR client.
  - Windows Host B (`10.10.30.1`): Chạy mã nguồn **`soc-agent`** này.
- **Mini PC (AI Local, 64 GB RAM, từ xa):** Chạy Ollama (`http://127.0.0.1:11434` qua SSH Tunnel/WireGuard).
  - Agent LLM: `qwen3.6:35b-a3b` (tắt thinking, `format: json`, `temp=0.3`).
  - Verifier LLM: `gemma4:26b` (hoặc `mistral-small3.2:24b`, khác họ mô hình với Agent).
- **Máy C (Môi trường phát triển này):** Build toàn bộ `soc-agent` với **`LLM_MOCK_MODE=true`** và `OLLAMA_BASE_URL=http://127.0.0.1:11434`. Khi chép sang Máy B chỉ cần sửa `.env`.

## 3. Pipeline 6 bước có kiểm soát
1. **Bước 1 (Xác định):** Tiền xử lý & làm giàu cảnh báo (vai trò host, nhóm AD, độ quan trọng tài sản, TI).
2. **Bước 2 (Xác định):** Đồ thị thực thể (NetworkX trong bộ nhớ) sinh ứng viên liên kết. Gán mức: **Mạnh**, **Vừa**, **Yếu**.
   - `T_login = 5 phút`, `T_chain = 60 phút`, `Delta_clock = 2 giây`.
   - Phiên đăng nhập nối hai host trong `T_login` = **Mạnh** (ngoài `T_login` = **Vừa**).
   - Hạ 1 bậc cho host dùng chung (`srv01`, `dc01`) hoặc thực thể phổ biến (trừ liên kết process cha-con hoặc nối hai host).
3. **Bước 3 (LLM + Công cụ chỉ đọc):** Agent điều tra qua **5 công cụ lõi + 3 helper nội bộ**, tối đa **8 vòng gọi** (+2 vòng sửa), tối đa **50 dòng/lời gọi**. Xuất danh sách **khẳng định nguyên tử**.
   - Phòng thủ Prompt Injection 3 lớp: (1) XML-Nonce Isolation & Sanitization, (2) Tool Sandbox Pydantic/regex & Strict JSON Schema, (3) L1/L2 Verification độc lập + Human-in-the-Loop.
4. **Bước 4 (Kiểm chứng 2 lớp):**
   - **L1 (Mã xác định):** Kiểm tra schema, `log_id` tồn tại, trường & giá trị trích dẫn khớp nguyên văn, log đã từng được tool trả về trong phiên, mã MITRE hợp lệ.
   - **L2-Rules (Mã xác định, 0 token, ưu tiên tuyệt đối):** Xử lý `process_execution`, `logon`, `network_connection`, `file_event`, `time_order`, `same_chain`.
   - **L2-LLM Verifier (Khác họ mô hình):** Chỉ xử lý `technique` và `intent_severity`. Dùng **Deterministic Cache (SHA-256)** + **Controlled Self-Consistency** (lần 1 `temp=0.0`; kích hoạt thêm 2 phiếu `temp=0.2` khi `uncertain` hoặc `confidence < high` hoặc tài sản trọng yếu).
   - **3 nhãn khẳng định:** `supported`, `unsupported`, `contradicted` (cộng trạng thái `uncertain` -> gắn cờ chuyển analyst).
   - **Sửa một lần:** Trả `claim_id`, `label`, `reason`, `actual_values` cho agent; tối đa 1 lần sửa/khẳng định, vẫn không đạt thì rút.
5. **Bước 5 (Xác định):** Dựng chain bằng thành phần liên thông trên cạnh đã kiểm chứng (`>= 1 Mạnh` hoặc `>= 2 Vừa độc lập`; `Yếu` không bao giờ đủ). Ánh xạ MITRE ATT&CK offline.
6. **Bước 6 (LLM + kiểm chứng lại):** Triage, tạo báo cáo JSON, gắn cờ khẳng định chưa kiểm chứng, đề xuất hành động theo chính sách 3 bậc (bậc 2/3 luôn `requires_approval: true`, `status: pending_analyst`).

## 4. Cấu trúc thư mục chuẩn `soc-agent/`
```text
soc-agent/
  config/      settings.yaml, schemas.py (Pydantic v2), attack_offline.json
  collectors/  alert_reader.py, es_client.py
  graph/       enrich.py, candidates.py, merge.py, cf1_baseline.py
  tools/       sandbox.py, core_tools.py, helper_tools.py, registry.py
  agent/       llm_client.py, security.py, prompts.py, loop.py, repair.py
  verify/      l1_structure.py, l2_rules.py, cache.py, l2_llm.py, pipeline.py
  triage/      report.py
  eval/        harness.py, metrics.py, blind_label_ui.py
  orch/        app.py (FastAPI + HTML siêu nhẹ), soar_mock.py
  tests/       test_pipeline.py, fixtures/
  .env.example
  requirements.txt
```

## 5. Ràng buộc thiết kế bắt buộc
- **Tự viết vòng lặp Agent** bằng Python thuần + `httpx` gọi Ollama API (không dùng LangChain/LangGraph/CrewAI).
- **Cam kết bất biến Prompt Bước 3:** Prompt lần 1 của `CF3` và `CF4` phải giống hệt nhau 100% (tuyệt đối không nhắc tới L1/L2 trong prompt lần 1).
- **Thiết kế cặp CF3–CF4:** CF3 là đầu ra lần 1 (trước kiểm chứng) của chính lần chạy CF4.
- **Tất cả lời gọi LLM** phải ghi log JSONL (prompt, params, tokens, latency, cache_hit, votes) để tính độ đo K1.