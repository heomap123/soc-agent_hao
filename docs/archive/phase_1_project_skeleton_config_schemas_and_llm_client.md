# PHASE 1: KHỞI TẠO KHUNG DỰ ÁN, SCHEMA & LLM CLIENT (CÓ MOCK MODE)

## Mục tiêu
Dựng toàn bộ khung thư mục `soc-agent/`, định nghĩa Pydantic v2 schema cho khẳng định nguyên tử / liên kết / hành động / cảnh báo I4, cấu hình `.env.example` + `settings.yaml`, và xây dựng `agent/llm_client.py` hỗ trợ **Ollama (`http://127.0.0.1:11434`)** lẫn **Mock Mode (`LLM_MOCK_MODE=true`)**.

## Nhiệm vụ chi tiết

### 1.1 Tạo `requirements.txt` và `.env.example`
- `requirements.txt`: `elasticsearch>=8.15,<9`, `networkx>=3.2`, `pydantic>=2.7`, `httpx>=0.27`, `pyyaml>=6.0`, `fastapi>=0.111`, `uvicorn>=0.30`, `jinja2>=3.1`, `pytest>=8.0`.
- `.env.example`:
  ```env
  ES_URL=https://10.10.30.10:9200
  ES_API_KEY=your_agent_ro_key_here
  ES_CA_CERT=D:/SOC-Lab/secrets/http_ca.crt
  OLLAMA_BASE_URL=http://127.0.0.1:11434
  AGENT_MODEL=qwen3.6:35b-a3b
  VERIFIER_MODEL=gemma4:26b
  LLM_MOCK_MODE=true
  LLM_TIMEOUT_SEC=150
  LOG_DIR=logs
  ```

### 1.2 Tạo `config/settings.yaml`
Chứa các tham số đóng băng:
- `t_login_minutes: 5`
- `t_chain_minutes: 60`
- `delta_clock_seconds: 2`
- `max_tool_rounds: 8`
- `max_repair_rounds: 2`
- `max_rows_per_tool: 50`
- `agent_temperature: 0.3`
- `verifier_temp_primary: 0.0`
- `verifier_temp_vote: 0.2`
- `shared_hosts: ["srv01", "dc01"]`
- `protected_accounts: ["administrator", "adm.it", "krbtgt", "guest", "svc_soar", "svc_sql", "svc_backup"]`

### 1.3 Tạo `config/schemas.py` (Pydantic v2)
Định nghĩa đầy đủ các model:
- `EvidenceRef`: `index: str`, `log_id: str`, `quotes: dict[str, Any]`
- `Claim`:
  - `claim_id: str`
  - `type: Literal["fact", "inference"]`
  - `subtype: Literal["process_execution", "logon", "network_connection", "file_event", "time_order", "same_chain", "technique", "intent_severity"]`
  - `text: str`
  - `fields: dict[str, Any]`
  - `evidence: list[EvidenceRef]`
  - `verification: dict[str, Any] = {}`
- `CandidateLink`: `link_id`, `from_alert`, `to_alert`, `strength: Literal["strong", "medium", "weak"]`, `basis: list[str]`, `adjustments: list[str]`, `entities: dict[str, Any]`, `evidence: list[str]`, `verification: str = "pending"`
- `NormalizedAlert`: hỗ trợ đầu ra I4 (`alert_id`, `rule_name`, `rule_type: Literal["query", "threshold"]`, `mitre_techniques`, `timestamp_utc`, `entities`, `evidence_resolution`)
- `RepairMessage`: `claim_id`, `label`, `reason`, `actual_values`, `allowed: list[str]`, `extra_tool_rounds: int = 2`
- `ActionProposal`: `action_id`, `type: Literal["block_ip", "isolate_host", "disable_user"]`, `tier: Literal[2, 3]`, `target`, `based_on: list[str]`, `requires_approval: bool = True`, `status: str = "pending_analyst"`

### 1.4 Tạo `agent/llm_client.py`
- Class `OllamaLLMClient`:
  - Đọc `OLLAMA_BASE_URL`, `LLM_MOCK_MODE`, `LLM_TIMEOUT_SEC`.
  - Hỗ trợ `chat(model, messages, temperature, json_schema=None, think=False, role="agent") -> dict`.
  - Khi `LLM_MOCK_MODE=false`: gọi `POST {OLLAMA_BASE_URL}/api/chat` qua `httpx`, truyền `"stream": False`, `"think": False`, `"format": json_schema or "json"`, `"options": {"temperature": temperature}`.
  - Khi `LLM_MOCK_MODE=true`: trả về JSON mock hợp lệ theo `role` (`"agent"`, `"verifier"`, `"triage"`) và cấu trúc prompt để toàn bộ pipeline chạy end-to-end mà không cần kết nối Ollama thật.
  - Tự động ghi log JSONL vào `logs/llm_calls.jsonl` với các trường: `timestamp`, `role`, `model`, `temperature`, `prompt_tokens`, `completion_tokens`, `latency_ms`, `mock_mode`, `response_preview`.

## Tiêu chí hoàn thành Phase 1
- Chạy `pytest tests/test_phase1.py` kiểm tra validate Pydantic schema và gọi `OllamaLLMClient.chat()` ở `LLM_MOCK_MODE=true` ghi được file `logs/llm_calls.jsonl`.