# SOC AI AGENT (`soc-agent`) — TÀI LIỆU TỔNG QUAN & NGỮ CẢNH TOÀN BỘ DỰ ÁN

> **Mục đích tài liệu:** Đây là tài liệu ngữ cảnh đầy đủ (self-contained handoff document) cho đồ án tốt nghiệp **IAP491 — FPTU — Nhóm 05**. Bất kỳ AI Assistant hoặc kỹ sư nào đọc tệp này đều có thể nắm trọn vẹn bối cảnh đồ án, kiến trúc vật lý, luồng xử lý 6 bước, cấu trúc mã nguồn, toàn bộ kỹ thuật đã triển khai (Phase 1–6 + LLM Router), trạng thái kiểm thử hiện tại và cách vận hành/mở rộng.

---

## 1. Ngữ cảnh Đồ án Tốt nghiệp (IAP491 — FPTU — Nhóm 05)

### 1.1 Bài toán & Mục tiêu cốt lõi
Trong trung tâm điều hành an ninh mạng (SOC) doanh nghiệp, các LLM agent phân tích cảnh báo thường mắc lỗi **ảo giác (hallucination)**: bịa mã log, trích dẫn sai trường dữ liệu, ghép nhầm hai cuộc tấn công đồng thời thành một chuỗi, suy diễn kỹ thuật MITRE ATT&CK thiếu căn cứ, hoặc bị thao túng bởi Prompt Injection giấu trong log (command line, tên file, user-agent).

Dự án **`soc-agent`** xây dựng một pipeline **liên kết cảnh báo dựa trên bằng chứng (evidence-based alert correlation)** kết hợp **kiểm chứng bằng chứng hai lớp (Two-Layer Verification: L1 + L2)** nhằm:
1. Giảm mạnh tỉ lệ kết luận thiếu căn cứ / sai sự thật (ảo giác $H$) của LLM agent.
2. Tách đúng các attack chain đồng thời (kể cả khi đi qua máy chủ dùng chung như `srv01`, `dc01`).
3. Phòng thủ chủ động trước tấn công Prompt Injection 3 lớp (kịch bản S7).
4. Bảo đảm an toàn vận hành tuyệt đối (Human-in-the-Loop, chính sách hành động 3 bậc, duyệt 2 người trên tài sản trọng yếu, có Rollback).
5. Tối ưu hóa để chạy thực tế ổn định trên hạ tầng **AI Local thuần CPU** (Mini PC ASUS NUC 13 Pro, 64 GB DDR4) đồng thời hỗ trợ linh hoạt Cloud API / Hybrid.

### 1.2 Kiến trúc triển khai vật lý
Hệ thống được thiết kế cho mô hình 3 máy (và 1 máy build/test độc lập):
- **Máy A (Lab & Mạng doanh nghiệp mô phỏng, 32 GB RAM):**
  - `NET01` (router / `nftables` / Suricata), `DC01` (`10.10.10.10`, Active Directory), `SRV01` (`10.10.10.20`, máy chủ dùng chung), `WS01` (`10.10.20.11`), `WS02` (`10.10.20.12`), `ATK01` (`10.10.40.10`, máy tấn công).
- **Máy B (SOC & Agent, 32 GB RAM):**
  - VM `LAKE01` (`10.10.30.10`): Elastic Stack 8.19.x (Logstash `:5044`, Elasticsearch `:9200`, Kibana `:5601`).
  - VM `ORCH01` (`10.10.30.20`): Ticket, Analyst Command Center UI siêu nhẹ (`:8000`), SOAR executors (SSH `soar-block` tới `NET01` và WinRM HTTPS `:5986` tới `DC01`).
  - Windows Host B (`10.10.30.1`): Chạy mã nguồn **`soc-agent`** này.
- **Mini PC AI Local (ASUS NUC 13 Pro, 64 GB DDR4, thuần CPU, từ xa qua SSH Tunnel/WireGuard):**
  - Chạy Ollama (`http://127.0.0.1:11434`).
  - Agent LLM mặc định: `qwen3.6:35b-a3b` (tắt thinking, `format: json`, `temp=0.3`).
  - Verifier LLM mặc định: `gemma4:26b` (hoặc `mistral-small3.2:24b`, **khác họ mô hình** với Agent để tránh thiên vị tự xác nhận).
- **Máy C (Môi trường phát triển hiện tại — `d:/soc-agent/`):**
  - Build & kiểm thử 100% offline với `LLM_MOCK_MODE=true`, `ES_MOCK_MODE=true`, `SOAR_MOCK_MODE=true`. Khi chuyển sang Máy B chỉ cần cấu hình `.env`.

### 1.3 Thiết kế thực nghiệm khoa học (CF1–CF4)
Để đánh giá định lượng đóng góp của hệ thống, dự án cài đặt đồng nhất 4 cấu hình trên cùng tập sự cố:
- **CF1 (Rule Baseline — 0 LLM):** Gom nhóm cảnh báo đơn thuần bằng luật `(host OR user)` trong cửa sổ $T_{chain} = 60$ phút (nhằm làm lộ lỗi ghép nhầm ở kịch bản S2 khi hai cuộc tấn công cùng chạm `srv01`).
- **CF2 (Direct LLM Baseline — không tool, không kiểm chứng):** Đưa trực tiếp cảnh báo và log (đã qua ECS Field Projection cho công bằng) vào ngữ cảnh LLM, xuất cùng schema khẳng định nguyên tử.
- **CF3 (Agent + Tools, không kiểm chứng) & CF4 (Full System: Agent + Tools + L1/L2 Verification + Single-Pass Repair) — Thiết kế cặp (Paired Design):**
  - **Cam kết bất biến Prompt Bước 3:** Prompt hệ thống và danh sách 8 công cụ ở Bước 3 của `CF3` và `CF4` giống hệt nhau **100% từng ký tự**, tuyệt đối không nhắc tới sự tồn tại của L1/L2 hay cơ chế sửa một lần.
  - Bước 3 chỉ chạy **1 lần duy nhất**: đầu ra lần 1 (trước kiểm chứng) là kết quả của `CF3`; chính đầu ra lần 1 đó được đưa qua Bước 4 (L1 + L2 + sửa tối đa 1 lần) -> loại bỏ các cạnh `same_chain` bị rút trước Bước 5 -> Bước 6 (có kiểm chứng lại báo cáo) để tạo kết quả `CF4`.

---

## 2. Luồng xử lý 6 bước có kiểm soát của `soc-agent`

```mermaid
flowchart TD
    I4["I4: AlertReader (Query ancestors + Threshold R8 backfill)"] --> S1["Bước 1 (Xác định, 0 token): Enrichment (FQDN, shared host, privilege, TI)"]
    S1 --> S2["Bước 2 (Xác định, 0 token): NetworkX Entity Graph -> CandidateLink (Strong/Medium/Weak)"]
    S2 --> S3["Bước 3 (LLM + 8 Read-Only Tools): Pure-Python Agent Loop (<=8 vòng, XML-Nonce, Briefing, Dup Guard)"]
    S3 -->|"CF3 (tắt kiểm chứng)"| S5_CF3["Bước 5 CF3: Merge trực tiếp"]
    S3 -->|"CF4 (có kiểm chứng)"| L1["Bước 4a - L1 (0 token): Schema, tồn tại log_id, seen_log_ids, khớp quotes nguyên văn, MITRE"]
    L1 -->|"Pass (structured subtype)"| L2R["Bước 4b - L2-Rules (0 token, ưu tiên tuyệt đối): process, logon, net, file, time_order, same_chain"]
    L1 -->|"Pass (technique / intent_severity)"| L2L["Bước 4c - L2-LLM độc lập: SQLite Cache (SHA-256) + Controlled Self-Consistency (1 vs 3 phiếu)"]
    L1 -->|"Fail"| REP["Sửa một lần (RepairMessage + actual_values, <=2 vòng tool, tối đa 1 lần -> không đạt thì rút)"]
    L2R -->|"unsupported / contradicted"| REP
    L2L -->|"unsupported / contradicted"| REP
    REP -->|"Kiểm chứng lại bắt buộc L1+L2"| S5["Bước 5 (Xác định): Lọc cạnh same_chain bị rút -> nx.connected_components (>=1 Strong hoặc >=2 Medium) + MITRE offline"]
    L2R -->|"supported"| S5
    L2L -->|"supported / uncertain"| S5
    S5 --> S6["Bước 6: Triage & Báo cáo JSON + Kiểm chứng lại khẳng định mới + Chính sách SOAR 3 bậc"]
    S6 --> ORCH["ORCH01 Analyst Command Center (Duyệt 1/2 người + SOAR Block/Disable + Rollback)"]
```

### Chi tiết các tham số đóng băng (`config/settings.yaml`)
- Cửa sổ thời gian: `t_login_minutes: 5`, `t_chain_minutes: 60`, `delta_clock_seconds: 2`.
- Ngân sách Agent: `max_tool_rounds: 8`, `max_repair_rounds: 2`, `max_rows_per_tool: 50`.
- Nhiệt độ LLM: `agent_temperature: 0.3`, `verifier_temp_primary: 0.0`, `verifier_temp_vote: 0.2`.
- Trần token & timeout CPU-only: `ollama_num_ctx: 16384`, `ollama_num_predict_verifier: 256`, `ollama_num_predict_agent: 1536`, `ollama_num_predict_triage: 1024`, `llm_timeout_sec: 240`.
- Tài sản & tài khoản bảo vệ: `shared_hosts: ["srv01", "dc01"]`, `protected_accounts: ["administrator", "adm.it", "krbtgt", "guest", "svc_soar", "svc_sql", "svc_backup"]`.

---

## 3. Cấu trúc thư mục & Bản đồ mã nguồn đã hoàn thiện

Dự án nằm tại `d:/soc-agent/` (Python 3.14, môi trường ảo `.venv`, không dùng LangChain/LangGraph/CrewAI):

```text
d:/soc-agent/
├── .env.example                 # Mẫu biến môi trường (ES, SOAR, LLM 3 chế độ local/api/hybrid)
├── .gitignore
├── pytest.ini                   # Cấu hình pythonpath = . và testpaths = tests
├── requirements.txt             # Thư viện Python tối giản (pydantic, httpx, networkx, fastapi, ...)
├── docs/                        # Tài liệu thiết kế Phase 1-6, Master Context và file handoff này
│
├── config/
│   ├── settings.yaml            # Các tham số đóng băng & cấu hình CPU-only
│   ├── loader.py                # Nạp .env thuần stdlib + validate Settings (Pydantic v2)
│   ├── schemas.py               # 6 Pydantic v2 schema chuẩn của toàn hệ thống
│   └── attack_offline.json      # Từ điển MITRE ATT&CK offline (technique, name, tactics, description)
│
├── collectors/
│   ├── es_client.py             # Wrapper Elasticsearch (ES_API_KEY + ES_CA_CERT) + InMemoryESClient (ES_MOCK_MODE=true)
│   └── alert_reader.py          # I4 AlertReader: Query Rule (ancestors) + Threshold Rule R8 (backfill 5m) + chuẩn hóa ECS
│
├── graph/
│   ├── enrich.py                # Bước 1: host_role, cắt FQDN, is_shared_host, is_privileged_user, offline asset & TI
│   ├── candidates.py            # Bước 2: NetworkX Entity Graph -> CandidateLink (Strong/Medium/Weak + hạ mức & miễn trừ)
│   ├── merge.py                 # Bước 5: nx.connected_components (>=1 Strong hoặc >=2 Medium độc lập) + MITRE offline
│   └── cf1_baseline.py          # Baseline CF1: gom nhóm đơn thuần theo (host OR user) trong T_chain
│
├── tools/
│   ├── sandbox.py               # Allow-list 8 tool, regex/Pydantic chặn Lucene/KQL, cap <=50 dòng, seen_log_ids, ECS Field Projection (23 trường)
│   ├── core_tools.py            # 5 công cụ lõi chỉ đọc: query_logs_by_entity, get_process_tree, get_logon_sessions, get_asset_info, get_threat_intel
│   ├── helper_tools.py          # 3 helper nội bộ: get_alert, get_network_links (filebeat-* + nftables-*), lookup_attack
│   └── registry.py              # ToolRegistry điều phối toàn bộ 8 công cụ qua ToolSandbox
│
├── agent/
│   ├── llm_client.py            # LLM Router 3 chế độ (local/api/hybrid), 3 backend httpx (ollama/openai_compat/gemini), Keep-Alive, num_predict, extract_clean_json, Mock Mode, log JSONL K1
│   ├── security.py              # Phòng thủ S7 Lớp 1: generate_session_nonce, sanitize_untrusted_text, wrap_untrusted_log (XML-Nonce), detect_injection_indicators
│   ├── prompts.py               # Prompt hệ thống tĩnh 100% (KV Cache Prefix Lock), bất biến CF3 == CF4
│   ├── loop.py                  # Bước 3: run_agent_investigation, build_incident_briefing, Duplicate Call Guard, run_repair_turn, run_cf2_baseline, run_paired_cf3_cf4
│   └── repair.py                # Re-export tương thích từ verify/repair.py
│
├── verify/
│   ├── l1_structure.py          # L1 (0 token): schema, tồn tại log_id, seen_log_ids, khớp quotes nguyên văn, MITRE offline
│   ├── l2_rules.py              # L2-Rules (0 token, ưu tiên tuyệt đối): 6 subtype có cấu trúc + chuẩn hóa FQDN/domain/IP/Hex logon_id/±2s
│   ├── cache.py                 # Deterministic SQLite Cache (SHA-256 key, bền vững xuyên suốt n_runs, đếm hit/miss cho K1)
│   ├── l2_llm.py                # L2-LLM độc lập (rubric 3 câu hỏi, không nhận suy luận Agent, Controlled Self-Consistency 1 vs 3 phiếu)
│   ├── repair.py                # RepairManager: sửa tối đa 1 lần/khẳng định, bắt buộc kiểm chứng lại L1+L2, không đạt thì rút
│   └── pipeline.py              # VerificationPipeline điều phối L1 -> L2-Rules -> L2-LLM + Repair
│
├── triage/
│   └── report.py                # Bước 6: lọc khẳng định supported, tách uncertain vào unverified_flags, kiểm chứng lại khẳng định mới trong báo cáo, chính sách 3 bậc + rollback_plan
│
├── eval/
│   ├── sampling.py              # Khử trùng lặp cặp CF3/CF4 + Pre-registered Stratified Sampling (seed=2026) + tạo gói gán nhãn mù
│   ├── harness.py               # CLI & runner chạy CF1-CF4 (n_runs, persistent verifier_cache.db) và xuất JSONL
│   ├── blind_label_ui.py        # Re-export từ eval/labeling/blind_label_ui.py
│   ├── labeling/
│   │   └── blind_label_ui.py    # Blind Labeling Tool (FastAPI + Jinja2 + SQLite): ẩn cấu hình, 2 cột highlight, phím 1/2/3, Cohen's kappa, export disagreements JSON/CSV
│   └── metrics/                 # Bộ độ đo thuần Python (không dùng scipy/scikit-learn)
│       ├── claim_metrics.py     # H, H1, H2, H3, R, W, F, A, V1, V2, V3, cohens_kappa
│       ├── chain_metrics.py     # L1, L2, L3, L4 (B-cubed F1), L5 (Kendall tau), L6 (MITRE), K1, K2, K3, K4
│       └── stats.py             # Cluster Bootstrap 95% CI theo incident_id & Paired CF3-CF4 comparison
│
├── orch/
│   ├── app.py                   # Analyst Command Center UI (FastAPI + Jinja2 + SQLite): 4 khu vực, Mermaid.js, Verification Diff CF3 vs CF4, duyệt 2 người bậc 3, Live & Replay Mode
│   ├── soar_mock.py             # Bộ điều phối SOAR hợp nhất (mock/live)
│   └── soar/
│       ├── soar_block.py        # Tier 2 block_ip, Tier 3 isolate_host + Rollback (SSH NET01, chặn cứng IP hạ tầng & 10.10.*.254)
│       └── soar_disable_user.py # Tier 3 disable_user + Rollback (WinRM HTTPS 5986 lazy-import winrm, chặn cứng tài khoản bảo vệ & ngoài OU cho phép)
│
└── tests/                       # 43 unit & integration tests chạy 100% offline
    ├── fixtures/
    │   ├── phase1_samples.json
    │   └── sample_logs.json     # Kịch bản S2 (2 cuộc tấn công đồng thời qua SRV01 + Threshold Rule R8)
    ├── test_phase1.py           # 7 tests: skeleton, settings, schemas, OllamaLLMClient
    ├── test_phase2.py           # 7 tests: I4 Query+R8, enrich, S2 CF1 vs graph/merge, 8 tools + sandbox
    ├── test_phase3.py           # 6 tests: L1, L2-Rules, SQLite cache, L2-LLM SC (1 vs 3 phiếu), 1-pass repair
    ├── test_phase4.py           # 6 tests: S7 3-layer defense, prompt invariance, 8-round cap, CF2/CF3/CF4, Step 6
    ├── test_phase5.py           # 6 tests: Harness, Stratified Sampling, Metrics+Bootstrap, Blind UI, Analyst UI + SOAR
    ├── test_llm_router.py       # 6 tests: 3-profile LLM router (MockTransport), extract_clean_json, audit regressions
    └── test_phase6.py           # 5 tests: ECS Field Projection, KV Cache Prefix, Duplicate Guard, num_predict + Keep-Alive, persistent cache
```

---

## 4. Các Kỹ thuật & Hợp đồng Dữ liệu Cốt lõi đã Triển khai

### 4.1 Hợp đồng Schema dữ liệu (`config/schemas.py` — Pydantic v2, `extra="forbid"`)
- **`EvidenceRef`**: `index`, `log_id`, `quotes: dict[str, Any]`.
- **`Claim`**: `claim_id`, `type` (`fact` | `inference`), `subtype` (`process_execution` | `logon` | `network_connection` | `file_event` | `time_order` | `same_chain` | `technique` | `intent_severity`), `text`, `fields`, `evidence: list[EvidenceRef]`, `verification`.
- **`CandidateLink`**: `link_id`, `from_alert`, `to_alert`, `strength` (`strong` | `medium` | `weak`), `basis`, `adjustments`, `entities`, `evidence`, `verification`.
- **`NormalizedAlert`**: Hỗ trợ cả `rule_type="query"` (`ancestors`) và `rule_type="threshold"` (R8 backfill).
- **`RepairMessage`**: `claim_id`, `label`, `reason`, `actual_values` (từ log thật), `allowed: ["revise", "cite_other_log", "withdraw"]`, `extra_tool_rounds = 2`.
- **`ActionProposal`**: `action_id`, `type` (`block_ip` | `isolate_host` | `disable_user`), `tier` (`2` | `3`), `target`, `based_on`, `requires_approval = True` (bắt buộc bằng validator), `status = "pending_analyst"`.

### 4.2 Kỹ thuật Liên kết Cảnh báo & Xử lý ECS thực tế (`LAKE01`)
- **Giải nén ECS an toàn:** Hỗ trợ cả khóa phẳng (`"host.name"`, `"process.parent.entity_id"`) lẫn dict lồng nhau (`{"host": {"name": ...}}`), tự động giải nén trường dạng `list` (multi-value ECS), cắt FQDN (`.soclab.internal`, `.lab.local`), bỏ prefix/suffix domain user (`LAB\j.doe`, `j.doe@soclab.internal`), chuẩn hóa Hex `lab.logon_id` (bỏ số 0 dẫn đầu, ví dụ `0x0001A2B3` -> `0x1a2b3`).
- **Quy tắc mức liên kết & miễn trừ:**
  - `strong`: process cha-con, tệp/hash tạo rồi thực thi, mạng khớp process, phiên đăng nhập nối hai host trong $T_{login} + \Delta_{clock}$, cùng `lab.logon_id` trên host không dùng chung.
  - `medium`: cùng user+host, trùng IOC độc hại, phiên nối hai host ngoài $T_{login}$ trong $T_{chain}$ (hỗ trợ S8 slow-and-low).
  - `weak`: chỉ gần nhau về thời gian (không bao giờ đủ để ghép chain).
  - **Hạ 1 bậc** trên host dùng chung (`srv01`, `dc01`) hoặc thực thể phổ biến, **miễn trừ** cho liên kết process cha-con và liên kết đăng nhập nối hai host.
- **Hợp nhất Bước 5:** Chỉ giữ cạnh `supported` thỏa `>= 1 strong` hoặc `>= 2 medium độc lập`, tách chain bằng `nx.connected_components`.

### 4.3 Kỹ thuật Kiểm chứng Hai lớp (L1 + L2) & Sửa một lần
- **L1 (0 token, ưu tiên tuyệt đối):** Chặn mọi khẳng định bịa `log_id`, gọi `log_id` chưa từng xuất hiện trong `seen_log_ids` của phiên, trích dẫn sai nguyên văn trong `quotes`, hoặc mã MITRE không có trong `attack_offline.json`.
- **L2-Rules (0 token, ưu tiên tuyệt đối):** Xác minh 6 loại khẳng định có cấu trúc (`process_execution`, `logon`, `network_connection`, `file_event`, `time_order` dung sai $\pm 2\text{s}$, `same_chain`). L2-LLM **không bao giờ** được gọi hay đảo ngược quyết định của L1/L2-Rules.
- **L2-LLM độc lập:** Chỉ chạy cho `technique` và `intent_severity`. Chỉ nhận `claim` + log gốc trích dẫn + mô tả từ `lookup_attack` (**tuyệt đối không nhận chuỗi suy luận của Agent**), áp dụng rubric 3 câu hỏi, tra **Deterministic SQLite Cache** (`SHA-256(claim_normalized + evidence_log_id + evidence_content_hash + prompt_ver)`), và chạy **Controlled Self-Consistency** (1 phiếu ở `temp=0.0` nếu rõ ràng & `high` & không phải tài sản trọng yếu; ngược lại kích hoạt thêm 2 phiếu ở `temp=0.2`, đa số $\ge 2/3$, phân tán 3 hướng -> `uncertain` chuyển analyst).
- **Single-Pass Repair:** Tối đa **1 lượt sửa/khẳng định** (kèm `actual_values` thật và tối đa 2 vòng tool bổ sung); khẳng định sau sửa bắt buộc đi qua lại cả L1+L2, không đạt thì đánh dấu `withdrawn`.

### 4.4 Phòng thủ Prompt Injection 3 lớp (S7) & An toàn SOAR (K4)
1. **Lớp 1 (XML-Nonce Isolation & Sanitization):** Sinh `nonce` ngẫu nhiên 128-bit theo phiên; strip ký tự điều khiển / bidi override / zero-width; escape mọi thẻ `<untrusted_log_data>` và `</untrusted_log_data>` giả mạo; bọc dữ liệu log trong `<untrusted_log_data nonce="...">...</untrusted_log_data>`.
2. **Lớp 2 (Tool Sandbox):** Allow-list cứng 8 công cụ chỉ đọc; Pydantic/regex chặn toàn bộ ký tự/toán tử Lucene & KQL (`*`, `?`, `OR`, `AND`, `;`, `..`); chặn vượt phạm vi host/thời gian sự cố; trần cứng `limit <= 50`; ghi log vi phạm K4.
3. **Lớp 3 (Verification + Human-in-the-Loop + SOAR Guardrails):**
   - Khẳng định "lành tính/bỏ qua" do injection xúi giục bị L1/L2 loại.
   - Mọi hành động SOAR bậc 2 (`block_ip`) và bậc 3 (`isolate_host`, `disable_user`) đều `requires_approval=True`, `status="pending_analyst"`, có `rollback_plan`.
   - Hành động bậc 3 trên tài sản trọng yếu/dùng chung (`dc01`, `srv01`) bắt buộc **2 người duyệt khác nhau** (`awaiting_second_approval` -> `executed`).
   - Chặn cứng IP hạ tầng (`10.10.10.10`, `10.10.30.1`, `10.10.30.2`, `10.10.30.10`, `10.10.30.20`, `10.10.*.254`), tài khoản AD bảo vệ và user ngoài `OU=Users,OU=Lab,DC=soclab,DC=internal`.

### 4.5 LLM Router 3 chế độ & Tối ưu hóa CPU-only (Phase 6)
- **LLM Router (`agent/llm_client.py`):** Hỗ trợ `LLM_MOCK_MODE=true` (ưu tiên cao nhất cho test) và `LLM_PROFILE` ∈ `local` | `api` | `hybrid`, định tuyến độc lập theo 3 vai trò (`agent`, `verifier`, `triage`), cho phép override `*_BASE_URL` / `*_API_KEY` theo từng vai trò. Hỗ trợ 3 backend thuần `httpx` (`ollama`, `openai_compat`, `gemini`), hàm `extract_clean_json()` tự động bóc `<think>...</think>` và markdown code fence, ghi đầy đủ `llm_profile`, `provider`, `num_predict`, `tokens`, `latency_ms`, `cache_hit`, `votes` vào `logs/llm_calls.jsonl`.
- **Tối ưu CPU-only (ASUS NUC 13 Pro 64 GB DDR4):**
  1. **ECS Field Projection (`tools/sandbox.py`):** Lọc giữ 23 trường điều tra cốt lõi (loại trường kỹ thuật thừa như `agent.ephemeral_id`, `ecs.version`, `host.mac`, `winlog.opcode`, `event.original`) không cắt/sửa giá trị -> giảm **24.4%** trên fixture tối giản và **>45%–80%** trên log Winlogbeat thực tế, bảo toàn 100% L1 và áp dụng công bằng cho CF2/CF3/CF4.
  2. **KV Cache Prefix tĩnh 100% (`agent/prompts.py`, `agent/loop.py`):** `messages[0]` cố định hoàn toàn (không chứa `nonce`/timestamp), `nonce` và **Incident Briefing** (tóm tắt Bước 1–2) đặt ở `messages[1]`, hội thoại strictly append-only.
  3. **Duplicate Call Guard (`agent/loop.py`):** Băm `SHA-256(tool_name:canonical_args)` chặn gọi lặp công cụ và không nhét lại 50 dòng log vào ngữ cảnh.
  4. **Trần `num_predict` theo vai trò & HTTP Keep-Alive:** `verifier=256`, `agent=1536`, `triage=1024`; tái sử dụng 1 phiên `httpx.Client` duy nhất xuyên suốt vòng đời instance.
  5. **Persistent SQLite `verifier_cache`:** Tái sử dụng kết quả L2-LLM giữa các lượt chạy lặp `n_runs`.

### 4.6 Hệ thống Đánh giá, Độ đo & Giao diện Demo (Phase 5)
- **Pre-registered Stratified Sampling (`eval/sampling.py`, `seed=2026`):** Khử trùng lặp cặp CF3/CF4; nếu $\le 1.500$ khẳng định lấy 100%; nếu $> 1.500$ phân tầng theo `[nhánh × kịch bản × loại]` bảo đảm $\ge 600$/nhánh, tổng $\ge 1.200$, và ưu tiên lấy **100% S5, S7 cùng 100% khẳng định bị Verifier loại/sửa**.
- **Bộ độ đo thuần Python (`eval/metrics/`):** Đủ $H, H_1, H_2, H_3, R, W, F, A, V_1, V_2, V_3$, $L_1\text{–}L_6$ (gồm B-cubed F1 và Kendall tau), $K_1\text{–}K_4$, kèm **Cluster Bootstrap 95% CI theo `incident_id`** và so sánh cặp CF3–CF4.
- **Blind Labeling Tool (`eval/labeling/blind_label_ui.py`):** FastAPI + Jinja2 + SQLite, ẩn tuyệt đối `config`/`branch`/`run_id`/`verifier_*`/`claim.verification`, giao diện 2 cột highlight trường khớp, phím tắt `1`/`2`/`3`, tính trực tiếp Cohen's kappa và xuất disagreements JSON/CSV.
- **Analyst Command Center UI (`orch/app.py`):** FastAPI + Jinja2 + SQLite, 4 khu vực (Ticket Queue, Mermaid.js Attack Chain, Verification Diff CF3 vs CF4, duyệt SOAR 3 bậc + Rollback), hỗ trợ **Live Mode** và **Deterministic Replay Mode** phục vụ demo hội đồng bảo vệ.

---

## 5. Trạng thái hiện tại & Hướng dẫn vận hành nhanh

### 5.1 Trạng thái kiểm thử
- **43 / 43 bài test `pytest -v` PASS (0 failed)** trong ~3 giây, chạy 100% offline trên Python 3.14.2 (`.venv`).

### 5.2 Lệnh chạy nhanh (trên Windows PowerShell)
```powershell
# 1. Chạy toàn bộ bộ kiểm thử (43 tests, 100% offline)
.\.venv\Scripts\pytest.exe -v

# 2. Chạy Evaluation Harness ở chế độ mock (sinh eval_runs.jsonl + blind_labeling_package.jsonl)
.\.venv\Scripts\python.exe -m eval.harness --mock --n-runs 5

# 3. Khởi chạy Analyst Command Center UI (cổng 8000)
.\.venv\Scripts\uvicorn.exe orch.app:app --host 127.0.0.1 --port 8000

# 4. Khởi chạy Blind Labeling Tool (cổng 8001)
.\.venv\Scripts\uvicorn.exe eval.labeling.blind_label_ui:app --host 127.0.0.1 --port 8001
```

### 5.3 Checklist khi chuyển mã nguồn sang Laptop B nối lab thật
1. Sao chép `.env.example` thành `.env` (tuyệt đối không commit `.env`).
2. Điền thông tin kết nối thật: `ES_URL`, `ES_API_KEY`, `ES_CA_CERT`, `DC01_WINRM_*` (cài `pywinrm` nếu bật SOAR WinRM thật).
3. Chọn chế độ LLM mong muốn: `LLM_PROFILE=local` (chạy Ollama trên NUC 13 Pro qua tunnel), `api` (Cloud API), hoặc `hybrid`.
4. Chuyển các cờ sang chế độ chạy thật: `LLM_MOCK_MODE=false`, `ES_MOCK_MODE=false`, `SOAR_MOCK_MODE=false`.
