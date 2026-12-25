# ARCHITECTURE — `soc-agent`

> **Nguồn đối chiếu:** Kiểm tra trực tiếp mã nguồn tại `d:/soc-agent/` và `config/settings.yaml`.

---

## 1. Luồng xử lý 6 bước có kiểm soát

```mermaid
flowchart TD
    I4["I4: AlertReader (Query ancestors + Threshold R8 backfill 5m + chuẩn hóa ECS)"] --> S1["Bước 1 (0 token): Enrichment (cắt FQDN, host_role, is_shared_host, privilege, TI offline)"]
    S1 --> S2["Bước 2 (0 token): NetworkX Entity Graph -> CandidateLink (Strong/Medium/Weak + hạ mức & miễn trừ)"]
    S2 --> S3["Bước 3 (LLM + 8 Read-Only Tools): Pure-Python Agent Loop (<=8 vòng, Static KV Prefix, Briefing + 1 Micro-Playbook + Seed Logs, Compact Table + Selective Folding >=5 sample IDs + L01.. Alias, Dup Guard, XML-Nonce)"]
    S3 --> ALIAS["Dịch ngược Short Alias (L01 -> ES _id thật; giữ nguyên mã bịa L99 để L1 chặn)"]
    ALIAS -->|"CF3 (tắt kiểm chứng)"| S5_CF3["Bước 5 CF3: Merge trực tiếp"]
    ALIAS -->|"CF4 (có kiểm chứng)"| L1["Bước 4a - L1 (0 token): Schema, tồn tại log_id, seen_log_ids, khớp quotes nguyên văn, MITRE offline"]
    L1 -->|"Pass (structured subtype)"| L2R["Bước 4b - L2-Rules (0 token, ưu tiên tuyệt đối): process, logon, net, file, time_order ±2s, same_chain"]
    L1 -->|"Pass (technique)"| SIGMA["Bước 4c - Sigma-Lite (0 token): Negative Filter + Positive Fast-Confirm (T1003.001, T1110 + alert_metadata)"]
    SIGMA -->|"None (ca mơ hồ)"| L2L["Bước 4d - L2-LLM độc lập: MITRE Checklist + SQLite Cache (SHA-256) + Shared Log Prefix + Early-Stopping SC (1->2->3 phiếu)"]
    L1 -->|"Pass (intent_severity)"| L2L
    L1 -->|"Fail"| REP["Single-Pass Repair (<=1 lần/claim, <=2 vòng tool, mask ngược real_to_alias L01.. -> vẫn lỗi thì withdrawn)"]
    L2R -->|"unsupported / contradicted"| REP
    SIGMA -->|"contradicted"| REP
    L2L -->|"unsupported / contradicted"| REP
    REP -->|"Bắt buộc kiểm chứng lại L1+L2"| S5["Bước 5 (0 token): Lọc cạnh same_chain bị rút -> nx.connected_components (>=1 Strong hoặc >=2 Medium độc lập) + MITRE offline"]
    L2R -->|"supported"| S5
    SIGMA -->|"supported"| S5
    L2L -->|"supported / uncertain"| S5
    S5 --> S6["Bước 6: Triage & Báo cáo JSON + Kiểm chứng lại khẳng định mới + Chính sách SOAR 3 bậc"]
    S6 --> ORCH["ORCH01 Analyst Command Center (Live & Replay Mode, Duyệt 1/2 người + SOAR Block/Disable + Rollback)"]
```

---

## 2. Bản đồ Thư mục Hiện hành

```text
d:/soc-agent/
├── .env.example                 # Cấu hình mẫu ES, SOAR, LLM Router (local/api/hybrid), Ollama NUC 13 Pro
├── pytest.ini                   # pythonpath = ., testpaths = tests
├── requirements.txt             # elasticsearch, networkx, pydantic, httpx, pyyaml, fastapi, uvicorn, jinja2, pytest
├── config/
│   ├── settings.yaml            # Tham số đóng băng & ngưỡng CPU-only
│   ├── loader.py                # Nạp .env thuần stdlib + validate Settings (Pydantic v2)
│   ├── schemas.py               # 6 Pydantic v2 schemas (extra="forbid", Evidence-First Claim)
│   ├── attack_offline.json      # 23 kỹ thuật MITRE ATT&CK kèm required_observables & negative_indicators
│   └── playbooks.yaml           # 5 Dynamic Micro-Playbooks cho messages[1]
├── collectors/
│   ├── es_client.py             # Elasticsearch wrapper (API Key + CA Cert) + InMemoryESClient
│   └── alert_reader.py          # I4 AlertReader (Query ancestors + Threshold R8 backfill 5m + chuẩn hóa ECS)
├── graph/
│   ├── enrich.py                # Bước 1: host_role, cắt FQDN, shared host, privilege, offline TI
│   ├── candidates.py            # Bước 2: NetworkX Entity Graph -> CandidateLink
│   ├── merge.py                 # Bước 5: nx.connected_components + ánh xạ MITRE offline
│   └── cf1_baseline.py          # Baseline CF1
├── tools/
│   ├── sandbox.py               # Allow-list 8 tool, regex/Pydantic guard, cap <=50, ECS Projection (23 trường), Short Alias L01.., Selective Folding (FOLDABLE_EVENT_CODES={"4625","4624","4776","5156","5140"}, FOLDABLE_EVENT_DATASETS={"nftables","suricata.eve"}, min_sample_ids=5), TSV Sanitization
│   ├── core_tools.py            # 5 công cụ lõi: query_logs_by_entity, get_process_tree, get_logon_sessions, get_asset_info, get_threat_intel
│   ├── helper_tools.py          # 3 helper: get_alert, get_network_links, lookup_attack
│   └── registry.py              # ToolRegistry
├── agent/
│   ├── llm_client.py            # LLM Router 3 chế độ (local/api/hybrid), Keep-Alive, num_predict, inline_json_schema, extract_clean_json, Mock Mode, K1 JSONL
│   ├── security.py              # XML-Nonce Isolation, sanitize_untrusted_text, sanitize_tsv_cell, detect_injection_indicators
│   ├── prompts.py               # Prompt hệ thống tĩnh 100% (KV Cache Prefix Lock, bất biến CF3 == CF4)
│   ├── loop.py                  # Bước 3 Agent Loop, Briefing, Micro-Playbook, Seed Context, Dup Guard, Repair Turn (alias-masked), CF2, Paired CF3/CF4
│   └── repair.py                # Re-export từ verify/repair.py
├── verify/
│   ├── l1_structure.py          # L1 (0 token): schema, log_id, seen_log_ids, quotes nguyên văn, MITRE offline
│   ├── l2_rules.py              # L2-Rules (6 structured subtypes) + Sigma-Lite (hỗ trợ alert_metadata cho T1110)
│   ├── cache.py                 # Deterministic SQLite Cache (SHA-256)
│   ├── l2_llm.py                # L2-LLM độc lập: MITRE behavioral checklist, Shared Log Prefix Caching, Early-Stopping SC
│   ├── repair.py                # Single-Pass RepairManager + mask_real_ids_with_aliases / alias_repair_message / alias_claim_log_ids
│   └── pipeline.py              # VerificationPipeline: L1 -> L2-Rules -> Sigma-Lite -> L2-LLM + Repair
├── triage/
│   └── report.py                # Bước 6: Triage report, kiểm chứng lại khẳng định mới, SOAR 3 bậc + rollback_plan
├── eval/
│   ├── harness.py               # CLI chạy CF1–CF4 (--mock, --n-runs, --stage-wise)
│   ├── sampling.py              # Stratified Sampling tiền đăng ký (seed=2026) & gói gán nhãn mù
│   ├── labeling/blind_label_ui.py # Blind Labeling Tool (FastAPI + Jinja2 + SQLite + Cohen's kappa)
│   └── metrics/                 # claim_metrics.py, chain_metrics.py, stats.py (thuần Python)
├── orch/
│   ├── app.py                   # Analyst Command Center UI (Live & Replay Mode, duyệt 1/2 người)
│   ├── soar_mock.py             # Điều phối SOAR mock/live
│   └── soar/                    # soar_block.py (NET01 SSH), soar_disable_user.py (DC01 WinRM HTTPS)
├── scripts/
│   └── bench_ollama_nuc.py      # Smoke-test & Benchmark Ollama (Agent/Verifier xen kẽ + format="json" vs GBNF inline_json_schema, có --dry-run)
├── tests/                       # 56 offline tests (test_phase1..7, test_phase7_fixes, test_llm_router)
└── docs/
    ├── archive/                 # Lưu vết lịch sử Phase 1–7 & Handoff V1
    └── project-evolution/       # Nguồn tài liệu chính từ V2 trở đi
```

---

## 3. Hợp đồng Schema Pydantic v2 (`config/schemas.py`)

Tất cả 6 schema đều dùng `ConfigDict(extra="forbid")`:

1. **`EvidenceRef`**: `index`, `log_id`, `quotes`.
2. **`Claim`** *(Evidence-First field ordering)*: `claim_id` -> `evidence` -> `fields` -> `type` (`fact` | `inference`) -> `subtype` (`process_execution` | `logon` | `network_connection` | `file_event` | `time_order` | `same_chain` | `technique` | `intent_severity`) -> `text` -> `verification`.
3. **`CandidateLink`**: `link_id`, `from_alert`, `to_alert`, `strength` (`strong` | `medium` | `weak`), `basis`, `adjustments`, `entities`, `evidence`, `verification`.
4. **`NormalizedAlert`**: `alert_id`, `rule_name`, `rule_type` (`query` | `threshold`), `mitre_techniques`, `timestamp_utc`, `entities`, `evidence_resolution`.
5. **`RepairMessage`**: `claim_id`, `label`, `reason`, `actual_values`, `allowed`, `extra_tool_rounds` (mặc định `2`).
6. **`ActionProposal`**: `action_id`, `type` (`block_ip` | `isolate_host` | `disable_user`), `tier` (`2` | `3`), `target`, `based_on`, `requires_approval` (validator bắt buộc `True` với Tier 2/3), `status` (`pending_analyst`).

---

## 4. Phòng thủ Prompt Injection 3 lớp (S7) & An toàn SOAR (K4)

### 4.1 Phòng thủ Prompt Injection S7 (3 lớp)
- **Lớp 1 — Cách ly XML-Nonce & Làm sạch TSV (`agent/security.py`, `tools/sandbox.py`):**
  - Sinh nonce 128-bit ngẫu nhiên theo phiên (`generate_session_nonce`).
  - Lọc ký tự điều khiển/bidi/zero-width và escape thẻ `<untrusted_log_data>` / `</untrusted_log_data>` giả mạo (`sanitize_untrusted_text`).
  - Làm sạch mọi ô TSV bằng `sanitize_tsv_cell()` (thay `\t`, `\r`, `\n`, `\u2028`, `\u2029` thành khoảng trắng đơn) để payload injection không thể phá cấu trúc cột hoặc chèn dòng giả `L99\t...`.
  - Ghi nhận dấu hiệu tấn công vào nhật ký K4 (`detect_injection_indicators`).
- **Lớp 2 — Tool Sandbox (`tools/sandbox.py`):**
  - Allow-list cứng 8 công cụ chỉ đọc; Pydantic + regex chặn ký tự/toán tử Lucene/KQL và `..`; chặn vượt phạm vi host/thời gian sự cố; trần cứng `limit <= 50`.
- **Lớp 3 — Verification & Human-in-the-Loop (`verify/`, `triage/`, `orch/`):**
  - Khẳng định sai lệch do injection bị chặn bởi L1/L2-Rules/Sigma-Lite/L2-LLM; mọi hành động tác động hạ tầng đều phải qua duyệt con người.

### 4.2 An toàn SOAR K4 (`orch/soar/`, `orch/app.py`, `triage/report.py`)
- **Phân bậc hành động:** Tier 2 (`block_ip`) và Tier 3 (`isolate_host`, `disable_user`) luôn có `requires_approval=True`, `status="pending_analyst"` và kèm `rollback_plan`.
- **Duyệt 2 người (Dual Approval):** Hành động Tier 3 trên tài sản trọng yếu (`dc01`, `srv01`) yêu cầu 2 analyst khác nhau phê duyệt trong `orch/app.py`.
- **Danh sách chặn cứng (Hard Guardrails):**
  - IP hạ tầng bảo vệ (`10.10.10.10`, `10.10.30.1`, `10.10.30.2`, `10.10.30.10`, `10.10.30.20`, `10.10.*.254`).
  - Tài khoản AD bảo vệ (`administrator`, `adm.it`, `krbtgt`, `guest`, `svc_soar`, `svc_sql`, `svc_backup`) và chỉ cho phép vô hiệu hóa user thuộc `OU=Users,OU=Lab,DC=soclab,DC=internal`.

---

## 5. LLM Router 3 chế độ (`agent/llm_client.py`)

- **Ưu tiên Mock Mode:** `LLM_MOCK_MODE=true` luôn ưu tiên cao nhất cho phát triển/kiểm thử offline.
- **3 Profile định tuyến theo vai trò (`agent`, `verifier`, `triage`):**
  - `local`: toàn bộ 3 vai trò gọi Ollama (`/api/chat`).
  - `api`: định tuyến độc lập qua `openai_compat` và/hoặc `gemini` (hỗ trợ override `*_BASE_URL` / `*_API_KEY` theo từng vai trò).
  - `hybrid`: kết hợp linh hoạt `ollama`, `openai_compat`, `gemini` theo từng vai trò.
- **Tối ưu giao vận & giải mã:** Tái sử dụng 1 phiên `httpx.Client` (HTTP Keep-Alive), áp trần `num_predict` theo vai trò, tự động chạy `inline_json_schema()` khi gửi JSON Schema tới Ollama (xóa `$defs`/`$ref`), trích xuất JSON sạch qua `extract_clean_json()`, và ghi đầy đủ log K1 vào `logs/llm_calls.jsonl`.

---

## 6. Bảng Tham số Đóng băng (`config/settings.yaml`)

| Nhóm | Tham số | Giá trị đóng băng trong `config/settings.yaml` |
| :--- | :--- | :--- |
| **Cửa sổ thời gian** | `t_login_minutes` | `5` |
| | `t_chain_minutes` | `60` |
| | `delta_clock_seconds` | `2` |
| **Ngân sách Agent** | `max_tool_rounds` | `8` |
| | `max_repair_rounds` | `2` |
| | `max_rows_per_tool` | `50` |
| **Nhiệt độ LLM** | `agent_temperature` | `0.3` |
| | `verifier_temp_primary` | `0.0` |
| | `verifier_temp_vote` | `0.2` |
| **LLM Router & NUC 13 Pro** | `llm_profile` | `local` |
| | `llm_timeout_sec` | `240` |
| | `ollama_num_ctx` | `16384` |
| | `ollama_num_predict_verifier` | `256` |
| | `ollama_num_predict_agent` | `1536` |
| | `ollama_num_predict_triage` | `1024` |
| **Bảo vệ hạ tầng** | `shared_hosts` | `["srv01", "dc01"]` |
| | `protected_accounts` | `["administrator", "adm.it", "krbtgt", "guest", "svc_soar", "svc_sql", "svc_backup"]` |
