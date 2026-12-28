# ARCHITECTURE — `soc-agent` (V4.1 — Phase 01 → Phase 11C Option B)

> **Nguồn đối chiếu:** Kiểm tra trực tiếp mã nguồn tại `d:/soc-agent/` và `config/settings.yaml` (mốc `v4.1-m05-opt`).

---

## 1. Luồng xử lý 6 bước có kiểm soát

```mermaid
flowchart TD
    I4["I4: AlertReader (Query ancestors + Threshold R8 backfill 5m + threshold_count/threshold_terms dict&list + chuẩn hóa ECS)"] --> S1["Bước 1 (0 token): Enrichment (cắt FQDN, host_role, is_shared_host, privilege, TI offline)"]
    S1 --> S2["Bước 2 (0 token): NetworkX Entity Graph -> CandidateLink (Strong/Medium/Weak + hạ mức & miễn trừ)"]
    S2 --> S3["Bước 3 (LLM + 8 Read-Only Tools): Pure-Python Agent Loop (<=8 vòng, Static KV Prefix, Briefing + 1 Micro-Playbook + Seed Logs, Compact Table + Selective Folding (không gộp 4624/process/file, >=5 sample IDs) + TSV Sanitization + L01.. Alias, Dup Guard, XML-Nonce)"]
    S3 --> ALIAS["Dịch ngược Short Alias (L01 -> ES _id thật; giữ nguyên mã bịa L99 để L1 chặn)"]
    ALIAS -->|"CF3 (tắt kiểm chứng)"| S5_CF3["Bước 5 CF3: Merge trực tiếp"]
    ALIAS -->|"CF4 (có kiểm chứng)"| L1["Bước 4a - L1 (0 token): Schema, tồn tại log_id, seen_log_ids, quotes (raw -> sanitized_projection chỉ khi S(x)!=x, ghi quote_match_mode), MITRE offline (23 kỹ thuật)"]
    L1 -->|"Pass (structured subtype)"| L2R["Bước 4b - L2-Rules (0 token, ưu tiên tuyệt đối): process, logon, net, file, time_order ±2s, same_chain"]
    L1 -->|"Pass (technique)"| SIGMA["Bước 4c - Sigma-Lite (0 token): Negative Filter + Positive Fast-Confirm (T1003.001, T1110 + Scoped Alert-Evidence Binding qua build_alert_metadata)"]
    SIGMA -->|"None (ca mơ hồ)"| L2L["Bước 4d - L2-LLM độc lập: 59 trường VERIFIER_ECS_FIELDS + MITRE Checklist + Artifact-Hashed SQLite Cache (SHA-256) + Shared Log Prefix + Claim Clustering + Role num_ctx (8192->16384) + Early-Stopping SC (1->2->3 phiếu)"]
    L1 -->|"Pass (intent_severity)"| L2L
    L1 -->|"Fail"| REP["Single-Pass Repair (<=1 lần/claim, <=2 vòng tool, 1-pass boundary regex mask ngược real_to_alias L01.. -> vẫn lỗi thì withdrawn)"]
    L2R -->|"unsupported / contradicted"| REP
    SIGMA -->|"contradicted"| REP
    L2L -->|"unsupported / contradicted"| REP
    REP -->|"Bắt buộc kiểm chứng lại L1+L2 (kèm alert_metadata)"| S5["Bước 5 (0 token): Lọc cạnh same_chain bị rút -> nx.connected_components (>=1 Strong hoặc >=2 Medium độc lập) + MITRE offline"]
    L2R -->|"supported"| S5
    SIGMA -->|"supported"| S5
    L2L -->|"supported / uncertain"| S5
    S5 --> S6["Bước 6: Triage & Báo cáo JSON + Kiểm chứng lại extra_claims (_id thật + alert_metadata) + Chính sách SOAR 3 bậc"]
    S6 --> ORCH["ORCH01 Analyst Command Center (Live & Replay Mode, Duyệt 1/2 người + SOAR Block/Disable + Rollback)"]
```

---

## 2. Bản đồ Thư mục Hiện hành

```text
d:/soc-agent/
├── .env.example                 # Cấu hình mẫu ES, SOAR, LLM Router (local/api/hybrid), Role num_ctx, GBNF toggle, Ollama NUC 13 Pro
├── .gitignore                   # Chặn .env, *.pem, *.crt, *.key, .venv/, logs/, *.db*, blind_key_map_private.jsonl (giữ tests/fixtures/)
├── pytest.ini                   # pythonpath = ., testpaths = tests
├── requirements.txt             # elasticsearch, networkx, pydantic, httpx, pyyaml, fastapi, uvicorn, jinja2, pytest
├── config/
│   ├── settings.yaml            # Tham số đóng băng & cấu hình CPU-only (Role num_ctx + GBNF toggle)
│   ├── loader.py                # Nạp .env thuần stdlib + validate Settings (Pydantic v2)
│   ├── schemas.py               # 6 Pydantic v2 schemas (extra="forbid", Evidence-First Claim)
│   ├── attack_offline.json      # 23 kỹ thuật MITRE ATT&CK kèm required_observables & negative_indicators
│   └── playbooks.yaml           # 5 Dynamic Micro-Playbooks cho messages[1]
├── collectors/
│   ├── es_client.py             # Elasticsearch wrapper (API Key + CA Cert) + InMemoryESClient
│   └── alert_reader.py          # I4 AlertReader (Query ancestors + Threshold R8 backfill 5m + threshold_count/threshold_terms dict&list)
├── graph/
│   ├── enrich.py                # Bước 1: host_role, cắt FQDN, shared host, privilege, offline TI
│   ├── candidates.py            # Bước 2: NetworkX Entity Graph -> CandidateLink
│   ├── merge.py                 # Bước 5: nx.connected_components + ánh xạ MITRE offline
│   └── cf1_baseline.py          # Baseline CF1
├── tools/
│   ├── sandbox.py               # Allow-list 8 tool, regex/Pydantic guard, cap <=50, ECS Projection (23 trường), Short Alias L01.., Selective Folding (FOLDABLE_EVENT_CODES={"4625","4776","5156","5140"} — KHÔNG gộp 4624/process/file; FOLDABLE_EVENT_DATASETS={"nftables","suricata.eve"}; min_sample_ids=5), TSV Sanitization
│   ├── core_tools.py            # 5 công cụ lõi: query_logs_by_entity, get_process_tree, get_logon_sessions, get_asset_info, get_threat_intel
│   ├── helper_tools.py          # 3 helper: get_alert, get_network_links, lookup_attack
│   └── registry.py              # ToolRegistry
├── agent/
│   ├── llm_client.py            # LLM Router 3 chế độ (local/api/hybrid), Dual llama-server openai_compat (response_format JSON Schema, enable_thinking:false, localhost no-key, timings), Role-based num_ctx (16384/16384/8192 + escalation), ceil(len/1.4) token estimator, GBNF toggle, Keep-Alive, K1 JSONL (log cả lỗi timeout/HTTP 400)
│   ├── security.py              # XML-Nonce Isolation, sanitize_untrusted_text, sanitize_tsv_cell, detect_injection_indicators
│   ├── prompts.py               # Prompt hệ thống tĩnh 100% (KV Cache Prefix Lock, bất biến CF3 == CF4, hướng dẫn nén đầu ra Bước 3)
│   ├── loop.py                  # Bước 3 Agent Loop, TSV Briefing + 1 Micro-Playbook + Seed Logs, Claim Clustering, Dup Guard, Repair Turn (alias-masked), CF2, Paired CF3/CF4 (truyền alert_metadata đủ R1, re-verify & Bước 6)
│   └── repair.py                # Re-export từ verify/repair.py
├── verify/
│   ├── l1_structure.py          # L1 (0 token): schema, log_id, seen_log_ids, Sanitized-Projection Equivalence Check (quote_match_mode="raw"|"sanitized_projection"|None), MITRE offline
│   ├── l2_rules.py              # L2-Rules (6 structured subtypes) + build_alert_metadata() + Sigma-Lite (Scoped Alert-Evidence Binding cho T1110)
│   ├── cache.py                 # Deterministic SQLite Cache (SHA-256 + compute_artifact_hash cho prompt/provider/model/GBNF/MITRE)
│   ├── l2_llm.py                # L2-LLM độc lập: 59 trường VERIFIER_ECS_FIELDS + extra_cited_field_values, MITRE behavioral checklist, Artifact-Hashed Cache, Shared Log Prefix Caching, Early-Stopping SC (VERIFIER_PROMPT_VERSION=v1.1)
│   ├── repair.py                # Single-Pass RepairManager + 1-pass boundary regex mask_real_ids_with_aliases / alias_repair_message / alias_claim_log_ids
│   └── pipeline.py              # VerificationPipeline: L1 -> L2-Rules -> Sigma-Lite -> L2-LLM + Repair (truyền alert_metadata & giữ quote_match_mode)
├── triage/
│   └── report.py                # Bước 6: Compact Triage input (không mutate chains), tái kiểm chứng extra_claims (_id thật + alert_metadata), SOAR 3 bậc + rollback_plan
├── eval/
│   ├── harness.py               # CLI chạy CF1–CF4 (--mock, --n-runs, --stage-wise Stage 4a/4b), get_git_metadata(), compute_config_hash(), compute_prompt_bundle_hash(), run_manifest.json (tách biệt hoàn toàn khỏi blind_labeling_package.jsonl)
│   ├── sampling.py              # Stratified Sampling tiền đăng ký (seed=2026) & gói gán nhãn mù
│   ├── labeling/blind_label_ui.py # Blind Labeling Tool (FastAPI + Jinja2 + SQLite + Cohen's kappa)
│   └── metrics/                 # claim_metrics.py, chain_metrics.py (K1 Cold/Warm latency, sigma_lite_stats, quote_match_mode_counts), stats.py (thuần Python)
├── orch/
│   ├── app.py                   # Analyst Command Center UI (Live & Replay Mode, duyệt 1/2 người)
│   ├── soar_mock.py             # Điều phối SOAR mock/live
│   └── soar/                    # soar_block.py (NET01 SSH), soar_disable_user.py (DC01 WinRM HTTPS)
├── scripts/
│   ├── bench_ollama_nuc.py      # Smoke-test & Benchmark Ollama (đọc 16384/8192 từ settings.yaml, --threads, --compare-gbnf, --dry-run)
│   └── smoke_live_check.py      # Live Smoke-Test Gate Kit mã hóa ngưỡng Review V3 (PASS/FAIL/UNMEASURED, --mock, --evaluate-logs, --check-es/ollama/soar)
├── tests/                       # 85 offline tests (test_phase1..10, test_phase7_fixes, test_llm_router, test_phase11_perf_opt)
└── docs/
    ├── archive/                 # Lưu vết lịch sử Phase 1–7 & Handoff V1
    └── project-evolution/       # Nguồn tài liệu chính từ V2 → V4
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

## 4. Phòng thủ Prompt Injection 3 lớp (S7), L1 Equivalence & An toàn SOAR (K4)

### 4.1 Phòng thủ Prompt Injection S7 (3 lớp) & EVO-11
- **Lớp 1 — Cách ly XML-Nonce & Làm sạch TSV (`agent/security.py`, `tools/sandbox.py`):**
  - Sinh nonce 128-bit ngẫu nhiên theo phiên (`generate_session_nonce`).
  - Lọc ký tự điều khiển/bidi/zero-width và escape `<untrusted_log_data>` / `</untrusted_log_data>` (`sanitize_untrusted_text`).
  - Làm sạch mọi ô TSV scalar & list bằng `sanitize_tsv_cell()` (thay `\t`, `\r`, `\n`, `\u2028`, `\u2029` thành `" "`) trước khi bọc XML-Nonce.
- **Lớp 2 — Tool Sandbox (`tools/sandbox.py`):**
  - Allow-list cứng 8 công cụ chỉ đọc; Pydantic + regex chặn Lucene/KQL và `..`; chặn vượt phạm vi host/thời gian sự cố; trần cứng `limit <= 50`.
- **Lớp 3 — Verification (kèm `EVO-11` Sanitized-Projection Equivalence Check) & Human-in-the-Loop:**
  - L1 luôn khớp `raw` trước (`quote_match_mode="raw"`); chỉ fallback sang `sanitize_tsv_cell(raw_val)` khi `sanitize_tsv_cell(raw_val) != str(raw_val)` (`quote_match_mode="sanitized_projection"`), tránh rút nhầm oan trên S7 trong khi vẫn chặn 100% mọi sửa đổi ngữ nghĩa.
  - Mọi hành động tác động hạ tầng đều phải qua duyệt con người.

### 4.2 An toàn SOAR K4 (`orch/soar/`, `orch/app.py`, `triage/report.py`)
- Tier 2 (`block_ip`) và Tier 3 (`isolate_host`, `disable_user`) luôn có `requires_approval=True`, `status="pending_analyst"` và `rollback_plan`.
- Duyệt 2 người (Dual Approval) cho Tier 3 trên `dc01`, `srv01`.
- Chặn cứng IP hạ tầng (`10.10.10.10`, `10.10.30.1`, `10.10.30.2`, `10.10.30.10`, `10.10.30.20`, `10.10.*.254`), tài khoản AD bảo vệ và user ngoài `OU=Users,OU=Lab,DC=soclab,DC=internal`.

---

## 5. LLM Router 3 chế độ, Role-based `num_ctx` & Artifact-Hashed Cache

- **LLM Router (`agent/llm_client.py`):** Hỗ trợ `LLM_MOCK_MODE=true` (ưu tiên cao nhất) và `LLM_PROFILE` ∈ `local` | `api` | `hybrid` cho 3 backend thuần `httpx` (`ollama`, `openai_compat`, `gemini`), HTTP Keep-Alive, `extract_clean_json()`. Tại Phase 11C Option B, `_call_openai_compat()` hỗ trợ đầy đủ **Dual `llama-server` bất đối xứng** trên M05 (`:11435` Qwen CPU `-t 2 -tb 2 d=3` + `:11436` Gemma Vulkan 64 EU `d=3`): `response_format` JSON Schema, `chat_template_kwargs={"enable_thinking": false}`, không cần `api_key` trên `127.0.0.1`/`localhost`, và parse khối `timings` (`prompt_ms`, `predicted_ms`, `predicted_per_second`, `cache_n`) vào `logs/llm_calls.jsonl`.
- **Role-based `num_ctx` (`EVO-12` + Pre-11 Patch):** `agent=16384`, `triage=16384` (tránh reload runner khi dùng chung `qwen3.6:35b-a3b`), `verifier=8192` với auto-escalation bảo thủ (`8192 -> 16384` theo ngưỡng `7000` token, ước lượng bảo thủ `ceil(len/1.4)` cho log mật độ token cao) và cảnh báo `UserWarning` nếu `triage`/`agent` trùng model Ollama nhưng lệch `num_ctx`.
- **GBNF Switch (`EVO-13b`):** `ollama_use_gbnf_schema: true` (khi `false` tự fallback `format="json"` / `json_object`), ghi log `num_ctx_used`, `num_ctx_escalated`, `use_gbnf_schema` và lỗi `timeout`/`HTTPStatusError` vào `logs/llm_calls.jsonl`.
- **Artifact-Hashed SQLite Cache (`EVO-13a`):** Khóa SHA-256 băm kèm `compute_artifact_hash(prompt_ver, VERIFIER_SYSTEM_PROMPT, provider, model, use_gbnf_schema, mitre_entry)` giúp vô hiệu hóa chính xác phạm vi khi chỉnh sửa checklist MITRE hoặc đổi model/prompt (`VERIFIER_PROMPT_VERSION = "v1.1"`).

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
| | `llm_timeout_sec` | `600` |
| | `ollama_num_ctx` | `16384` |
| | `ollama_num_ctx_agent` | `16384` |
| | `ollama_num_ctx_triage` | `16384` |
| | `ollama_num_ctx_verifier` | `8192` |
| | `ollama_verifier_ctx_escalate_tokens` | `7000` |
| | `ollama_use_gbnf_schema` | `true` |
| | `ollama_num_predict_verifier` | `256` |
| | `ollama_num_predict_agent` | `1536` |
| | `ollama_num_predict_triage` | `1024` |
| **Bảo vệ hạ tầng** | `shared_hosts` | `["srv01", "dc01"]` |
| | `protected_accounts` | `["administrator", "adm.it", "krbtgt", "guest", "svc_soar", "svc_sql", "svc_backup"]` |
