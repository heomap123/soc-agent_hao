# SOC AI AGENT (`soc-agent`) — TÀI LIỆU NGỮ CẢNH & KIẾN TRÚC TOÀN BỘ DỰ ÁN (V3)

> **Phiên bản:** **V3** (cập nhật trọn bộ **Phase 1 → Phase 7 + LLM Router 3 chế độ + Phase 7.1 Pre-Live Real-World Edge-Case Fixes**, trạng thái **56/56 `pytest` PASS 100% offline** — `VERIFIED_MOCK`).  
> **Mục đích:** Tài liệu độc lập (self-contained handoff document) cho đồ án tốt nghiệp **IAP491 — FPTU — Nhóm 05**, chuẩn bị cho vòng phản biện (**Review B**) và giai đoạn triển khai thực tế lên Laptop B (`LAKE01`/`ORCH01`) + ASUS NUC 13 Pro.  
> **Nguyên tắc trung thực:** Mọi hạng mục chưa chạy trên hạ tầng thật đều được gắn nhãn rõ `VERIFIED_MOCK` hoặc `UNMEASURED`. Không suy diễn số liệu chạy thật.

---

## 1. Changes Since V2 (Cập nhật từ V2 lên V3 — Phase 7.1 & Docs V2/V3)

1. **Khóa Event Folding bằng Allow-list + `min_sample_ids=5` + `alert_metadata` cho Sigma-Lite `T1110` (`tools/sandbox.py`, `verify/l2_rules.py`, `verify/pipeline.py`):**
   - Chỉ gộp sự kiện ồn/lặp không mang payload lệnh/tệp thuộc `FOLDABLE_EVENT_CODES = {"4625", "4624", "4776", "5156", "5140"}` hoặc `FOLDABLE_EVENT_DATASETS = {"nftables", "suricata.eve"}`. Các sự kiện tiến trình/script/tệp (Sysmon `1`/`11`, Security `4688`, PowerShell `4104`, hoặc bất kỳ dòng nào có `process.command_line` / `file.path` / `target.filename`) **không bao giờ bị gộp**.
   - Nhóm được gộp giữ tối thiểu **`5` ID mẫu** (`DEFAULT_FOLD_SAMPLE_IDS = 5`) trong `sample_log_ids` và đăng ký đủ vào `seen_log_ids` + `alias_to_real`.
   - `verify_technique_sigma_lite()` và `VerificationPipeline.verify_claim()` hỗ trợ thêm `alert_metadata` tùy chọn (như `threshold_result.count` của R8) để vẫn fast-confirm `T1110` khi Agent chỉ trích dẫn 2–3 mẫu `4625`. *(Lưu ý: xem Mục 7.1 về điểm nối chưa truyền từ `loop.py`/`harness.py`.)*
2. **Chống lệch cột TSV do `\t` / `\r` / `\n` trong payload Prompt Injection S7 (`agent/security.py`, `tools/sandbox.py`):**
   - Thêm `sanitize_tsv_cell()` chạy `sanitize_untrusted_text()` trước rồi phẳng hóa `\t`, `\r`, `\n`, `\u2028`, `\u2029` thành `" "` cho mọi ô scalar và `list` trong `format_logs_compact_table()` (trước khi bọc XML-Nonce), chặn hoàn toàn việc phá cột hoặc tiêm dòng giả `L99\t...`.
3. **Nhất quán Short Alias (`L01..`) trong vòng Repair (`verify/repair.py`, `agent/loop.py`):**
   - Thêm `mask_real_ids_with_aliases()` (duyệt đệ quy `dict`/`list`/`tuple`/`str`, thay thế theo độ dài `_id` giảm dần), `alias_repair_message()` và `alias_claim_log_ids()`.
   - `run_repair_turn()` luôn ánh xạ ngược toàn bộ ES `_id` thật trong `rejected_claims`, `repair_messages` (`reason`, `actual_values`) sang `L01..` qua `real_to_alias`.
4. **Checklist hành vi MITRE ngắn gọn cho L2-LLM (`config/attack_offline.json`, `verify/l2_llm.py`):**
   - Mở rộng `config/attack_offline.json` lên **23 kỹ thuật MITRE** (bổ sung `T1098`, `T1204.002`, `T1543.003`, `T1558.003`) và thêm đủ 2 trường `required_observables` (`list[str]`) + `negative_indicators` (`list[str]`) cho toàn bộ 23 kỹ thuật.
   - Đưa `mitre_behavioral_checklist` vào prompt `verify/l2_llm.py` khi kiểm chứng `subtype == "technique"`.
5. **Script Smoke-Test & Benchmark Ollama (`scripts/bench_ollama_nuc.py`):**
   - Tạo script đo xen kẽ Agent + Verifier (`eval_rate_tok_s`, `prompt_eval_duration_ms`, `eval_duration_ms`) và so sánh `format="json"` vs `inline_json_schema(...)` (có `anyOf` + `additionalProperties: false`), hỗ trợ `--dry-run` 100% offline.
6. **Kiểm thử & Tái tổ chức tài liệu:**
   - Thêm `tests/test_phase7_fixes.py` (6 tests) và cập nhật 1 assertion `sample_log_ids` (2 -> 5) trong `tests/test_phase7.py`: tổng **56/56 `pytest` PASS offline**.
   - Tái tổ chức `docs/` thành `docs/archive/` (lịch sử Phase 1–7 & V1) và `docs/project-evolution/` (nguồn tài liệu chính thức từ V2/V3 trở đi).

---

## 2. Ngữ cảnh Đồ án, Hạ tầng Vật lý & Thiết kế Thực nghiệm (CF1–CF4)

### 2.1 Bài toán & Mục tiêu cốt lõi (IAP491 — FPTU — Nhóm 05)
Giải quyết đồng thời 4 bài toán của SOC LLM Agent: (1) **Ảo giác (Hallucination)** về `log_id`/trích dẫn/MITRE, (2) **Ghép nhầm chuỗi (False Merge)** trên máy chủ dùng chung (S2), (3) **Prompt Injection qua log (S7)**, và (4) **Độ trễ cao trên phần cứng CPU-only local**.

### 2.2 Kiến trúc triển khai vật lý
- **Máy A (Enterprise Lab, 32 GB RAM):** `NET01` (router / `nftables` / Suricata), `DC01` (`10.10.10.10`, AD), `SRV01` (`10.10.10.20`, shared server), `WS01` (`10.10.20.11`), `WS02` (`10.10.20.12`), `ATK01` (`10.10.40.10`).
- **Máy B (SOC & Agent, 32 GB RAM):**
  - VM `LAKE01` (`10.10.30.10`): Elastic Stack 8.19.x (`Logstash :5044`, `Elasticsearch :9200`, `Kibana :5601`).
  - VM `ORCH01` (`10.10.30.20`): Analyst Command Center UI (`:8000`) + SOAR executors (SSH `soar-block` -> `NET01`, WinRM HTTPS `:5986` -> `DC01`).
  - Windows Host B (`10.10.30.1`): Chạy mã nguồn `soc-agent`.
- **Mini PC AI Local (ASUS NUC 13 Pro, 64 GB DDR4, thuần CPU, SSH Tunnel/WireGuard):**
  - Ollama (`http://127.0.0.1:11434`), khuyến nghị: `OLLAMA_MAX_LOADED_MODELS=2`, `OLLAMA_KEEP_ALIVE=-1`, `OLLAMA_FLASH_ATTENTION=1`, `OLLAMA_KV_CACHE_TYPE=q8_0`, `OLLAMA_NUM_THREAD=8` (cần đo thực tế 4/6/8/12).
  - Agent mặc định: `qwen3.6:35b-a3b` (`temp=0.3`, `think=False`); Verifier mặc định: `gemma4:26b` (MoE, khác họ mô hình).
- **Máy C (`d:/soc-agent/`):** Phát triển & test 100% offline (Python 3.14.2, `.venv`, cờ mặc định `.env.example`: `ES_MOCK_MODE=true`, `SOAR_MOCK_MODE=true`, `LLM_MOCK_MODE=true`, `LLM_PROFILE=local`).

### 2.3 Thiết kế đối chứng CF1–CF4 & Bất biến Prompt Bước 3
- **CF1:** Rule baseline 0 LLM — gom nhóm theo `(host OR user)` trong `T_chain = 60m`.
- **CF2:** Direct LLM baseline (không tool, không verification) — dùng chung ECS Projection + Compact Table + Event Folding + Short Alias để công bằng 100% với CF3/CF4.
- **CF3 & CF4 (Paired Design):** Prompt hệ thống tĩnh `messages[0]` (`AGENT_SYSTEM_PROMPT`) và 8 công cụ ở Bước 3 giống hệt nhau **100% từng ký tự**, tuyệt đối không nhắc đến L1/L2/Sigma-Lite/Repair. Bước 3 chạy **1 lần duy nhất**: đầu ra lượt 1 tạo `CF3`; chính đầu ra đó đi qua Verification + Single-Pass Repair + lọc cạnh `same_chain` bị rút + Bước 6 để tạo `CF4`.

---

## 3. Luồng xử lý 6 bước & Tham số Đóng băng

```mermaid
flowchart TD
    I4["I4: AlertReader (Query ancestors + Threshold R8 backfill 5m + chuẩn hóa ECS)"] --> S1["Bước 1 (0 token): Enrichment (FQDN, host_role, shared_host, privilege, TI offline)"]
    S1 --> S2["Bước 2 (0 token): NetworkX Entity Graph -> CandidateLink (Strong/Medium/Weak + hạ mức & miễn trừ)"]
    S2 --> S3["Bước 3 (LLM + 8 Read-Only Tools): Agent Loop (<=8 vòng, Static KV Prefix, Briefing + 1 Playbook + Seed Logs, Compact Table + Selective Folding >=5 sample IDs + TSV Sanitization + L01.. Alias, Dup Guard, XML-Nonce)"]
    S3 --> ALIAS["Dịch ngược Short Alias (L01 -> ES _id thật; giữ nguyên mã bịa L99 để L1 chặn)"]
    ALIAS -->|"CF3"| S5_CF3["Bước 5 CF3: Merge trực tiếp"]
    ALIAS -->|"CF4"| L1["Bước 4a - L1 (0 token): Schema, tồn tại log_id, seen_log_ids, quotes nguyên văn, MITRE offline (23 kỹ thuật)"]
    L1 -->|"Pass (structured)"| L2R["Bước 4b - L2-Rules (0 token): process, logon, net, file, time_order ±2s, same_chain"]
    L1 -->|"Pass (technique)"| SIGMA["Bước 4c - Sigma-Lite (0 token): Negative Filter + Positive Fast-Confirm (T1003.001, T1110 + optional alert_metadata)"]
    SIGMA -->|"None"| L2L["Bước 4d - L2-LLM độc lập: MITRE Checklist + SQLite Cache (SHA-256) + Shared Log Prefix + Early-Stopping SC (1->2->3 phiếu)"]
    L1 -->|"Pass (intent_severity)"| L2L
    L1 -->|"Fail"| REP["Single-Pass Repair (<=1 lần/claim, <=2 vòng tool, mask ngược real_to_alias L01.. -> vẫn lỗi thì withdrawn)"]
    L2R -->|"unsupported / contradicted"| REP
    SIGMA -->|"contradicted"| REP
    L2L -->|"unsupported / contradicted"| REP
    REP -->|"Bắt buộc kiểm chứng lại L1+L2"| S5["Bước 5 (0 token): Lọc cạnh same_chain bị rút -> nx.connected_components + MITRE offline"]
    L2R -->|"supported"| S5
    SIGMA -->|"supported"| S5
    L2L -->|"supported / uncertain"| S5
    S5 --> S6["Bước 6: Triage & Báo cáo JSON + Kiểm chứng lại khẳng định mới + Chính sách SOAR 3 bậc"]
    S6 --> ORCH["ORCH01 Analyst Command Center (Live & Replay Mode, Duyệt 1/2 người + SOAR Block/Disable + Rollback)"]
```

### Tham số đóng băng (`config/settings.yaml`)
| Nhóm | Tham số | Giá trị |
| :--- | :--- | :--- |
| **Cửa sổ thời gian** | `t_login_minutes`, `t_chain_minutes`, `delta_clock_seconds` | `5`, `60`, `2` |
| **Ngân sách Agent** | `max_tool_rounds`, `max_repair_rounds`, `max_rows_per_tool` | `8`, `2`, `50` |
| **Nhiệt độ LLM** | `agent_temperature`, `verifier_temp_primary`, `verifier_temp_vote` | `0.3`, `0.0`, `0.2` |
| **CPU-Only NUC 13 Pro** | `llm_profile`, `llm_timeout_sec`, `ollama_num_ctx` | `local`, `240`, `16384` |
| **Trần `num_predict`** | `verifier`, `agent`, `triage` | `256`, `1536`, `1024` |
| **Bảo vệ hạ tầng** | `shared_hosts`, `protected_accounts` | `["srv01", "dc01"]`; `administrator`, `adm.it`, `krbtgt`, `guest`, `svc_soar`, `svc_sql`, `svc_backup` |

---

## 4. Bản đồ Mã nguồn Hiện hành (`d:/soc-agent/`)

- `config/`: `settings.yaml`, `loader.py`, `schemas.py` (6 Pydantic v2 schemas `extra="forbid"`, Evidence-First `Claim`), `attack_offline.json` (23 kỹ thuật MITRE kèm `required_observables`/`negative_indicators`), `playbooks.yaml` (5 Micro-Playbooks).
- `collectors/`: `es_client.py` (ES API Key + CA Cert + `InMemoryESClient`), `alert_reader.py` (I4 Query `ancestors` + Threshold R8 backfill 5m + chuẩn hóa ECS).
- `graph/`: `enrich.py`, `candidates.py`, `merge.py`, `cf1_baseline.py`.
- `tools/`: `sandbox.py` (8-tool allow-list, regex/Pydantic guard, cap `<=50`, ECS Projection 23 trường, Short Alias `L01..`, Selective Folding allow-list `min_sample_ids=5`, `sanitize_tsv_cell`), `core_tools.py`, `helper_tools.py`, `registry.py`.
- `agent/`: `llm_client.py` (3-profile LLM Router `local`/`api`/`hybrid`, Keep-Alive, `num_predict`, `inline_json_schema`, `extract_clean_json`, K1 JSONL), `security.py` (XML-Nonce, `sanitize_untrusted_text`, `sanitize_tsv_cell`, `detect_injection_indicators`), `prompts.py`, `loop.py`, `repair.py`.
- `verify/`: `l1_structure.py`, `l2_rules.py` (L2-Rules + Sigma-Lite `l2_sigma_lite` + `alert_metadata`), `cache.py` (SQLite SHA-256), `l2_llm.py` (MITRE checklist + Shared Prefix + Early-Stopping SC), `repair.py` (`RepairManager` + `mask_real_ids_with_aliases` / `alias_repair_message` / `alias_claim_log_ids`), `pipeline.py`.
- `triage/`: `report.py` (Bước 6 + kiểm chứng lại báo cáo + SOAR 3 bậc & rollback plan).
- `eval/`: `harness.py` (`--mock`, `--n-runs`, `--stage-wise`), `sampling.py` (Stratified `seed=2026`), `labeling/blind_label_ui.py` (FastAPI + Cohen's kappa), `metrics/` (`claim_metrics.py`, `chain_metrics.py`, `stats.py`).
- `orch/`: `app.py` (Analyst Command Center Live/Replay, dual approval Tier 3), `soar_mock.py`, `soar/soar_block.py`, `soar/soar_disable_user.py`.
- `scripts/`: `bench_ollama_nuc.py` (Smoke-test & GBNF benchmark cho Laptop B / NUC 13 Pro, có `--dry-run`).
- `tests/`: 56 offline tests (`test_phase1.py`..`test_phase7.py`, `test_phase7_fixes.py`, `test_llm_router.py`).
- `docs/`: `archive/` (Phase 1–7 & V1) và `project-evolution/` (tài liệu lõi V2/V3, `handoffs/`, `reviews/`, `implementation-plans/`, `implementation-reports/`).

---

## 5. Mock vs. Live Verification Matrix

| Thành phần / Năng lực | Trạng thái | Bằng chứng / Ghi chú |
| :--- | :---: | :--- |
| Bộ 56 unit & integration tests (`test_phase1..7`, `test_phase7_fixes`, `test_llm_router`) | `VERIFIED_MOCK` | `.\.venv\Scripts\pytest.exe -v` -> **56 passed, 0 failed** (3.31s). |
| I4 AlertReader (Query `ancestors` + Threshold R8 backfill + chuẩn hóa ECS) | `VERIFIED_MOCK` | Pass trên fixture `sample_logs.json`; cấu trúc index thật trên `LAKE01` là `UNMEASURED`. |
| Event Folding allow-list + `min_sample_ids=5` + TSV S7 sanitization | `VERIFIED_MOCK` | Pass trên `test_phase7.py` & `test_phase7_fixes.py`. |
| Sigma-Lite `T1110` (5 mẫu `4625` hoặc `alert_metadata`) | `VERIFIED_MOCK` | Unit/pipeline pass; xem Open Check về việc truyền `alert_metadata` từ `loop.py`/`harness.py`. |
| Short Alias masking (`L01..`) trong `run_repair_turn()` | `VERIFIED_MOCK` | Pass trên `test_phase7_fixes.py`; không rò rỉ ES `_id` 20 ký tự thật. |
| MITRE 23 kỹ thuật (`required_observables` / `negative_indicators`) trong L2-LLM | `VERIFIED_MOCK` | Prompt injection xác minh offline; mức giảm tỷ lệ `uncertain` trên LLM thật là `UNMEASURED`. |
| LLM Router 3 chế độ (`local`/`api`/`hybrid`) & `inline_json_schema` | `VERIFIED_MOCK` | Pass qua `httpx.MockTransport`; gọi Ollama/API thật là `UNMEASURED`. |
| `scripts/bench_ollama_nuc.py --dry-run` | `VERIFIED_MOCK` | Exit code 0; đo thật trên NUC 13 Pro (`eval_rate`, GBNF `anyOf` + `additionalProperties: false`, `OLLAMA_NUM_THREAD`) là `UNMEASURED`. |
| Kết nối Elasticsearch `LAKE01` (8.19.x) thật (`ES_MOCK_MODE=false`) | `UNMEASURED` | Chưa chạy trên Laptop B / `LAKE01`. |
| SOAR thật SSH `NET01` (`soar-block`) & WinRM HTTPS `DC01` (`pywinrm`) + Rollback | `UNMEASURED` | Mới kiểm thử chế độ `SOAR_MOCK_MODE=true`. |
| Thực nghiệm đầy đủ CF1–CF4 trên S1–S8 + Blind Labeling Cohen's kappa + Bootstrap CI | `UNMEASURED` | Harness & UI pass mock; chưa có dữ liệu thực nghiệm live. |

---

## 6. Lệnh Vận hành Nhanh (Windows PowerShell)

```powershell
# 1. Chạy toàn bộ 56 tests offline
.\.venv\Scripts\pytest.exe -v

# 2. Chạy dry-run benchmark Ollama offline
.\.venv\Scripts\python.exe scripts/bench_ollama_nuc.py --dry-run

# 3. Chạy Evaluation Harness ở chế độ mock (thường hoặc 4-stage batching)
.\.venv\Scripts\python.exe -m eval.harness --mock --n-runs 5 --stage-wise

# 4. Khởi chạy Analyst Command Center UI (:8000) và Blind Labeling Tool (:8001)
.\.venv\Scripts\uvicorn.exe orch.app:app --host 127.0.0.1 --port 8000
.\.venv\Scripts\uvicorn.exe eval.labeling.blind_label_ui:app --host 127.0.0.1 --port 8001
```

---

## 7. Known Limitations, Open Risks & Suggested Focus Areas for Review

### 7.1 Kết quả 3 Kiểm tra Chỉ-đọc (Cần Review B tập trung)
1. **Thiếu dây nối `alert_metadata` ở caller (`agent/loop.py` & `eval/harness.py`):**
   - `verify_technique_sigma_lite()` và `VerificationPipeline.verify_claim()` đã hỗ trợ `alert_metadata`, nhưng `agent/loop.py::run_paired_cf3_cf4()` và `eval/harness.py::_run_stage_wise_cf3_cf4()` hiện chưa truyền `alert_metadata` của alert R8 xuống `verify_claim()`. Ngoài ra, `collectors/alert_reader.py::_resolve_threshold_backfill()` chưa lưu `threshold_result.count` gốc của Elastic khi số event vượt ngưỡng backfill 50.
   - *Đề xuất hướng thảo luận cho Review B:* Có nên nối `alert_metadata` (và lưu `threshold_count` trong `evidence_resolution`) ở Phase 7.2/8 trước khi chạy live S8/R8 không?
2. **Đệ quy & độ dài giảm dần trong `verify/repair.py` (đã đạt mức unit, lưu ý rủi ro biên):**
   - `mask_real_ids_with_aliases()` duyệt đệ quy `dict`/`list`/`tuple`/`str` và sắp xếp `real_id` theo độ dài giảm dần. Rủi ro biên nhỏ: thay thế chuỗi con không kiểm tra word boundary (`\b`) — an toàn với ES `_id` 20 ký tự thật, nhưng cần lưu ý nếu có ID ngắn trong fixture tùy biến.
3. **Thứ tự `sanitize_tsv_cell()` vs XML-Nonce & tương thích L1 `quotes`:**
   - `sanitize_tsv_cell()` chạy **trước** `wrap_untrusted_log()`. Nhờ `verify/l1_structure.py::_normalize_quote_text()` dùng `" ".join(str(value).strip().lower().split())`, các ký tự `\t`/`\r`/`\n` bị phẳng hóa vẫn khớp L1 bình thường.
   - *Rủi ro biên:* Nếu log gốc chứa thẻ giả `<untrusted_log_data>` (bị escape thành `&lt;untrusted_log_data&gt;`) hoặc ký tự điều khiển bị strip, và Agent trích dẫn nguyên văn chuỗi đã escape vào `quotes`, L1 sẽ đánh dấu `contradicted` so với `_source` gốc trong ES.

### 7.2 Giới hạn Kỹ thuật & Rủi ro Chưa Đo (`UNMEASURED`)
- **Hiệu năng GBNF trên Ollama CPU-only:** Schema `inline_json_schema(...)` có `anyOf` và `additionalProperties: false` có thể làm giảm `eval_rate` hoặc tăng thời gian biên dịch grammar trên một số phiên bản Ollama; cần đo trực tiếp so với `format="json"`.
- **Áp lực RAM 64 GB & `OLLAMA_NUM_THREAD`:** Giữ đồng thời `qwen3.6:35b-a3b` và `gemma4:26b` (`OLLAMA_MAX_LOADED_MODELS=2`) trên 64 GB DDR4 cần kiểm tra swap/OOM thực tế; nếu sát ngưỡng, bật `--stage-wise` để tách pha Agent và Verifier.
- **Lệch trường ECS thực tế trên `LAKE01`:** Winlogbeat/Sysmon/Suricata/`nftables` thật có thể có tên trường hoặc kiểu dữ liệu (`list` vs `str`, thiếu `lab.host_key`) khác fixture; cần chạy kiểm tra thực tế trên chỉ mục thật.

### 7.3 Lộ trình Smoke-Test 15 Phút trên `LAKE01` + ASUS NUC 13 Pro
1. **Phút 0–5 (NUC 13 Pro — Benchmark Ollama & GBNF):**
   - Đặt biến môi trường Ollama (`OLLAMA_MAX_LOADED_MODELS=2`, `OLLAMA_KEEP_ALIVE=-1`, `OLLAMA_FLASH_ATTENTION=1`, `OLLAMA_KV_CACHE_TYPE=q8_0`) và thử `OLLAMA_NUM_THREAD` = `6` / `8`.
   - Chạy `.\.venv\Scripts\python.exe scripts/bench_ollama_nuc.py --base-url http://127.0.0.1:11434` (không `--dry-run`) để đo `eval_rate_tok_s`, `prompt_eval_duration_ms`, `eval_duration_ms` và tỷ số tốc độ `gbnf_vs_json_eval_rate_ratio`.
2. **Phút 5–10 (Laptop B -> `LAKE01` — Xác minh ES 8.19.x & I4 AlertReader):**
   - Cấu hình `.env` với `ES_MOCK_MODE=false`, `ES_URL`, `ES_API_KEY`, `ES_CA_CERT` (giữ `SOAR_MOCK_MODE=true`).
   - Đọc thử alert thật qua `AlertReader.read_alerts()`, kiểm tra cả Query Rule (`ancestors`) và Threshold Rule R8 (`threshold_result`), xác nhận `format_logs_compact_table()` không làm mất trường cốt lõi.
3. **Phút 10–15 (End-to-End 1 sự cố S2 hoặc S7 với `LLM_MOCK_MODE=false`):**
   - Chạy 1 lượt `run_paired_cf3_cf4()` trên 1 sự cố thật, kiểm tra `logs/llm_calls.jsonl` (tokens, latency, cache_hit, votes), xác nhận Repair Turn không lộ `_id` thật và đánh giá tỷ lệ `uncertain` của L2-LLM khi có MITRE behavioral checklist.
