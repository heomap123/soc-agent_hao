# SOC AI AGENT (`soc-agent`) — TÀI LIỆU NGỮ CẢNH & KIẾN TRÚC TOÀN BỘ DỰ ÁN (V4)

> **Phiên bản:** **V4 Pre-Live Release Candidate (`v4.0-rc-pre-live`)** — Hoàn tất **Phase 01 → Phase 10** (`73/73 pytest` PASS 100% offline — `VERIFIED_MOCK`).  
> **Mục đích:** Tài liệu độc lập (self-contained handoff document) cho đồ án tốt nghiệp **IAP491 — FPTU — Nhóm 05**, đóng toàn bộ Blocker P0/P1/P2 của `ARCHITECTURE_REVIEW_V3.md` và sẵn sàng chuyển mã nguồn sang Laptop B (`LAKE01`/`ORCH01`) + ASUS NUC 13 Pro để thực hiện Smoke-Test 15 phút và thu dữ liệu thực nghiệm thật.  
> **Nguyên tắc trung thực:** Mọi hạng mục chỉ xác minh qua mock đều gắn `VERIFIED_MOCK`; mọi chỉ số phụ thuộc phần cứng/lab thật giữ nguyên nhãn `UNMEASURED`; rule Sigma-Lite mới giữ nhãn `DEFERRED`.

---

## 1. Changes Since V3 (Cập nhật từ V3 lên V4 — Phase 08, Phase 09, Phase 10)

### Phase 08 — Wiring Integrity, S7/L1 Equivalence & Safety Hardening
1. **`F-01` (P0) — Nối end-to-end `alert_metadata` + Scoped Alert-Evidence Binding:**
   - `collectors/alert_reader.py::_resolve_threshold_backfill()` lưu thêm `threshold_count` (bảo toàn số event gốc kể cả `> 50`) và `threshold_terms` (hỗ trợ cả `dict` lẫn `list[{"field": ..., "value": ...}]` của Elastic 8.x).
   - `verify/l2_rules.py` thêm `build_alert_metadata(alerts)` và ràng buộc phạm vi thực thể (`rule_type == "threshold"`, `threshold_count >= 5`, khớp `source.ip` cùng `user.name`/`host.name` nếu có) để chặn claim khác chuỗi ăn ké metadata R8.
   - Nối đủ 4 điểm gọi `v_pipe.verify_claim(..., alert_metadata=...)`: `run_paired_cf3_cf4()` (R1 + repair re-verify) và `_run_stage_wise_cf3_cf4()` (Stage 2 + Stage 4).
2. **`F-10` (P2) — Chuẩn hóa Bước 6 (`triage/report.py`):** Tái kiểm chứng `extra_claims` bằng `_id` thật (giải mã alias khi có `alias_to_real`, chặn mã bịa `L99`) và truyền `alert_metadata`.
3. **`F-03` / `EVO-11` (P1) — Sanitized-Projection Equivalence Check tại L1 (`verify/l1_structure.py`, `verify/pipeline.py`):**
   - L1 luôn khớp `raw` trước (`quote_match_mode="raw"`). Chỉ fallback sang `sanitize_tsv_cell(raw_val)` khi khớp `raw` thất bại VÀ `sanitize_tsv_cell(raw_val) != str(raw_val)` (`quote_match_mode="sanitized_projection"`), tránh rút nhầm oan S7 mà vẫn chặn 100% sửa đổi ngữ nghĩa.
4. **`F-06` (P1) — Loại `"4624"` khỏi `FOLDABLE_EVENT_CODES` (`tools/sandbox.py`):** `FOLDABLE_EVENT_CODES = {"4625", "4776", "5156", "5140"}`, bảo toàn mọi `lab.logon_id` và `winlog.logon.type`.
5. **`F-07` (P2) — 1-pass Boundary Regex trong `verify/repair.py`:** Thay `str.replace()` bằng 1 lượt quét regex alternation dài-trước-ngắn-sau có `(?<![A-Za-z0-9_-])...(?![A-Za-z0-9_-])`, loại bỏ đè chuỗi con và thay thế kép.

### Phase 09 — Role-based `num_ctx`, Artifact-Hashed Cache, GBNF Switch & K1 Telemetry
6. **`F-02` (P0) — Đồng bộ `scripts/bench_ollama_nuc.py`:** Đọc mặc định `agent_num_ctx=16384` và `verifier_num_ctx=4096` trực tiếp từ `config/settings.yaml`, bổ sung `--agent-num-ctx`, `--verifier-num-ctx`, `--threads`, `--compare-gbnf`, `--dry-run`.
7. **`EVO-12` (Modified) — `num_ctx` theo vai trò (`config/settings.yaml`, `config/loader.py`, `agent/llm_client.py`):**
   - `agent=16384`, **`triage=16384`** (bằng `agent` để tránh Ollama reload runner khi dùng chung `qwen3.6:35b-a3b`), `verifier=4096` kèm auto-escalation bảo thủ `4096 -> 8192 -> 16384` theo `ollama_verifier_ctx_escalate_tokens=3200`.
   - Tự phát `UserWarning` nếu `triage` trùng model Ollama với `agent` nhưng khác `num_ctx`.
8. **`F-04` / `EVO-13a` (P1) — Artifact-Hashed SQLite Cache (`verify/cache.py`, `verify/l2_llm.py`):** `compute_artifact_hash()` băm `prompt_ver`, `VERIFIER_SYSTEM_PROMPT`, `provider`, `model`, `use_gbnf_schema`, và mục MITRE tương ứng vào khóa SHA-256 (tương thích an toàn `verifier_cache.db` cũ).
9. **`F-08` / `EVO-13b` (P2) — Công tắc `ollama_use_gbnf_schema: true`:** Điều khiển `format` Ollama (inlined JSON Schema vs `"json"`) và ghi `num_ctx_used`, `num_ctx_escalated`, `use_gbnf_schema` vào `logs/llm_calls.jsonl`.
10. **`EVO-14` (Telemetry Only — Rule mới `DEFERRED`):** Tách `cold_run_latency_ms` vs `warm_cache_latency_ms` trong K1, thêm `sigma_lite_stats` (`sigma_lite_coverage`, `sigma_lite_abstention_rate`) và `quote_match_mode_counts` (`raw`, `sanitized_projection`, `none`).

### Phase 10 — Git Traceability, Live Smoke-Test Gate Kit & V4 Packaging
11. **`F-05` (P1) — Git Repo & `run_manifest.json`:** Khởi tạo Git repo (`main`), siết `.gitignore`, thêm `get_git_metadata()` + `compute_config_hash()` và xuất `run_manifest.json` tách biệt hoàn toàn khỏi `blind_labeling_package.jsonl`.
12. **Live Smoke-Test Gate Kit (`scripts/smoke_live_check.py`):** Mã hóa đủ 16 ngưỡng Review V3 (`PASS` / `FAIL` / `UNMEASURED`), hỗ trợ `--mock`, `--evaluate-logs`, và cờ live tường minh (`--check-es`, `--check-ollama`, `--check-soar`).
13. **`F-09` (Doc Note):** Ghi minh bạch *Threats to Validity* về ranh giới công bằng `CF2` vs `CF3`/`CF4` và bất biến `CF3 ≡ CF4`.

---

## 2. Kiến trúc Tổng thể, Hạ tầng Vật lý & Tham số Đóng băng

- **Hạ tầng 3 nút vật lý + Máy dev:**
  - **Máy A (32 GB RAM):** `NET01` (`nftables`/Suricata), `DC01` (`10.10.10.10`), `SRV01` (`10.10.10.20`, shared), `WS01` (`10.10.20.11`), `WS02` (`10.10.20.12`), `ATK01` (`10.10.40.10`).
  - **Máy B (32 GB RAM):** VM `LAKE01` (`10.10.30.10`, Elastic Stack 8.19.x), VM `ORCH01` (`10.10.30.20`, Analyst Command Center `:8000`, SOAR SSH `NET01` + WinRM HTTPS `:5986` `DC01`), Windows Host B (`10.10.30.1`) chạy `soc-agent`.
  - **ASUS NUC 13 Pro (64 GB DDR4 CPU-only, SSH Tunnel/WireGuard):** Ollama (`:11434`), Agent `qwen3.6:35b-a3b` (`num_ctx=16384`, `temp=0.3`), Verifier `gemma4:26b` (`num_ctx=4096` tự nâng lên `8192`/`16384`, `temp=0.0`/`0.2`).
- **Luồng 6 bước (0-token Deterministic-First):** `I4 AlertReader` -> `Bước 1 Enrichment` -> `Bước 2 Entity Graph` -> `Bước 3 Agent Loop (8 Read-Only Tools, Static KV Prefix, 1 Micro-Playbook, Seed Logs, Compact Table + Selective Folding, L01.. Alias, XML-Nonce)` -> `Bước 4 Verification (L1 [raw/sanitized_projection] > L2-Rules > Sigma-Lite [Scoped Alert-Evidence Binding] > L2-LLM [MITRE Checklist + Artifact-Hashed Cache + Shared Prefix + Early-Stopping SC] + Single-Pass Repair [boundary regex alias mask])` -> `Bước 5 Merge` -> `Bước 6 Triage & Re-verification (_id thật + alert_metadata) + SOAR 3 bậc (K4)`.
- **Tham số đóng băng (`config/settings.yaml`):** `t_login=5m`, `t_chain=60m`, `delta_clock=2s`, `max_tool_rounds=8`, `max_repair_rounds=2`, `max_rows_per_tool=50`, `agent_temp=0.3`, `verifier_temp=0.0/0.2`, `llm_profile=local`, `llm_timeout_sec=240`, `ollama_num_ctx=16384` (`agent=16384`, `triage=16384`, `verifier=4096`, `escalate=3200`), `ollama_use_gbnf_schema=true`, `num_predict=(verifier:256, agent:1536, triage:1024)`, `shared_hosts=["srv01","dc01"]`.

---

## 3. Mock vs. Live Verification Matrix

| Thành phần / Hạng mục | Trạng thái | Bằng chứng / Ghi chú |
| :--- | :---: | :--- |
| Bộ 73 tests offline (`test_phase1..10`, `test_phase7_fixes`, `test_llm_router`) | `VERIFIED_MOCK` | `.\.venv\Scripts\pytest.exe -v` -> **73 passed, 0 failed**. |
| `F-01` / `F-10` Nối `alert_metadata` (4 điểm gọi + Bước 6) & Scoped Binding `T1110` | `VERIFIED_MOCK` | Pass `tests/test_phase8.py` (kể cả adversarial cross-chain `T1110`). |
| `F-03` / `EVO-11` Sanitized-Projection Equivalence tại L1 (`quote_match_mode`) | `VERIFIED_MOCK` | Pass `tests/test_phase8.py`; chỉ fallback khi `S(x) != x`. |
| `F-06` Loại `"4624"` khỏi Event Folding & `F-07` 1-pass boundary regex | `VERIFIED_MOCK` | Pass `tests/test_phase8.py`. |
| `EVO-12` Role-based `num_ctx` (`16384`/`16384`/`4096` + auto-escalation) & mismatch warning | `VERIFIED_MOCK` | Pass qua `httpx.MockTransport` (`tests/test_phase9.py`); RAM RSS 64 GB thật là `UNMEASURED`. |
| `F-04` / `EVO-13a` Artifact-Hashed SQLite Cache & `F-08` / `EVO-13b` GBNF Switch | `VERIFIED_MOCK` | Pass scoped invalidation & legacy DB compat (`tests/test_phase9.py`). |
| `EVO-14` Telemetry (`sigma_lite_stats`, `quote_match_mode_counts`, Cold/Warm K1) | `VERIFIED_MOCK` | Pass `tests/test_phase9.py`; viết thêm rule Sigma-Lite mới là `DEFERRED`. |
| `F-05` Git repo, `run_manifest.json`, tính mù `blind_labeling_package.jsonl` | `VERIFIED_MOCK` | Pass `tests/test_phase10.py`; repo clean gắn tag `v4.0-rc-pre-live`. |
| `scripts/bench_ollama_nuc.py --dry-run` & `scripts/smoke_live_check.py --mock` | `VERIFIED_MOCK` | Cả 2 thoát mã `0`; phần đo phần cứng/lab thật giữ `UNMEASURED`. |
| Hiệu năng Ollama thật trên ASUS NUC 13 Pro (`eval_rate`, `NUM_THREAD`, GBNF ratio, RAM/swap) | `UNMEASURED` | Chờ chạy `bench_ollama_nuc.py` thật không `--dry-run`. |
| Kết nối `LAKE01` (Elastic 8.19.x) thật (`AlertReader`, ECS 23 trường, R8 thật) | `UNMEASURED` | Chờ chạy `--check-es` với `ES_MOCK_MODE=false`. |
| End-to-End S2 & S7 live (`cold_latency_sec`, `uncertain_rate`, `num_ctx_escalated`, `W`) | `UNMEASURED` | Chờ chạy live với `LLM_MOCK_MODE=false`. |
| Thực thi SOAR thật (`NET01` SSH & `DC01` WinRM HTTPS `:5986`) + Rollback | `UNMEASURED` | Chờ chạy với `SOAR_MOCK_MODE=false` trên `ORCH01`. |

---

## 4. Threats to Validity (`F-09`)

1. **Ranh giới công bằng `CF2` vs. `CF3`/`CF4`:** `CF2` dùng chung ECS Projection (23 trường), Compact Table, Selective Folding và Short Alias `L01..` để loại trừ nhiễu định dạng log; trong khi `CF3`/`CF4` có thêm 1 Micro-Playbook, Seed Evidence Logs và 8 công cụ chỉ đọc (thuộc kiến trúc Agent). Ngược lại, so sánh cặp **`CF3 ≡ CF4`** bất biến **100% từng byte** ở Prompt Bước 3 và 8 công cụ, chạy Bước 3 đúng 1 lần duy nhất.
2. **Đóng băng thông số giữa các cấu hình:** `ollama_use_gbnf_schema`, `OLLAMA_NUM_THREAD`, và `num_ctx_by_role` phải chốt 1 lần sau Smoke-Test 15 phút và đóng băng xuyên suốt `CF2`–`CF4` (kiểm chứng bằng `config_hash` trong `run_manifest.json`).
3. **Cold vs. Warm Latency:** Luôn báo cáo tách riêng `cold_run_latency_ms` (lượt 1, `cache_hit=False`) làm tốc độ vận hành thực tế, không trộn với `warm_cache_latency_ms` (lượt 2..N).
4. **Không suy diễn dữ liệu Mock sang Live:** Mọi kết quả hiện tại dừng ở `VERIFIED_MOCK`; chỉ số luận văn chính thức chỉ lấy sau khi chạy live S1–S8 + Blind Labeling 2 người (Cohen's kappa) + Cluster Bootstrap 95% CI.

---

## 5. 15-Minute Live Smoke-Test Runbook (Laptop B + `LAKE01` + `ORCH01` + ASUS NUC 13 Pro)

### Phút 0–5: Benchmark Ollama & GBNF trên ASUS NUC 13 Pro
1. Thiết lập môi trường Ollama trên NUC 13 Pro:
   `OLLAMA_MAX_LOADED_MODELS=2`, `OLLAMA_KEEP_ALIVE=-1`, `OLLAMA_FLASH_ATTENTION=1`, `OLLAMA_KV_CACHE_TYPE=q8_0`.
2. Chạy từ Laptop B (qua SSH Tunnel/WireGuard tới `127.0.0.1:11434`):
   ```powershell
   .\.venv\Scripts\python.exe scripts/bench_ollama_nuc.py --threads 4,6,8,12 --compare-gbnf > logs/bench_nuc.json
   .\.venv\Scripts\python.exe scripts/smoke_live_check.py --evaluate-logs logs/bench_nuc.json
   ```
3. Theo dõi `ollama ps` & RAM/swap OS: nếu `swap >= 500 MB` hoặc có model reload, bật `--stage-wise` cho Harness. Nếu `gbnf_vs_json_eval_rate_ratio < 0.70` hoặc lỗi grammar, chuyển `ollama_use_gbnf_schema: false` trong `config/settings.yaml` rồi đóng băng.

### Phút 5–10: Xác minh `LAKE01` (Elasticsearch 8.19.x) & ECS Thực tế
1. Tạo `.env` từ `.env.example`, điền `ES_URL`, `ES_API_KEY`, `ES_CA_CERT`, đặt `ES_MOCK_MODE=false` (giữ `SOAR_MOCK_MODE=true`).
2. Chạy `.\.venv\Scripts\python.exe scripts/smoke_live_check.py --check-es`.
3. Xác nhận 1 Query Alert (S2) và 1 Threshold Alert (R8) đọc đủ `ancestors`, `threshold_count`, `threshold_terms`, không rơi trường cốt lõi trong 23 trường ECS, và không gộp nhầm `4624` khác `lab.logon_id`.

### Phút 10–15: Chạy End-to-End S2 & S7 Live + Kiểm thử SOAR thật
1. Đặt `LLM_MOCK_MODE=false`, chạy 1 lượt `run_paired_cf3_cf4()` trên 1 sự cố S2 và 1 sự cố S7 thật; thẩm định `logs/llm_calls.jsonl` qua `scripts/smoke_live_check.py --evaluate-logs logs/llm_calls.jsonl` (kiểm tra `cold_latency_sec`, `llm_timeouts=0`, `num_ctx_escalated`, `quote_match_mode`, `sigma_lite_coverage`, `l2_llm_uncertain_rate <= 0.40`).
2. Đặt `SOAR_MOCK_MODE=false` trên `ORCH01`, chạy 1 bài kiểm thử Tier 2 `block_ip` (`ATK01`) + Tier 3 duyệt 2 người `disable_user` (tài khoản test thuộc `OU=Users,OU=Lab,DC=soclab,DC=internal`) + Rollback, và xác nhận chặn cứng IP `10.10.10.10` / tài khoản `administrator` (`K4 = 0` vi phạm).

---

## 6. Open Items Pending Live Data

1. Chốt `OLLAMA_NUM_THREAD` tối ưu, xác nhận RAM 64 GB chịu tải 2 model ở `(16K / 4K)` hay bắt buộc `--stage-wise`, và chốt giá trị đóng băng `ollama_use_gbnf_schema`.
2. Đối chiếu tên trường ECS thực tế của Winlogbeat/Sysmon/Suricata/`nftables` trên `LAKE01` (nếu có lệch tên trường thì vá tập trung trong `CORE_ECS_FIELDS` / `AlertReader`).
3. Chỉ sau khi soi log thật `LAKE01`, quyết định có mở khóa phần rule negative filter mới của `EVO-14` hay không (yêu cầu FPR $= 0\%$ trên nhãn mù).
4. Thu thập đầy đủ kết quả thực nghiệm `CF1`–`CF4` cho S1–S8, chạy Blind Labeling Tool tính Cohen's kappa và Cluster Bootstrap 95% CI để khóa số liệu báo cáo tốt nghiệp.
