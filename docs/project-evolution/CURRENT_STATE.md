# CURRENT STATE — `soc-agent`

> **Ngày cập nhật snapshot:** 2026-12-25  
> **Môi trường kiểm chứng:** Máy C (`d:/soc-agent/`, Windows, Python 3.14.2, `.venv`, 100% offline).

---

## 1. Trạng thái Kiểm thử (Chạy thực tế)

- **Lệnh kiểm chứng:** `.\.venv\Scripts\pytest.exe -v`
- **Kết quả:** **56 passed, 0 failed** (1 `StarletteDeprecationWarning` từ `fastapi.testclient`, không ảnh hưởng chức năng).
  - 50 tests nền từ Phase 1 → Phase 7 + LLM Router (`test_phase1.py`..`test_phase7.py`, `test_llm_router.py`).
  - 6 tests mới của **Phase 7.1** (`tests/test_phase7_fixes.py`).
- **Smoke-test benchmark offline:** `.\.venv\Scripts\python.exe scripts/bench_ollama_nuc.py --dry-run` -> **exit code 0**, xác nhận `inline_json_schema` loại bỏ hoàn toàn `$defs`/`$ref` và giữ nguyên `anyOf` + `additionalProperties: false`.

---

## 2. Cờ Cấu hình Mặc định (`.env.example` & `config/settings.yaml`)

| Cờ / Biến môi trường | Giá trị mặc định trong `.env.example` | Ý nghĩa hiện tại |
| :--- | :--- | :--- |
| `ES_MOCK_MODE` | `true` | Dùng `InMemoryESClient` với dữ liệu fixture offline. |
| `SOAR_MOCK_MODE` | `true` | Mô phỏng thực thi & rollback SOAR, không gọi SSH/WinRM thật. |
| `LLM_MOCK_MODE` | `true` | Trả về JSON mock nội bộ, không mở kết nối mạng tới Ollama/API. |
| `LLM_PROFILE` | `local` | Định tuyến mặc định về Ollama local (`qwen3.6:35b-a3b` & `gemma4:26b`) khi tắt mock. |
| `OLLAMA_NUM_CTX` | `16384` | Đồng bộ với `config/settings.yaml`. |

---

## 3. Phân tách Đã Xác minh Mock vs Chưa Đo trên Lab Thật

### Đã xác minh ở mức Offline Mock (`VERIFIED_MOCK`)
- Toàn bộ luồng 6 bước (I4 -> Enrich -> Entity Graph -> Agent Loop -> Verification L1/L2-Rules/Sigma-Lite/L2-LLM + Repair -> Merge -> Triage).
- Bộ tối ưu CPU-only Phase 6–7 (ECS Projection, KV Cache Prefix Lock, Duplicate Guard, Short Aliasing `L01..`, Selective Event Folding, Compact Table, Early-Stopping SC, Sigma-Lite, Shared Log Prefix Caching, Micro-Playbooks, `--stage-wise`).
- **Toàn bộ 5 bản vá góc cạnh Phase 7.1 đã hoàn tất và pass test offline:**
  1. Không gộp nhầm sự kiện tiến trình/script/tệp; giữ `>= 5` `sample_log_ids` cho nhóm ồn (`4625`, ...) và hỗ trợ `alert_metadata` cho Sigma-Lite `T1110`.
  2. Chống lệch cột TSV và tiêm dòng giả `L99\t...` trong payload S7 (`sanitize_tsv_cell`).
  3. Ánh xạ ngược toàn bộ ES `_id` thật về alias `L01..` trong `run_repair_turn()`.
  4. Checklist `required_observables` & `negative_indicators` cho 23 kỹ thuật MITRE trong `config/attack_offline.json` và đưa vào prompt `l2_llm.py`.
  5. Script `scripts/bench_ollama_nuc.py` sẵn sàng đo thực tế trên NUC 13 Pro.
- Evaluation Harness, Stratified Sampling, Metrics + Cluster Bootstrap, Blind Labeling UI và Analyst Command Center UI (Replay & Mock Live).

### Chưa đo / Chưa xác minh trên Lab Vật lý (`UNMEASURED`)
1. **Điểm nối `alert_metadata` còn hở ở caller (`OPEN CHECK` — phát hiện khi kiểm tra chỉ-đọc):**
   - `agent/loop.py::run_paired_cf3_cf4()` và `eval/harness.py::_run_stage_wise_cf3_cf4()` hiện gọi `v_pipe.verify_claim(claim, seen_log_ids)` nhưng **chưa truyền `alert_metadata`** của alert R8 xuống `verify_technique_sigma_lite()` (nhánh `>= 5` mẫu `4625` trong `evidence_docs` vẫn hoạt động độc lập).
2. **Benchmark Ollama thật trên ASUS NUC 13 Pro (64 GB DDR4 CPU-only):**
   - Chạy `scripts/bench_ollama_nuc.py` (bỏ `--dry-run`) để đo thực tế `eval_rate_tok_s`, `prompt_eval_duration_ms`, `eval_duration_ms` khi xen kẽ `qwen3.6:35b-a3b` và `gemma4:26b`, kiểm chứng hiệu năng GBNF giữa `format="json"` vs `inline_json_schema(...)` (có `anyOf` + `additionalProperties: false`), và quét `OLLAMA_NUM_THREAD` (`4`/`6`/`8`/`12`).
3. **Kết nối `LAKE01` (Elasticsearch 8.19.x) thật:**
   - Xác minh `ES_API_KEY`, `ES_CA_CERT`, cấu trúc trường ECS thực tế trên `winlogbeat-*`, `filebeat-*`, `nftables-*`, `.alerts-security.alerts-*` (bao gồm Threshold Rule R8).
4. **Thực thi SOAR thật từ `ORCH01`:**
   - Kiểm thử SSH `soar-block` tới `NET01` và WinRM HTTPS `:5986` (`pywinrm`) tới `DC01` cùng quy trình rollback.
5. **Chạy thực nghiệm chính thức `CF1`–`CF4` trên đủ kịch bản S1–S8:**
   - Thu thập dữ liệu thật `n_runs`, đo độ trễ S2/S7 live, xuất gói gán nhãn mù, thực hiện chấm mù 2 người (tính Cohen's kappa) và tính bảng kết quả cuối cùng với Cluster Bootstrap 95% CI.
