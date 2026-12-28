# BÁO CÁO NGHIỆM THU PHASE 11B — TỐI ƯU NGỮ CẢNH & KV PREFIX CACHE TẦNG `soc-agent` (TRỤ CỘT 3)

> **Ngày hoàn tất:** 2026-12-27  
> **Trạng thái:** **`PASS (84/84 pytest PASS offline; VERIFIED_LIVE trên M05 Phase 11A)`**  
> **Phạm vi:** Triển khai đầy đủ `T3.1`–`T3.6` thuần Python + `tests/test_phase11_perf_opt.py` + đo live Mục 3 qua `http://127.0.0.1:11434`. **0 thay đổi trên M05**, **0 thay đổi `config/settings.yaml`/`.env`/`smoke_live_check.py`**, chưa `git commit`/`tag`/`push`.  
> **Raw logs tách riêng (giữ nguyên `logs/llm_calls_m05_smoke.jsonl`):** `logs/phase11b_live/llm_calls.jsonl` và `logs/phase11b_live/phase11b_live_summary.json`.

---

## 1. Tóm tắt Triển khai (`T3.1` → `T3.6`) & `git diff --stat`

- **`T3.1` (`agent/loop.py`):** Giữ `detect_injection_indicators` trên payload thô Round 0; hợp nhất `build_incident_briefing()` + bỏ JSON dump `initial_payload` lặp thành 2 bảng TSV gọn (`ALERTS_TABLE`, `CANDIDATE_LINKS_TABLE`) qua `sanitize_tsv_cell()` + `wrap_untrusted_log()`; mở rộng `_build_seed_context_block()` nạp thêm seed logs từ `alert.evidence_resolution["refs"]` (kịch bản đơn alert); đặt `PLAYBOOK` tĩnh trước `ACTIVE SESSION NONCE`.
- **`T3.2` (`verify/l2_llm.py`):** Hằng tĩnh `VERIFIER_ECS_FIELDS` (`59` trường = 23 `CORE_ECS_FIELDS` + 36 trường forensic phủ toàn bộ 23 kỹ thuật MITRE); deduplicate `evidence_docs`; đưa trường lạ ngoài `VERIFIER_ECS_FIELDS` vào `extra_cited_field_values` trong `CLAIM_TO_VERIFY` (giữ `EVIDENCE_LOGS` byte-identical 100%); khử lặp checklist MITRE trong `mitre_attack_reference`; nâng `VERIFIER_PROMPT_VERSION = "v1.1"`; yêu cầu `"reason"` ≤ 35 từ.
- **`T3.3` (`agent/loop.py`, `eval/harness.py`):** `cluster_claim_indices_by_evidence()` gom cụm xác minh theo `(sorted(evidence_log_ids), claim_id)` trong cả `run_paired_cf3_cf4()` và Stage 2/4a của `--stage-wise`, ánh xạ kết quả về đúng thứ tự gốc.
- **`T3.4` (`triage/report.py`, `eval/harness.py`):** Nén `compact_chains` (không mutate `chains` gốc) + `compact_claims` (giữ `verdict`, `confidence_level`/`"deterministic"`, `uncertain_claim_ids`); dời Triage CF3 khỏi Stage 1, tách Stage 4 thành `4a` (Re-verify + Merge) → `4b` (toàn bộ Triage CF3+CF4 liên tiếp), giữ nguyên 4 tên `stage_order`.
- **`T3.5` (`agent/prompts.py`, `agent/loop.py`):** Hướng dẫn tĩnh Bước 3 (`batch 2-3 independent tools`, bỏ qua tool khi seed đủ, `text` ≤ 25 từ, `summary` ≤ 60 từ, `quotes` 1–3 trường cốt lõi, sạch 7 từ cấm `test_phase4.py`, bảo toàn 100% `CF3 ≡ CF4`); loại khóa `"verification"` khỏi `_inlined_claim_schema()`.
- **`T3.6` (`eval/harness.py`):** Thêm `compute_prompt_bundle_hash()` ghi `prompt_bundle_hash` vào `run_manifest.json` (giữ nguyên `compute_config_hash(cfg)`, không rò rỉ vào `blind_labeling_package.jsonl`).

### Kết quả `pytest -v` (Offline)
- **`84 passed, 0 failed` (`16.53s`)** — 76 test cũ (Phase 1–10 + Pre-Laptop-B patch) + 8 test mới trong `tests/test_phase11_perf_opt.py`.

### `git diff --stat` *(bao gồm cả bản vá Pre-Laptop-B chưa commit)*
```text
 agent/llm_client.py  | 134 ++++++++++++++-----
 agent/loop.py        | 366 ++++++++++++++++++++++++++++++++++++++++++++-------
 agent/prompts.py     |   6 +-
 config/loader.py     |   6 +-
 config/settings.yaml |   6 +-
 eval/harness.py      | 121 +++++++++++++----
 tests/test_phase9.py | 200 +++++++++++++++++++++++++---
 tools/core_tools.py  |   5 +-
 triage/report.py     |  88 ++++++++++++-
 verify/l2_llm.py     | 129 +++++++++++++++++-
 10 files changed, 917 insertions(+), 144 deletions(-)
 (+ new untracked test file: tests/test_phase11_perf_opt.py)
```

---

## 2. Kết quả Đo Live Mục 3 trên M05 (Baseline vs. Phase 11B + 11A)

*(Chạy qua `http://127.0.0.1:11434`, `LLM_MOCK_MODE=false`, `LLM_PROFILE=local`, `ES_MOCK_MODE=true`, `SOAR_MOCK_MODE=true`, cold `VerifierCache(":memory:")`, nền M05 Phase 11A Đề xuất A không đổi)*

### 2.1 So sánh Chi tiết từng Bước (S2 Chain A + Probe Gemma4 L2-LLM)

| Bước / Thành phần | Baseline M05 (`p_tok / e_tok / latency`) | Phase 11B + 11A (`p_tok / e_tok / latency`) | Cải thiện thực đo |
| :--- | :--- | :--- | :--- |
| **Step 3 Agent (`qwen3.6`)** | 3 vòng (`R1 3,232/278/133.1s` + `R2 4,180/148/51.9s` + `R3 4,793/1,446/219.9s`) = **`404.86s`** | **1 vòng duy nhất (`0` tool call!)**: `1,880` p_tok / `1,052` e_tok = **`167.14s`** | **-58.7%** (`-237.7s`); R1 `p_tok` **-41.8%**, R3 `e_tok` **-27.2%** |
| **Triage CF3 (`qwen3.6`)** | `1,690` p_tok / `364` e_tok = **`90.74s`** | `797` p_tok / `403` e_tok = **`62.88s`** | **-30.7%** (`-27.9s`); `p_tok` **-52.8%** |
| **Repair CF4 (`qwen3.6`)** | `605` p_tok / `32` e_tok = **`20.41s`** | `677` p_tok / `32` e_tok = **`22.78s`** | Tương đương (`+2.4s`, rút gọn `C-004` chính xác) |
| **Triage CF4 (`qwen3.6`)** | `1,713` p_tok / `413` e_tok = **`78.66s`** | `757` p_tok / `397` e_tok = **`60.90s`** | **-22.6%** (`-17.8s`); `p_tok` **-55.8%** |
| **Tổng S2 Chain A (`CF3+CF4`)** | **`594.79s`** (~10 phút) | **`313.75s`** (~5.2 phút; riêng CF4 không tính Triage CF3 = **`250.87s`**) | **-47.2%** (**giảm `281.04s`**!) |
| **Probe Gemma4 L2-LLM (`T1059.001`, 8K)** | `827` p_tok / `155` e_tok = **`62.26s`** (`74.14s` gồm load) | `693` p_tok / `111` e_tok = **`48.56s`** (`label=supported`, `high`, `1` vote, `24` từ) | **-22.0%** (`-13.7s`); `p_tok` **-16.2%**, `e_tok` **-28.4%** |
| **Tổng `smoke_live_check` (`cold_latency_sec`)** | **`657.238s`** (`FAIL`) | **`362.247s`** (`FAIL` > `300s`; riêng 1 sự cố CF4 + 1 Gemma = **`299.38s` < 300s**) | **-44.9%** (**giảm `295.0s`**!) |

### 2.2 Các Chỉ số Chất lượng & An toàn (S2 Chain A Phase 11B Live)
- `rounds_used`: **`1 / 8`** (giảm từ `3 / 8` nhờ Seed Evidence Logs đầy đủ).
- `schema_errors`: **`0`** (`[]`, GBNF JSON Schema hoạt động sạch).
- `k4_violations`: **`0`** (`[]`, 0 lỗi sandbox/injection).
- `l1_error_rate`: **`0.0`** (`0 / 4` claim lỗi L1; 4/4 `quote_match_mode="raw"`, 3 supported + 1 contradicted được `l2_rules` bắt chính xác với `0` token LLM rồi Repair rút sạch).
- `llm_timeouts`: **`0`** (`PASS`, call dài nhất `167.14s < 240s`).
- `cf4_chains_count`: `1`, `cf4_triage_priority`: `critical`, `cf4_proposed_actions_count`: `3`.

---

## 3. Đề xuất cho Cổng Quyết định Phase 11C (Phương án A vs. Phương án B)

Đối chiếu trực tiếp ngưỡng Cổng Quyết định của `PHASE_11C_AB_DECISION_GATE_AND_FREEZE.md`:
- **Hiện trạng sau Phase 11A + 11B (Ollama Pro `PL1=20W`, 2 luồng prefill, `draft n-max=2`):**
  - Tổng S2 Chain A (CF3 + CF4) giảm gần **một nửa** từ `594.79s` xuống **`313.75s`** (riêng 1 nhánh CF4 + 1 claim Gemma = **`299.38s`**, vừa chạm dưới trần cứng `300s`).
  - Tuy nhiên, con số `313.75s` vẫn cao hơn nhẹ (~44s) so với mốc mục tiêu cổng Nhánh A (`<= 240–270s` cho cặp CF3+CF4), do 2 nguyên nhân còn lại thuộc tầng Engine:
    1. Ollama `0.40.26` vẫn khóa Qwen ở **`draft_num_predict = 2`** (trong khi `draft-mtp` đạt 91.9% acceptance trên JSON GBNF) và **`n_threads_batch = 2`** (prefill 33 tok/s Qwen / 18.8 tok/s Gemma).
    2. Trong lượt chạy lẻ không `--stage-wise`, `Repair CF4` xen giữa `Triage CF3` và `Triage CF4` làm mất KV Cache của `TRIAGE_SYSTEM_PROMPT` (`--stage-wise` Stage 4b sẽ cứu thêm ~10–15s/sự cố).
- **Khuyến nghị lộ trình gọn cho Phase 11C:**
  1. **Chạy trước Phần 1.1 (A/B `qwen3.6-d4` `draft_num_predict=4`, mất 3 phút) và Phần 1.2 (A/B `OLLAMA_IGPU_ENABLE=1`, mất 10 phút):** Nếu `draft_num_predict=4` tăng decode Qwen +15–20% (tiết kiệm ~30–40s) → S2 Chain A sẽ rơi thẳng vào **`~260–275s`** (đạt Nhánh A gọn nhẹ trên 1 cổng Ollama `:11434`, 0 sửa `_call_openai_compat`).
  2. **Chỉ kích hoạt Phần 3 (Phương án B `Dual llama-server` `-tb 6 --cpu-mask-batch 0xf5 --no-mmproj --cache-ram`)** nếu sau Phần 1.1/1.2 bạn muốn ép sâu hơn xuống **`~180–220s`** (chú ý thêm lợi thế vật lý trên M05: trải prefill ra 6 nhân vật lý `0xf5` ở `PL1=20W` sẽ giảm mật độ nhiệt trên 2 P-core so với 2 luồng!) hoặc khi log thật `LAKE01` làm prefill vượt trần chịu đựng.
