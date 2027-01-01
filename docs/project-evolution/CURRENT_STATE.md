# CURRENT STATE — `soc-agent` (V4.1 — M05 Optimized & Ready for Laptop B)

> **Ngày cập nhật snapshot:** 2026-12-28  
> **Môi trường kiểm chứng:** Máy C (`d:/soc-agent/`, Windows, Python 3.14.2, `.venv`) + Mini PC M05 (`79.79.79.77`, ASUS NUC 13 Pro Core i3-1315U 2P+4E, 64 GB DDR4, Ubuntu 26.04 LTS) qua SSH Tunnel.  
> **Trạng thái phát hành:** `READY FOR LAPTOP B LIVE LAB (LAKE01 + ORCH01)` — tag **`v4.1-m05-opt`**.

> **Cập nhật 2027-01-01 (Phase 12):** đã chạy thật trên LAKE01/ORCH01/NET01/DC01 và sửa 12 lỗi tích hợp; 166 test đạt. Xem [PHASE_12_LIVE_LAB_REPORT.md](implementation-reports/PHASE_12_LIVE_LAB_REPORT.md). Các mục bên dưới mô tả trạng thái trước Phase 12.

---

## 1. Trạng thái Kiểm thử & Git Traceability

- **Bộ kiểm thử offline (`.\.venv\Scripts\pytest.exe -v`):** **85 passed, 0 failed** (1 `StarletteDeprecationWarning` từ `fastapi.testclient`).
  - Phase 1 → Phase 7 + LLM Router: 50 tests
  - Phase 7.1 (`tests/test_phase7_fixes.py`): 6 tests
  - Phase 08 (`tests/test_phase8.py`): 6 tests
  - Phase 09 (`tests/test_phase9.py`): 10 tests *(gồm 3 test bản vá Pre-Laptop-B: `_estimate_tokens`, logging timeout/HTTP 400, truyền `json_schema`)*
  - Phase 10 (`tests/test_phase10.py`): 4 tests
  - Phase 11B + 11C (`tests/test_phase11_perf_opt.py`): 9 tests *(gồm `_call_openai_compat` Dual `llama-server` `json_schema`, localhost no-key, `timings`)*
- **Trạng thái Git:** Nhánh `main`, `.gitignore` chặn tuyệt đối `.env`, `*.pem`, `*.crt`, `*.key`, `.venv/`, `logs/`, `*.db*`, `blind_key_map_private.jsonl` (giữ nguyên `tests/fixtures/`). Đã đóng băng tag **`v4.1-m05-opt`** (`git_dirty == false`); `run_manifest.json` ghi đủ `git_commit`, `config_hash`, `prompt_bundle_hash` (tách biệt hoàn toàn khỏi `blind_labeling_package.jsonl`).

---

## 2. Kết quả Đo Live trên M05 (Phase 11A → 11B → 11C Option B)

Đã triển khai & chốt **Phương án B — Dual `llama-server` bất đối xứng** trên M05 (`79.79.79.77`), đồng thời giữ nguyên gói Ollama cài sẵn (đã `disable`/`stop`) để rollback tức thì.

### 2.1 So sánh Tiến hóa Hiệu năng Thực đo (`VERIFIED_LIVE` trên M05, ES/SOAR mock)

| Hạng mục | Baseline M05 (Pre-11) | Phase 11A + 11B (Ollama CPU `d=2`) | **Phase 11C Option B (Dual `llama-server`, `d=3`)** | Cải thiện vs Baseline |
| :--- | :---: | :---: | :---: | :---: |
| **25 dòng Qwen (Prefill / Decode / KV hit)** | `34.01` / `8.32 tok/s` / — | `33.23` / `8.48 tok/s` / `7.89s` | **`32.70` / `9.04 tok/s` / `7.52s`** (`cache_n=1721`) | Decode **+8.7%** |
| **25 dòng Gemma (Prefill / Decode / Cold wall)** | `18.77` / `7.00 tok/s` / ~102s | `18.76` / `7.74 tok/s` / `102.32s` | **`55.50` / `6.74 tok/s` / `41.47s`** (KV hit `9.85s`) | Prefill **2.96×**, Wall **-59.5%** |
| **S2 Chain A E2E (`run_paired_cf3_cf4`)** | **`594.79s`** | **`313.75s`** | **`275.81s`** (`smoke_live_check` = **`275.78s` PASS `<= 300s`**) | **`-53.6%` (`-319.0s`)** |
| **Probe L2-LLM Gemma4 (`T1059.001`, 8K)** | **`62.26s`** | **`48.56s`** | **`27.34s`** (**`65.04`** prefill / **`8.38 tok/s`** decode, `supported`/`high`) | **`-56.1%` (2.28×)** |
| **Gộp `CF3+CF4` + Probe Gemma** | `657.24s` | `362.25s` | **`303.11s`** *(1 nhánh **CF4 + 1 Gemma = `242.07s` << 300s**)* | **`-53.9%` (`-354.1s`)** |
| **An toàn & Chất lượng** | `schema=0`, `K4=0`, `L1=0.0` | `4` claims (`3` acc/`1` wd), `0` lỗi | **`4/4` accepted**, `0` repair, `schema=0`, `K4=0`, `L1=0.0`, `timeouts=0` | Bảo toàn 100% |

### 2.2 Trạng thái Reboot-Safe & Lưu ý Kỹ thuật Quan trọng trên M05
- **Systemd services (đã xác minh reboot-safe & xả sạch Swap):**
  - `m05-perf-tune.service`: **`enabled` / `active`** (`powersave`, `epp=balance_performance`, `hwp_dynamic_boost=1`, `PL1=20W`, `PL2=28W`, `THP=[always]`, `defrag=[defer+madvise]`, `swappiness=1`, `vfs_cache_pressure=50`).
  - `llama-server-qwen.service` (`127.0.0.1:11435`, CPU): **`enabled` / `active`**, `{"status":"ok"}`.
  - `llama-server-gemma.service` (`127.0.0.1:11436`, Vulkan 64 EU): **`enabled` / `active`**, `{"status":"ok"}`.
  - `ollama.service`: **`disabled` / `inactive`** (tránh nạp trùng gây OOM khi M05 reboot, nhưng vẫn cài sẵn).
  - Bộ nhớ sau `swapoff -a && swapon -a`: **`Swap = 0B / 8.0Gi`**, **`MemAvailable = 17.8 GiB`** (`18,620,144 kB`), **`AnonHugePages = 21.58 GiB`**.
- **Lưu ý kỹ thuật cốt lõi (`draft-mtp` trên Core i3-1315U Hybrid 2P+4E):**
  - **BẮT BUỘC giữ `-t 2 -tb 2`** (KHÔNG dùng `-tb 6 --cpu-mask-batch 0xf5` và KHÔNG dùng `--cpu-mask 0x5 --cpu-strict 1` cho `llama-server-qwen.service`). Lý do thực nghiệm: `draft-mtp` (`n_max=3`) xác minh `1+3=4 > 1` token/bước nên `llama.cpp` đẩy toàn bộ decode sang batch pool (`-tb 6` làm tụt xuống `1.47 tok/s`), còn `--cpu-mask 0x5 --cpu-strict 1` gây lệch affinity từ lượt thứ 2 trở đi (`63 ms` → `695 ms/draft`, tụt còn `2.54 tok/s`). Để `-t 2 -tb 2` cho Linux 7.0 + Intel Thread Director xếp 2 luồng lên 2 P-core giúp Qwen đạt ổn định `9.03–12.32 tok/s`.
- **Lệnh Rollback tức thì về Ollama (`:11434`) trên M05 nếu cần:**
  ```bash
  sudo systemctl stop llama-server-qwen llama-server-gemma && sudo systemctl disable llama-server-qwen llama-server-gemma && sudo systemctl enable --now ollama
  ```

---

## 3. Cờ Cấu hình Mặc định (`.env.example` & `config/settings.yaml`)

| Cờ / Tham số | Giá trị đóng băng (`config/settings.yaml`) | Ghi chú khi chạy Live trên Laptop B |
| :--- | :--- | :--- |
| `ES_MOCK_MODE` / `SOAR_MOCK_MODE` / `LLM_MOCK_MODE` | `true` (trong `.env.example`) | Từng bước bật `false` trong `.env` cá nhân trên Laptop B. |
| `llm_profile` | `local` (fallback Ollama `:11434`) | Chuyển **`LLM_PROFILE=api`** + block `:11435`/`:11436` (trong `.env.example`) để dùng Phương án B. |
| `llm_timeout_sec` | **`600`** | Nâng từ `240` sau đo thực tế CPU prefill dài. |
| `ollama_num_ctx` / `_agent` / `_triage` | **`16384`** | Đồng nhất `agent == triage`. |
| `ollama_num_ctx_verifier` / `escalate_tokens` | **`8192`** / **`7000`** | Nâng từ `4096`/`3200` sau xác nhận HTTP 400 trên Gemma4 với prompt >4K token (`_estimate_tokens = ceil(len/1.4)`). |
| `ollama_use_gbnf_schema` | **`true`** | Áp dụng đồng nhất cho cả Ollama (`format`) và `llama-server` (`response_format` JSON Schema). |
| `ollama_num_predict_agent` / `_triage` / `_verifier` | `1536` / `1024` / `256` | Giữ nguyên `1536` cho Agent (tránh cắt cụt multi-claim). |

---

## 4. Phân tách `VERIFIED_LIVE` vs `VERIFIED_MOCK` vs `UNMEASURED` vs `DEFERRED`

- **`VERIFIED_LIVE` (trên M05 thật qua SSH Tunnel):**
  - Toàn bộ tầng OS/Kernel tuning Phase 11A (`PL1=20W`, `PL2=28W`, `THP=always`, `powersave`/`balance_performance`), Dual `llama-server` Option B (`:11435` CPU `d=3` + `:11436` Vulkan 64 EU `d=3`), reboot-safe systemd, `Swap = 0B`, GBNF JSON Schema `0` lỗi ngữ pháp, E2E `S2 Chain A` (`275.81s` PASS `<= 300s`) và L2-LLM Gemma4 `T1059.001` (`27.34s`).
- **`VERIFIED_MOCK` (85/85 pytest PASS offline):**
  - Pipeline 6 bước, tất cả bản vá Phase 08–10, Pre-Laptop-B, Phase 11B (`T3.1`–`T3.6`), Phase 11C (`_call_openai_compat`), bất biến `CF3 ≡ CF4`, `run_manifest.json` (`git_commit`, `config_hash`, `prompt_bundle_hash`), Blind Labeling UI và SOAR mock/guardrails.
- **`UNMEASURED` (cần đo trực tiếp trên Laptop B + `LAKE01` + `ORCH01`):**
  1. Độ khớp trường ECS thật trên `LAKE01` (Elastic 8.19.x), gồm cấu trúc `threshold_result` của R8.
  2. Độ trễ & chất lượng live trên kịch bản thật `S1`–`S8` (tỉ lệ `uncertain`, `sanitized_projection` trên S7 thật, hành vi nhiệt độ M05 khi chạy batch dài `--stage-wise`).
  3. Thực thi SOAR thật + Rollback qua SSH `NET01` & WinRM HTTPS `DC01` (`pywinrm`).
- **`DEFERRED`:** Mọi rule negative filter Sigma-Lite mới (`EVO-14` rule part) chỉ xem xét sau khi soi log thật từ `LAKE01`.

---

## 5. Checklist 3 Bước Chuyển sang & Chạy trên Laptop B

1. **Mở SSH Tunnel 3 cổng từ Laptop B tới M05 (`79.79.79.77`):**
   ```powershell
   ssh -N -L 11434:127.0.0.1:11434 -L 11435:127.0.0.1:11435 -L 11436:127.0.0.1:11436 iap491@79.79.79.77
   ```
   Xác nhận health nhanh: `curl.exe -s http://127.0.0.1:11435/health` và `curl.exe -s http://127.0.0.1:11436/health` đều trả `{"status":"ok"}`.
2. **Checkout đúng tag `v4.1-m05-opt` & cấu hình `.env` từ `.env.example`:**
   - Bỏ comment khối **Phương án B** (`LLM_MOCK_MODE=false`, `LLM_PROFILE=api`, `API_AGENT_BASE_URL=http://127.0.0.1:11435/v1`, `API_TRIAGE_BASE_URL=http://127.0.0.1:11435/v1`, `API_VERIFIER_BASE_URL=http://127.0.0.1:11436/v1`, để trống `*_API_KEY`).
   - Điền thông tin kết nối thật `LAKE01` (`ES_URL`, `ES_API_KEY`, `ES_CA_CERT`, bật `ES_MOCK_MODE=false`) và `ORCH01`/`DC01` (`SOAR_MOCK_MODE=false` khi tới bước test SOAR). Tuyệt đối không commit `.env`.
3. **Chạy Smoke-Test nối `LAKE01`/`ORCH01` & Kiểm tra Cổng nghiệm thu:**
   - Kiểm tra kết nối ES thật: `.\.venv\Scripts\python.exe scripts/smoke_live_check.py --check-es`
   - Chạy thử 1 sự cố S2 + 1 sự cố S7 thật (hoặc `.\.venv\Scripts\python.exe -m eval.harness --n-runs 1 --stage-wise`), sau đó kiểm tra log bằng `.\.venv\Scripts\python.exe scripts/smoke_live_check.py --evaluate-logs logs\llm_calls.jsonl` và kiểm thử SOAR + Rollback (`--check-soar` trên đối tượng lab cho phép).
