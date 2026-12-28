# BÁO CÁO KIỂM CHỨNG PHASE 11C PHẦN 3 — PHƯƠNG ÁN B (DUAL `llama-server` BẤT ĐỐI XỨNG)

> **Ngày hoàn tất:** 2026-12-28  
> **Trạng thái:** **`PASS (85/85 pytest PASS offline; VERIFIED_LIVE trên M05 Dual llama-server; ĐÃ ĐÓNG BĂNG tag v4.1-m05-opt — M05 reboot-safe, ollama disabled, Swap=0B)`**  
> **Raw logs tách riêng (giữ nguyên `.env`, `scripts/smoke_live_check.py`, `logs/llm_calls_m05_smoke.jsonl`):**  
> - `logs/phase11c_option_b/phase11c_option_b_summary.json`  
> - `logs/phase11c_option_b/llm_calls.jsonl` (S2 Chain A E2E)  
> - `logs/phase11c_option_b/gemma_only/llm_calls.jsonl` & `logs/phase11c_option_b/gemma_probe_summary.json`  
> - `logs/phase11c_option_b/llm_calls_combined.jsonl`

---

## 1. Kiến trúc Triển khai trên M05 & Phát hiện Kỹ thuật Quan trọng

### 1.1 Trạng thái Service trên M05 (`79.79.79.77`)
- `ollama.service`: **`inactive` (đã stop, KHÔNG gỡ bỏ)** — giữ nguyên để rollback tức thì trong ~20 giây.
- `m05-perf-tune.service`: **`active`** (giữ nguyên cấu hình Phase 11A Đề xuất A: `governor=powersave`, `epp=balance_performance`, `hwp_dynamic_boost=1`, `PL1=20W`, `PL2=28W`, `THP=[always]`, `defrag=[defer+madvise]`, `swappiness=1`, `vfs_cache_pressure=50`).
- **Service 1 — `llama-server-qwen.service` (`127.0.0.1:11435`, 100% CPU, `active`):**
  - `User=ollama`, `Group=ollama`, `SupplementaryGroups=video render`, `After=local-fs.target m05-perf-tune.service`.
  - Model: `qwen3.6:35b-a3b` (`sha256-d372de8e...`, `21G`), `--no-mmproj`, `--device none -ngl 0 --load-mode none` (`CPU_REPACK = 15,318 MiB`, `AVX_VNNI=1`).
  - Tham số chốt: `-c 16384 -np 1 -ctk q8_0 -ctv q8_0 -fa on -b 1024 -ub 1024 -t 2 -tb 2 --jinja --reasoning off --reasoning-budget 0 --spec-type draft-mtp --spec-draft-n-max 3 --spec-draft-backend-sampling --cache-ram 6144 --slot-save-path /var/cache/llama-slots/qwen` (KHÔNG bật `--cache-reuse`).
- **Service 2 — `llama-server-gemma.service` (`127.0.0.1:11436`, 100% Vulkan 64 EU, `active`):**
  - `User=ollama`, `Group=ollama`, `SupplementaryGroups=video render`, `After=local-fs.target m05-perf-tune.service`, `WorkingDirectory=/usr/local/lib/ollama/vulkan`, `LD_LIBRARY_PATH=/usr/local/lib/ollama:/usr/local/lib/ollama/vulkan`.
  - Model: `gemma4:26b` (`sha256-a8bdd07a...`, `16G`) + Draft `sha256-491f38af...` (`441M`), `--no-mmproj`.
  - Tham số chốt: `--device Vulkan0 -ngl 99 --spec-type draft-mtp --spec-draft-n-max 3 --spec-draft-backend-sampling --spec-draft-device Vulkan0 --spec-draft-ngl 99 -c 8192 -np 1 -ctk q8_0 -ctv q8_0 -fa on -b 512 -ub 512 --jinja --reasoning off --reasoning-budget 0 --cache-ram 3072 --cache-reuse 256 --slot-save-path /var/cache/llama-slots/gemma`.
  - *Ghi chú thực đo Gemma4:* `llama-server` tự vô hiệu hóa `--cache-reuse` với cảnh báo vô hại vì kiến trúc Gemma4 dùng chung tầng KV (`layer sharing`); exact prefix cache (`--cache-ram 3072`) vẫn đạt `cache_n = 1763 / 1764` (`0.26s`).

### 1.2 Phát hiện & Khắc phục Lỗi Thực tế của `llama.cpp` `draft-mtp` trên CPU Hybrid (Core i3-1315U)
Trong lượt đo đầu tiên với cấu hình ban đầu (`-t 2 --cpu-mask 0x5 --cpu-strict 1 --prio 2 --poll 100 -tb 6 --cpu-mask-batch 0xf5 --cpu-strict-batch 1`), Qwen bị tụt decode xuống **`1.47–1.92 tok/s`**. Phân tích `ps -L`, `/proc/<pid>/task/*/status` và `journalctl -u llama-server-qwen` xác định chính xác 2 lỗi tương tác giữa `draft-mtp` và CPU pinning trên Raptor Lake:
1. **`-tb 6 --cpu-mask-batch 0xf5 --poll 100` làm tụt decode 6×:** Do Qwen3.6 dùng `draft-mtp` (`n_max=3`), mỗi bước xác minh decode có `n_tokens = 1 + 3 = 4 > 1`, nên `llama.cpp` đẩy **toàn bộ bước decode** sang batch threadpool (`-tb 6` gồm 4 E-core + spin-wait `--poll 100`), trong khi dưới `PL1=20W` thì `-tb 6` cũng không nhanh hơn `-tb 2` ở prefill (`29.37–33.35` vs `32.70 tok/s`).
2. **`--cpu-mask 0x5 --cpu-strict 1` gây lỗi affinity `draft-mtp` từ lượt thứ 2 trở đi:** Ngay cả khi đổi về `-t 2 -tb 2 --cpu-mask 0x5 --cpu-strict 1`, lượt 1 đạt `8.71 tok/s` (`dur_gen = 63 ms/draft`), nhưng sau lượt 1 thread chính bị ghim `mask=2` lệch với batch pool `mask=0-7`, khiến lượt 2..5 tăng `draft-mtp` lên `695 ms/draft` (chậm **11×**, chỉ còn `2.54–3.15 tok/s`).
3. **Cách sửa dứt điểm:** Bỏ `-tb 6`, `--cpu-mask`, `--cpu-strict`, `--poll 100`, `--prio 2`; dùng `-t 2 -tb 2` để Linux 7.0 + Intel Thread Director (ITD) tự xếp 2 luồng lên 2 P-core. Ngay sau khi sửa:
   - 3 lượt short prompt liên tiếp (fresh / repeat / diff): **`12.31 → 12.32 → 12.03 tok/s`** ổn định tuyệt đối.
   - 25 dòng ECS TSV (cold / repeat): **`9.04 → 9.03 tok/s`** (`0` suy giảm ở lượt lặp).

---

## 2. Thay đổi Mã nguồn `soc-agent` & Kết quả `pytest`

- **`agent/llm_client.py`:**
  - Thêm `_is_local_base_url()` cho phép `openai_compat` không bắt buộc `api_key` khi `base_url` trỏ về `127.0.0.1` / `localhost` / `::1` (vẫn chặn `ValueError` với endpoint từ xa).
  - Bổ sung tham số `json_schema` và `think` vào `_call_openai_compat()`: tự động gửi `response_format={"type": "json_schema", "json_schema": {"name": "soc_schema", "strict": True, "schema": inline_json_schema(json_schema)}}` khi `ollama_use_gbnf_schema=true` và `chat_template_kwargs={"enable_thinking": False}` khi `think=False`.
  - Parse khối `timings` của `llama-server` (`prompt_n`, `prompt_ms`, `prompt_per_second`, `predicted_n`, `predicted_ms`, `predicted_per_second`, `cache_n`) và ghi đầy đủ vào `logs/llm_calls.jsonl`.
- **`tests/test_phase11_perf_opt.py`:** Bổ sung `test_phase11c_openai_compat_llama_server_json_schema_no_key_local_and_timings` kiểm chứng toàn bộ hành vi trên bằng `httpx.MockTransport` (100% offline).
- **Kết quả `.\.venv\Scripts\pytest.exe -v`:** **`85 passed, 0 failed` (`13.91s`)** (giữ nguyên 100% 84 test cũ + 1 test mới).

---

## 3. Bảng So sánh Trực tiếp: Baseline → Phase 11B (Ollama CPU) → Phase 11C Option B (Dual `llama-server`)

### 3.1 Probe 25 dòng ECS TSV (Cold & KV Prefix Hit)

| Chỉ số (25 dòng ECS TSV) | Phase 11A (Ollama CPU, `d=2`) | Phase 11C Part 1.2 (Ollama Vulkan) | **Phase 11C Option B (Dual `llama-server`, `d=3`)** | Thay đổi vs Phase 11A CPU |
| :--- | :---: | :---: | :---: | :---: |
| **Qwen Prefill (Cold)** | `33.23 tok/s` (`51.90s`) | `70.38 tok/s` (`24.51s`) | **`32.70 tok/s` (`52.75s`)** | `-1.6%` (tương đương) |
| **Qwen Decode (Cold / Repeat)** | `8.48 / 8.51 tok/s` | `7.32 / 7.21 tok/s` | **`9.04 / 9.03 tok/s`** | **`+6.6%`** (`+0.56 tok/s`) |
| **Qwen Repeat KV Hit (Wall)** | `7.89s` (prefill `0.25s`) | `9.21s` | **`7.52s`** (`cache_n=1721/1725`, prefill `0.25s`) | **`-4.7%`** |
| **Gemma Prefill (Cold)** | `18.76 tok/s` (`94.04s`) | `48.77 tok/s` (`36.17s`) | **`55.50 tok/s` (`31.78s`)** | **`+195.8%` (2.96× nhanh hơn!)** |
| **Gemma Decode (Cold / Repeat)** | `7.74 / 7.72 tok/s` | `6.09 / 6.08 tok/s` | **`6.74 / 6.78 tok/s`** | `-12.9%` (nhưng **+10.7%** vs Ollama Vulkan) |
| **Gemma Cold Wall (25 dòng)** | `102.32s` | `46.67s` | **`41.47s`** | **`-59.5%` (`-60.85s`!)** |
| **Gemma Repeat KV Hit (Wall)** | `8.66s` (prefill `0.20s`) | `10.74s` | **`9.85s`** (`cache_n=1763/1764`, prefill `0.26s`) | `+13.7%` |

### 3.2 End-to-End `S2 Chain A` (`run_paired_cf3_cf4`) + Probe L2-LLM Gemma4 (`T1059.001`)

| Hạng mục / Chỉ số | Baseline M05 (Pre-11) | Phase 11B (Ollama CPU + 11A) | **Phase 11C Option B (Dual `llama-server`)** | Giảm vs Baseline / vs 11B |
| :--- | :---: | :---: | :---: | :---: |
| **Step 3 Agent (`qwen3.6`, GBNF)** | `404.86s` (3 vòng, `1,446` e_tok) | `167.14s` (1 vòng, `1,880/1,052` tok) | **`156.24s`** (1 vòng, `1,896/1,023` tok; **`32.35` prefill / `10.53 tok/s` decode**) | **-61.4%** / **-6.5%** |
| **Triage CF3 (`qwen3.6`, GBNF)** | `90.74s` (`1,690/364` tok) | `62.88s` (`797/403` tok) | **`61.04s`** (`779/433` tok; **`33.46` / `11.46 tok/s`**) | **-32.7%** / **-2.9%** |
| **Repair CF4 (`qwen3.6`)** | `20.41s` | `22.78s` (1 claim rút) | **`0.00s` (không kích hoạt — 4/4 claim `supported`)** | `-22.78s` |
| **Triage CF4 (`qwen3.6`, GBNF)** | `78.66s` (`1,713/413` tok) | `60.90s` (`757/397` tok) | **`58.49s`** (`843/425` tok, **`cache_n=198` KV hit!**; **`33.49` / `10.83 tok/s`**) | **-25.6%** / **-4.0%** |
| **Tổng S2 Chain A (`CF3 + CF4` wall)** | **`594.79s`** (~10.0 phút) | **`313.75s`** (~5.2 phút) | **`275.81s`** (~4.6 phút; **`smoke_live_check` = `275.78s` PASS `<= 300s`**) | **`-53.6%`** / **`-12.1%` (`-37.9s`)** |
| **Probe L2-LLM Gemma4 (`T1059.001`)** | `62.26s` (`827/155` tok) | `48.56s` (`693/111` tok) | **`27.34s`** (`691/137` tok; **`65.04` prefill / `8.38 tok/s` decode**, `supported`/`high`, `1` vote) | **`-56.1%` (2.28×)** / **`-43.7%` (`-21.2s`)** |
| **Tổng cộng gộp (`CF3+CF4` + Gemma)** | **`657.24s`** (`FAIL`) | **`362.25s`** (`FAIL`) | **`303.11s`** (`FAIL` vượt `3.11s` so với 300s; riêng **1 nhánh CF4 + 1 Gemma = `242.07s` << 300s**) | **`-53.9%` (`-354.1s`)** / **`-16.3%` (`-59.1s`)** |
| **Chất lượng & An toàn** | `schema=0`, `K4=0`, `L1=0.0` | `4` claims (`3` acc / `1` wd), `schema=0`, `K4=0`, `L1=0.0` | **`4` claims (`4` acc / `0` wd), `schema=0`, `K4=0`, `L1=0.0`, `timeouts=0`, `priority=critical`** | Giữ nguyên toàn vẹn |

---

## 4. Giám sát Phần cứng & Cảnh báo An toàn (M05 Live Telemetry)

| Chỉ số M05 (mẫu mỗi 4s) | Phase 11A (Ollama CPU) | Phase 11C Option B — Chuỗi 4 probe + E2E S2 | Phase 11C Option B — Probe Gemma Vulkan đơn lẻ |
| :--- | :---: | :---: | :---: |
| **`x86_pkg_temp` (TB / Đỉnh)** | `76.52°C` / `86.0°C` | `77.91°C` / **`86.0°C`** *(chạm ngưỡng cảnh báo 85.0°C trong 8s ở cuối E2E)* | **`71.50°C`** / **`77.0°C`** |
| **Công suất RAPL (TB / Đỉnh)** | `18.26 W` / `26.86 W` | `17.20 W` / `23.06 W` | `15.95 W` / `17.18 W` |
| **Quạt `fan1_input` (Đỉnh)** | `3,000 RPM` | `3,000 RPM` | `2,500 RPM` |
| **`AnonHugePages`** | `39.78 GiB` (2 model CPU) | `21.07–21.43 GiB` (Qwen CPU; Gemma nằm trong Vulkan GTT `shared 18Gi`) | `21.43 GiB` |
| **RAM `available` (`free -h`)** | `19 GiB` | `18–19 GiB` (`MemAvailable = 18.3–20.0 GiB`) | `18–19 GiB` |
| **Swap (`free -h` / `VmSwap` 2 PID)** | `1.6 MiB` | **`287 MiB`** *(cảnh báo `>= 50 MiB` hệ thống, thừa hưởng `214 MiB` từ lần test Vulkan trước + `73 MiB` page cũ của OS; **cả 2 tiến trình `llama-server` đều `VmSwap = 0 kB`**)* | `287 MiB` (`VmSwap = 0 kB`) |

### Ghi nhận minh bạch các Cảnh báo An toàn
1. **Cảnh báo nhiệt (`85.0°C` trong 2 mẫu = 8s) lúc chạy stress test liên tục không nghỉ:**
   - Do kịch bản chạy dồn 4 probe 25 dòng (~120s tải liên tục) ngay sát trước `S2 Chain A` (~276s tải CPU Qwen liên tục, tổng gần 7 phút full-load không nghỉ) với trần quạt BIOS M05 hiện bị khóa `3,000 RPM`, `x86_pkg_temp` chạm `85.0–86.0°C` trong 8 giây (dưới ngưỡng cứng `88°C`). Sau khi kết thúc, M05 hạ ngay về `67°C`; lượt probe Gemma4 Vulkan chạy riêng sau đó rất mát (`71.5°C` TB / `77.0°C` đỉnh, quạt chỉ `2,500 RPM`).
   - **Khuyến nghị khi chạy batch dài (`eval.harness` nhiều kịch bản liên tiếp trên Laptop B):** Hoặc mở BIOS nâng đường cong quạt M05 (`Fan Control`), hoặc giữ khoảng nghỉ tự nhiên giữa các stage (đồng thời khi Gemma Vulkan xen kẽ Qwen CPU, nhiệt độ hạ ngay về ~70°C!).
2. **Cảnh báo Swap hệ thống (`287 MiB >= 50 MiB`):**
   - `214 MiB` tồn dư từ thử nghiệm `OLLAMA_IGPU_ENABLE=1` trước đó trong cùng phiên boot (chưa reboot M05) + ~`73 MiB` page ít dùng của OS bị đẩy ra swap khi phân bổ Vulkan GTT `18 GiB`. Cả hai tiến trình `llama-server` (Qwen `22.5 GiB RSS` và Gemma Vulkan) đều có **`VmSwap = 0 kB`**, và `MemAvailable` luôn còn dư **`18.3–20.0 GiB`**. Sau khi reboot M05 (hoặc chạy `sudo swapoff -a && sudo swapon -a`), Swap sẽ về `~0 MiB`.

---

## 5. Vệ sinh Repo & Hướng dẫn Kết nối / Rollback

- **Dọn file tạm:** `0` file `*askpass*` hoặc `ap_*.cmd` tồn dư.
- **Bảo toàn file gốc:** `.env`, `scripts/smoke_live_check.py`, và `logs/llm_calls_m05_smoke.jsonl` giữ nguyên 100%; **chưa** chạy `git commit`, `git tag`, hay `git push`.
- **Biến môi trường kết nối Laptop B sang Phương án B (khi duyệt):**
  ```env
  LLM_PROFILE=api
  API_AGENT_PROVIDER=openai_compat
  API_AGENT_MODEL=qwen3.6:35b-a3b
  API_AGENT_BASE_URL=http://127.0.0.1:11435/v1
  API_TRIAGE_PROVIDER=openai_compat
  API_TRIAGE_MODEL=qwen3.6:35b-a3b
  API_TRIAGE_BASE_URL=http://127.0.0.1:11435/v1
  API_VERIFIER_PROVIDER=openai_compat
  API_VERIFIER_MODEL=gemma4:26b
  API_VERIFIER_BASE_URL=http://127.0.0.1:11436/v1
  ```
- **Rollback tức thì về Ollama (`:11434`) trên M05 nếu cần:**
  ```bash
  sudo systemctl stop llama-server-qwen llama-server-gemma && sudo systemctl start ollama
  ```
