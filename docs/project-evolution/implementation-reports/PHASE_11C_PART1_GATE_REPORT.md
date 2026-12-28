# BÁO CÁO PHASE 11C (PHẦN 1 & CỔNG QUYẾT ĐỊNH PHẦN 2) — ĐỐI CHIẾU A/B `draft_num_predict` & VULKAN iGPU 64 EU TRÊN M05

> **Ngày hoàn tất:** 2026-12-27  
> **Trạng thái:** **DỪNG TẠI CỔNG QUYẾT ĐỊNH PHẦN 2 (Chờ người dùng chốt Phương án A1 / A2 / B)**  
> **An toàn:** **0 thermal abort**, **0 thay đổi mã nguồn `soc-agent`/`settings.yaml`/`.env`**, **chưa triển khai Phần 3 (`llama-server`)**, **chưa chạy Phần 4 (`git commit`/`tag`/`push`)**, đã dọn sạch 2 alias tạm `qwen3.6-d3`/`d4`, đã **revert M05 về CPU-only Phase 11A sạch** và xác nhận **0 file `*askpass*`** sót lại.  
> **Raw logs:** `logs/phase11c_ab/part1_1_draft_ab.json`, `logs/phase11c_ab/part1_2_vulkan_ab.json`.

---

## 1. Kiểm tra Chất lượng Phase 11B vs. Baseline (0 Gọi LLM — Đọc trực tiếp từ Log)

| Chỉ số độ phủ bằng chứng (S2 Chain A: `ALT-S2-A1..A3`) | Baseline M05 (`logs/llm_calls_m05_smoke.jsonl`) | Phase 11B (`logs/phase11b_live/`) | Đánh giá |
| :--- | :--- | :--- | :--- |
| **Số vòng Bước 3 (`rounds_used` / `tool_calls`)** | `3` vòng (`4` tool calls, có lỗi sandbox `get_logon_sessions`) | **`1` vòng (`0` tool calls)** nhờ Seed Evidence Logs | **Giảm 2 vòng LLM (-237.7s)** |
| **Tổng Claim sinh ra ở Bước 3** | `5` *(1 bị lỗi schema subtype `'lateral_movement_chain'` → còn `4` hợp lệ)* | **`4` hợp lệ (`0` lỗi schema)** | Sạch 100% nhờ GBNF schema |
| **Sau L1/L2 + Repair CF4 (Confirmed / Withdrawn)** | **`3` confirmed** (`C-001` PS ws01, `C-003` logon srv01, `C-004` `stage2.exe` srv01) / **`1` withdrawn** (`C-002`) | **`3` confirmed** (`C-001` PS ws01, `C-002` logon srv01, `C-003` `stage2.exe` srv01) / **`1` withdrawn** (`C-004`) | **BẢO TOÀN 100% độ phủ 3/3 bước tấn công** (`l1_error_rate = 0.0`, `priority = critical`, `3` proposed actions) |
| **Kỹ thuật MITRE của chuỗi S2 Chain A** | `["T1059.001", "T1021.002", "T1105"]` *(từ `build_attack_chains` trên `ALT-S2-A1..A3`; Bước 3 sinh toàn claim fact `l2_rules`)* | `["T1059.001", "T1021.002", "T1105"]` *(tương đương 100%; probe Gemma L2-LLM xác nhận `T1059.001` = `supported`, `high`, `1` vote)* | **Không giảm độ phủ** |

---

## 2. Kết quả Phần 1.1 — A/B `draft_num_predict = 2 vs 3 vs 4` (Qwen3.6 JSON GBNF, `num_predict=512`, `think=False`, `num_ctx=16384`)

*(Xác nhận trực tiếp qua `/proc/<pid>/cmdline`: Ollama `0.40.26` truyền đúng `--spec-draft-n-max 2`, `3`, `4` xuống `llama-server`!)*

| Biến thể Qwen3.6 | `--spec-draft-n-max` | `draft acceptance` | `mean acc len` | `eval_sec` (512 tok) | `eval_tok_s` | So với `d=2` | Nhiệt / Công suất / Swap |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **`qwen3.6:35b-a3b` (Mặc định)** | `2` | `78.6%` (`312/397`) | `2.57` | `51.07s` | **`10.03 tok/s`** | Mốc chuẩn | Đỉnh `82.0°C` / TB `75.5°C` |
| **`qwen3.6-d3` (`draft=3`)** | **`3`** | **`75.3%`** (`354/470`, pos `0.866/0.739/0.650`) | **`3.25`** | **`47.14s`** | **`10.86 tok/s`** | **`+8.3%` (ĐỈNH)** | Đỉnh `23.75 W` / TB `17.97 W`, Fan max `2900 RPM` |
| **`qwen3.6-d4` (`draft=4`)** | `4` | `55.7%` (`352/632`, pos `0.734/0.614/0.500/0.380`) | `3.23` | `60.51s` | `8.46 tok/s` | **`-15.6%` (THUA NẶNG)** | `Swap = 1.1 MiB` |

- **Phát hiện quan trọng:**
  1. **`draft=4` làm tụt tốc độ `-15.6%`** vì vị trí thứ 4 chỉ đạt `38%` acceptance nhưng tốn thêm thời gian draft (`12.3s` vs `9.2s`). **Phải loại bỏ `n-max=4` khỏi cả Phương án A lẫn Phương án B!**
  2. **`draft=3` là điểm tối ưu (`10.86 tok/s`, `+8.3%`)** — trên tổng `1,884` token decode Qwen của S2 Chain A, `d=3` tiết kiệm được khoảng **`~15–18s`** (hơi dưới mốc `>= 10%` của tiêu chí giữ alias nên đã xóa sạch cả 2 alias tạm trên M05; có thể tạo lại `qwen3.6-d3` trong 1 giây hoặc gán `--spec-draft-n-max 3` nếu chọn Phương án B).

---

## 3. Kết quả Phần 1.2 — A/B `OLLAMA_IGPU_ENABLE=1` (Intel Raptor Lake-P 64 EU Vulkan, 25 dòng ECS TSV)

Ollama `0.40.26` nhận thành công **`Vulkan0: Intel(R) Graphics (RPL-U), total=45.8 GiB, available=41.2 GiB`** và nạp **100% GPU** đồng thời cả 2 model (`qwen3.6:35b-a3b` 16K + `gemma4:26b` 8K):

| Model (`num_ctx`, 25 dòng) | Chế độ | `load_sec` | `prefill_sec` | `prefill_tok_s` | `eval_sec` (64 tok) | `eval_tok_s` | `compute` (`prefill+eval`) | So với CPU Phase 11A |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **`qwen3.6:35b-a3b` (`16384`)** | CPU Phase 11A | `10.36s` | `51.92s` | `33.23` | `7.55s` | **`8.48`** | `59.47s` | *(Mốc CPU)* |
| **`qwen3.6:35b-a3b` (`16384`)** | **Vulkan 64 EU** | `18.52s` | **`24.51s`** | **`70.38` (`2.12×`!)** | `8.74s` | `7.32` (`-13.7%`) | **`33.25s`** | **Prefill `-52.8%`, Compute `-44.1%`!** |
| **`gemma4:26b` (`8192`)** | CPU Phase 11A | `12.70s` | `94.05s` | `18.76` | `8.27s` | **`7.74`** | `102.32s` | *(Mốc CPU)* |
| **`gemma4:26b` (`8192`)** | **Vulkan 64 EU** | `20.02s` | **`36.17s`** | **`48.77` (`2.60×`!)** | `10.50s` | `6.09` (`-21.3%`) | **`46.67s`** | **Prefill `-61.5%`, Compute `-54.4%`!** |
| **Tổng 2 model (25 dòng)** | CPU vs Vulkan | — | `145.97s` → **`60.68s`** | — | `15.82s` → `19.24s` | — | `161.79s` → **`79.92s`** | **Tổng Compute `-50.6%` (>2× nhanh hơn!)** |

### Telemetry Nhiệt, Điện, RAM & Lý do Tự động Revert
- **Mát & tiết kiệm điện vượt trội so với CPU:**
  - `x86_pkg_temp`: Đỉnh **`84.0°C`** (CPU `86.0°C`), **Trung bình `69.17°C`** (CPU `76.52°C` → **mát hơn `-7.35°C`**!).
  - Công suất RAPL thực: Đỉnh **`20.15 W`**, **Trung bình `14.24 W`** (CPU `18.26 W` → **nhẹ điện hơn `-4.0 W`**!).
  - Quạt `fan1_input`: Đỉnh **`2600 RPM`** (CPU `3000 RPM` → êm hơn).
- **RAM & Swap khi nạp đồng thời cả 2 model 100% GPU:** `43 GiB used / 17 GiB available` (`shared: 40 GiB`), **`Swap = 214 MiB` (`max_swap_used_mb = 211.4 MiB`)**.
- **Trạng thái hiện tại trên M05:** Vì `Swap = 214 MiB` vượt ngưỡng chặt `< 50 MiB` của Phần 1.2 (dù vẫn thấp hơn hẳn ngưỡng `< 500 MB` của Review V3!), script **đã tự động gỡ `OLLAMA_IGPU_ENABLE=1` và restart Ollama về CPU-only sạch** theo đúng ràng buộc an toàn.

---

## 4. Bảng Tổng hợp Cổng Quyết định (Phần 2 — Chọn Phương án A1, A2 hay B)

| Tiêu chí so sánh (trên M05, `PL1=20W`, `THP=always`) | **Phương án A1: Ollama CPU-only** *(đang chạy sẵn)* | **Phương án A2: Ollama + Vulkan (`OLLAMA_IGPU_ENABLE=1`)** *(+ tùy chọn `d=3`)* | **Phương án B (Khuyến nghị tối ưu kép): Dual `llama-server` Bất đối xứng** *(Qwen CPU 2P+4E `d=3` + Gemma 100% Vulkan 64 EU)* |
| :--- | :---: | :---: | :---: |
| **Số cổng SSH / Sửa code `soc-agent`** | 1 cổng (`:11434`) / **0 dòng code** | 1 cổng (`:11434`) / **0 dòng code** | 2 cổng (`:11435`, `:11436`) / ~30 dòng `_call_openai_compat()` |
| **Prefill Qwen / Gemma (`tok/s`)** | `33.2` / `18.8` *(thắt nút cổ chai trên log `LAKE01`!)* | **`70.4`** / **`48.8`** *(nhanh 2.1×–2.6×!)* | **`~50–60`** (`-tb 6 0xf5`) / **`48.8`** (`Vulkan0`) |
| **Decode Qwen / Gemma (`tok/s`)** | **`8.5–10.0`** (`10.86` nếu `d=3`) / **`7.74`** | `7.32` *(dưới mốc 8.0)* / **`6.09`** (`>= 5.0` PASS) | **`~10.8–11.5`** (`0x5` P-core + `d=3` + `--poll 100`) / **`6.09`** (`>= 5.0` PASS) |
| **Dự tính S2 Chain A (`CF3+CF4`, `4,111` p_tok + `1,884` e_tok)** | **`313.8s`** *(thực đo)* / `~298s` nếu `d=3` | **`~285–315s`** *(tiết kiệm ~66s prefill nhưng bị bù ~55–65s ở decode 1,884 tok)* | **`~210–245s`** *(vừa prefill nhanh, vừa decode nhanh `11 tok/s`, vừa giữ `--cache-ram` cho Triage!)* |
| **Dự tính 1 claim Gemma (`693` p_tok mock / `2,000` p_tok `LAKE01` thật)** | `48.6s` / `~119s` | **`~32.4s`** / **`~57s`** *(nhanh gấp đôi trên `LAKE01`!)* | **`~30–32s`** / **`~55s`** *(nhanh gấp đôi trên `LAKE01`!)* |
| **Nhiệt TB / Công suất / Swap** | `76.5°C` / `18.3W` / **`1.6 MiB`** | **`69.2°C`** / **`14.2W`** / `214 MiB` (`< 500 MB` V3) | `~70–74°C` / `~16W` / **`~1–2 MiB`** *(Gemma bỏ mmproj chỉ ~16 GiB trên Vulkan, Qwen ~21 GiB trên CPU!)* |

### Tóm tắt Lựa chọn cho Bạn Chốt
- **Chọn A1 (Ollama CPU-only, 1 cổng `:11434`, 0 sửa code):** Nếu ưu tiên đơn giản tối đa để đóng băng tag `v4.1-m05-opt` ngay sang Laptop B (chấp nhận S2 Chain A ~300s và Gemma prefill chậm hơn trên log `LAKE01` dày).
- **Chọn A2 (Ollama + `OLLAMA_IGPU_ENABLE=1`, 1 cổng `:11434`, 0 sửa code):** Nếu muốn **prefill nhanh gấp 2.1×–2.6×** (cực lợi cho log thật `LAKE01` dài), máy mát hơn 7°C và vẫn giữ 1 cổng Ollama duy nhất (chấp nhận Qwen decode `7.32 tok/s` và Swap peak `214 MiB < 500 MB`).
- **Chọn B (Dual `llama-server` Bất đối xứng: Qwen CPU `0x5`/`0xf5`/`d=3` + Gemma Vulkan 64 EU):** Nếu muốn **lấy trọn điểm mạnh của cả 2 thế giới** — Qwen decode `~11 tok/s` (PASS `>= 8.0`), Gemma prefill `48.8 tok/s` (`2.6×` CPU) + decode `6.1 tok/s` (PASS `>= 5.0`), bỏ 2.4 GiB `--mmproj`, S2 Chain A chạm **`~210–245s`**, và `Swap ~1–2 MiB`!
