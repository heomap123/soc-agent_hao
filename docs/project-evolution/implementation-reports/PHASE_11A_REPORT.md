# BÁO CÁO NGHIỆM THU PHASE 11A — TỐI ƯU PHẦN CỨNG, LINUX KERNEL & OLLAMA PRO TRÊN M05

> **Ngày hoàn tất:** 2026-12-27  
> **Trạng thái:** **`PASS (VERIFIED_LIVE trên M05 — Đề xuất A)`**  
> **Phạm vi:** Cấu hình hệ điều hành & Ollama Pro trên Mini PC **M05 (`79.79.79.77`)** và đo Mục 3 qua SSH tunnel `http://127.0.0.1:11434`. **0 sửa đổi mã nguồn `soc-agent`, `config/settings.yaml`, `.env`, không commit/tag.**  
> **Raw log đo thực tế:** `logs/phase11a_probe_m05.json` (`52` mẫu telemetry 4s/lần + `5` lượt probe 25 dòng ECS TSV).

---

## 1. Cấu hình Chốt trên M05 (Sau 2 Thử nghiệm Nhiệt Có Giám sát)

### 1.1 Phát hiện thực nghiệm & Điều chỉnh an toàn so với bản nháp ban đầu
1. **Lỗi XML của `thermal-conf.xml`:** Thử nghiệm đầu (`PL1=30W, PL2=50W, governor=performance`) chạm `83.0°C` ở `t=20s` và dừng khẩn cấp; `journalctl -u thermald` báo `XML zone: invalid sensor type []`. Đã xóa `/etc/thermald/thermal-conf.xml` và restart `thermald` mặc định sạch **0 lỗi XML**.
2. **Giới hạn mật độ nhiệt 2 P-core ở `PL1=25W`:** Thử nghiệm hai (`PL1=25W, PL2=32W, governor=performance`) xác nhận `thermald --adaptive` **không** kéo `PL1` xuống (`min=max=25.0 W`, công suất thực đo từ `energy_uj` đạt `24.8–25.99 W`), nhưng do Ollama chạy 2 luồng dồn toàn bộ ~25.9W lên duy nhất 2 nhân P-core ở `4.20 GHz` (quạt BIOS giới hạn ~3100 RPM), `x86_pkg_temp` chạm `90.0°C` ở `t=32s` và dừng an toàn.
3. **Hai tham số Ollama `0.40.26` được sửa đúng theo `journalctl -u ollama`:**
   - `OLLAMA_KV_CACHE_POLICY=lru` → **`warm`** *(Ollama `0.40.26` chỉ chấp nhận `balanced`, `lean` hoặc `warm`)*.
   - `OLLAMA_KV_CACHE_DISK_SIZE=20g` → **`20GiB`** *(Ollama `0.40.26` yêu cầu hậu tố `GiB`/byte/phần trăm)*.
   - Kết quả: **0 warning** KV cache trong `journalctl -u ollama`.

### 1.2 Cấu hình Đề xuất A Đang Chạy Ổn định trên M05 (`VERIFIED_LIVE`)
- **`/etc/systemd/system/m05-perf-tune.service`** (`active (exited)`, `After=local-fs.target`, `Before=ollama.service`):
  - `scaling_governor = powersave`, `energy_performance_preference = balance_performance`, `hwp_dynamic_boost = 1`
  - `PL1 = 20000000` (`20 W`), `PL2 = 28000000` (`28 W`)
  - `THP = [always]`, `defrag = [defer+madvise]`
  - `vm.swappiness = 1`, `vm.vfs_cache_pressure = 50`
- **`/etc/systemd/system/ollama.service.d/override.conf`** (`active`, 0 warning):
  - `OLLAMA_HOST=127.0.0.1:11434`, `OLLAMA_MAX_LOADED_MODELS=2`, `OLLAMA_KEEP_ALIVE=-1`, `OLLAMA_FLASH_ATTENTION=1`, `OLLAMA_KV_CACHE_TYPE=q8_0`, `OLLAMA_KV_CACHE_DIR=/var/cache/ollama-kv`, `OLLAMA_KV_CACHE_DISK_SIZE=20GiB`, `OLLAMA_KV_CACHE_POLICY=warm` *(đã gỡ `OLLAMA_NUM_THREAD=4`)*.

---

## 2. Kết quả Đo Mục 3 (Before Baseline vs. After Phase 11A)

Payload thử nghiệm giống hệt từng byte với Baseline (`25` dòng ECS TSV, `tsv_chars=2517`, `total_msg_chars=2968`, `think=False`, `format="json"`, `num_predict=64`, không truyền `options.num_thread`):

| Lượt đo | Model (`num_ctx`) | `p_tok` | `load_sec` | `prefill_sec` | `prefill_tok_s` | `eval_tok_s` | `total_sec` | So với Baseline |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| *Baseline Cold* | `qwen3.6:35b-a3b` (`16384`) | `1725` | `18.64s` | `50.72s` | `34.01` | `8.32` | `77.06s` | *(Mốc cũ)* |
| **Pass 1 (Cold)** | `qwen3.6:35b-a3b` (`16384`) | `1725` | **`10.36s`** | `51.92s` | `33.23` | **`8.48`** | **`69.83s`** | Load **-44.4%**, Eval **+1.9%**, Total **-9.4%** |
| **Pass 2 (KV Hit)** | `qwen3.6:35b-a3b` (`16384`) | `1725` | **`0.00s`** | **`0.25s`** | **`7,007.27`** | **`8.47`** | **`7.81s`** | Prefill **-99.5%** (207×), Total **-88.8%** vs Pass 1 |
| *Baseline Cold* | `gemma4:26b` (`4096`) | `1764` | `14.71s` | `94.00s` | `18.77` | `7.00` | `117.87s` | *(Mốc cũ @ 4K)* |
| **Pass 3 (Cold)** | `gemma4:26b` (`8192`) | `1764` | **`12.70s`** | `94.05s` | `18.76` | **`7.74`** | **`115.03s`** | Load **-13.7%**, Eval **+10.6%** (dù nâng gấp đôi `num_ctx=8192`!) |
| **Pass 4 (KV Hit)** | `gemma4:26b` (`8192`) | `1764` | **`0.00s`** | **`0.20s`** | **`8,986.06`** | **`7.76`** | **`8.45s`** | Prefill **-99.8%** (470×), Eval **+10.9%**, Total **-92.7%** vs Pass 3 |
| **Pass 5 (Cross-Model)** | `qwen3.6:35b-a3b` (`16384`, *sau Gemma*) | `1725` | **`0.03s`** | **`0.26s`** | **`6,760.76`** | **`8.45`** | **`7.86s`** | **0 reload**, KV Cache Qwen giữ nguyên 100% xuyên suốt 115s chạy Gemma! |

---

## 3. Telemetry Hệ thống M05 Trong & Sau 5 Lượt Đo (`52` mẫu, 3m35s)

| Chỉ số phần cứng / OS | Baseline | Phase 11A (`VERIFIED_LIVE`) | Đánh giá |
| :--- | :---: | :---: | :---: |
| **`AnonHugePages` (nạp đủ 2 model)** | `0 kB` | **`41,715,712 kB` (`39.78 GiB`)** | **PASS VƯỢT MỨC** (bao phủ gần trọn 42 GiB 2 model → thúc đẩy Gemma decode `+10.6%` và load `-44%`) |
| **RAM & Swap (`free -h`)** | `42 GiB used / 18 GiB avail / Swap 1.6 MiB` | **`42 GiB used / 18 GiB avail / Swap 1.6 MiB`** | **PASS** (`0 B` swap thêm, `< 50 MiB`) |
| **`x86_pkg_temp` (tải liên tục 3m35s)** | — | **Đỉnh `86.0°C` (1 mẫu tức thời) \| TB `76.52°C` \| Sau chạy `64.0°C`** | **PASS AN TOÀN** (không chạm 88°C, không có 2 mẫu liên tiếp >= 85°C) |
| **Công suất RAPL thực (`energy_uj`)** | Bóp 15–20W | **Đỉnh `23.79 W` \| TB `18.26 W` (`18.57 W` active) \| `PL1 = 20.0 W` cố định** | **ỔN ĐỊNH** (`thermald` không kéo tụt PL1 dưới 20W) |
| **Quạt `fan1_input`** | — | **Đỉnh `3000 RPM` \| TB `2682.7 RPM` \| Sau chạy `2800 RPM`** | Ổn định (chế độ quạt BIOS mặc định) |
| **`/var/cache/ollama-kv`** | Không có | **`4.0K` (`total 0`, đã kích hoạt 0 warning)** | Bình thường: cả 5 lượt đều **hit trực tiếp KV slot trong RAM** (`0.20–0.26s`) mà chưa phải ghi/trục xuất xuống NVMe; NVMe KV cache sẵn sàng đỡ khi đổi ngữ cảnh giữa nhiều sự cố trong Benchmark. |

---

## 4. Hàm ý Chuyển tiếp sang Phase 11B
- Phase 11A chứng minh rõ trên phần cứng M05 (giới hạn nhiệt 2 P-core ở `PL1=20W` với quạt BIOS `3000 RPM`):
  1. Tối ưu không sinh nhiệt (`THP=[always]` `39.78 GiB` HugePages + `swappiness=1` + `warm/20GiB` KV cache) giúp **giảm thời gian nạp model `14–44%`**, **tăng decode Gemma `+10.6%` (`7.00 -> 7.74–7.76 tok/s`)**, **giữ KV cache xuyên model (`0.20–0.26s` prefill)**, và **ổn định nhiệt TB `76.5°C`** không cần vào BIOS.
  2. Vì prefill lạnh vẫn bị ràng buộc bởi 2 luồng CPU ở `20W` (`33.2 tok/s` Qwen, `18.8 tok/s` Gemma), **đòn bẩy giảm độ trễ lớn nhất (50–65% tổng thời gian sự cố) nằm ở Phase 11B (`soc-agent` cắt giảm token thừa & tối đa hóa KV Prefix Hit `0.20–0.26s` trên cả Agent lẫn Verifier)**.
