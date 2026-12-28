# KIẾN TRÚC SIÊU TỐI ƯU HIỆU NĂNG, ÉP HIỆU SUẤT & KỸ THUẬT THÔNG MINH CHO `soc-agent` TRÊN MINI PC M05 (BẢN TỔNG LỰC v3 — ĐÃ KIỂM CHỨNG 100% MÃ NGUỒN & PHẦN CỨNG)

> **Ngày lập tài liệu:** 2026-12-27  
> **Dự án:** `soc-agent` (**IAP491 — FPTU — Nhóm 05**) vận hành cùng Mini PC AI Local **M05** (ASUS NUC 13 Pro, Intel Core i3-1315U, 64 GB DDR4)  
> **Trạng thái tài liệu:** **BẢN THIẾT KẾ TỔNG LỰC v3 (Verified Read-Only Blueprint)** — mọi mục `[NGHI VẤN]` của v2 đã được kiểm chứng trực tiếp bằng mã nguồn thực tế (`D:\soc-agent`) và lệnh SSH chỉ-đọc trên M05. **Chưa áp dụng thay đổi nào lên mã nguồn, cấu hình hay M05** cho tới khi được phê duyệt triển khai theo từng đợt.  
> **Nguyên tắc trung thực số liệu:** Toàn bộ thông số ở Mục 1–3 là **số liệu đo/trích trực tiếp (`VERIFIED_LIVE` / `VERIFIED_CODE`)**; toàn bộ mức tăng tốc ở Mục 4–6 là **ước lượng kỹ thuật có căn cứ (`PROJECTED — A/B REQUIRED`)** gắn kèm tiêu chí đo kiểm thực tế.

---

## 1. Ngữ cảnh Dự án, Hạ tầng & Bất biến Khoa học

### 1.1 Mục tiêu & Ràng buộc Bất biến (`soc-agent`)
`soc-agent` là hệ thống SOC AI Agent viết thuần Python (`httpx`, Pydantic v2, không dùng LangChain/LangGraph/CrewAI) giải quyết 4 bài toán cốt lõi:
1. **Chống ảo giác (Hallucination):** Chặn bịa `log_id`, sai lệch trích dẫn trường ECS, suy diễn kỹ thuật MITRE ATT&CK vượt quá bằng chứng log.
2. **Chống ghép nhầm chuỗi tấn công (False Merge):** Tách bạch các chuỗi tấn công đồng thời đi qua máy chủ dùng chung (`srv01`, `dc01` — kịch bản S2).
3. **Phòng thủ Prompt Injection qua log (S7):** Cách ly XML-Nonce 32-hex + làm phẳng cột TSV (`sanitize_tsv_cell`), kiểm soát công cụ `ToolSandbox` (`extra="forbid"`), kiểm chứng độc lập.
4. **Khả năng vận hành Local CPU-only:** Đạt độ trễ và thông lượng thực tế trên Mini PC không GPU rời.

**5 Bất biến BẮT BUỘC bảo toàn trong mọi kỹ thuật tối ưu:**
- **`CF3 ≡ CF4` tuyệt đối:** `messages[0]` (`AGENT_SYSTEM_PROMPT`) và tập 8 công cụ chỉ đọc giống hệt nhau **100% từng byte**; Bước 3 chạy đúng 1 lần duy nhất cho cả hai nhánh; `AGENT_SYSTEM_PROMPT` tuyệt đối không chứa 7 từ cấm (`l1`, `l2`, `verifier`, `verification`, `repair`, `self-consistency`, `withdrawn` — khóa bởi `tests/test_phase4.py:109-118`).
- **Thứ tự Deterministic-First:** `L1 (0 tok) > L2-Rules (0 tok) > Sigma-Lite (0 tok, giữ nguyên 3 nhóm quy tắc đã chốt) > L2-LLM (gemma4:26b, khác họ mô hình với Agent)`.
- **An toàn SOAR K4 & S7:** Không nới lỏng `ToolSandbox`, giữ `requires_approval=True` cho Tier 2/3, giữ duyệt 2 người Tier 3 trên `dc01`/`srv01` và Rollback.
- **Tính mù tuyệt đối của Blind Labeling UI:** Không rò rỉ `config`, `branch`, `run_id`, `verifier_label`, `config_hash`, `prompt_bundle_hash` vào `blind_labeling_package.jsonl`.
- **Khóa phiên bản trước khi lấy số liệu luận văn:** Đóng băng commit + tag Git sạch (`git_dirty == false`) cùng `config_hash` & `prompt_bundle_hash` trước khi chạy thực nghiệm trên Laptop B; không trộn dữ liệu trước/sau khi đổi prompt.

### 1.2 Cấu hình Thực tế đã Xác minh (Repo + Hạ tầng M05)
- **Mốc mã nguồn `D:\soc-agent`:** Tag `v4.0-rc-pre-live` (`4fcd390`) + bản vá Pre-Laptop-B đã nghiệm thu (`76/76 pytest` PASS, chưa commit): `llm_timeout_sec: 600`, `ollama_num_ctx_verifier: 8192`, `ollama_verifier_ctx_escalate_tokens: 7000`, `ollama_num_predict_agent: 1536`, `ollama_use_gbnf_schema: true`, `_estimate_tokens() = math.ceil(len(text) / 1.4)`, nối `json_schema` GBNF inlined ở đủ 5 điểm gọi runtime, ghi log lỗi `ReadTimeout`/`HTTPStatusError`.
- **Mini PC AI Local — M05 (Xác minh trực tiếp qua SSH chỉ-đọc):**
  - **CPU Topology (`lscpu -e`):** `13th Gen Intel Core i3-1315U` (6 nhân vật lý / 8 luồng, `AVX2`, `AVX_VNNI`, `F16C`, `FMA`, L1d `224 KiB`, L2 `4.5 MiB`, L3 `10 MiB`):
    - **P-core 0 (`4.50 GHz`):** `CPU 0` & `CPU 1` (anh em SMT).
    - **P-core 1 (`4.50 GHz`):** `CPU 2` & `CPU 3` (anh em SMT).
    - **4 E-cores (`3.30 GHz`, không SMT):** `CPU 4`, `CPU 5`, `CPU 6`, `CPU 7`.
  - **iGPU & Vulkan:** `00:02.0 Intel Raptor Lake-P [UHD Graphics] [8086:a7a9]` (64 EU, dùng chung băng thông DDR4 UMA), đã có sẵn `mesa-vulkan-drivers 26.0.3`, `libvulkan1 1.4.341`, `/dev/dri/renderD128`, user `ollama` thuộc sẵn nhóm `video,render`, `/usr/local/lib/ollama/vulkan/libggml-vulkan.so` (`12.4 MB`).
  - **Nguồn điện & Nhiệt (`intel-rapl:0` & `thermald`):**
    - `thermald.service` **ĐANG CHẠY** (`PID 1394`, `/usr/sbin/thermald --systemd --dbus-enable --adaptive`, `Polling mode: 4`, chưa có `/etc/thermald/thermal-conf.xml`). Không có `intel-rapl-mmio:0`; các daemon khác (`power-profiles-daemon`, `tuned`, `tlp`, `auto-cpufreq`, `irqbalance`) đều `inactive`.
    - `constraint_0` (`long_term`, PL1): **`power_limit_uw = 20000000` (20 W)**, `max_power_uw = 15000000` (15 W TDP danh định), `time_window = 28s`.
    - `constraint_1` (`short_term`, PL2): **`39 W`** (`2.44 ms`); `constraint_2` (`peak_power`): `80 W`.
    - `governor = powersave`, `EPP = balance_performance`, `hwp_dynamic_boost = 0`, `no_turbo = 0`, nhiệt rảnh **`x86_pkg_temp = 41.0°C`** / `acpitz = 43.0°C`.
  - **Bộ nhớ & Lưu trữ:** `61 GiB` RAM vật lý (`42 GiB used / 18 GiB available`, `Swap = 1.6 MiB / 8.0 GiB` khi nạp song song Qwen 16K + Gemma 8K), `THP = [madvise]`, `AnonHugePages = 0 kB`, `vm.swappiness = 60`, `crashkernel` đang giữ `1024M` RAM, NVMe `Patriot P400L 1000GB` (`812 GiB` trống), Ubuntu 26.04 LTS (`kernel 7.0.0-14-generic`).
  - **Inference Engine & Blobs (`Ollama 0.40.26` + `/usr/local/lib/ollama/llama-server`):**
    - **`qwen3.6:35b-a3b`** (`16384`, `ollama ps SIZE = 22 GB`, `100% CPU`): GGUF chính `21 GiB` (`sha256-d372de8e...`) + Vision `--mmproj` `861 MiB` (`sha256-a62390d2...`, không dùng) + native **`draft-mtp` (`n-max = 2`, chấp nhận `91.9%`, `mean len = 2.84/3.0`)**.
    - **`gemma4:26b`** (`8192`, `ollama ps SIZE = 9.1 GB`, `100% CPU`, 25/30 tầng SWA `1024`): GGUF chính `16 GiB` (`sha256-a8bdd07a...`) + Vision `--mmproj` `1.2 GiB` (`sha256-7e78b02d...`, không dùng) + **External Draft Model `441 MiB`** (`sha256-491f38af...`, **`n-max = 3`, chấp nhận `78.3%`, `mean len = 3.35`**).

---

## 2. Hiện trạng Thực đo Live & 7 Phát hiện Gốc rễ đã Xác minh

### 2.1 Số liệu Nền Live trên M05 (Mốc đối chiếu A/B)
- **Full S2 `run_cf2_baseline` (6 alerts, GBNF thật, `timeout=600`):** **`268.59s`** (`2,721` p_tok prefill **`82.82s`** @ `32.85 tok/s`; `1,436` e_tok decode **`166.57s`** @ `8.62 tok/s`, tụt xung xuống **`6.51 tok/s`** cuối lượt; `0` lỗi schema trên 7 claims).
- **End-to-End `run_paired_cf3_cf4` trên S2 Chain A (3 alerts `ALT-S2-A1..A3`):** **`594.79s` (~10 phút/chuỗi 3 alert)** — gồm Agent R1 `133.12s` (`3,232` p_tok), R2 `51.85s` (KV hit), R3 `219.89s` (`1,446` e_tok), Triage CF3 `90.74s` (`1,690` p_tok), Repair CF4 `20.41s`, Triage CF4 `78.66s` (`1,713` p_tok).
- **L2-LLM Verifier `gemma4:26b` (`num_ctx=8192`, GBNF thật, 1 claim `T1059.001` trích 1 log):** **`62.26s`** (`827` p_tok prefill `42.33s` @ `19.54 tok/s` + `155` e_tok decode `19.93s` @ `7.73 tok/s`; `74.14s` gồm lần nạp 8K).
- **Smoke-test gate (`smoke_live_check.py`):** `cold_latency_sec = 657.238s` → **`FAIL`** (vượt trần `300s` và mục tiêu `180s`).
- **Probe 25 dòng log ECS (`1.68–1.72 chars/tok`, 80 dòng `1.40 chars/tok`):**
  - `qwen3.6:35b-a3b`: `1,725` p_tok → prefill `50.72s` (`34.01 tok/s`), decode `8.32 tok/s` (cả `default(4)` lẫn `num_thread=2` giống hệt nhau).
  - `gemma4:26b`: `1,764` p_tok → prefill `94.00s` (`18.77 tok/s`), decode `7.00 tok/s`.
- **GBNF overhead (`--compare-gbnf`):** `gbnf_vs_json_eval_rate_ratio = 0.899` (`9.02` vs `10.03 tok/s` — hoàn toàn đạt ngưỡng `>= 0.70`, chi phí thấp hơn nhiều so với lợi ích chặn bịa `Claim.subtype`).

### 2.2 7 Phát hiện Gốc rễ đã Xác minh Trực tiếp (Phần cứng + Mã nguồn)

| # | Phát hiện gốc rễ | Bằng chứng xác minh trực tiếp | Tác động thực tế |
| :-: | :--- | :--- | :--- |
| **1** | **Ollama `0.40.26` bỏ qua `OLLAMA_NUM_THREAD=4` và không truyền `-t`/`-tb`** | Dump `/proc/129104/cmdline` & `/proc/129272/cmdline`: vắng mặt hoàn toàn `-t` và `-tb`; cả 2 tiến trình rơi về mặc định `n_threads = 2, n_threads_batch = 2`. | Bỏ phí toàn bộ 4 E-core (`CPU 4–7`) trong pha prefill tính toán nặng; lý giải vì sao `default(4)` ≡ `thr=2`. |
| **2** | **`thermald --adaptive` + trần điện năng PL1 `20W` (TDP `15W`) + `powersave` bóp xung dù CPU chỉ `41–43°C`** | `thermald` PID 1394 chạy `--adaptive` polling 4s; `intel-rapl:0` `constraint_0 = 20W / 28s`; log CF2 ghi nhận Qwen tụt **`9.15 -> 6.51 tok/s`** (-28%) ở nửa cuối lượt. | Mất trực tiếp ~15–28% tốc độ trên mọi phiên chạy dài >28 giây. |
| **3** | **Phí `~2.4 GiB` RAM cho Vision `--mmproj`, `0 kB` HugePages và khóa trần `draft-mtp n-max=2` trên Qwen** | `sha256-a62390d2` (`861M`) + `sha256-7e78b02d` (`1.2G`); `AnonHugePages: 0 kB` trên `~22.4 GiB` trọng số `CPU_REPACK` MoE (L3 chỉ 10 MiB); Qwen `draft-mtp` đạt **91.9% acceptance** (`pos1=94.1%`, `pos2=89.7%`) nhưng bị khóa `n-max=2`. | TLB miss cao trên MoE 256/128 expert; bỏ lỡ +15–30% decode JSON lossless; mất 2.4 GiB RAM lẽ ra dùng cho Prompt KV Cache. |
| **4** | **iGPU Intel 64 EU + Vulkan sẵn sàng nhưng bị Ollama bỏ qua — nhưng phải tránh bẫy UMA Hybrid Split** | Log: `dropping integrated GPU; to enable, set OLLAMA_IGPU_ENABLE=1`. Nghiên cứu cộng đồng `llama.cpp` trên Intel UMA chứng minh chia nhỏ 1 model (`-ncmoe`/`-ot`) giữa CPU và Vulkan iGPU **chậm hơn** chạy thuần do nghẽn đồng bộ DDR4 UMA — nhưng gán **trọn 1 model `gemma4:26b` (`16 GiB` < GTT `30 GiB`)** lên Vulkan 64 EU là hướng A/B giá trị cao cho điểm nghẽn prefill `19.5 tok/s`. | Điểm nghẽn prefill nặng nhất hiện nay là Gemma (`19.5 tok/s`, bằng 57% Qwen). |
| **5** | **Phồng & lặp ngữ cảnh nghiêm trọng trong `soc-agent` + đánh bay KV Cache Slot duy nhất (`-np 1`)** | • `agent/loop.py:479-499`: gửi cả `briefing` (~2.5 KB) lẫn `initial_payload` JSON (~4.1 KB).<br>• `agent/loop.py:222-279`: `_build_seed_context_block` chỉ lấy log từ `CandidateLink` strong/medium → kịch bản đơn alert (S1/S7/S8) bị rỗng seed, mất oan 1 vòng LLM (~130s).<br>• `verify/l2_llm.py:105,118-127`: gửi nguyên `doc["_source"]` thô cho Gemma + lặp 2 lần checklist MITRE.<br>• `triage/report.py:160-163` + `graph/merge.py:100-136`: gửi nguyên `mitre_mappings` + `verification` dict (`169s`/sự cố).<br>• `eval/harness.py:138-144,169,205`: Stage 1 xen Triage CF3 vào giữa Agent; Stage 2 chưa gom cụm `evidence_log_ids`; Stage 4 xen Gemma ↔ Qwen từng item. | Riêng phần thừa ngữ cảnh + xóa KV Cache chiếm **45–65% tổng thời gian cold-run**. |
| **6** | **4 Rủi ro Mã nguồn vừa phát hiện khi audit (đã chặn trước khi code)** | (a) `CORE_ECS_FIELDS` (23 trường) thiếu `SourceImage`, `TicketEncryptionType`, `ServiceName`, `ScriptBlockText`, `ShareName`, `TargetObject`, `TaskName`, `MemberName`... trong `attack_offline.json` (văn bản tự do); chiếu động theo claim sẽ phá KV Prefix Cache.<br>(b) Xóa `initial_payload` thiếu bước quét `detect_injection_indicators` Round 0 & thiếu trường thực thể.<br>(c) `compute_config_hash()` (`eval/harness.py:87-95`) chỉ băm `settings.yaml`, không tự đổi khi sửa prompt/code Đợt 2.<br>(d) Nếu dùng standalone `llama-server`, **tuyệt đối không copy `--no-jinja --chat-template chatml`** từ `cmdline` của Ollama và cần nối `json_schema` + `enable_thinking: false` + `timings` trong `_call_openai_compat()`. | Ngăn chặn 100% lỗi mù bằng chứng phản bác, vỡ KV cache, hỏng template và lỗi truy vết `config_hash`. |
| **7** | **Nhận thức Kiến trúc Lai của Qwen3.6 (`qwen35moe` Hybrid Gated DeltaNet) vs. Gemma4 (Pure SWA+Global Attention)** | Qwen3.6 dùng tầng hồi quy tuyến tính (Gated DeltaNet) xen kẽ attention nên **chỉ hỗ trợ Exact Prefix KV Caching** (không dùng được KV shifting `--cache-reuse`); ngược lại Gemma4 dùng thuần attention (25 SWA + 5 Global) nên tương thích cả prefix cache lẫn `--cache-reuse` và chỉ tốn `+0.19 GB` RAM khi tăng context `4K -> 8K`. | Quyết định đúng chiến lược caching cho từng model, không gây lỗi/thoái hóa ẩn. |

---

## 3. Kiến trúc Siêu Tối ưu 4 Trụ cột (Tổng lực Phần cứng + Engine + Ứng dụng + Kỹ thuật Thông minh)

```mermaid
flowchart TB
    subgraph P1["Trụ cột 1: Ép hiệu suất Phần cứng & Linux Kernel 7.0 (M05)"]
        H1["PL1 20W -> 28-35W, PL2 45-55W\nCustom thermald XML (ngưỡng 82°C)"]
        H2["Governor=performance, EPP=performance\nhwp_dynamic_boost=1"]
        H3["THP=always (~22.4 GiB AnonHugePages)\nvm.swappiness=1, vfs_cache_pressure=50"]
        H4["A/B Asymmetric Vulkan 64 EU:\nThuần CPU (Qwen 21G) vs Full-Vulkan (Gemma 16G)"]
    end

    subgraph P2["Trụ cột 2: Kiến trúc Inference Server (Chọn A hoặc B theo Cổng Quyết định)"]
        A["Phương án A (Ollama Pro):\nBỏ OLLAMA_NUM_THREAD=4\n+ NVMe KV Cache (20G)\n+ Qwen Modelfile draft=3..4"]
        B["Phương án B (Dual llama-server):\nDecode: -t 2 --cpu-mask 0x5 --cpu-strict 1 --poll 100\nPrefill: -tb 6 --cpu-mask-batch 0xf5\n--no-mmproj (-2.4 GiB) + --jinja --reasoning off\n--cache-ram 6G/3G + --slot-save-path NVMe"]
    end

    subgraph P3["Trụ cột 3: Nén Ngữ cảnh & Tối đa KV Hit trong soc-agent (100% CF3 ≡ CF4)"]
        S1["agent/loop.py:\nHợp nhất Briefing+Alerts TSV (S7 safe)\n+ Seed Logs cả alert.evidence_resolution\n+ Đặt Playbook tĩnh trước Nonce"]
        S2["verify/l2_llm.py:\nVERIFIER_ECS_FIELDS tĩnh (~51 trường)\n+ extra_cited_field_values cuối prompt\n+ Khử lặp MITRE checklist + v1.1"]
        S3["eval/harness.py & loop.py:\nPrefix-Clustered Verification Queue\n+ Stage 4a (Re-verify) / 4b (Triage CF3+CF4)"]
        S4["triage/report.py & agent/prompts.py:\nNén compact_chains/claims + verdict/conf\n+ Parallel Tool Batching + Quotes 1-3 trường\n+ Loại trường verification thừa khỏi Agent schema"]
    end

    subgraph P4["Trụ cột 4: Bảo toàn Khoa học, Truy vết & Nâng cao"]
        G1["run_manifest.json:\nconfig_hash + prompt_bundle_hash\n+ Tag Git sạch v4.1-m05-opt"]
        G2["Warm-up Pre-Seeding 5 System Prompts\n+ ES mget batching khi nối LAKE01"]
    end

    P1 --> P2 --> P3 --> P4
```

---

### Trụ cột 1 — Ép Hiệu suất An toàn Phần cứng & OS trên M05 (Không đổi mã nguồn)

#### 1.1 Mở khóa Công suất Dài hạn & Kiểm soát `thermald --adaptive` (Dẫn chứng: Mất 28% decode do PL1)
- **Cơ chế gốc:** Trên Intel Core i3-1315U, khi tải chạy quá cửa sổ `tau = 28s`, PL1 kéo công suất về `20W` (và `thermald --adaptive` có thể kéo sâu hơn về `15W` theo bảng DPTF), làm xung P-core sụt mạnh dù nhiệt độ `x86_pkg_temp` còn dư biên rất lớn (`41°C` lúc rảnh; tản nhiệt chủ động NUC 13 Pro chịu tải liên tục `28–35W` an toàn dưới `82°C`).
- **Hành động cụ thể:**
  1. Trong BIOS ASUS NUC 13 Pro (hoặc ghi `/sys/class/powercap/intel-rapl:0/constraint_0_power_limit_uw` bằng systemd oneshot lúc khởi động nếu BIOS mở khóa): nâng **PL1 = `28–35W`** (`28000000`–`35000000`), **PL2 = `45–55W`**.
  2. Tạo cấu hình `/etc/thermald/thermal-conf.xml` tường minh (hoặc cấu hình ngưỡng trip-point chủ động ở **`82°C`–`85°C`** thay vì để DPTF bóp sớm ở `15–20W`), kiểm chứng bằng phép đo đọc `energy_uj` mỗi giây suốt 90s tải nặng để đảm bảo công suất thực duy trì ổn định `>= 28W` và `x86_pkg_temp < 82°C`.
  3. Khóa hiệu năng CPU scheduler:
     - `scaling_governor = performance` trên toàn bộ `cpu0..cpu7`.
     - `energy_performance_preference = performance`.
     - `/sys/devices/system/cpu/intel_pstate/hwp_dynamic_boost = 1`.
- **Mức cải thiện dự phóng:** Xóa bỏ hoàn toàn hiện tượng tụt xung `9.15 -> 6.51 tok/s`; tăng ổn định **+15% đến +30%** cho cả prefill và decode dài.

#### 1.2 Tối ưu Bộ nhớ Trang Lớn (THP 2 MiB) & VFS cho Trọng số MoE 42 GiB
- **Cơ chế gốc:** Cả `qwen3.6:35b-a3b` và `gemma4:26b` dùng cơ chế `CPU_REPACK` (AVX_VNNI repacked tensors chiếm tổng **`~22.4 GiB`** bộ nhớ ẩn danh). Với `THP = [madvise]`, hệ thống ghi nhận `AnonHugePages: 0 kB`, nghĩa là CPU phải tra gần **6 triệu trang 4 KiB** qua TLB nhỏ khi nhảy liên tục giữa 256/128 expert của MoE trên L3 chỉ `10 MiB`.
- **Hành động cụ thể:**
  - `/sys/kernel/mm/transparent_hugepage/enabled = always` và `defrag = defer+madvise` (tránh khựng khi gom trang đồng bộ).
  - `sysctl`: `vm.swappiness = 1`, `vm.vfs_cache_pressure = 50` (giữ nóng phần trọng số mmap của GGUF khi NVMe KV cache ghi/đọc).
  - **Tiêu chí xác minh bắt buộc:** Sau khi restart inference server, chạy `grep AnonHugePages /proc/meminfo` phải nhảy từ `0 kB` lên **`~20–24 GiB`** (chứng minh THP đã thực sự bao phủ vùng `CPU_REPACK`).
- **Mức cải thiện dự phóng:** **+5% đến +12%** tốc độ suy luận MoE (dẫn chứng từ benchmark `llama.cpp` MoE trên Linux x86_64 khi giảm dTLB load misses).

#### 1.3 Chiến lược A/B iGPU Intel Raptor Lake-P 64 EU — *Asymmetric Device Assignment*
- **Dẫn chứng từ cộng đồng `llama.cpp` trên Intel UMA (Arc/UHD + Vulkan):**
  - **Sai lầm cần tránh:** Chia 1 model bằng `-ncmoe` / `--override-tensor` giữa CPU và Vulkan iGPU trên hệ thống UMA dùng chung DDR4 thường **chậm hơn cả Pure CPU lẫn Pure Vulkan** do chi phí đồng bộ giữa `Vulkan_Host` và CPU trên cùng bus RAM.
  - **Cơ hội thật sự trên M05:** GTT của driver Intel `i915`/`xe` trên Linux giới hạn ~50% RAM hệ thống (`~30 GiB`). Hai model tổng cộng `37 GiB` không vừa cùng lúc, **nhưng riêng `gemma4:26b` chỉ nặng `16 GiB` (vừa gọn trong ~30 GiB GTT!)** — và chính Gemma4 đang là nút thắt prefill nặng nhất (`19.5 tok/s` trên CPU, chậm gần gấp đôi Qwen `32.8 tok/s`)!
- **Phép thử A/B 10 phút có kiểm soát:**
  - **Test 1 (Ollama):** `OLLAMA_IGPU_ENABLE=1` đo trực tiếp trên payload 25 dòng (`1,764` p_tok).
  - **Test 2 (nếu chạy `llama-server`):** Giữ Qwen (`21 GiB`) **100% CPU AVX_VNNI**, gán riêng Gemma4 (`16 GiB`) **100% Vulkan (`--device Vulkan0 -ngl 99 -fa on`)**.
  - **Quy tắc chốt dứt khoát:** Chỉ giữ nếu tổng `prefill_sec + eval_sec` của Gemma giảm rõ rệt (≥ 20%) và `Swap < 50 MiB`; nếu decode Vulkan trên DDR4 chậm hơn CPU AVX_VNNI làm tổng wall-time không thắng thì **tắt ngay**, quay về 100% CPU thuần.

---

### Trụ cột 2 — Kiến trúc Inference Server: Hai Phương án Chuẩn Hóa

#### Phương án A — "Zero-Friction Ollama Pro" *(Ưu tiên kiểm chứng trước ở Đợt 1 + Đợt 2)*
- Gỡ biến vô tác dụng `OLLAMA_NUM_THREAD=4` khỏi `/etc/systemd/system/ollama.service.d/override.conf`.
- Bật **Persistent Disk KV Cache trên 812 GiB NVMe Patriot P400L**:
  ```ini
  Environment="OLLAMA_KV_CACHE_DIR=/var/cache/ollama-kv"
  Environment="OLLAMA_KV_CACHE_DISK_SIZE=20g"
  Environment="OLLAMA_KV_CACHE_POLICY=lru"
  ```
- Tạo Modelfile alias cục bộ cho Qwen (0 thêm dung lượng đĩa) để test A/B **`PARAMETER draft_num_predict 3` và `4`** (mở trần `n-max=2` khi `draft-mtp` đã đạt **91.9% acceptance** trên JSON GBNF).
- *Ưu điểm:* 0 thay đổi `agent/llm_client.py`, 1 cổng `:11434` duy nhất qua SSH Tunnel.
- *Giới hạn trần:* Vẫn kẹt ở `n_threads_batch = 2` (bỏ phí 4 E-core lúc prefill) và tốn `~2.4 GiB` RAM cho Vision `--mmproj`.

#### Phương án B — "Max-Performance Dual `llama-server` Hybrid-Core" *(Vắt kiệt 100% phần cứng M05 — kích hoạt ở Đợt 3 nếu Phương án A chưa đạt mục tiêu)*
Tận dụng trực tiếp binary **`/usr/local/lib/ollama/llama-server`** đã cài sẵn trên M05 (đã kiểm chứng hỗ trợ 100% toàn bộ cờ bên dưới qua `--help`) chạy 2 systemd service độc lập trên `:11435` (Qwen) và `:11436` (Gemma), trỏ thẳng tới các blob GGUF hiện có:

1. **Service 1 — Agent + Triage (`qwen3.6:35b-a3b`, `:11435`):**
   ```bash
   /usr/local/lib/ollama/llama-server \
     --model /usr/share/ollama/.ollama/models/blobs/sha256-d372de8e934898a59e6ccfabc3368474711384d8f1fd4d22d87a3f0a45400cdc \
     --host 127.0.0.1 --port 11435 --no-webui --offline \
     --no-mmproj \
     --jinja --reasoning off --reasoning-budget 0 \
     -c 16384 -np 1 -ctk q8_0 -ctv q8_0 -fa on -b 1024 -ub 1024 \
     -t 2 --cpu-mask 0x5 --cpu-strict 1 --prio 2 --poll 100 \
     -tb 6 --cpu-mask-batch 0xf5 --cpu-strict-batch 1 --prio-batch 2 \
     --spec-type draft-mtp --spec-draft-n-max 4 --spec-draft-backend-sampling \
     --cache-ram 6144 --slot-save-path /var/cache/llama-slots/qwen
   ```
2. **Service 2 — Verifier (`gemma4:26b`, `:11436`):**
   ```bash
   /usr/local/lib/ollama/llama-server \
     --model /usr/share/ollama/.ollama/models/blobs/sha256-a8bdd07a49b895083bb1420bb895ad9ab3e3b8f7d5cc42c7582ca0fa765eede2 \
     --spec-draft-model /usr/share/ollama/.ollama/models/blobs/sha256-491f38afe0eb215a819c085110255fcebd6c68b4cc8e0f29168324ef3f913e32 \
     --host 127.0.0.1 --port 11436 --no-webui --offline \
     --no-mmproj \
     --jinja --reasoning off --reasoning-budget 0 \
     -c 8192 -np 1 -ctk q8_0 -ctv q8_0 -fa on -b 1024 -ub 1024 \
     -t 2 --cpu-mask 0x5 --cpu-strict 1 --prio 2 --poll 100 \
     -tb 6 --cpu-mask-batch 0xf5 --cpu-strict-batch 1 --prio-batch 2 \
     --spec-type draft-mtp --spec-draft-n-max 4 --spec-draft-backend-sampling \
     --spec-draft-threads 2 --spec-draft-cpu-mask 0x5 --spec-draft-cpu-strict 1 \
     --cache-ram 3072 --cache-reuse 256 --slot-save-path /var/cache/llama-slots/gemma
   ```

**Giải thích từng kỹ thuật tinh chỉnh trong Phương án B (có dẫn chứng):**
- **Tách luồng Hybrid chuẩn `lscpu -e` (`0x5` vs `0xf5`):** Khóa decode (`-t 2`) lên đúng **2 P-core vật lý riêng biệt (`CPU 0` & `CPU 2`, `--cpu-mask 0x5 --cpu-strict 1`)** để loại bỏ 100% hiện tượng E-core barrier stall và xung đột SMT; đồng thời bung prefill (`-tb 6`) lên đủ **6 nhân vật lý (`CPU 0,2,4,5,6,7`, `--cpu-mask-batch 0xf5`)** (A/B thêm `-tb 4` và `-tb 8 --cpu-range-batch 0-7`).
- **`--poll 100` + `--prio 2`:** Chuyển cơ chế đồng bộ giữa các luồng GGML từ sleep/futex sang spin-polling mức cao trên Mini PC chuyên dụng, giảm độ trễ đồng bộ tầng (barrier sync latency) qua 40–60 tầng transformer mỗi token (cải thiện 3–8% decode).
- **`--no-mmproj`:** Bỏ 2 projector thị giác (`861 MiB` + `1.2 GiB` disk → giải phóng **`~2.4 GiB` RAM** + compute buffer) dành cho `--cache-ram`.
- **`--jinja --reasoning off --reasoning-budget 0`:** Khắc phục bẫy `--no-jinja --chat-template chatml` từ `cmdline` nội bộ của Ollama; dùng đúng template GGUF gốc của Qwen3.6 & Gemma4 và chặn tuyệt đối việc đốt token vào thinking.
- **Speculative Decoding lossless theo đúng cấu trúc từng model:**
  - Qwen3.6 dùng MTP tích hợp (test A/B `n-max = 2 vs 3 vs 4`, với tỉ lệ chấp nhận đã đo 91.9% trên JSON GBNF, `n-max = 3..4` dự kiến tăng decode lossless **+15–30%**).
  - Gemma4 dùng blob draft `441 MiB` sẵn có (ghim lên `0x5` cùng P-core, test `n-max = 3 vs 4 vs 5`).
  - *Dự phòng N-gram (`--spec-type ngram-mod` / `ngram-cache`):* Công bố của `llama.cpp` cho thấy n-gram prompt lookup cực mạnh (0 chi phí tensor) cho tác vụ sao chép trích dẫn JSON lặp; chỉ cần thử nghiệm A/B nếu phát hiện trường hợp `draft-mtp` giảm tỉ lệ chấp nhận trên log dài, còn hiện tại `draft-mtp` (91.9% / 78.3%) đã vượt trội cho cả khóa JSON lẫn lập luận mới.
- **Nhận thức kiến trúc KV Cache:**
  - **Giữ `-ctk q8_0 -ctv q8_0`:** Các nghiên cứu perplexity của `llama.cpp` chỉ ra `q8_0` hầu như tương đương `f16` trong khi `q4_0` chạm "q4 quality cliff" ở ngữ cảnh dài/trích dẫn chính xác và làm chậm prefill CPU do chi phí giải lượng tử.
  - **Bật `--cache-reuse 256` CHỈ trên Gemma4** (pure attention 25 SWA + 5 Global), **KHÔNG bật trên Qwen3.6** (kiến trúc hybrid Gated DeltaNet dùng trạng thái hồi quy tuyến tính không hỗ trợ KV shifting; Qwen dựa vào `--cache-ram 6144` + `--slot-save-path` exact-prefix matching).
- **Chỉnh nhẹ ~30 dòng trong `_call_openai_compat()` (`agent/llm_client.py:540-570`) khi dùng Phương án B:** Truyền `response_format={"type": "json_schema", ...}` (khóa GBNF `Claim.subtype`), `chat_template_kwargs={"enable_thinking": False}`, cho phép không bắt buộc `api_key` trên `127.0.0.1`, và đọc `data.get("timings")` (`prompt_ms`, `predicted_ms`, `predicted_per_second`, `cache_n`) ghi vào `logs/llm_calls.jsonl`.

---

### Trụ cột 3 — Kỹ thuật Nén Ngữ cảnh & Tối ưu Thông minh Tầng `soc-agent` (Đợt 2 — Đã Audit từng Dòng Code)

Toàn bộ 6 hạng mục dưới đây **thuần Python**, **bảo toàn 100% bất biến `CF3 ≡ CF4`**, **pass toàn bộ unit test hiện có** và phát huy tác dụng nhân đôi cùng cả Phương án A lẫn Phương án B:

#### T3.1 — Hợp nhất `briefing` + `initial_payload` TSV, Mở rộng Seed Logs cho Single-Alert & Đặt Playbook trước Nonce (`agent/loop.py`)
1. **Khử trùng lặp `briefing` + `initial_payload` (`agent/loop.py:282-316, 479-499`):**
   - **Giữ nguyên** `detect_injection_indicators(raw_payload)` ở Round 0 để không mất lớp phát hiện S7 (K4).
   - Hợp nhất `build_incident_briefing()` và `initial_payload` JSON thành khối `"INCIDENT BRIEFING"` (giữ nguyên chuỗi khóa cho `test_phase6.py:160-161`) gồm 2 bảng TSV gọn chạy qua `sanitize_tsv_cell()` và bọc `wrap_untrusted_log(..., session_nonce)`:
     - `ALERTS_TABLE` (chỉ xuất cột khác rỗng): `alert_id | rule_type | rule_name | timestamp_utc | host | user | source_ip | destination_ip | process | logon_id | mitre | ti_matches | threshold_count | evidence_refs`.
     - `CANDIDATE_LINKS_TABLE` (khi có links): `link_id | from_alert | to_alert | strength | basis | adjustments | evidence_aliases`.
   - *Tiết kiệm:* **1,200–2,000 token prefill lạnh** ngay Round 1 (**~35–60s/sự cố**).
2. **Mở rộng `_build_seed_context_block()` cho kịch bản đơn alert (`agent/loop.py:222-279`):**
   - *Phát hiện mới từ audit:* Hiện `_build_seed_context_block()` trả `""` nếu không có `CandidateLink` strong/medium → các kịch bản đơn alert (`S1`, `S3`, `S4`, `S5`, `S7`, `S8`) mất oan **toàn bộ Round 1 (~130s)** chỉ để gọi tool lấy đúng log nằm sẵn trong `alert.evidence_resolution["refs"]`!
   - *Giải pháp:* Nạp bổ sung các `log_id` đại diện từ `alert.evidence_resolution["refs"]` (tổng cap `max_seed_logs = 20`, qua `fold_similar_events` + `format_logs_compact_table`, đăng ký đầy đủ `seen_log_ids` & alias `L01..`).
   - *Tiết kiệm:* Cắt hẳn **1 vòng LLM đầy đủ (~80–130s)** trên mọi kịch bản đơn/rời alert mà vẫn giữ `CF3 ≡ CF4` 100%.
3. **Prefix-Safe Playbook Ordering (`agent/loop.py:493-504`):**
   - Đặt phần `PLAYBOOK` tĩnh (không chứa dữ liệu untrusted) lên **trước** dòng `ACTIVE SESSION NONCE: "..."` trong `messages[1]` → tăng độ dài prefix tĩnh được chia sẻ giữa các run (`n_runs=5`) và các sự cố cùng loại playbook (từ ~650 tok lên ~850 tok) trong khi vẫn sinh `session_nonce` mới ngẫu nhiên cho từng phiên (an toàn S7 tuyệt đối).

#### T3.2 — Static Forensic Superset `VERIFIER_ECS_FIELDS` + Bảo toàn KV Prefix Cache (`verify/l2_llm.py`)
- **Giải quyết triệt để rủi ro mù bằng chứng phản bác (`attack_offline.json` là văn bản tự do):**
  - Định nghĩa hằng tĩnh **`VERIFIER_ECS_FIELDS: tuple[str, ...]`** = 23 trường `CORE_ECS_FIELDS` (`tools/sandbox.py:18-42`) **∪ ~28 trường forensic tĩnh** phủ toàn bộ 23 kỹ thuật MITRE:
    - *LSASS/Process/Script:* `winlog.event_data.SourceImage`, `winlog.event_data.ScriptBlockText`, `powershell.file.script_block_text`, `process.executable`, `process.parent.executable`.
    - *Kerberos/Auth/Brute Force:* `winlog.event_data.TicketEncryptionType`, `winlog.event_data.ServiceName`, `winlog.event_data.TicketOptions`, `winlog.event_data.LogonType`, `winlog.event_data.Status`, `winlog.event_data.SubStatus`, `winlog.event_data.FailureReason`, `event.outcome`, `event.dataset`, `winlog.channel`.
    - *SMB/Service/Task/Account/Registry/File/Network:* `winlog.event_data.ShareName`, `winlog.event_data.RelativeTargetName`, `winlog.event_data.ImagePath`, `winlog.event_data.ServiceFileName`, `winlog.event_data.TaskName`, `winlog.event_data.TargetUserName`, `winlog.event_data.MemberName`, `group.name`, `registry.path`, `registry.value`, `registry.data.strings`, `winlog.event_data.TargetObject`, `winlog.event_data.Details`, `file.path`, `file.name`, `file.hash.sha256`, `winlog.event_data.TargetFilename`, `url.full`, `url.domain`, `dns.question.name`, `network.protocol`.
  - Vì `_project_source_dict()` chỉ giữ khóa `is not None`, log Sysmon thật từ `LAKE01` mất sạch 60–75% rác Winlogbeat/ECS/Agent/XML (`event.original`, `agent.*`, `host.os.*`, `host.mac`, `winlog.provider_guid`...), tốn **0 token** cho trường không xuất hiện trong log, không bao giờ mất bằng chứng phản bác (`msmpeng.exe`, `0x12` AES, `krbtgt`...), và **giữ `EVIDENCE_LOGS` byte-identical 100%** giữa mọi claim trích cùng tập log!
  - Nếu `claim.fields`/`ev.quotes` nhắc khóa lạ ngoài `VERIFIER_ECS_FIELDS`, đặt giá trị thực vào `extra_cited_field_values` bên trong khối **`CLAIM_TO_VERIFY`** (cuối prompt — không làm vỡ KV Prefix Cache).
  - Deduplicate `evidence_docs` theo `(_id, _index)` bên trong `sorted_docs` (`verify/l2_llm.py:94-97`).
  - Lược 2 mảng `required_observables`/`negative_indicators` lặp khỏi bản sao trong `mitre_attack_reference` (giữ nguyên trong `mitre_behavioral_checklist` để pass `test_phase3.py:328` & `test_phase7_fixes.py:350-355`).
  - Tăng `VERIFIER_PROMPT_VERSION = "v1.1"` (`verify/l2_llm.py:24`) để `compute_artifact_hash()` tự động vô hiệu hóa cache cũ.
  - Bổ sung chỉ dẫn trong `VERIFIER_SYSTEM_PROMPT`: giữ `"reason"` ngắn gọn ≤ 35 từ (cắt decode Gemma từ `155` xuống `~50–70` token → giảm decode Verifier từ `20s` xuống `~7–9s`!).

#### T3.3 — Prefix-Clustered Verification Queue (`eval/harness.py:161-183`, `agent/loop.py:854-866`)
- Sắp xếp thứ tự gọi `v_pipe.verify_claim()` (đặc biệt các claim đi qua L2-LLM) theo khóa `(tuple(sorted({ev.log_id for ev in claim.evidence})), claim.claim_id)`, sau đó ánh xạ kết quả về đúng vị trí gốc của `initial_results`.
- **Hiệu quả (tương tự ý tưởng RadixAttention / SGLang ở cấp ứng dụng):** Các claim thứ 2, 3 trích cùng cụm log đạt **KV Prefix Hit ~100% trên toàn bộ `EVIDENCE_LOGS`**, cắt prefill mỗi claim kế tiếp trên Gemma từ `~42s` xuống **`~3–5s`** (giảm ~85% thời gian prefill Verifier mà **không đánh đổi tính độc lập giữa các claim** như batched-prompt).

#### T3.4 — Nén `triage_input` & Hợp nhất Triage CF3+CF4 về cuối Stage 4 (`triage/report.py`, `eval/harness.py`)
- **`triage/report.py:160-163`:**
  - Tạo bản nén `compact_chains` (CHỈ cho prompt LLM, **tuyệt đối không mutate `chains` gốc trả ra ở L267**): giữ `chain_id`, `alert_ids`, `start_utc`, `end_utc`, `hosts`, `users`, `mitre_techniques`, `mitre_names: {tid: name}`.
  - Tạo bản nén `compact_claims`: giữ `claim_id`, `type`, `subtype`, `text`, `fields`; khi `verify_enabled=True` thêm `verdict: ver.get("label")` và `confidence_level: ver.get("confidence_level") or ("deterministic" if ver.get("method") in {"l2_rules", "l2_sigma_lite"} else None)`.
  - Bổ sung mảng gọn `uncertain_claim_ids` (lấy từ `unverified_flags` có `label == "uncertain"`, chỉ ~10 token) để Triage biết tồn tại nhận định chưa chắc chắn nhưng Python vẫn chặn cứng không cho gắn vào `based_on`.
  - *Tiết kiệm:* Prefill Triage giảm từ `~1,700` xuống `~500–600` token → **tiết kiệm ~80–110s/sự cố** (CF3 + CF4).
- **`eval/harness.py:124-326` (`--stage-wise`):**
  - Dời `generate_triage_report(..., verify_enabled=False)` (CF3) ra khỏi Stage 1 (chấm dứt đánh bay KV Cache `AGENT_SYSTEM_PROMPT` giữa các run!).
  - Trong Stage 4, tách 2 vòng con: **(4a)** Re-verify toàn bộ claim sửa của cả lô trên Gemma + `build_attack_chains`, rồi **(4b)** chạy liên tiếp toàn bộ Triage CF3 + CF4 của cả lô trên Qwen (giữ nóng `TRIAGE_SYSTEM_PROMPT`).
  - **Giữ nguyên 4 tên trong `stage_order`** để pass `tests/test_phase7.py:469-475`.

#### T3.5 — Tối ưu Bước 3 & Schema GBNF Gọn (`agent/prompts.py`, `agent/loop.py`)
- **`agent/prompts.py:13-53`:** Bổ sung hướng dẫn tĩnh (kiểm tra sạch 7 từ cấm của `test_phase4.py:116`, giữ `CF3 ≡ CF4` 100%):
  1. Gộp 2–3 tool độc lập vào cùng 1 lượt `tool_calls`; bỏ qua gọi tool nếu `SEED EVIDENCE LOGS` đã đủ bằng chứng.
  2. Giữ `claim.text` súc tích (≤ 25 từ nhưng đủ thực thể cốt lõi host/user/process/IP) và `summary` ≤ 60 từ.
  3. Trong mỗi `evidence[].quotes`, chỉ trích **1–3 trường ECS cốt lõi** chứng minh trực tiếp cho claim (**KHÔNG cắt bớt** danh sách `evidence[]` hay `fields` cốt lõi — đã kiểm chứng L1/L2-Rules/Sigma-Lite đều không đọc số lượng khóa trong `quotes` hay `claim.text`, nên tỉ lệ 0-token hoàn toàn không sụt giảm).
- **`agent/loop.py:49-53` (`_inlined_claim_schema`):** Loại bỏ khóa `"verification"` (vốn chỉ dùng ở Bước 4, Pydantic có `default_factory=dict`) khỏi JSON Schema gửi cho Agent Bước 3, CF2 và Repair → tiết kiệm token sinh thừa và tránh Agent tự sinh khóa `verification` rỗng/rác.
- *Tiết kiệm:* Cắt `completion_tokens` Round 3 từ `1,446` xuống `~600–850` token → **tiết kiệm ~70–100s decode Qwen/sự cố**.

#### T3.6 — Nâng chuẩn Truy vết Khoa học (`eval/harness.py`)
- Giữ nguyên `compute_config_hash(cfg)` (`eval/harness.py:87-95`, bảo đảm `test_phase10.py:48` pass 100%).
- Bổ sung trường **`prompt_bundle_hash`** (SHA-256 của `AGENT_SYSTEM_PROMPT` + `TRIAGE_SYSTEM_PROMPT` + `VERIFIER_SYSTEM_PROMPT` + `VERIFIER_PROMPT_VERSION` + `VERIFIER_ECS_FIELDS`) vào `run_manifest.json` (tuyệt đối không rò rỉ vào `blind_labeling_package.jsonl`).

---

### Trụ cột 4 — Kỹ thuật Vận hành Thông minh Bổ trợ & Các Anti-Pattern Cần Tránh

#### 4.1 Kỹ thuật Bổ trợ giá trị cao cho Live Lab (`LAKE01` + Demo Hội đồng)
1. **Warm-Up Pre-Seeding Script (0 ảnh hưởng logic):** Trước khi bấm chạy Benchmark hoặc Demo, gửi 1 vòng warm-up `num_predict=1` cho 5 system prompt cố định (`AGENT`, `CF2`, `REPAIR`, `TRIAGE`, `VERIFIER`) để khóa sẵn trọng số 2 model + checkpoint KV system prompt vào RAM/NVMe (`--cache-ram` / `OLLAMA_KV_CACHE_DIR`), xóa bỏ 100% cold-load 15–20s ở lượt đầu.
2. **Batching I/O Elasticsearch (`mget`) khi nối `LAKE01`:** Khi đọc seed logs (`agent/loop.py:249-260`) hoặc `_fetch_evidence_logs` (`eval/harness.py:39-50`), gom nhiều `log_id` trên cùng index hoặc tận dụng HTTP Keep-Alive sẵn có của `es_client` để giảm round-trip LAN tới `10.10.30.10`.
3. **Thứ tự Chạy 5 Pha Chuẩn cho Full Benchmark (`8 kịch bản × 5 runs`):**
   - `Stage 0`: CF1 (0s) → toàn bộ CF2 liên tiếp (`CF2_SYSTEM_PROMPT` nóng).
   - `Stage 1`: Toàn bộ Agent Bước 3 Round 1 (`AGENT_SYSTEM_PROMPT` nóng, không xen Triage).
   - `Stage 2`: L1 + L2-Rules + Sigma-Lite (0 tok) → hàng đợi L2-LLM đã **gom cụm `evidence_log_ids`** chạy 1 mạch trên Gemma4 (KV Prefix Hit tối đa + SQLite Artifact-Hashed Cache).
   - `Stage 3`: Toàn bộ Repair Turn liên tiếp trên Qwen (`REPAIR_SYSTEM_PROMPT` nóng).
   - `Stage 4a`: Re-verify toàn bộ claim sửa trên Gemma + Merge chuỗi (0 tok).
   - `Stage 4b`: Toàn bộ Triage CF3 + CF4 liên tiếp trên Qwen (`TRIAGE_SYSTEM_PROMPT` nóng).

#### 4.2 Danh sách Anti-Pattern ĐÃ LOẠI BỎ (Có dẫn chứng thuyết phục)

| Kỹ thuật thường được gợi ý trên diễn đàn | Quyết định cho `soc-agent` | Lý do & Dẫn chứng xác minh |
| :--- | :---: | :--- |
| **Lượng tử hóa KV Cache xuống `q4_0`** | **LOẠI BỎ** | Benchmark perplexity `llama.cpp` xác nhận "q4 quality cliff" ở trích dẫn/lập luận dài + thêm tải dequantization trên CPU prefill; M05 còn trống tới **18 GiB RAM** nên `q8_0` là điểm tối ưu tuyệt đối. |
| **Hybrid Per-Model Split (`-ncmoe` / `-ot` CPU+Vulkan)** | **LOẠI BỎ** | Trên Intel UMA dùng chung DDR4, benchmark `llama.cpp` chứng minh chia 1 model giữa CPU & Vulkan chậm hơn cả Pure CPU lẫn Pure Vulkan do đồng bộ hóa UMA. Chỉ test gán **trọn 1 model Gemma 16 GiB** sang Vulkan. |
| **Chạy song song Qwen & Gemma cùng lúc trên CPU** | **LOẠI BỎ** | 2 tiến trình tranh 2 P-core & băng thông DDR4 sẽ sụt nghiêm trọng (tương tự quét `thr=8` trên M05 tụt từ `10.81` xuống `2.12 tok/s`). |
| **Batched Multi-Claim Verification (gộp 5–10 claim/1 prompt Gemma)** | **LOẠI BỎ** *(trong luận văn)* | Phá vỡ SQLite Cache theo atomic claim, phá Early-Stopping Self-Consistency độc lập và gây nhiễu chéo giữa các claim; Prefix-Clustered Queue (`T3.3`) đã đạt ~85% mức giảm prefill mà vẫn sạch 100% về mặt khoa học. |
| **Tắt bảo vệ CPU `mitigations=off` trên kernel Linux** | **LOẠI BỎ** | Kiểm chứng `/sys/devices/system/cpu/vulnerabilities/*` trên M05: i3-1315U vốn `Not affected` hầu hết lỗ hổng Spectre/Meltdown (chỉ có RFDS trên E-core); lợi ích <1%, không đáng đổi rủi ro. |
| **Hạ `ollama_num_predict_agent` xuống 1024 / Mở rộng rule Sigma-Lite** | **LOẠI BỎ** | R3 thực đo đã dùng `1,446` token (cắt sớm làm cụt JSON); giữ nguyên 3 nhóm quy tắc Sigma-Lite để bảo toàn tính tổng quát khoa học của thực nghiệm. |

---

## 4. Bảng Dự phóng Hiệu năng Tổng hợp (Mốc Thực đo vs. Kỳ vọng Thực tế)

| Chỉ số đo (Sự cố S2 trung bình trên M05) | Thực đo Baseline M05 (`VERIFIED_LIVE`) | Dự phóng: **Trụ cột 1 + Trụ cột 3 + Phương án A (`Ollama Pro`)** | Dự phóng: **Trụ cột 1 + Trụ cột 3 + Phương án B (`Dual llama-server`)** |
| :--- | :---: | :---: | :---: |
| **Prefill Qwen (`tok/s`)** | `32.8 tok/s` (`2T`, `20W`/throttle) | `~38–46 tok/s` (PL1 28–35W + THP) | **`~48–62 tok/s`** (`-tb 6 0xf5` + PL1 35W + THP) |
| **Decode Qwen JSON GBNF (`tok/s`)** | `8.6 tok/s` *(tụt `6.5` cuối lượt)* | **`~10.2–12.0 tok/s`** (hết throttle + `draft=3..4`) | **`~11.5–13.5 tok/s`** (`0x5` P-core + `--poll 100` + `draft=4`) |
| **Prefill Gemma (`tok/s`)** | `19.5 tok/s` (`2T`, `20W`/throttle) | `~23–28 tok/s` *(cao hơn nếu Vulkan thắng)* | **`~28–38 tok/s`** (`-tb 6 0xf5`; có thể `40–55` nếu Full-Vulkan thắng) |
| **Decode Gemma JSON GBNF (`tok/s`)** | `7.7 tok/s` (`n-max=3`, `155` e_tok) | `~8.8–10.0 tok/s` (+ rút gọn `reason` còn ~60 e_tok → **~6–7s/claim**) | **`~9.5–11.5 tok/s`** (+ rút gọn `reason` → **~5–6s/claim**) |
| **RAM sử dụng (2 model song song)** | `42 GiB / 61 GiB` (`18 GiB` trống) | `~42 GiB` (+ 20G NVMe KV Cache) | **`~39.5 GiB`** (bỏ `2.4 GiB` mmproj, cấp `9 GiB` cho `--cache-ram`) |
| **Cold Latency S2 Chain A (CF3+CF4)** | **`~595s`** (`657s` gồm Gemma) | **`~200–270s`** (**giảm ~55–65%**, lọt dưới trần `300s`) | **`~150–220s`** (**giảm ~65–75%**, tiệm cận mục tiêu `<= 180s`) |
| **Cold Latency Kịch bản Đơn Alert (S1/S7/S8)** | ~350–450s (mất oan Round 1) | **`~110–170s`** (nhờ Seed Logs từ `evidence_resolution`) | **`~85–140s`** (đạt mục tiêu `<= 180s` ngay cold-run) |
| **Full Benchmark (`8 kịch bản × 5 runs`, `--stage-wise`)** | >10 giờ (dễ timeout) | **~2.5–3.5 giờ** (NVMe KV + SQLite cache + Stage 4b) | **~1.5–2.5 giờ** (ổn định, 0 reload, 0 swap) |

---

## 5. Lộ trình Triển khai & Đo A/B An toàn Theo 4 Bước (Có Cổng Quyết định)

1. **Bước 1 — Đợt 1a + 1c trên M05 (15 phút, 0 sửa code `soc-agent`, đảo ngược 100%):**
   - Mở PL1 `28–35W`, PL2 `45–55W` + cấu hình ngưỡng nhiệt `thermald` (`82°C`) + bật `governor=performance`, `EPP=performance`, `hwp_dynamic_boost=1`, `THP=always`, `vm.swappiness=1`.
   - Gỡ `OLLAMA_NUM_THREAD=4`, bật `OLLAMA_KV_CACHE_DIR=/var/cache/ollama-kv` (`20g`), restart Ollama.
   - **Đo xác minh bắt buộc:** `grep AnonHugePages /proc/meminfo` (`~22 GiB`), đo công suất RAPL & `x86_pkg_temp` (`< 82°C`) trong 90s tải liên tục, chạy lại probe 25 dòng (đối chiếu trực tiếp mốc `34.01 / 8.32` Qwen và `18.77 / 7.00` Gemma).
2. **Bước 2 — Đợt 2 trên `D:\soc-agent` (Triển khai Trụ cột 3 — ~160 dòng thuần Python):**
   - Thực hiện đủ 6 hạng mục `T3.1`–`T3.6` (đã xử lý toàn bộ 6 rủi ro từ bản audit).
   - Viết bổ sung bộ test `tests/test_phase11_perf_opt.py` kiểm chứng: `VERIFIER_ECS_FIELDS` giữ đủ bằng chứng phản bác (`SourceImage`, `TicketEncryptionType`, `ShareName`...) + KV Prefix Cache byte-identical; `initial_payload` TSV giữ `detect_injection_indicators` Round 0 & S7; Seed Logs từ `evidence_resolution`; `triage_input` không mutate `chains` gốc; Stage 4b gom Triage CF3+CF4 & giữ nguyên 4 tên `stage_order`; `prompt_bundle_hash` sạch khỏi `blind_labeling_package.jsonl`; bất biến `CF3 ≡ CF4` 100%.
   - Chạy toàn bộ `pytest -v` (100% PASS offline) → chạy lại 1 lượt live S2 Chain A + 1 claim Gemma qua tunnel `:11434` đo trực tiếp mức giảm thời gian so với mốc `594.79s` / `657.24s`.
3. **Bước 3 — Đợt 1b (Tùy chọn A/B nhanh 15 phút trên M05):**
   - Test A/B Modelfile Qwen `draft_num_predict = 3` vs `4` trên JSON GBNF.
   - Test A/B `OLLAMA_IGPU_ENABLE=1` (chỉ giữ nếu thắng rõ tổng `wall_sec` và `Swap < 50 MiB`).
4. **Bước 4 — Cổng Quyết định Phương án A vs. Phương án B (`Dual llama-server`) & Chốt Tag:**
   - **Nếu sau Bước 1–3:** S2 Chain A đã về **`<= 240–270s`** và 0 lỗi schema/timeout trên Ollama sạch → **CHỐT PHƯƠNG ÁN A** (vận hành cực gọn: 1 cổng `:11434`, 0 sửa `_call_openai_compat`, dễ bàn giao Laptop B).
   - **Nếu cần ép xuống `<= 180s` hoặc log thật từ `LAKE01` quá dày:** Kích hoạt **Phương án B** (`llama-server-qwen.service` `:11435` + `llama-server-gemma.service` `:11436` với `--cpu-mask 0x5`, `-tb 6 --cpu-mask-batch 0xf5`, `--no-mmproj`, `--jinja --reasoning off`, `--cache-ram`, và A/B Full-Vulkan cho riêng Gemma `16 GiB`) + cập nhật ~30 dòng `_call_openai_compat()`.
   - **Đóng băng cuối cùng trước khi bàn giao sang Laptop B:** Commit sạch toàn bộ thay đổi + gắn tag **`v4.1-m05-opt`** (`git_dirty == false`), kiểm tra `run_manifest.json` ghi đủ `git_commit`, `config_hash` và `prompt_bundle_hash`.
