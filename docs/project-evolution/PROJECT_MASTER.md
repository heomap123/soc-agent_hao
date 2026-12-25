# PROJECT MASTER — `soc-agent` (IAP491 — FPTU — Nhóm 05)

> **Vai trò tài liệu:** Chuẩn định hướng tổng thể của dự án `soc-agent` từ mốc V2 → V4 trở đi.  
> **Nguồn đối chiếu:** `docs/project-evolution/handoffs/PROJECT_HANDOFF_CONTEXT_V4.md` và mã nguồn hiện hành tại `d:/soc-agent/`.

---

## 1. Mục tiêu Đồ án Tốt nghiệp (IAP491)

Dự án **`soc-agent`** xây dựng một SOC AI Agent thuần Python có khả năng điều tra cảnh báo bảo mật, dựng chuỗi tấn công (attack chain) và đề xuất phản ứng SOAR an toàn. Hệ thống tập trung giải quyết 4 bài toán cốt lõi của LLM Agent trong SOC:

1. **Ảo giác (Hallucination):** Ngăn chặn việc bịa mã log (`log_id`), trích dẫn sai giá trị trường ECS, hoặc suy diễn kỹ thuật MITRE ATT&CK vượt quá bằng chứng log thực tế.
2. **Ghép nhầm chuỗi tấn công (False Merge):** Tách bạch chính xác các cuộc tấn công diễn ra đồng thời trong cùng cửa sổ thời gian và cùng đi qua máy chủ dùng chung (`srv01`, `dc01`) — điển hình là kịch bản S2.
3. **Phòng thủ Prompt Injection qua log (S7):** Vô hiệu hóa các payload giả mạo lệnh hệ thống ẩn trong `process.command_line`, tên tệp hoặc dữ liệu mạng nhằm ép Agent bỏ qua cảnh báo hoặc gọi công cụ trái phép.
4. **Hiệu năng trên phần cứng Local CPU-only:** Tối ưu ngữ cảnh, bộ nhớ đệm KV/SQLite và cơ chế xác minh 0-token để vận hành khả thi trên Mini PC không có GPU rời.

Giải pháp tổng thể kết hợp: **Liên kết cảnh báo dựa trên bằng chứng (Evidence-Based Alert Correlation)** + **Kiểm chứng bằng chứng hai lớp Neuro-Symbolic (`L1` + `L2-Rules` + `Sigma-Lite` + `L2-LLM` + Single-Pass Repair)** + **Phòng thủ Prompt Injection 3 lớp** + **SOAR 3 bậc có Human-in-the-Loop & Rollback**.

---

## 2. Hạ tầng Triển khai Vật lý

| Máy / Nút | Thông số & IP | Vai trò & Thành phần chính |
| :--- | :--- | :--- |
| **Máy A (Enterprise Lab)** | 32 GB RAM | Mạng doanh nghiệp mô phỏng: `NET01` (router / `nftables` / Suricata), `DC01` (`10.10.10.10`, Active Directory), `SRV01` (`10.10.10.20`, shared server), `WS01` (`10.10.20.11`), `WS02` (`10.10.20.12`), `ATK01` (`10.10.40.10`, attacker). |
| **Máy B — VM `LAKE01`** | `10.10.30.10` (trong Máy B 32 GB RAM) | Elastic Stack 8.19.x: Logstash (`:5044`), Elasticsearch (`:9200`), Kibana (`:5601`). |
| **Máy B — VM `ORCH01`** | `10.10.30.20` (trong Máy B 32 GB RAM) | Analyst Command Center UI (`:8000`), quản lý ticket và thực thi SOAR (`soar-block` qua SSH tới `NET01`, `soar-disable-user` qua WinRM HTTPS `:5986` tới `DC01`). |
| **Máy B — Windows Host B** | `10.10.30.1` | Chạy mã nguồn `soc-agent` và Evaluation Harness khi chạy lab thật. |
| **Mini PC AI Local** | **ASUS NUC 13 Pro**, 64 GB DDR4, thuần CPU (kết nối qua SSH Tunnel / WireGuard) | Chạy Ollama (`http://127.0.0.1:11434`) với khuyến nghị `OLLAMA_MAX_LOADED_MODELS=2`, `OLLAMA_KEEP_ALIVE=-1`, `OLLAMA_FLASH_ATTENTION=1`, `OLLAMA_KV_CACHE_TYPE=q8_0`, `OLLAMA_NUM_THREAD=8`. Mặc định: Agent `qwen3.6:35b-a3b` (`temp=0.3`, `think=False`), Verifier `gemma4:26b` (MoE, khác họ mô hình). |
| **Máy C (Dev / Offline Test)** | `d:/soc-agent/` (Python 3.14, `.venv`) | Phát triển và kiểm thử 100% offline với `ES_MOCK_MODE=true`, `SOAR_MOCK_MODE=true`, `LLM_MOCK_MODE=true`. |

---

## 3. Thiết kế Thực nghiệm Khoa học (`CF1`–`CF4`)

Evaluation Harness (`eval/harness.py`) đánh giá định lượng và công bằng 4 cấu hình trên cùng tập sự cố:

| Cấu hình | Mô tả | Vai trò thực nghiệm |
| :--- | :--- | :--- |
| **CF1** | Rule Baseline (0 LLM): gom nhóm đơn thuần theo `(host OR user)` trong `T_chain = 60` phút (`graph/cf1_baseline.py`). | Đối chứng nền luật cứng, làm rõ lỗi False Merge (kịch bản S2). |
| **CF2** | Direct LLM Baseline: không dùng tool, không kiểm chứng; đưa thẳng cảnh báo + log đã áp dụng đồng đều ECS Field Projection, Compact Table, Event Folding và Short Alias `L01..` (`agent/loop.py::run_cf2_baseline`). | Đối chứng công bằng 100% về định dạng ngữ cảnh với CF3/CF4. |
| **CF3** | Agent + 8 Read-Only Tools, **tắt** kiểm chứng và sửa. | Đầu ra thô Bước 3 (trước Verification) trong thiết kế cặp. |
| **CF4** | Full System: Agent + 8 Tools + Kiểm chứng 2 lớp (`L1` / `L2-Rules` / `Sigma-Lite` / `L2-LLM`) + Single-Pass Repair + lọc cạnh `same_chain` bị rút + kiểm chứng lại báo cáo Bước 6. | Hệ thống đề xuất hoàn chỉnh. |

### Cam kết Bất biến Prompt Bước 3 giữa `CF3` và `CF4` (Paired Design)
- Prompt hệ thống tĩnh `messages[0]` (`AGENT_SYSTEM_PROMPT` trong `agent/prompts.py`) và tập 8 công cụ ở Bước 3 của `CF3` và `CF4` **giống hệt nhau 100% từng ký tự**, tuyệt đối không đề cập tới L1, L2, Sigma-Lite hay cơ chế sửa một lần.
- Hàm `run_paired_cf3_cf4()` trong `agent/loop.py` chỉ thực thi Bước 3 **một lần duy nhất**: đầu ra lượt 1 tạo nhánh `CF3`, đồng thời đi trực tiếp vào đường ống xác minh/sửa để tạo nhánh `CF4`.
- Khử trùng lặp cặp và lấy mẫu phân tầng tiền đăng ký (`eval/sampling.py`, `seed=2026`), phục vụ gán nhãn mù (`eval/labeling/blind_label_ui.py`) và tính độ đo + Cluster Bootstrap 95% CI theo `incident_id` (`eval/metrics/`).
- Mỗi lượt chạy Harness tự động ghi `run_manifest.json` (`git_commit`, `git_dirty`, `config_hash`, `llm_profile`, `ollama_use_gbnf_schema`, `num_ctx_by_role`) phục vụ truy vết phiên bản mà **tuyệt đối không rò rỉ** vào `blind_labeling_package.jsonl`.

---

## 4. Threats to Validity (Minh bạch Khoa học — `F-09`)

1. **Ranh giới công bằng giữa `CF2` và `CF3`/`CF4` (`F-09`):**
   - `CF2` (Direct LLM Baseline) được áp dụng đồng đều **ECS Field Projection (23 trường) + Compact Table + Selective Event Folding + Short Log ID Aliasing (`L01..`)** để loại trừ nhiễu do định dạng đầu vào so với `CF3`/`CF4`.
   - `CF3` và `CF4` có thêm **1 Micro-Playbook** và **Seed Evidence Logs** trong `messages[1]` cùng 8 công cụ chỉ đọc — đây là một phần cấu thành kiến trúc Agent (khác biệt có chủ đích giữa Direct LLM vs. Tool-using Agent).
   - Trong khi đó, so sánh nội bộ **`CF3` vs. `CF4`** (đo tác động thuần của lớp kiểm chứng hai tầng + sửa một lần) đạt **bất biến 100% từng byte** ở Prompt Bước 3 và bộ 8 công cụ, chạy Bước 3 đúng một lần duy nhất cho cả hai nhánh.
2. **Đóng băng cấu hình GBNF & `num_ctx` xuyên suốt thực nghiệm:**
   - Cờ `ollama_use_gbnf_schema` và bảng `num_ctx_by_role` (`agent=16384`, `triage=16384`, `verifier=4096`) phải được chốt một lần sau Smoke-Test 15 phút và đóng băng đồng nhất xuyên suốt `CF2`–`CF4` (xác minh qua `config_hash` trong `run_manifest.json`).
3. **Tách bạch Cold-run vs. Warm-cache latency trong K1:**
   - `verifier_cache.db` bền vững giúp tăng tốc các lượt chạy lặp `n_runs`, nhưng chỉ số hiệu năng vận hành SOC thực tế phải báo cáo tách riêng `cold_run_latency_ms` (lượt 1, `cache_hit=False`) khỏi `warm_cache_latency_ms` (lượt 2..N).
4. **Ranh giới Offline Mock vs. Live Lab:**
   - Toàn bộ 73 bài test tại thời điểm đóng gói V4 là `VERIFIED_MOCK` (100% offline); mọi kết luận về tốc độ Ollama CPU-only, RAM 64 GB, cấu trúc ECS thực tế trên `LAKE01`, và chỉ số chất lượng `(H, W, L1–L6, K1–K4)` đều ở trạng thái `UNMEASURED` cho đến khi chạy thực nghiệm thật trên Laptop B + ASUS NUC 13 Pro.
