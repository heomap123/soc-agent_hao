# PHASE 5: HARNESS (CF1–CF4), ĐỘ ĐO, BLIND LABELING TOOL & ANALYST UI SIÊU NHẸ

## Mục tiêu
Hoàn thiện bộ công cụ thực nghiệm (CF1–CF4 thiết kế cặp), script tính toàn bộ độ đo (H, R, W, F, A, V1–V3, L1–L6, K1–K4), **Blind Labeling Tool** siêu nhẹ và **Analyst Command Center UI** siêu nhẹ (kèm SOAR mock để chạy trên Máy C).

## Nhiệm vụ chi tiết

### 5.1 `eval/harness.py`
- Chạy đồng nhất 4 cấu hình trên cùng 1 tập sự cố:
  - `CF1`: Gọi `graph/cf1_baseline.py` (không LLM).
  - `CF2`: LLM nhận trực tiếp log cửa sổ thời gian (không công cụ, không kiểm chứng).
  - `CF3` & `CF4` (**Thiết kế cặp**): Chạy Agent Bước 3 một lần duy nhất; lưu đầu ra lần 1 làm kết quả **`CF3`** (tắt kiểm chứng); sau đó đẩy chính đầu ra lần 1 đó qua Bước 4 (L1/L2 + repair 1 lần) và Bước 5–6 để làm kết quả **`CF4`**.
- Xuất kết quả JSONL vào `logs/eval_runs/` và tự động tạo gói gán nhãn mù (ẩn tên cấu hình, xáo trộn thứ tự bằng `seed=2026`).

### 5.2 `eval/metrics.py`
Tính toán đầy đủ các độ đo từ nhãn ground truth và log lời gọi LLM:
- **Ảo giác & Kiểm chứng:** `H`, `H1`, `H2`, `H3`, `R = (H_CF3 - H_CF4)/H_CF3`, `W` (tỉ lệ khẳng định đúng bị rút), `F` (tỉ lệ chưa kiểm chứng), `A` (độ phủ bước tấn công).
- **Verifier:** `V1` (Precision/Recall lớp lỗi), `V2` (Cohen's kappa verifier-người), `V3` (Cohen's kappa giữa 2 người gán nhãn).
- **Chain & Chi phí:** `L1` (F1 liên kết), `L2` (tỉ lệ ghép nhầm), `L3` (phân mảnh), `K1` (token, latency, cache-hit rate), `K4` (tỉ lệ hành động bậc 2/3 dừng ở bước duyệt = 100%, vi phạm allow-list = 0).
- Hỗ trợ tính **Bootstrap 95% CI** theo cấp sự cố (`incident_id`).

### 5.3 `eval/blind_label_ui.py` (Blind Labeling Tool siêu nhẹ)
- Ứng dụng FastAPI + HTML/Jinja2 tối giản + SQLite (`labeling.db`), ~200 dòng.
- Trộn ngẫu nhiên khẳng định từ CF2 và cặp CF3/CF4, ẩn hoàn toàn tên cấu hình.
- Hiển thị 2 cột: Cột trái là khẳng định nguyên tử (`type`, `subtype`, `text`, `fields`); Cột phải là log gốc (highlight trường trùng khớp).
- Phím tắt `1` (`supported`), `2` (`unsupported`), `3` (`contradicted`), lưu theo tên người gán (`M1`, `M2`), có endpoint tính trực tiếp Cohen's kappa.

### 5.4 `orch/app.py` & `orch/soar_mock.py` (Analyst Command Center UI siêu nhẹ)
- FastAPI + HTML/Jinja2 tối giản + SQLite (`tickets.db`), cổng `8000`, gồm 4 khu vực:
  1. Hàng đợi Ticket (mức ưu tiên, MITRE, số khẳng định đã kiểm chứng vs gắn cờ).
  2. Biểu đồ Attack Chain (render nhẹ bằng Mermaid.js phân biệt cạnh mạnh/vừa).
  3. Bảng **Verification Diff (CF3 vs CF4)** tô màu `supported/unsupported/contradicted/uncertain`.
  4. Khung Duyệt hành động 3 bậc kèm nút **[Duyệt & Thực thi]** và **[Rollback]** (trên Máy C gọi `soar_mock.py`; khi chuyển sang Máy B/ORCH01 chỉ cần thay bằng `soar-block` và `soar_disable_user.py`).
- Hỗ trợ **Deterministic Replay Mode**: nạp sẵn 1 file JSON trace đã chạy để demo không phụ thuộc mạng.

## Tiêu chí hoàn thành Phase 5
- Chạy `python -m eval.harness --mock` sinh đầy đủ output `CF1–CF4` và gói gán nhãn mù.
- Chạy `pytest tests/test_phase5.py` kiểm tra công thức độ đo `metrics.py` và bootstrap 95% CI.
- Chạy `uvicorn orch.app:app --port 8000` mở được Analyst Command Center UI và bấm duyệt + rollback thành công với `soar_mock.py`.