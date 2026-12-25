# PHASE 3: HỆ THỐNG KIỂM CHỨNG HAI LỚP (L1, L2-RULES, L2-LLM + CACHE + REPAIR)

## Mục tiêu
Xây dựng Bước 4 — đóng góp cốt lõi của đồ án: kiểm tra cấu trúc L1, kiểm tra luật xác định L2-Rules (0 token), LLM Verifier độc lập có **Deterministic Cache (SHA-256)** và **Controlled Self-Consistency**, cùng bộ sinh thông điệp "sửa một lần".

## Nhiệm vụ chi tiết

### 3.1 `verify/l1_structure.py` (Lớp L1)
Với mỗi `Claim`, kiểm tra tuần tự:
1. Đúng Pydantic schema `Claim`.
2. Mỗi `EvidenceRef.log_id` tồn tại trong kho log (Data lake/mock fixture).
3. `log_id` nằm trong `seen_log_ids` (log đã từng được công cụ trả về trong phiên điều tra).
4. Mọi cặp `(field, quoted_value)` trong `quotes` tồn tại và khớp nguyên văn (sau chuẩn hóa nhẹ khoảng trắng/chữ hoa thường) với bản ghi log gốc.
5. Nếu `subtype == "technique"`, mã MITRE phải có trong `config/attack_offline.json`.
Trả về `{"L1": "pass" | "fail", "reason": ..., "actual_values": ...}`.

### 3.2 `verify/l2_rules.py` (Lớp L2-Rules, ưu tiên tuyệt đối, 0 token)
Xử lý tất cả các `subtype` có cấu trúc:
- `process_execution`, `logon`, `network_connection`, `file_event`: so từng giá trị trong `claim.fields` với bản ghi trích dẫn sau chuẩn hóa (cắt FQDN host, bỏ prefix domain user, chuẩn hóa Hex `lab.logon_id`, dung sai timestamp `±delta_clock_seconds`).
- `time_order`: so timestamp 2 bản ghi trong dung sai `±delta_clock_seconds`.
- `same_chain`: kiểm tra bằng chứng trích dẫn thỏa đúng điều kiện mức Mạnh/Vừa (ví dụ `process.parent.entity_id == process.entity_id`, cùng `lab.logon_id`...).
Trả về nhãn `supported`, `unsupported`, hoặc `contradicted` kèm `reason` và `actual_values`.

### 3.3 `verify/cache.py` (Deterministic Cache bằng SQLite)
- Tạo bảng SQLite `verifier_cache(cache_key TEXT PRIMARY KEY, result_json TEXT, created_at TEXT)`.
- `cache_key = SHA-256(claim_normalized + evidence_log_id + evidence_content_hash + verifier_prompt_version)`.
- Ghi nhận thống kê `cache_hits` và `cache_misses` để xuất báo cáo độ đo K1.

### 3.4 `verify/l2_llm.py` (LLM Verifier độc lập)
Chỉ chạy cho `subtype in ("technique", "intent_severity")` khi L1 pass:
- **Độc lập:** Chỉ gửi `claim` + toàn bộ bản ghi log trích dẫn + mô tả technique từ `lookup_attack`. **Tuyệt đối không gửi lập luận của Agent.**
- **Rubric 3 câu hỏi:** (1) Log có chứa mọi điều kiện của khẳng định không? (2) Có trường nào trái ngược không? (3) Khẳng định có suy diễn vượt quá dữ liệu log không?
- **Controlled Self-Consistency:**
  - Tra `cache.py` trước.
  - Lần 1 gọi `VERIFIER_MODEL` ở `temp=0.0`, yêu cầu trả `label` và `confidence_level` (`high`/`medium`/`low`).
  - Nếu `label != "uncertain"` và `confidence_level == "high"` và không phải tài sản trọng yếu -> chốt ngay (1 lời gọi).
  - Ngược lại -> kích hoạt thêm 2 lần gọi ở `temp=0.2` (tổng 3 phiếu). Nếu có nhãn đạt `>= 2/3` phiếu thì chốt nhãn đó; nếu phân tán 3 hướng thì trả `uncertain` (gắn cờ chuyển analyst).

### 3.5 `verify/pipeline.py` & `agent/repair.py`
- Điều phối L1 -> L2-Rules -> L2-LLM.
- Nếu nhãn là `unsupported` hoặc `contradicted` và `claim` chưa từng sửa -> tạo `RepairMessage` cho agent sửa **đúng 1 lần** (cho phép tối đa 2 vòng gọi tool bổ sung). Vẫn không đạt thì rút khẳng định (`withdrawn`).

## Tiêu chí hoàn thành Phase 3
- Viết `tests/test_phase3.py` kiểm thử:
  1. Bắt đúng khẳng định bịa `log_id` hoặc bịa giá trị trích dẫn (L1 fail).
  2. Bắt đúng `process.parent.name` sai (L2-Rules `contradicted` + sinh `RepairMessage`).
  3. Cache hit hoạt động khi chấm lại cùng 1 khẳng định.
  4. Mock Verifier phân tán 3 phiếu -> trả `uncertain`.