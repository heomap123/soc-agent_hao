# PHASE 2: COLLECTORS (I4), ĐỒ THỊ THỰC THỂ (BƯỚC 1, 2, 5) & 8 CÔNG CỤ CHỈ ĐỌC

## Mục tiêu
Xây dựng toàn bộ các module **xác định (0 token LLM)**: đọc cảnh báo từ Elasticsearch (Query + Threshold Rule R8), làm giàu ngữ cảnh, dựng đồ thị thực thể & gán mức liên kết, baseline `CF1`, dựng chain Bước 5, và bộ **5 công cụ lõi + 3 helper chỉ đọc** có sandbox.

## Nhiệm vụ chi tiết

### 2.1 `collectors/es_client.py` & `collectors/alert_reader.py`
- `es_client.py`: khởi tạo kết nối Elasticsearch bằng `ES_API_KEY` + `ES_CA_CERT`. Hỗ trợ chế độ `ES_MOCK_MODE=true` đọc từ `tests/fixtures/sample_logs.json` khi chạy trên Máy C.
- `alert_reader.py`: đọc `.alerts-security.alerts-*` và chuẩn hóa thành `NormalizedAlert`:
  - Nếu có `kibana.alert.ancestors` -> lấy trực tiếp `(index, id)`.
  - Fallback cho Threshold Rule (R8 Brute Force) -> đọc `kibana.alert.threshold_result.terms` và truy ngược log trong `winlogbeat-*,filebeat-*,nftables-*` với cửa sổ `lookback_minutes=5`.

### 2.2 `graph/enrich.py`, `graph/candidates.py`, `graph/merge.py`, `graph/cf1_baseline.py`
- `enrich.py` (Bước 1): gắn `host_role` (cắt FQDN), cờ `is_shared_host` (`srv01`, `dc01`), `is_privileged_user`, độ quan trọng tài sản và tra TI giả lập offline.
- `candidates.py` (Bước 2): dùng `networkx` dựng đồ thị thực thể và sinh `CandidateLink`:
  - **Mạnh (`strong`):** (1) Process cha-con (`host`, `process.entity_id` <-> `process.parent.entity_id`), (2) Tệp/hash tạo rồi thực thi, (3) Kết nối mạng có process khớp, (4) Phiên đăng nhập nối hai host trong `T_login = 5 phút` (cùng user, `source.ip` là host trước đó, dùng `lab.logon_id` đích làm neo phiên), (5) Cùng `lab.logon_id` trên host không dùng chung.
  - **Vừa (`medium`):** Cùng user+host, trùng IOC, nối hai host ngoài `T_login` (hỗ trợ S8 slow-and-low).
  - **Yếu (`weak`):** Chỉ gần nhau về thời gian trong `T_chain = 60 phút`.
  - **Điều chỉnh mức:** Hạ 1 bậc cho host dùng chung hoặc thực thể phổ biến (trừ liên kết process cha-con hoặc nối hai host).
- `merge.py` (Bước 5): chỉ giữ cạnh đã kiểm chứng (`supported`) thỏa `>= 1 strong` hoặc `>= 2 medium độc lập` (`weak` không bao giờ đủ). Dùng `nx.connected_components` để tách thành các attack chain độc lập. Ánh xạ MITRE từ `config/attack_offline.json`.
- `cf1_baseline.py`: Baseline `CF1` gom nhóm đơn thuần bằng luật `(host OR user)` trong cửa sổ `T_chain` (để làm lộ lỗi ghép nhầm ở kịch bản S2).

### 2.3 `tools/sandbox.py`, `tools/core_tools.py`, `tools/helper_tools.py`, `tools/registry.py`
- `sandbox.py`: Validate mọi tham số bằng Pydantic/regex (chặn ký tự truy vấn Lucene/KQL tự do), giới hạn cứng `limit <= 50`, kiểm tra allow-list tên tool, ghi vết mọi `log_id` đã trả về trong phiên (`seen_log_ids: set[str]`) phục vụ kiểm tra L1.
- **5 công cụ lõi (`core_tools.py`):**
  1. `query_logs_by_entity(entity_type, value, start_utc, end_utc, limit=50)`
  2. `get_process_tree(host, process_guid, start_utc, end_utc)`
  3. `get_logon_sessions(user=None, host=None, logon_id=None)`
  4. `get_asset_info(name)`
  5. `get_threat_intel(ioc)`
- **3 helper nội bộ (`helper_tools.py`):**
  6. `get_alert(alert_id)`
  7. `get_network_links(host_or_ip, start_utc, end_utc)` (đọc cả `filebeat-*` và `nftables-*`)
  8. `lookup_attack(technique_id)` (tra file offline `config/attack_offline.json`)

## Tiêu chí hoàn thành Phase 2
- Tạo bộ log mẫu `tests/fixtures/sample_logs.json` mô phỏng kịch bản S2 (2 cuộc tấn công đồng thời `WS01->SRV01` và `ATK01->WS02`).
- Viết `tests/test_phase2.py` chứng minh `CF1` ghép nhầm khi trùng host/cửa sổ, còn `candidates.py` + `merge.py` tách đúng 2 chain độc lập và `sandbox.py` chặn tham số độc hại.