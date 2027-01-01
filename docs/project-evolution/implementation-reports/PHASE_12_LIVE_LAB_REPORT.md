# PHASE 12: Chạy thật trên lab và sửa lỗi tích hợp

> **Ngày:** 2027-01-01. **Môi trường:** Máy B + LAKE01 + ORCH01 + NET01 + DC01 + M05 (Dual `llama-server`).
> **Bất biến:** `config_hash` `c15912c9…` và `prompt_bundle_hash` `baa17c85…` giữ nguyên; không sửa `config/settings.yaml`, `agent/prompts.py`, `verify/*`, `blind_label_ui.py`, `smoke_live_check.py`.

## 1. Lỗi chỉ lộ ra khi chạy thật

| # | Triệu chứng | Nguyên nhân | Cách sửa |
| :--- | :--- | :--- | :--- |
| 1 | CF2 và triage dừng với `JSONDecodeError` khi có 6 cảnh báo | Câu trả lời chạm `max_tokens` nên JSON bị cụt | Nhận biết `finish_reason=length`, hỏi lại với giới hạn gấp đôi nếu còn đủ context và thời gian chờ. Nếu vẫn cụt: chỉ giữ các mục đã viết trọn vẹn và ghi chú là thiếu. Verifier bị cụt thì trả `uncertain` |
| 2 | Cảnh báo mới không được đọc | `AlertReader` lấy 100 cảnh báo cũ nhất | Lấy mới nhất, trả về theo thứ tự thời gian; thêm lọc `since/until`. `get_logon_sessions` có cùng lỗi, đã sửa |
| 3 | HTTP 400: prompt 24.360 token so với 16.384 | Log thật có command line dài hàng nghìn ký tự | `agent/context_budget.py`: giới hạn phần log mỗi vòng, ghi rõ số dòng bị ẩn; log bị ẩn không thể trích dẫn. Vòng cuối bắt buộc kết luận |
| 4 | Khẳng định đúng bị L1 loại ("log không tồn tại") | LLM chép thiếu dấu `.` đầu tên index `.ds-…` | Hệ thống tự điền tên index từ bản ghi đã lấy. ID bịa vẫn bị loại |
| 5 | Khẳng định đúng bị loại vì trích dẫn lệnh mã hóa dài bị chép sai hoặc bị rút gọn | LLM không chép chính xác được chuỗi hơn 1.000 ký tự | Giá trị trên 400 ký tự luôn được rút gọn khi hiển thị; hệ thống điền lại bản đầy đủ nếu trích dẫn khớp tuyệt đối với đoạn đã hiển thị của đúng log đó |
| 6 | Ticket ghi "low" khi mọi khẳng định bị loại | Triage chỉ thấy khẳng định đã kiểm chứng | Ticket được gắn `[NEEDS ANALYST REVIEW]` và tối thiểu `medium` |
| 7 | Mất lịch sử duyệt khi gửi lại ticket | `INSERT OR REPLACE` ghi đè action | Giữ mọi action đã có người thao tác |
| 8 | Rollback được action chưa từng chạy | Không kiểm tra trạng thái | Trả 409. Tránh bật lại tài khoản do quản trị viên chủ động khóa |
| 9 | Sau rollback, một người duyệt là đủ chạy lại action cần 2 người | Danh sách người duyệt cũ còn nguyên | Xóa người duyệt sau rollback (nhật ký vẫn giữ); chặn chạy hai lần |
| 10 | SOAR lỗi giữa chừng trả 500, không lưu vết | Không bắt lỗi thực thi | Trạng thái `execution_failed`, trả 502, vẫn cho rollback |
| 11 | `doctor --check-soar` lỗi import | Thiếu lớp `SOAROrchestrator` | Bổ sung trong `orch/soar_mock.py` |
| 12 | Test hỏng trên máy lab | Test đọc `.env` thật | `tests/conftest.py` cô lập biến môi trường |

## 2. Tính năng mới

- `soc-agent investigate`: đọc cảnh báo mới, gộp thành sự cố, điều tra, gửi ticket sang ORCH01. Có `--dry-run`, `--since`, `--max-incidents`, `--force`, `--no-push`. Mọi kết quả được lưu ra file trước khi gửi.
- `soc-agent push FILE`: gửi lại ticket đã lưu.
- `deploy/orch01/`, `deploy/net01/`: script cài đặt và nghiệm thu mục 3.12, không chứa khóa hay mật khẩu.

Chế độ này bỏ báo cáo triage CF3 (chỉ dùng khi đánh giá), nên bớt một lần gọi LLM. `eval.harness` vẫn chạy đủ CF1–CF4.

## 3. Kết quả đo

| Hạng mục | Nhãn | Kết quả |
| :--- | :--- | :--- |
| S2 chuỗi A, 3 cảnh báo mẫu, LLM thật (trước khi sửa) | `VERIFIED_LIVE` (LLM), log mẫu | 293,8 s; 5/5 `supported` |
| S2 đủ 6 cảnh báo mẫu, LLM thật | `VERIFIED_LIVE` (LLM), log mẫu | 800,6 s; 8/8 `supported`; tách đúng 2 chuỗi; 2 lần hỏi lại vì bị cụt |
| Sự cố R2 thật từ LAKE01 → LLM → ORCH01 (12 cảnh báo, phân tích 2) | `VERIFIED_LIVE`, 1 lượt | 778 s; 4/4 `supported`; đúng diễn biến (`svc_soar` từ `10.10.30.20` chạy PowerShell mã hóa trên `dc01`). Cả 3 hành động LLM đề xuất đều nhắm vào hạ tầng/tài khoản được bảo vệ và bị chính sách K4 từ chối |
| `block_ip` / `unblock_ip` trên NET01 | `VERIFIED_LIVE` | Thêm và xóa IP trong tập `blocked`; chưa đo việc chặn lưu lượng |
| `disable_user` / rollback trên DC01 | `VERIFIED_LIVE` | Event 4725 và 4722 cho `judy`, thực hiện bởi `svc_soar` |
| `isolate_host` | `VERIFIED_MOCK` | Dùng chung cơ chế với `block_ip` |
| S1–S8 live, gán nhãn mù, kappa | `UNMEASURED` | |

## 4. Ảnh hưởng tới số liệu đánh giá

- Lượt chạy nào không bị cụt câu trả lời thì giữ nguyên tham số gọi LLM. Prompt chỉ khác khi log có giá trị dài hơn 400 ký tự (bộ log mẫu không có), khi kết quả công cụ vượt 8.000 ký tự mỗi vòng, khi log mồi vượt 9.000 ký tự, và ở vòng cuối cùng (mặc định là vòng 8), nơi model bắt buộc phải kết luận.
- Lỗi 4 và 5 làm thay đổi kết quả L1 với log thật: khẳng định đúng không còn bị loại chỉ vì sai tên index hoặc chép sai chuỗi dài. Áp dụng như nhau cho CF2, CF3 và CF4.
- Nên chạy lại từ đầu mọi phép đo trên log thật sau bản này.

## 5. Việc còn lại

- Tốc độ với log thật: khoảng 13 phút mỗi sự cố, vượt mục tiêu 300 s. Phần lớn là thời gian Qwen đọc kết quả tra log trên CPU của M05.
- Ba lượt thử trước của cùng sự cố này không đạt (0/5, 1/5, 0/2) và dẫn tới các lỗi 4–6. Mới có một lượt đạt, nên cần lặp lại trên nhiều sự cố trước khi kết luận về độ ổn định.
- WS01 chậm 10 ngày, WS02 chưa bật, ATK01 chưa cài: chưa nghiệm thu được G2.
- `pywinrm` chạy PowerShell dạng `-EncodedCommand`, nên mỗi lần SOAR gọi DC01 sẽ tự kích hoạt rule R2. Cân nhắc tinh chỉnh rule trong Kibana; không nên bỏ qua hẳn `svc_soar`, vì kẻ tấn công chiếm được tài khoản này cũng sẽ bị bỏ qua.
- `eval.harness` chưa chọn được khoảng thời gian khi đọc cảnh báo thật; cần có trước khi chấm S1–S8 trên lab.
