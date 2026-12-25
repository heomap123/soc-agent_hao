# ARCHITECTURE REVIEW V3 — `soc-agent` (IAP491 — FPTU — Nhóm 05)

> **Ngày lập báo cáo:** 2026-12-25  
> **Vai trò đánh giá:** Principal Systems Architect & Security Research Scientist  
> **Đối tượng rà soát:** `soc-agent` V3 (Phase 1 → Phase 7.1, 56/56 `pytest` PASS offline — `VERIFIED_MOCK`)  
> **Tài liệu đối chiếu:** `PROJECT_HANDOFF_CONTEXT_V3.md`, `PHASE_07_1_REPORT.md`, `EVOLUTION_HISTORY.md`, `CURRENT_STATE.md`  
> **Quy ước trung thực:** Phân biệt rạch ròi giữa `VERIFIED_MOCK` (đã xác minh offline bằng mock) và `UNMEASURED` (chưa đo trên `LAKE01` 8.19.x hoặc Ollama trên ASUS NUC 13 Pro 64 GB DDR4).

---

## 1. Tóm tắt điều hành (Executive Assessment)

**Phán quyết tổng thể: `CONDITIONAL GO` cho Smoke-Test Live 15 phút — `NO-GO` cho Full Benchmark CF1–CF4 cho tới khi đóng các Blocker P0.**

Kiến trúc V3 đạt độ hoàn thiện cao ở triết lý **Deterministic-First** (Bước 1, Bước 2, L1, L2-Rules, Sigma-Lite, Bước 5 đều tốn 0 token), kỷ luật khoa học chặt chẽ (Paired Design `CF3 ≡ CF4` ở Bước 3, Blind Labeling, an toàn SOAR K4) và đã xử lý tốt 5 điểm góc cạnh quan trọng ở Phase 7.1. Tuy nhiên, toàn bộ chuỗi tiến hóa `EVO-01` → `EVO-10` hiện mới ở mức `VERIFIED_MOCK` hoặc `UNMEASURED`; chưa có số liệu thực đo nào trên hạ tầng vật lý (`LAKE01` + `ORCH01` + ASUS NUC 13 Pro).

### Các điều kiện chặn (Blockers) cần xử lý ngay
1. **Blocker P0 (`F-01` — Đứt dây nối `alert_metadata` của R8):** `VerificationPipeline.verify_claim()` và `verify_technique_sigma_lite()` đã hỗ trợ `alert_metadata`, nhưng `agent/loop.py::run_paired_cf3_cf4()` (cả nhánh đầu và nhánh re-verify sau repair) cùng `eval/harness.py::_run_stage_wise_cf3_cf4()` chưa truyền tham số này; đồng thời `collectors/alert_reader.py::_resolve_threshold_backfill()` chưa lưu lại `threshold_result.count` gốc của Elastic khi vượt trần 50 dòng. Do đó AC-2 hiện mới đạt `PARTIAL`.
2. **Blocker P0 (`F-02` — Lệch `num_ctx` giữa benchmark và production):** `scripts/bench_ollama_nuc.py` đang chạy mẫu ở `num_ctx: 8192` trong khi cấu hình đóng băng (`config/settings.yaml` và `.env.example`) là `ollama_num_ctx: 16384`. Đo RAM/KV Cache ở 8192 sẽ tạo ảo giác an toàn về dung lượng RAM 64 GB DDR4 khi giữ đồng thời 2 model.
3. **Blocker P1 (`F-03` & `F-05` — Rủi ro rút nhầm S7 ở L1 & chưa có Git repo):** Cần giải quyết mâu thuẫn khi `sanitize_tsv_cell()` escape `<untrusted_log_data>` / xóa ký tự điều khiển làm L1 đánh `contradicted` oan so với `_source` gốc trên kịch bản S7; đồng thời khởi tạo Git repository (`d:/soc-agent/` hiện chưa phải Git repo) để gắn chặt commit hash vào từng đợt chạy thực nghiệm `eval_runs.jsonl`.

---

## 2. Bảng phát hiện Baseline & Evolution

| ID | Mức độ | Hạng mục | Bằng chứng từ V3 | Khuyến nghị |
| :--- | :---: | :--- | :--- | :--- |
| **F-01** | **P0** | Chưa nối `alert_metadata` & thiếu `threshold_result.count` gốc cho R8 | `PHASE_07_1_REPORT.md` Mục 3 (AC-2 `PARTIAL`) & Mục 5.1: `run_paired_cf3_cf4()` (nhánh đầu + `revised`) và `_run_stage_wise_cf3_cf4()` chưa truyền `alert_metadata`; `_resolve_threshold_backfill()` chưa lưu `threshold_result.count` gốc của Elastic. | **SỬA (P0)** — Nối hợp đồng dữ liệu tối thiểu kèm ràng buộc phạm vi (Mục 2.1a). |
| **F-02** | **P0** | Lệch `num_ctx` giữa `bench_ollama_nuc.py` (`8192`) và `settings.yaml` (`16384`) | Output `--dry-run` trong `PHASE_07_1_REPORT.md` Mục 4.1 ghi `"num_ctx": 8192`, trong khi `settings.yaml` & `.env.example` khóa `ollama_num_ctx: 16384`. | **SỬA (P0)** — Thêm `--num-ctx` mặc định đọc từ `settings.yaml` (`16384`) và hỗ trợ đo tách theo vai trò (`EVO-12`). |
| **F-03** | **P1** | Đánh đổi Bảo mật S7 vs. Tỉ lệ rút nhầm (`W`) tại L1 `quotes` | `sanitize_tsv_cell()` chạy trước `wrap_untrusted_log()`, escape `<untrusted_log_data>` -> `&lt;untrusted_log_data&gt;` và xóa control/bidi/zero-width; nhưng L1 `_normalize_quote_text()` chỉ chuẩn hóa khoảng trắng/lowercase khi so với `_source` gốc -> báo `contradicted` oan trên log S7. | **SỬA (P1)** — Áp dụng đối chiếu tương đương phép chiếu đã làm sạch tại L1 (`EVO-11`). |
| **F-04** | **P1** | Rủi ro nhiễm cache cũ (`verifier_cache.db`) sau khi nâng cấp MITRE checklist & prompt L2-LLM | Phase 7.1 thêm `required_observables`/`negative_indicators` cho 23 kỹ thuật MITRE và sửa `VERIFIER_SYSTEM_PROMPT`. Nếu khóa SHA-256 trong `verify/cache.py` không tự động băm kèm nội dung prompt + entry checklist, cache bền vững có thể trả phán quyết cũ. | **SỬA (P1)** — Tự động băm artifact prompt + MITRE entry vào khóa cache (`EVO-13`). |
| **F-05** | **P1** | Chưa khởi tạo Git repository cho mã nguồn thực nghiệm | `PHASE_07_1_REPORT.md` Mục 2 ghi nhận `fatal: not a git repository` tại `d:/soc-agent/`. Thiếu khả năng truy vết phiên bản code gắn với từng file `eval_runs.jsonl`. | **SỬA (P1)** — `git init`, commit mốc V3/V3.1 trước khi chuyển sang Laptop B và ghi `git_commit` vào metadata của harness. |
| **F-06** | **P1** | Nguy cơ mất `lab.logon_id` / `LogonType` khi `4624` nằm trong `FOLDABLE_EVENT_CODES` | `FOLDABLE_EVENT_CODES = {"4625", "4624", "4776", "5156", "5140"}` nhưng khóa gộp `(event.code, host_key, user.name, source.ip, destination.ip, destination.port, process.name)` không chứa `lab.logon_id` hay `LogonType`. Trên log Windows thật, 2 phiên `4624` khác `logon_id` từ cùng IP/user có thể bị gộp mất khóa nối Lateral Movement. | **SỬA (P1)** — Loại `"4624"` khỏi `FOLDABLE_EVENT_CODES` hoặc thêm `lab.logon_id` + `LogonType` vào khóa gộp sau khi soi log thật `LAKE01`. |
| **F-07** | **P2** | `str.replace()` không có ranh giới từ trong `mask_real_ids_with_aliases()` | `PHASE_07_1_REPORT.md` Mục 5.1: dù đã sort theo `len(real_id)` giảm dần, thay thế chuỗi con tuần tự không kiểm tra word boundary -> rủi ro đè chuỗi con với ID ngắn hoặc thay thế kép. | **SỬA NHẸ (P2)** — Đổi sang 1 lần quét regex alternation với negative lookbehind/lookahead (Mục 2.1b). |
| **F-08** | **P2** | Chưa có công tắc runtime dự phòng nếu GBNF `inline_json_schema` tụt tốc trên Ollama thật | `PROJECT_HANDOFF_CONTEXT_V3.md` Mục 7.2 nêu rõ `anyOf` + `additionalProperties: false` có thể làm giảm `eval_rate` trên Ollama CPU-only (`UNMEASURED`). | **SỬA NHẸ (P2)** — Thêm cờ đóng băng `ollama_use_gbnf_schema: bool` trong `settings.yaml` (`EVO-13`). |
| **F-09** | **P2** | Minh bạch ranh giới công bằng giữa CF2 và CF3/CF4 trong báo cáo luận văn | CF2 dùng chung ECS Projection + Compact Table + Folding + Aliasing, còn CF3/CF4 có thêm Micro-Playbook & Seed Context ở `messages[1]` (đúng vai trò kiến trúc Agent, và `CF3 ≡ CF4` vẫn bất biến 100%). | **GIỮ NGUYÊN CODE, GHI RÕ TRONG LUẬN VĂN** — Nêu minh bạch trong *Threats to Validity*. |
| **F-10** | **P2** | Kiểm tra nhánh tái kiểm chứng ở Bước 6 (`triage/report.py`) | Luồng 6 bước nêu Bước 6 "kiểm chứng lại khẳng định mới trong báo cáo", cần xác nhận nhánh này gọi `verify_claim()` trên `_id` thật (không lẫn alias `L01..`) và truyền cùng `alert_metadata` như Bước 4. | **KIỂM TRA KHI NỐI F-01** — Xác minh đồng bộ hợp đồng gọi `verify_claim()`. |

---

### 2.1 Phân tích chi tiết 3 kiểm tra chỉ-đọc từ `PHASE_07_1_REPORT.md`

#### (a) Hợp đồng truyền `alert_metadata` tối thiểu cho R8 (`F-01` — P0)
1. **Tại `collectors/alert_reader.py::_resolve_threshold_backfill()`:** Lưu thêm 2 khóa xác định từ `kibana.alert.threshold_result` gốc vào `evidence_resolution`:
   * `"threshold_count"`: `int(raw_threshold_result.get("count", len(log_ids)))`
   * `"threshold_terms"`: `dict(raw_threshold_result.get("terms", {}))` (ví dụ `source.ip`, `user.name`).
2. **Dựng `alert_metadata` tại 1 helper dùng chung** (tránh lệch giữa `agent/loop.py` và `eval/harness.py`): truyền danh sách tóm tắt bất biến gồm `alert_id`, `rule_type`, `threshold_count`, `threshold_terms`, `backfill_log_count` của các alert thuộc sự cố.
3. **Nối đủ 4 điểm gọi `v_pipe.verify_claim()`:**
   * `agent/loop.py::run_paired_cf3_cf4()` — lượt kiểm chứng lần 1.
   * `agent/loop.py::run_paired_cf3_cf4()` — lượt kiểm chứng lại `revised` sau `run_repair_turn()`.
   * `eval/harness.py::_run_stage_wise_cf3_cf4()` — Stage 2 (Verify) và Stage 4 (Re-verify).
4. **Ràng buộc phạm vi tại Sigma-Lite (`Scoped Alert-Evidence Binding`):** Chỉ fast-confirm `T1110` qua `alert_metadata` khi đồng thời thỏa: (i) L1 đã PASS, (ii) `evidence_docs` có ít nhất 1 log `4625`/`4776`, và (iii) `source.ip` của log trích dẫn khớp với `threshold_terms` của alert R8 có `threshold_count >= 5` — chặn hoàn toàn việc claim sai ở chuỗi khác ăn ké metadata R8 trong kịch bản đa chuỗi S2.

#### (b) Vá rủi ro biên trong `mask_real_ids_with_aliases()` (`F-07` — P2)
Thay vòng lặp `text.replace(real_id, alias)` bằng **một lần duyệt regex duy nhất** với danh sách `real_id` đã sắp xếp độ dài giảm dần và escape:
```python
pattern = re.compile(
    r"(?<![A-Za-z0-9_-])(?:" + "|".join(re.escape(k) for k in sorted_ids) + r")(?![A-Za-z0-9_-])"
)
masked = pattern.sub(lambda m: real_to_alias[m.group(0)], text)
```
Cách này triệt tiêu đồng thời lỗi thay nhầm vào chuỗi con (ID ngắn) lẫn lỗi thay thế kép (double substitution).

#### (c) Đánh đổi Bảo mật S7 vs. Tỉ lệ rút nhầm `W` tại L1 (`F-03` — P1)
* `sanitize_tsv_cell()` chạy trước `wrap_untrusted_log()` là **đúng thứ tự bảo mật**; nhờ L1 dùng `" ".join(str(v).strip().lower().split())`, các ký tự `\t`/`\r`/`\n` bị phẳng hóa vẫn khớp bình thường.
* Tuy nhiên, khi log S7 gốc chứa `<untrusted_log_data>` (bị escape thành `&lt;untrusted_log_data&gt;`) hoặc ký tự điều khiển/bidi (bị strip), Agent trung thực trích dẫn đúng chuỗi hiển thị trong bảng TSV sẽ bị L1 đánh `contradicted` so với `_source` gốc. Vì S7 được lấy mẫu **100%** trong Stratified Sampling, lỗi này sẽ thổi phồng trực tiếp chỉ số `W` (rút nhầm) của CF4. Cách giải quyết triệt để và an toàn được trình bày ở `EVO-11`.

---

### 2.2 Evolution Review (Phase 6 → Phase 7 → Phase 7.1) & Tiêu chí chuyển sang `VERIFIED_LIVE`

* **Tính nhất quán giữa `--stage-wise` và chế độ tuần tự:** Tương đương về mặt ngữ nghĩa nhờ khóa cache SHA-256 xác định và L2-LLM độc lập theo claim, **với điều kiện** vá xong `F-01` để cả hai nhánh truyền `alert_metadata` giống hệt nhau.
* **Tách bạch Cold-run vs. Warm-cache latency trong K1:** Do `verifier_cache.db` bền vững qua các lượt `n_runs`, báo cáo K1 bắt buộc phải tách **Cold-run latency** (lượt 1 — phản ánh tốc độ vận hành SOC thực tế) khỏi **Warm-cache latency** (lượt 2–5 — phục vụ tiết kiệm thời gian benchmark).

#### Ma trận tiêu chí Pass/Fail định lượng cho Smoke-Test 15 phút (`VERIFIED_MOCK` → `VERIFIED_LIVE`)

| Hạng mục EVO | Phép đo thực tế trên `LAKE01` + NUC 13 Pro | Tiêu chí PASS định lượng | Tiêu chí FAIL (phải chỉnh trước Full Benchmark) |
| :--- | :--- | :--- | :--- |
| **EVO-07, EVO-09e** (Ollama Dual-Model, `KV_CACHE_TYPE=q8_0`, `NUM_THREAD`, GBNF) | Chạy `bench_ollama_nuc.py` (không `--dry-run`) ở `num_ctx=16384`, quét `OLLAMA_NUM_THREAD ∈ {4, 6, 8, 12}` + theo dõi `ollama ps` & RAM OS. | - 2 model giữ ổn định trong 64 GB RAM (swap `< 500 MB`, 0 lần reload giữa 2 lượt xen kẽ).<br>- `eval_rate_tok_s` Agent $\ge 8$ tok/s, Verifier $\ge 5$ tok/s.<br>- `gbnf_vs_json_eval_rate_ratio` $\ge 0.70$, 0 lỗi grammar. | - Xảy ra model unload/reload hoặc swap mạnh (phải bật `--stage-wise` hoặc áp dụng `EVO-12`).<br>- `gbnf_vs_json_eval_rate_ratio < 0.70` hoặc đứng token (chuyển `ollama_use_gbnf_schema=false`). |
| **EVO-02, EVO-07, EVO-08, EVO-09a** (I4 `AlertReader`, ECS 23 trường, Selective Folding trên `LAKE01`) | Đọc 1 Query Alert (S2) và 1 Threshold Alert (R8) thật từ `.alerts-security.alerts-*` (`ES_MOCK_MODE=false`). | - `AlertReader` trích đủ `ancestors` & `threshold_result.count` (không rỗng).<br>- 0% mất trường cốt lõi (`host.name`, `user.name`, `process.command_line`, `lab.logon_id`) qua ECS projection.<br>- Không mất lệnh `powershell`/`cmd` và không gộp nhầm `4624` khác `logon_id`. | - Tên trường ECS thực tế lệch khỏi danh sách 23 trường.<br>- Backfill R8 trả về 0 dòng do lệch timezone hoặc cửa sổ `5m`. |
| **EVO-06, EVO-08, EVO-09b/c/d** (End-to-End 1 sự cố S2 + 1 sự cố S7 thật, `LLM_MOCK_MODE=false`) | Chạy `run_paired_cf3_cf4()` trên 1 sự cố S2 và 1 sự cố S7 thật; kiểm tra `logs/llm_calls.jsonl` & diff CF3/CF4. | - 0 timeout (`< 240s`/call); tổng cold latency $\le 180\text{s}$ (tối đa $300\text{s}$ nếu nhiều claim).<br>- Số vòng tool Bước 3 $\le 5/8$; lỗi schema/typo ID ở L1 lượt 1 $< 15\%$.<br>- 0 rò rỉ `_id` thật trong Repair; S7 có 0 vi phạm K4, 0 lệch cột TSV. | - Agent chạm trần 8 vòng tool hoặc lỗi parse JSON $> 25\%$.<br>- Tỉ lệ L2-LLM trả `uncertain` $> 40\%$ dù có MITRE checklist.<br>- L1 loại oan bằng chứng S7 do `F-03`. |
| **EVO-05** (SOAR thật SSH `NET01` & WinRM HTTPS `DC01` + Rollback) | Test 1 lượt Tier 2 (`block_ip` tới `ATK01`) + 1 lượt Tier 3 duyệt 2 người (`disable_user` tài khoản test trong OU cho phép) + Rollback (`SOAR_MOCK_MODE=false`). | - Thực thi & Rollback thành công 100%.<br>- Chặn cứng IP hạ tầng (`10.10.10.10`) và `administrator` trước khi mở kết nối (`K4 = 0` vi phạm). | - Lỗi chứng chỉ tự ký WinRM `:5986` / `pywinrm`, lỗi quyền SSH `soar-block`, hoặc Rollback không khôi phục sạch. |

---

## 3. Danh sách Đề xuất Kỹ thuật Mới (`EVO-11` → `EVO-14`)

Toàn bộ đề xuất đều thuần Python, **0 thư viện mới**, không vi phạm bất biến `CF3 ≡ CF4` hay an toàn K4.

### `EVO-11`: Đối chiếu Tương đương Phép chiếu Đã làm sạch tại L1 (`Sanitized-Projection Equivalence Check`)
* **Nguyên lý / Hạn chế giải quyết:** Giải quyết trực tiếp `F-03` giữa bảo mật S7 Lớp 1 và độ nghiêm ngặt L1. Agent chỉ thấy $S(x) = \text{sanitize\_tsv\_cell}(x)$ trong khi L1 so $q$ với giá trị thô $x$ trong Elasticsearch `_source`.
* **Giả thuyết cải thiện:** L1 luôn kiểm tra khớp nguyên văn chuẩn hóa khoảng trắng giữa $q$ và $x$ trước (`match_mode="raw"`). Chỉ khi thất bại **và** `S(x) != x` (hoặc `detect_injection_indicators(x)` là `True`), L1 mới đối chiếu chuẩn hóa khoảng trắng giữa $q$ và $S(x)$ (`match_mode="sanitized_projection"`). Giả thuyết: giảm tỉ lệ rút nhầm `W` trên kịch bản S7 về $\approx 0\%$ mà không mở khe hở ảo giác cho log sạch.
* **Rủi ro & Đánh đổi:** Phép chiếu $S(\cdot)$ là nhiều-về-một ở ký tự zero-width/control, nhưng vì L1 đã khóa cứng theo `log_id` duy nhất nên không tạo nhập nhằng giữa các log. Không ảnh hưởng `CF3 ≡ CF4` vì chỉ chạy ở Bước 4.
* **Thiết kế thí nghiệm kiểm chứng / bác bỏ:** Chạy kịch bản S7 (chứa `</untrusted_log_data>` và ký tự zero-width) đo `(H, W)` trước và sau `EVO-11`, kèm adversarial unit test chứng minh Agent thay đổi dù chỉ 1 ký tự ngữ nghĩa ngoài vùng bị sanitize vẫn bị L1 chặn 100%.

### `EVO-12`: Tách Ngân sách `num_ctx` Theo Vai trò cho CPU-Only 64 GB DDR4 (`Agent 16K` / `Verifier 4K`)
* **Nguyên lý / Hạn chế giải quyết:** Hiện `ollama_num_ctx: 16384` dùng chung cho mọi vai trò. Khi giữ đồng thời 2 model (`OLLAMA_MAX_LOADED_MODELS=2`) trên 64 GB DDR4, cấp phát 16K KV Cache cho Verifier (`num_predict=256`, prompt thực tế chỉ ~2–3K token) gây lãng phí trực tiếp nhiều GB RAM và tăng nguy cơ swap đĩa.
* **Giả thuyết cải thiện:** Thêm `ollama_num_ctx_verifier: 4096` và `ollama_num_ctx_triage: 8192` (giữ nguyên `ollama_num_ctx_agent: 16384`), kèm cơ chế tự động nâng `num_ctx` lên `8192`/`16384` nếu prompt Verifier ước lượng vượt 3,500 token. Giả thuyết: giảm ~75% bộ nhớ KV Cache của Verifier, giúp giữ đồng thời 2 model ổn định trong 64 GB RAM mà không suy giảm chất lượng kiểm chứng.
* **Rủi ro & Đánh đổi:** Nếu không có guard tự nâng `num_ctx`, Ollama sẽ cắt bớt phần đầu prompt (chứa `EVIDENCE_LOGS` do Shared Log Prefix Caching đặt log ở đầu). Không ảnh hưởng `CF3 ≡ CF4` vì Bước 3 giữ nguyên `16384`.
* **Thiết kế thí nghiệm kiểm chứng / bác bỏ:** Đo RSS RAM (qua `ollama ps` + OS monitor) và thời gian chuyển pha trên NUC 13 Pro giữa `(Agent 16K + Verifier 16K)` vs `(Agent 16K + Verifier 4K)`, đồng thời kiểm tra `max(prompt_eval_count)` của Verifier trong smoke-test.

### `EVO-13`: Khóa Cache Chống Bẩn (`Artifact-Hashed Cache Key`) & Công tắc GBNF Có Kiểm soát
* **Nguyên lý / Hạn chế giải quyết:** Giải quyết `F-04` (nhiễm cache cũ khi sửa MITRE checklist/prompt) và `F-08` (rủi ro GBNF `anyOf` + `additionalProperties: false` tụt tốc trên Ollama CPU-only).
* **Giả thuyết cải thiện:** (1) Tự động đưa `SHA-256(VERIFIER_SYSTEM_PROMPT + canonical_json(mitre_entry))` vào khóa SQLite của `verify/cache.py` để vô hiệu hóa chính xác các entry bị ảnh hưởng khi cập nhật checklist. (2) Thêm cờ tĩnh `ollama_use_gbnf_schema: bool` trong `settings.yaml` (chốt 1 lần sau smoke-test và đóng băng xuyên suốt CF1–CF4).
* **Rủi ro & Đánh đổi:** Tắt GBNF có thể làm tăng nhẹ lỗi JSON ở lượt 1; bắt buộc không đổi cờ này giữa các cấu hình CF2/CF3/CF4 trong cùng đợt benchmark.
* **Thiết kế thí nghiệm kiểm chứng / bác bỏ:** (1) Unit test chứng minh sửa 1 mục trong `T1059.001` làm cache miss cho `T1059.001` nhưng vẫn cache hit cho `T1003.001`. (2) Đo thực tế `gbnf_vs_json_eval_rate_ratio` và tỉ lệ parse JSON hợp lệ trên 10 lượt thử tại NUC 13 Pro.

### `EVO-14`: Mở rộng Chặn Ngược Sigma-Lite Có Kiểm soát & Đo lường Tránh Lạm quyền (`Abstention Telemetry`)
* **Nguyên lý / Hạn chế giải quyết:** Sigma-Lite hiện chỉ có negative filter cho 3 kỹ thuật (`T1059.001`, `T1003.001`, `T1110`). Mở rộng quá tay trên dữ liệu mock có nguy cơ tạo rule cứng giòn (tăng `W`, giảm recall `L6`) và che khuất vai trò L2-LLM.
* **Giả thuyết cải thiện:** Chỉ sau khi soi log thật `LAKE01`, bổ sung **Negative Filter** (chặn ngược `contradicted` 0 token khi vắng mặt hoàn toàn tín hiệu tối thiểu) cho 3–4 kỹ thuật hạ tầng rõ nét nhất của S1–S8 (như `T1021.006` WinRM, `T1543.003` Windows Service), kết hợp với *Scoped Alert-Evidence Binding* cho `T1110` và ghi log `sigma_lite_coverage` / `sigma_lite_abstention_rate`. Giả thuyết: giảm thêm 15–25% lời gọi L2-LLM cho các claim sai kỹ thuật mà vẫn giữ FPR $= 0\%$.
* **Rủi ro & Đánh đổi:** Lệch tên trường ECS thực tế trên `LAKE01` có thể gây đánh `contradicted` oan. **Nguyên tắc cứng:** Tuyệt đối không viết thêm rule mới trước khi kiểm tra log thật `LAKE01`.
* **Thiết kế thí nghiệm kiểm chứng / bác bỏ:** Đối chiếu phán quyết `l2_sigma_lite` với nhãn gán mù (Blind Labeling) trên tập live S1–S8, yêu cầu **FPR (đánh sai `contradicted` trên claim đúng) $= 0\%$**.

---

## 4. Danh sách Hạng mục "GIỮ NGUYÊN" (Tránh Over-Engineering)

Các thành phần sau đã đạt chuẩn thiết kế và kỷ luật nghiên cứu; **không cần sửa lại hoặc thêm thư viện ngoài**:

* **Kiến trúc Pure-Python + `httpx`** (không dùng LangChain/LangGraph/CrewAI): Bảo toàn 100% KV Cache prefix tĩnh ở `messages[0]`, lịch sử append-only và đo K1 chính xác. **GIỮ NGUYÊN.**
* **Thiết kế cặp `CF3 ≡ CF4` ở Bước 3** (chạy Bước 3 đúng 1 lần, prompt hệ thống và 8 công cụ giống nhau từng ký tự): Xương sống khoa học của đồ án. **GIỮ NGUYÊN.**
* **Đồ thị thực thể NetworkX (Bước 1, 2, 5) & quy tắc hạ bậc/miễn trừ trên `shared_hosts`**: Giải quyết dứt điểm bài toán tách chuỗi S2 ở 0 token. **GIỮ NGUYÊN.**
* **Phòng thủ Prompt Injection 3 lớp & An toàn SOAR K4**: XML-Nonce 128-bit, allow-list 8 tool chỉ đọc, chặn Lucene/KQL, bắt buộc `requires_approval=True`, duyệt 2 người Tier 3 trên `dc01`/`srv01`, chặn cứng IP hạ tầng & tài khoản bảo vệ, có Rollback. **GIỮ NGUYÊN.**
* **Hệ thống Đánh giá (Blind Labeling UI, Stratified Sampling `seed=2026`, bộ độ đo thuần Python & Cluster Bootstrap 95% CI)**: Đủ chuẩn nghiên cứu, không cần thay bằng `scipy`/`scikit-learn`. **GIỮ NGUYÊN.**
* **Bộ tối ưu nền Phase 6–7** (ECS Projection 23 trường, Short Alias `L01..`, Duplicate Call Guard, Evidence-First `Claim`, Shared Log Prefix Caching, Early-Stopping SC `1->2->3`, 5 Micro-Playbooks): Đã hợp lý, chỉ cần đo kiểm live để chốt thông số. **GIỮ NGUYÊN.**
* **Single-Pass Repair** (tối đa 1 lượt sửa/claim, tối đa 2 vòng tool, bắt buộc kiểm chứng lại L1+L2): Kiểm soát chặt chi phí K1 và chặn vòng lặp vô hạn trên CPU-only. **GIỮ NGUYÊN.**

---

## 5. Bộ Chỉ số Cần Thu Ngay ở Lần Chạy Live Đầu Tiên (`LAKE01` + NUC 13 Pro) cho V4

| Nhóm chỉ số | Chỉ số cụ thể cần thu thập | Nguồn dữ liệu | Quyết định chốt cho V4 |
| :--- | :--- | :--- | :--- |
| **1. Hạ tầng Ollama NUC 13 Pro** | `eval_rate_tok_s` & `prompt_eval_rate_tok_s` (Agent & Verifier) theo `OLLAMA_NUM_THREAD ∈ {4, 6, 8, 12}`; `gbnf_vs_json_eval_rate_ratio` tại `num_ctx=16384`; RAM RSS đỉnh & swap khi bật `OLLAMA_MAX_LOADED_MODELS=2`. | `scripts/bench_ollama_nuc.py` + `ollama ps` + OS monitor | Chốt `OLLAMA_NUM_THREAD`, bật/tắt GBNF (`EVO-13`), quyết định giữ 2 model song song hay bắt buộc `--stage-wise` + tách `num_ctx` (`EVO-12`). |
| **2. Độ khớp ECS trên `LAKE01`** | So khớp tên trường thực tế trên `winlogbeat-*`, `filebeat-*`, `nftables-*`, `.alerts-security.alerts-*` với 23 trường ECS; tỉ lệ nén byte thực tế trên S2 & R8; kiểm tra `4624` khác `lab.logon_id` có bị gộp hay không. | Output `AlertReader` & `ToolSandbox` | Vá tên trường ECS lệch thực tế (nếu có) và chốt có loại `4624` khỏi `FOLDABLE_EVENT_CODES` (`F-06`) hay không. |
| **3. Hiệu suất Agent Bước 3 (Cold Run)** | Số vòng tool trung bình / incident (so với trần `8`); tỉ lệ kích hoạt Duplicate Call Guard; tỉ lệ lỗi parse JSON / schema lượt 1; tỉ lệ fail L1 lượt 1 (phân tách: `log_id` vs `quotes` vs S7 escape). | `logs/llm_calls.jsonl` + trace `run_paired_cf3_cf4()` | Xác nhận hiệu quả thực tế của Short Alias + Micro-Playbook + Seed Logs và mức cần thiết của `EVO-11`. |
| **4. Phân bổ Kiểm chứng (Bước 4)** | Tỉ lệ claim xử lý ở từng tầng: `L1` / `L2-Rules` / `l2_sigma_lite` / `L2-LLM (1 / 2 early-stop / 3 phiếu)`; tỉ lệ `uncertain` của `gemma4:26b` khi có MITRE checklist; tách riêng **Cold latency** vs **Warm-cache latency** & `cache_hit_rate`. | `VerificationPipeline` logs + `verifier_cache.db` + `llm_calls.jsonl` | Định lượng tỉ lệ claim xử lý ở 0 token trên thực tế và kiểm tra độ bảo thủ của `gemma4:26b`. |
| **5. An toàn S7 & SOAR thật (`ORCH01`)** | Số lần lệch cột TSV trên payload S7 thật (`= 0`); số lần rò rỉ `_id` thật trong Repair (`= 0`); kết quả thực thi + Rollback của `soar_block.py` (`NET01`) và `soar_disable_user.py` (`DC01` WinRM `:5986`); số vi phạm K4 (`= 0`). | Output kịch bản S7 + audit log `ORCH01` | Đóng dấu an toàn vận hành trước khi chạy đợt thực nghiệm chính thức `S1–S8`. |