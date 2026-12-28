# PHASE 11B — TỐI ƯU NGỮ CẢNH & KV PREFIX CACHE TẦNG `soc-agent` (TRỤ CỘT 3)

> **Phạm vi:** Workspace `D:\soc-agent` (thuần Python, ~160 dòng).  
> **Mục tiêu:** Triển khai đủ 6 hạng mục `T3.1`–`T3.6` từ bản thiết kế v3, cắt **45–65% thời gian cold-run** trong khi bảo toàn **100% bất biến khoa học**.  
> **Yêu cầu chặt chẽ cho Antigravity:**
> - **KHÔNG** `git commit`, `git tag`, `git push` trong phase này (chờ nghiệm thu xong mới đóng băng ở Phase 11C).
> - **KHÔNG** thay đổi ngưỡng `300s` trong `scripts/smoke_live_check.py`.
> - **KHÔNG** hạ `ollama_num_predict_agent` (giữ `1536`), **KHÔNG** nới lỏng `ToolSandbox` (`extra="forbid"`), **KHÔNG** thêm quy tắc mới vào Sigma-Lite.
> - **TUYỆT ĐỐI** giữ nguyên `messages[0]` (`AGENT_SYSTEM_PROMPT`) sạch 7 từ cấm (`l1`, `l2`, `verifier`, `verification`, `repair`, `self-consistency`, `withdrawn` — `tests/test_phase4.py:109-118`) và giống hệt 100% giữa `CF3` và `CF4`.

---

## 1. Đặc tả Chi tiết 6 Hạng mục Triển khai (`T3.1` → `T3.6`)

### T3.1 — Hợp nhất Briefing/Alerts TSV, Mở rộng Seed Logs & Prefix-Safe Playbook (`agent/loop.py`)
1. **Giữ nguyên lớp phát hiện S7 Round 0:** Trước khi chuyển sang TSV, vẫn chạy `detect_injection_indicators(raw_payload)` trên payload thô ban đầu để không làm mất tín hiệu S7.
2. **Hợp nhất `build_incident_briefing()` + `initial_payload` (`agent/loop.py:282-316, 479-499`):**
   - Giữ nguyên chuỗi tiêu đề `"INCIDENT BRIEFING"` (bắt buộc để pass `tests/test_phase6.py:160-161`).
   - Bỏ khối dump JSON `initial_payload` lặp lại; thay bằng 2 bảng TSV gọn chạy qua `sanitize_tsv_cell()` và bọc `wrap_untrusted_log(..., session_nonce)`:
     - `ALERTS_TABLE` (chỉ in cột có ít nhất 1 giá trị khác rỗng): `alert_id`, `rule_type`, `rule_name`, `timestamp_utc`, `host`, `user`, `source_ip`, `destination_ip`, `process`, `logon_id`, `mitre`, `ti_matches`, `threshold_count`, `evidence_refs`.
     - `CANDIDATE_LINKS_TABLE` (chỉ xuất khi có links): `link_id`, `from_alert`, `to_alert`, `strength`, `basis`, `adjustments`, `evidence_aliases`.
3. **Mở rộng `_build_seed_context_block()` (`agent/loop.py:222-279`):**
   - Ngoài log từ `CandidateLink` strong/medium, nạp bổ sung các `log_id` đại diện có sẵn trong `alert.evidence_resolution["refs"]` (tổng giới hạn `max_seed_logs = 20`, chạy qua `fold_similar_events` + `format_logs_compact_table`, đăng ký đầy đủ vào `seen_log_ids` và bảng alias `L01..`).
   - Mục đích: Kịch bản đơn alert (`S1/S3/S4/S5/S7/S8`) có ngay seed evidence ở Round 1, tránh tốn oan 1 vòng LLM (~130s).
4. **Prefix-Safe Playbook Ordering (`agent/loop.py:493-504`):**
   - Đặt khối `PLAYBOOK` tĩnh lên **trước** dòng `ACTIVE SESSION NONCE: "..."` trong `messages[1]` để tối đa hóa KV Prefix Hit giữa các lần chạy cùng playbook mà vẫn giữ `session_nonce` ngẫu nhiên từng phiên.

### T3.2 — Static Forensic Superset `VERIFIER_ECS_FIELDS` & Bảo toàn KV Cache (`verify/l2_llm.py`)
1. Định nghĩa hằng tĩnh **`VERIFIER_ECS_FIELDS: tuple[str, ...]`** = 23 trường `CORE_ECS_FIELDS` (`tools/sandbox.py:18-42`) hợp với **~28 trường forensic tĩnh** phủ toàn bộ 23 kỹ thuật MITRE:
   - `winlog.event_data.SourceImage`, `winlog.event_data.ScriptBlockText`, `powershell.file.script_block_text`, `process.executable`, `process.parent.executable`
   - `winlog.event_data.TicketEncryptionType`, `winlog.event_data.ServiceName`, `winlog.event_data.TicketOptions`, `winlog.event_data.LogonType`, `winlog.event_data.Status`, `winlog.event_data.SubStatus`, `winlog.event_data.FailureReason`, `event.outcome`, `event.dataset`, `winlog.channel`
   - `winlog.event_data.ShareName`, `winlog.event_data.RelativeTargetName`, `winlog.event_data.ImagePath`, `winlog.event_data.ServiceFileName`, `winlog.event_data.TaskName`, `winlog.event_data.TargetUserName`, `winlog.event_data.MemberName`, `group.name`
   - `registry.path`, `registry.value`, `registry.data.strings`, `winlog.event_data.TargetObject`, `winlog.event_data.Details`
   - `file.path`, `file.name`, `file.hash.sha256`, `winlog.event_data.TargetFilename`, `url.full`, `url.domain`, `dns.question.name`, `network.protocol`
2. Trong `build_independent_verifier_messages()`:
   - Chiếu mỗi `doc["_source"]` bằng `VERIFIER_ECS_FIELDS` (chỉ giữ khóa có giá trị `is not None`), giữ `EVIDENCE_LOGS` **byte-identical 100%** giữa mọi claim trích cùng tập log.
   - Deduplicate `evidence_docs` theo `(_id, _index)` bên trong `sorted_docs` (`verify/l2_llm.py:94-97`) và đảm bảo sắp xếp cố định theo `log_id`.
   - Nếu `claim.fields` hoặc `ev.quotes` có khóa lạ nằm ngoài `VERIFIER_ECS_FIELDS`, trích giá trị thực từ `doc["_source"]` đặt vào `extra_cited_field_values` bên trong khối **`CLAIM_TO_VERIFY`** (nằm ở cuối prompt → không làm vỡ KV Prefix Cache).
   - Lược 2 mảng `required_observables`/`negative_indicators` bị lặp khỏi bản sao trong `mitre_attack_reference` (giữ nguyên đầy đủ trong `mitre_behavioral_checklist` để pass `tests/test_phase3.py:328` và `tests/test_phase7_fixes.py:350-355`).
3. Tăng `VERIFIER_PROMPT_VERSION = "v1.1"` (`verify/l2_llm.py:24`) để `compute_artifact_hash()` tự động vô hiệu hóa cache cũ.
4. Bổ sung vào `VERIFIER_SYSTEM_PROMPT`: yêu cầu trường `"reason"` ngắn gọn tối đa **35 từ**.

### T3.3 — Prefix-Clustered Verification Queue (`eval/harness.py`, `agent/loop.py`)
- Trước khi lặp gọi `v_pipe.verify_claim()` ở Stage 2 (`eval/harness.py:161-183`) và `run_paired_cf3_cf4()` (`agent/loop.py:854-866`), sắp xếp chỉ số thực thi theo khóa:
  `(tuple(sorted({ev.log_id for ev in claim.evidence})), claim.claim_id)`
- Ánh xạ kết quả trả về đúng thứ tự gốc của `initial_results` để không làm đổi cấu trúc output hay báo cáo.

### T3.4 — Nén `triage_input` & Hợp nhất Triage CF3+CF4 về Stage 4b (`triage/report.py`, `eval/harness.py`)
1. **`triage/report.py:160-163`:**
   - Xây dựng bản nén `compact_chains` **chỉ dùng cho prompt LLM** (**KHÔNG mutate `chains` gốc** trả ra ở cuối hàm): giữ `chain_id`, `alert_ids`, `start_utc`, `end_utc`, `hosts`, `users`, `mitre_techniques`, `mitre_names: {tid: name}`.
   - Xây dựng `compact_claims`: giữ `claim_id`, `type`, `subtype`, `text`, `fields`; khi `verify_enabled=True` bổ sung `verdict: ver.get("label")` và `confidence_level: ver.get("confidence_level") or ("deterministic" if ver.get("method") in {"l2_rules", "l2_sigma_lite"} else None)`.
   - Bổ sung mảng gọn `uncertain_claim_ids` (lấy từ `unverified_flags` có `label == "uncertain"`) để Triage nhận biết tồn tại claim chưa chắc chắn, trong khi code Python vẫn chặn cứng không cho gắn vào `based_on`.
2. **`eval/harness.py:124-326` (`--stage-wise`):**
   - Dời `generate_triage_report(..., verify_enabled=False)` (CF3) ra khỏi Stage 1 (không để xen Triage làm xóa KV Cache `AGENT_SYSTEM_PROMPT`).
   - Trong Stage 4, chạy 2 vòng con tuần tự:
     - **4a:** Re-verify toàn bộ claim đã sửa của cả lô trên Gemma + `build_attack_chains`.
     - **4b:** Chạy liên tiếp toàn bộ Triage CF3 + CF4 của cả lô trên Qwen.
   - **Giữ nguyên 4 tên trong `stage_order`** để pass `tests/test_phase7.py:469-475`.

### T3.5 — Tối ưu Bước 3 & Schema GBNF Gọn (`agent/prompts.py`, `agent/loop.py`)
1. **`agent/prompts.py:13-53`:** Bổ sung hướng dẫn tĩnh (kiểm tra sạch 7 từ cấm của `test_phase4.py:116`):
   - Gộp 2–3 tool độc lập vào cùng 1 lượt `tool_calls`; bỏ qua gọi tool nếu `SEED EVIDENCE LOGS` đã đủ bằng chứng.
   - Giữ `claim.text` súc tích (≤ 25 từ nhưng đủ thực thể cốt lõi host/user/process/IP) và `summary` ≤ 60 từ.
   - Trong mỗi `evidence[].quotes`, chỉ trích **1–3 trường ECS cốt lõi** chứng minh trực tiếp cho claim (không cắt bớt danh sách `evidence[]` hay `fields` cốt lõi).
2. **`agent/loop.py:49-53` (`_inlined_claim_schema`):** Loại bỏ khóa `"verification"` khỏi JSON Schema gửi cho Agent Bước 3, CF2 và Repair (Pydantic đã có `default_factory=dict`).

### T3.6 — Nâng chuẩn Truy vết Khoa học (`eval/harness.py`)
- Giữ nguyên `compute_config_hash(cfg)` (`eval/harness.py:87-95`, bảo đảm `tests/test_phase10.py:48` pass 100%).
- Thêm hàm `compute_prompt_bundle_hash()` (SHA-256 của `AGENT_SYSTEM_PROMPT` + `TRIAGE_SYSTEM_PROMPT` + `VERIFIER_SYSTEM_PROMPT` + `VERIFIER_PROMPT_VERSION` + `VERIFIER_ECS_FIELDS`) và ghi trường `prompt_bundle_hash` vào `run_manifest.json`.
- Xác nhận `prompt_bundle_hash` **tuyệt đối không xuất hiện** trong `blind_labeling_package.jsonl`.

---

## 2. Bộ Unit Test Bắt buộc (`tests/test_phase11_perf_opt.py`)

Tạo file `tests/test_phase11_perf_opt.py` kiểm chứng tối thiểu 8 nhóm test:
1. `VERIFIER_ECS_FIELDS` giữ đủ các trường phản bác (`SourceImage`, `TicketEncryptionType`, `ShareName`, `ScriptBlockText`, `TargetObject`...), loại bỏ rác Winlogbeat, và 2 claim cùng tập log tạo `EVIDENCE_LOGS` **byte-identical**.
2. Khóa lạ ngoài `VERIFIER_ECS_FIELDS` được đưa vào `extra_cited_field_values` trong `CLAIM_TO_VERIFY` (không sửa `EVIDENCE_LOGS`).
3. `initial_payload` TSV giữ nguyên `"INCIDENT BRIEFING"`, vẫn chạy `detect_injection_indicators` Round 0, và đặt `PLAYBOOK` trước `ACTIVE SESSION NONCE`.
4. `_build_seed_context_block()` nạp được seed logs từ `alert.evidence_resolution["refs"]` cho kịch bản đơn alert (0 `CandidateLink`).
5. Prefix-Clustered Verification Queue gom nhóm đúng theo `sorted(evidence_log_ids)` và trả kết quả đúng thứ tự gốc.
6. `triage_input` nén không mutate `chains` gốc, giữ `verdict` + `confidence_level` + `uncertain_claim_ids`; Stage 4b gom Triage CF3+CF4 và giữ nguyên 4 tên `stage_order`.
7. `_inlined_claim_schema` không chứa khóa `"verification"`; `AGENT_SYSTEM_PROMPT` sạch 7 từ cấm và `CF3 ≡ CF4` byte-identical.
8. `run_manifest.json` có `prompt_bundle_hash` và `blind_labeling_package.jsonl` không rò rỉ trường này.

---

## 3. Kiểm chứng & Báo cáo Kết quả Phase 11B

1. Chạy toàn bộ bộ test offline:
   ```powershell
   .\.venv\Scripts\pytest.exe -v
   ```
   *Yêu cầu:* **100% PASS, 0 failed**.
2. Chạy kiểm chứng live qua tunnel `http://127.0.0.1:11434` (dùng biến môi trường phiên tạm `LLM_MOCK_MODE=false`, `LLM_PROFILE=local`, `ES_MOCK_MODE=true`, `SOAR_MOCK_MODE=true`, không sửa `.env` gốc):
   - 1 lượt End-to-End `run_paired_cf3_cf4` trên **S2 Chain A** (`ALT-S2-A1..A3`).
   - 1 lượt probe **L2-LLM Verifier** (`gemma4:26b`, `T1059.001`).
3. Báo cáo gọn gồm:
   - `git diff --stat` và kết quả `pytest -v`.
   - Bảng so sánh từng bước **Baseline (`594.79s` / `657.24s`) vs. Phase 11B** (`p_tok`, `e_tok`, `latency_s`, `rounds_used`, `schema_errors`, `l1_error_rate`, `k4_violations`, `cold_latency_sec`).
   - Kết luận đề xuất cho Cổng Quyết định ở Phase 11C (dừng ở Phương án A hay cần sang Phương án B).