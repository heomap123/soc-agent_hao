# PHASE 09 — ROLE-BASED `num_ctx`, ARTIFACT-HASHED CACHE, GBNF SWITCH & K1 TELEMETRY

> **Mã phát hiện / đề xuất xử lý:** `F-02` (P0), `F-04` / `EVO-13a` (P1), `F-08` / `EVO-13b` (P2), `EVO-12` (modified), `EVO-14` (chỉ phần telemetry; hoãn rule mới)  
> **Phụ thuộc:** Phase 08 hoàn tất  
> **Chế độ thực thi:** 100% offline trên `d:/soc-agent/` (dùng `httpx.MockTransport` & `LLM_MOCK_MODE=true`)  
> **Căn chỉnh Cổng 8→9 (2026-12-25):** Đối chiếu `PHASE_08_REPORT.md` — `quote_match_mode` (`"raw" | "sanitized_projection" | None`) nằm trực tiếp ở top-level kết quả `verify_claim_l1()` / `VerificationPipeline.verify_claim()` (tức `claim["verification"]["quote_match_mode"]`), và `method="l2_sigma_lite"` được ghi cho cả `supported`/`contradicted` của Sigma-Lite (ca abstain chuyển sang `method="l2_llm"`). Phase 09 đọc telemetry trực tiếp từ các khóa này (và bổ sung `quote_match_mode` vào `paired_log["verified_claims_cf4"]` trong `eval/harness.py`).

---

## 1. Mục tiêu Phase
1. Đồng bộ `scripts/bench_ollama_nuc.py` đọc mặc định `num_ctx` từ `config/settings.yaml` (`16384`) thay vì hardcode `8192` (`F-02`).
2. Triển khai **`num_ctx` theo vai trò** (`EVO-12` đã điều chỉnh tránh reload runner Ollama khi dùng chung model): `agent=16384`, **`triage=16384`**, `verifier=4096` (kèm tự nâng `4096 -> 8192 -> 16384` khi ước lượng token vượt ngưỡng).
3. Chống nhiễm cache bền vững (`F-04` / `EVO-13a`) bằng cách băm tự động `prompt` + `provider` + `model` + cờ `GBNF` + entry MITRE tương ứng vào khóa SQLite của `verify/cache.py`.
4. Bổ sung công tắc `ollama_use_gbnf_schema: true` (`F-08` / `EVO-13b`) và ghi log K1 (`num_ctx_used`, `num_ctx_escalated`, `use_gbnf_schema`).
5. Bổ sung telemetry (`EVO-14`): `sigma_lite_coverage`, `sigma_lite_abstention_rate`, `quote_match_mode_counts`, và tách **Cold-run vs. Warm-cache latency** trong K1. **Không viết thêm rule Sigma-Lite mới.**

## 2. Prompt Thực thi Độc lập cho Antigravity

```text
Bạn là Senior Python & AI Systems Engineer thực hiện **Phase 09 (Role-based `num_ctx`, Artifact-Hashed Cache, GBNF Switch & K1 Telemetry)** tại `d:/soc-agent/` (100% offline).

1. Đọc `MASTER_IMPLEMENTATION_PLAN.md`, `PHASE_09_CPU_CTX_CACHE_AND_TELEMETRY.md`, và `PHASE_08_REPORT.md`.
2. Kiểm tra trực tiếp: `config/settings.yaml`, `config/loader.py`, `.env.example`, `agent/llm_client.py`, `verify/cache.py`, `verify/l2_llm.py`, `eval/metrics/chain_metrics.py`, `eval/harness.py`, `scripts/bench_ollama_nuc.py`.
3. Triển khai đúng phạm vi:
   - `config/settings.yaml`, `config/loader.py`, `.env.example`: giữ `ollama_num_ctx: 16384`; thêm `ollama_num_ctx_agent: 16384`, `ollama_num_ctx_triage: 16384` (= `agent` tránh reload runner khi dùng chung `qwen3.6:35b-a3b`), `ollama_num_ctx_verifier: 4096`, `ollama_verifier_ctx_escalate_tokens: 3200`, `ollama_use_gbnf_schema: true`.
   - `agent/llm_client.py`: thêm `resolve_num_ctx(role, messages, override_num_ctx=None)` với auto-escalation bảo thủ cho `verifier` (`4096 -> 8192 -> 16384`), warning nếu `triage` trùng model `agent` nhưng khác `num_ctx`; tôn trọng `ollama_use_gbnf_schema`; ghi thêm `num_ctx_used`, `num_ctx_escalated`, `use_gbnf_schema` vào `logs/llm_calls.jsonl`.
   - `verify/cache.py` & `verify/l2_llm.py`: thêm `compute_artifact_hash(prompt_ver, verifier_prompt, provider, model, use_gbnf_schema, mitre_entry)` đưa vào khóa SHA-256 SQLite cache (tương thích an toàn DB cũ).
   - `eval/metrics/chain_metrics.py` (& `eval/harness.py` nếu cần): tách `cold_run_latency_ms` vs `warm_cache_latency_ms` trong K1; thêm `sigma_lite_stats` (`technique_claims_total`, `sigma_lite_handled`, `sigma_lite_supported`, `sigma_lite_contradicted`, `sigma_lite_coverage`, `sigma_lite_abstention_rate`) và `quote_match_mode_counts`. KHÔNG thêm rule Sigma-Lite mới.
   - `scripts/bench_ollama_nuc.py`: đọc mặc định `agent_num_ctx` (`16384`) và `verifier_num_ctx` (`4096`) từ `config/loader.py::load_settings()`; hỗ trợ `--agent-num-ctx`, `--verifier-num-ctx`, `--threads`, `--compare-gbnf`, `--dry-run`.
4. Không sửa `verify/l2_rules.py`, `agent/prompts.py`, `tools/sandbox.py`, `config/attack_offline.json`, `eval/labeling/blind_label_ui.py`; không nối mạng thật.
5. Tạo `tests/test_phase9.py` (test `num_ctx` + escalation, same-model warning, GBNF switch, cache invalidation theo MITRE/prompt/provider/model, Cold/Warm K1 + `sigma_lite_stats`, `bench_ollama_nuc.py --dry-run`).
6. Chạy `.\.venv\Scripts\python.exe scripts/bench_ollama_nuc.py --dry-run` và `.\.venv\Scripts\pytest.exe -v` (100% pass, `0 failed`).
7. Xuất `docs/project-evolution/implementation-reports/PHASE_09_REPORT.md` và báo cáo ngắn gọn (ghi rõ các mục vẫn `UNMEASURED`).
```