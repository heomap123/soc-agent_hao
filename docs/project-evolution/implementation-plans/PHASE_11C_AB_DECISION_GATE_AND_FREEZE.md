# PHASE 11C — TEST A/B TÙY CHỌN, CỔNG QUYẾT ĐỊNH (A vs. B) & ĐÓNG BĂNG TAG `v4.1-m05-opt`

> **Điều kiện tiên quyết:** Đã hoàn tất & nghiệm thu **Phase 11A** và **Phase 11B**.
>
> **Mục tiêu:** Chốt nốt 2 phép thử A/B nhanh (`draft_num_predict`, `Vulkan iGPU`), đi qua **Cổng Quyết định Phương án A vs. Phương án B**, và đóng băng commit/tag sạch sẵn sàng bàn giao sang Laptop B.

## Phần 1 — Phép thử A/B Nhanh 15 Phút (Đợt 1b — Tùy chọn)

### 1.1 A/B `draft_num_predict = 3` vs `4` cho Qwen3.6 (Lossless Speculative Boost)

* **Trên SSH M05 (Người dùng):**

  ```
  printf 'FROM qwen3.6:35b-a3b\nPARAMETER draft_num_predict 4\n' | ollama create qwen3.6-d4 -f -
  
  ```

* **Trên Máy C (Antigravity):** Đo cùng payload JSON GBNF (`num_predict=512`, `think=False`) giữa `qwen3.6:35b-a3b` (mặc định `n-max=2`) và `qwen3.6-d4`.

* **Quyết định:** Nếu `qwen3.6-d4` tăng `eval_rate_tok_s` rõ rệt (>= 10%) và JSON hợp lệ 100% thì giữ alias (hoặc áp khi dùng Phương án B); nếu không thắng thì xóa bằng `ollama rm qwen3.6-d4`.

### 1.2 A/B `OLLAMA_IGPU_ENABLE=1` (Vulkan 64 EU — Kỳ vọng thận trọng)

* **Trên SSH M05 (Người dùng):** Tạm thêm `Environment="OLLAMA_IGPU_ENABLE=1"` vào `/etc/systemd/system/ollama.service.d/override.conf`, `sudo systemctl daemon-reload && sudo systemctl restart ollama`.

* **Trên Máy C (Antigravity):** Chạy probe 25 dòng cho cả Qwen và Gemma.

* **Tiêu chí giữ:** Tổng `prefill_sec + eval_sec` giảm >= 20% VÀ `Swap < 50 MiB` trên M05. Nếu không đạt, **gỡ ngay** `OLLAMA_IGPU_ENABLE=1` và restart Ollama về CPU thuần.

## Phần 2 — Cổng Quyết định: Phương án A vs. Phương án B

Đối chiếu kết quả đo thực tế của **S2 Chain A (CF3+CF4)** sau Phase 11A + 11B + Phần 1:

* **NHÁNH A (Khuyến nghị mặc định — Dừng ở Phương án A `Ollama Pro`):**

  * **Điều kiện:** S2 Chain A đã về **`<= 240–270s`**, 0 timeout, 0 lỗi schema/HTTP 400, ước lượng Full Benchmark còn \~2.5–3.5 giờ.

  * **Hành động:** Bỏ qua Phần 3, đi thẳng tới **Phần 4 (Đóng băng Tag)** để giữ kiến trúc vận hành đơn giản nhất cho Laptop B (1 cổng SSH `:11434`, 0 sửa `_call_openai_compat`).

* **NHÁNH B (Chỉ kích hoạt nếu cần ép xuống `<= 180s` hoặc log thật `LAKE01` vẫn quá nặng):**

  * Thực hiện **Phần 3** bên dưới.

## Phần 3 — Triển khai Phương án B: Dual `llama-server` Hybrid-Core *(Chỉ chạy khi chọn Nhánh B)*

### 3.1 Trên SSH M05 (Người dùng): Dừng Ollama & Tạo 2 Service `llama-server`

```
sudo systemctl stop ollama
sudo mkdir -p /var/cache/llama-slots/qwen /var/cache/llama-slots/gemma
sudo chown -R ollama:ollama /var/cache/llama-slots

# Service 1: Qwen3.6 Agent + Triage (:11435)
sudo tee /etc/systemd/system/llama-server-qwen.service >/dev/null <<'EOF'
[Unit]
Description=llama-server Qwen3.6 Agent+Triage (Hybrid 2P+4E)
After=network.target m05-perf-tune.service

[Service]
User=ollama
Group=ollama
ExecStart=/usr/local/lib/ollama/llama-server \
  --model /usr/share/ollama/.ollama/models/blobs/sha256-d372de8e934898a59e6ccfabc3368474711384d8f1fd4d22d87a3f0a45400cdc \
  --host 127.0.0.1 --port 11435 --no-webui --offline \
  --no-mmproj \
  --jinja --reasoning off --reasoning-budget 0 \
  -c 16384 -np 1 -ctk q8_0 -ctv q8_0 -fa on -b 1024 -ub 1024 \
  -t 2 --cpu-mask 0x5 --cpu-strict 1 --prio 2 --poll 100 \
  -tb 6 --cpu-mask-batch 0xf5 --cpu-strict-batch 1 --prio-batch 2 \
  --spec-type draft-mtp --spec-draft-n-max 4 --spec-draft-backend-sampling \
  --cache-ram 6144 --slot-save-path /var/cache/llama-slots/qwen
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF

# Service 2: Gemma4 Verifier (:11436)
sudo tee /etc/systemd/system/llama-server-gemma.service >/dev/null <<'EOF'
[Unit]
Description=llama-server Gemma4 Verifier (Hybrid 2P+4E)
After=network.target m05-perf-tune.service

[Service]
User=ollama
Group=ollama
ExecStart=/usr/local/lib/ollama/llama-server \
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
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now llama-server-qwen.service llama-server-gemma.service

```

*(Mở SSH Tunnel 2 cổng từ Máy C/Laptop B: `ssh -N -L 11435:127.0.0.1:11435 -L 11436:127.0.0.1:11436 iap491@79.79.79.77`.)*

### 3.2 Trên Máy C (Antigravity): Cập nhật `_call_openai_compat()` (`agent/llm_client.py:540-570`)

* Khi `json_schema` được truyền: gửi `response_format={"type": "json_schema", "json_schema": {"name": "soc_schema", "strict": True, "schema": json_schema}}`.

* Luôn truyền `chat_template_kwargs={"enable_thinking": False}` khi `think=False`.

* Cho phép `api_key` rỗng khi `base_url` là `127.0.0.1` / `localhost`.

* Parse khối `data.get("timings")` (`prompt_ms`, `predicted_ms`, `predicted_per_second`, `cache_n`) ghi đầy đủ vào `logs/llm_calls.jsonl` để không mất telemetry của `smoke_live_check.py`.

* Bổ sung unit test cho `_call_openai_compat()` trong `tests/test_phase11_perf_opt.py` và chạy lại `pytest -v` + đo lại S2 Chain A.

## Phần 4 — Đóng băng Phiên bản Trước Khi Bàn giao Laptop B (Antigravity + Người dùng)

1. Xác nhận `.\.venv\Scripts\pytest.exe -v` **100% PASS, 0 failed**.

2. Đảm bảo không commit file tạm/cache (`logs/llm_calls*.jsonl`, `logs/eval_runs/verifier_cache.db*`, file backup `.bak*`).

3. Kiểm tra `git status` và `git diff --stat`, sau đó (khi người dùng xác nhận) commit sạch và gắn tag:

   ```
   git add -A
   git commit -m "perf(phase11): optimize M05 context compression, KV prefix caching, and verifier projection"
   git tag -a v4.1-m05-opt -m "Verified M05 performance optimization ready for Laptop B live lab"
   
   ```

4. Xác nhận `git status --short` rỗng (`git_dirty == false`) và `run_manifest.json` ghi đủ `git_commit`, `config_hash`, `prompt_bundle_hash` trước khi đóng gói sang Laptop B.