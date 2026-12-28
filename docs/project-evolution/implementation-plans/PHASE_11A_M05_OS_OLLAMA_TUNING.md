# PHASE 11A — TỐI ƯU PHẦN CỨNG, LINUX KERNEL & OLLAMA PRO TRÊN MINI PC M05

> **Phạm vi:** Trụ cột 1 + Phương án A (Đợt 1a + 1c) trên Mini PC **M05** (`79.79.79.77`).  
> **Nguyên tắc:** **0 thay đổi mã nguồn `soc-agent`**, đảo ngược 100% được.  
> **Phân vai:**
> - **Người dùng (trên SSH M05):** Chạy các lệnh `sudo` cấu hình hệ thống & Ollama.
> - **Antigravity (trên Máy C `D:\soc-agent`):** Kiểm tra tunnel `http://127.0.0.1:11434`, chạy probe 25 dòng đối chiếu A/B với mốc baseline, tổng hợp báo cáo đạt/không đạt.

---

## 1. Mục tiêu & Mốc Baseline Đối chiếu

| Chỉ số | Mốc Baseline (`VERIFIED_LIVE`) | Tiêu chí ĐẠT của Phase 11A |
| :--- | :--- | :--- |
| `qwen3.6:35b-a3b` (25 dòng, 1725 p_tok) | Prefill `34.01 tok/s` (`50.72s`) \| Eval `8.32 tok/s` | Tăng rõ rệt & không tụt xung cuối lượt |
| `gemma4:26b` (25 dòng, 1764 p_tok) | Prefill `18.77 tok/s` (`94.00s`) \| Eval `7.00 tok/s` | Tăng rõ rệt & ổn định |
| `AnonHugePages` (`/proc/meminfo`) | `0 kB` | Nhảy lên **`~20–24 GiB`** sau khi nạp 2 model |
| Công suất RAPL & Nhiệt độ (tải >60s) | Bóp về `15–20W`, decode tụt `9.15 -> 6.51 tok/s` | Duy trì `>= 28W` ổn định, `x86_pkg_temp < 82°C` |
| RAM & Swap (`free -h`) | `42 GiB used / 18 GiB avail / Swap 1.6 MiB` | `Swap < 50 MiB`, không OOM |

---

## 2. Nhiệm vụ trên Mini PC M05 (Người dùng chạy qua SSH `iap491@M05`)

### Bước 2.1 — Kiểm tra BIOS (Khuyến nghị trước khi chỉnh OS)
Nếu có thể vào BIOS ASUS NUC 13 Pro: đặt Power Profile sang **Performance** (PL1 `28–35W`, PL2 `45–55W`). Nếu không tiện vào BIOS ngay, tiếp tục Bước 2.2 (chỉnh qua Linux RAPL powercap + `thermald`).

### Bước 2.2 — Tạo cấu hình `thermald` ngưỡng chủ động `82°C`
```bash
sudo tee /etc/thermald/thermal-conf.xml >/dev/null <<'EOF'
<?xml version="1.0"?>
<ThermalConfiguration>
  <Platform>
    <Name>M05 NUC13 i3-1315U Performance</Name>
    <ProductName>*</ProductName>
    <Preference>PERFORMANCE</Preference>
    <ThermalZones>
      <ThermalZone>
        <Type>x86_pkg_temp</Type>
        <TripPoints>
          <TripPoint>
            <Temperature>82000</Temperature>
            <type>passive</type>
          </TripPoint>
        </TripPoints>
      </ThermalZone>
    </ThermalZones>
  </Platform>
</ThermalConfiguration>
EOF
sudo systemctl restart thermald
systemctl is-active thermald
```

### Bước 2.3 — Tạo systemd oneshot tối ưu CPU, RAPL, THP và VM (`m05-perf-tune.service`)
```bash
sudo tee /etc/systemd/system/m05-perf-tune.service >/dev/null <<'EOF'
[Unit]
Description=M05 Performance Tuning (RAPL, Governor, EPP, HWP, THP, Sysctl)
After=multi-user.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/bash -c '\
  for g in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do [ -w "$g" ] && echo performance > "$g"; done; \
  for e in /sys/devices/system/cpu/cpu*/cpufreq/energy_performance_preference; do [ -w "$e" ] && echo performance > "$e"; done; \
  [ -w /sys/devices/system/cpu/intel_pstate/hwp_dynamic_boost ] && echo 1 > /sys/devices/system/cpu/intel_pstate/hwp_dynamic_boost; \
  [ -w /sys/class/powercap/intel-rapl:0/constraint_0_power_limit_uw ] && echo 30000000 > /sys/class/powercap/intel-rapl:0/constraint_0_power_limit_uw || true; \
  [ -w /sys/class/powercap/intel-rapl:0/constraint_1_power_limit_uw ] && echo 50000000 > /sys/class/powercap/intel-rapl:0/constraint_1_power_limit_uw || true; \
  echo always > /sys/kernel/mm/transparent_hugepage/enabled; \
  echo defer+madvise > /sys/kernel/mm/transparent_hugepage/defrag; \
  sysctl -w vm.swappiness=1 vm.vfs_cache_pressure=50'

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now m05-perf-tune.service
```

### Bước 2.4 — Cập nhật Ollama Pro (`override.conf` + NVMe KV Cache)
Gỡ `OLLAMA_NUM_THREAD=4` (vô tác dụng trên Ollama `0.40.26`) và bật Persistent Disk KV Cache `20g` trên NVMe:
```bash
sudo mkdir -p /var/cache/ollama-kv
sudo chown -R ollama:ollama /var/cache/ollama-kv

sudo tee /etc/systemd/system/ollama.service.d/override.conf >/dev/null <<'EOF'
[Service]
Environment="OLLAMA_HOST=127.0.0.1:11434"
Environment="OLLAMA_MAX_LOADED_MODELS=2"
Environment="OLLAMA_KEEP_ALIVE=-1"
Environment="OLLAMA_FLASH_ATTENTION=1"
Environment="OLLAMA_KV_CACHE_TYPE=q8_0"
Environment="OLLAMA_KV_CACHE_DIR=/var/cache/ollama-kv"
Environment="OLLAMA_KV_CACHE_DISK_SIZE=20g"
Environment="OLLAMA_KV_CACHE_POLICY=lru"
EOF

sudo systemctl daemon-reload
sudo systemctl restart ollama
systemctl is-active ollama
```

---

## 3. Nhiệm vụ của Antigravity (Trên Máy C `D:\soc-agent`)

> **CHẾ ĐỘ:** Read-Only với mã nguồn repo. KHÔNG sửa code, KHÔNG sửa `config/settings.yaml`, KHÔNG commit/tag.

1. Xác nhận tunnel sẵn sàng: `curl.exe -s http://127.0.0.1:11434/api/tags` (đủ `qwen3.6:35b-a3b` và `gemma4:26b`).
2. Chạy lại đúng **probe 25 dòng ECS TSV** (`think=False`, `format="json"`, `num_predict=64`, KHÔNG truyền `options.num_thread`) cho cả `qwen3.6:35b-a3b` (`num_ctx=16384`) và `gemma4:26b` (`num_ctx=8192`).
3. Chạy thêm 1 lần lặp lại đúng cùng payload 25 dòng (cùng prefix) để kiểm chứng NVMe/RAM KV Cache hit.
4. Báo cáo bảng so sánh trực tiếp **Before (Baseline) vs. After (Phase 11A)** kèm yêu cầu người dùng chạy lệnh kiểm tra trên M05:
   ```bash
   grep -E "AnonHugePages|MemAvailable|SwapFree" /proc/meminfo
   cat /sys/class/powercap/intel-rapl:0/constraint_0_power_limit_uw /sys/class/thermal/thermal_zone*/temp 2>/dev/null | head -n 6
   ollama ps && free -h
   ls -lh /var/cache/ollama-kv
   ```

---

## 4. Lệnh Rollback (Nếu cần quay về trạng thái cũ)
```bash
sudo systemctl disable --now m05-perf-tune.service
sudo rm -f /etc/systemd/system/m05-perf-tune.service /etc/thermald/thermal-conf.xml
sudo systemctl restart thermald
echo madvise | sudo tee /sys/kernel/mm/transparent_hugepage/enabled
sudo sysctl -w vm.swappiness=60 vm.vfs_cache_pressure=100
```