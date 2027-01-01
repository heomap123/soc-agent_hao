#!/bin/bash
# Cai phan ORCH01 cua muc 3.12 (Ticket + Analyst UI + SOAR o che do MOCK), khong can Internet.
#   sudo bash setup-orch01.sh --check     chi xem, khong thay doi gi
#   sudo bash setup-orch01.sh             cai dat (chay lai nhieu lan duoc)
set -euo pipefail
SRC="$(cd "$(dirname "$0")" && pwd)"
cd /   # user soc khong vao duoc home cua nguoi chay sudo, pip se loi neu dung o do
APP=/home/soc/soc-agent; VENV=/home/soc/venv; CERT=/home/soc/certs/dc01-winrm.pem
KEY=/home/soc/.ssh/soar_net01; UNIT=/etc/systemd/system/soc-ui.service

port() { timeout 4 bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null && echo "MO" || echo "KHONG VAO DUOC"; }
have() { if [ -e "$1" ]; then echo "co"; else echo "CHUA CO"; fi; }

check() {
  echo "== He thong";  hostname; . /etc/os-release; echo "$PRETTY_NAME | $(python3 --version 2>&1) | $(uname -m)"
  ip -br -4 addr | grep -v '^lo'; ip route | grep default || echo "khong co default route"
  timedatectl show -p Timezone -p NTPSynchronized; chronyc tracking 2>/dev/null | grep -E 'Reference|Last offset' || echo "chrony: CHUA CO"
  echo "== Thanh phan"
  echo "user soc:      $(id -u soc 2>/dev/null || echo 'CHUA CO')"
  echo "venv:          $(have $VENV/bin/python)"
  echo "ensurepip:     $(python3 -c 'import ensurepip' 2>/dev/null && echo co || echo 'CHUA CO (goi python3-venv)')"
  echo "soc-agent:     $(have $APP/soc_agent_cli.py)"
  echo "khoa SOAR:     $(have $KEY)"
  echo "cert DC01:     $(have $CERT)"
  echo "dich vu UI:    $(systemctl is-active soc-ui 2>/dev/null || true)"
  [ -f $APP/.env ] && grep -E '^(SOAR_MOCK_MODE|ES_MOCK_MODE|SOAR_NET01_SSH_HOST|DC01_WINRM_URL)=' $APP/.env
  echo "== Ket noi tu ORCH01 (chi mo ket noi TCP)"
  echo "NET01  22:     $(port 10.10.30.254 22)"
  echo "LAKE01 9200:   $(port 10.10.30.10 9200)"
  echo "DC01   53:     $(port 10.10.10.10 53)"
  echo "DC01   5986:   $(port 10.10.10.10 5986)"
  curl -fsS -m 5 http://10.10.30.20:8000/health 2>/dev/null || echo "UI /health: chua tra loi"
  echo
}

[ "$(id -u)" = 0 ] || { echo "Hay chay bang sudo"; exit 1; }
[ "${1:-}" = "--check" ] && { check; exit 0; }
[ $# -eq 0 ] || { echo "Tham so khong hop le: $1"; exit 1; }

# --- Kiem tra truoc, chua thay doi gi ---
hostname -I | grep -qw 10.10.30.20 || { echo "DUNG: may nay khong mang IP 10.10.30.20"; exit 1; }
[ "$(uname -m)" = x86_64 ] || { echo "DUNG: can x86_64"; exit 1; }
python3 -c 'import sys; sys.exit(sys.version_info[:2] != (3, 12))' || { echo "DUNG: bo thu vien danh cho Python 3.12"; exit 1; }
(cd "$SRC" && sha256sum -c --quiet SHA256SUMS) || { echo "DUNG: file bi thieu hoac hong khi chep"; exit 1; }
python3 -c 'import ensurepip' 2>/dev/null || [ -x $VENV/bin/pip ] || {
  echo "DUNG: thieu python3-venv. Mo cong Internet tren NET01 (sudo gate-open), chay: sudo apt -y install python3-venv, roi sudo gate-close"; exit 1; }

timedatectl set-timezone Asia/Ho_Chi_Minh
id soc >/dev/null 2>&1 || useradd -m -s /bin/bash soc
[ -x $VENV/bin/pip ] || sudo -u soc python3 -m venv $VENV

# --- Ma nguon: giu ban cu thanh .bak, giu lai .env va logs ---
systemctl stop soc-ui 2>/dev/null || true
OLD=""
if [ -e $APP ] && [ ! -e $APP/.setup-orch01 ]; then OLD="$APP.bak-$(date +%Y%m%d-%H%M%S)"; mv $APP "$OLD"; echo "Ban cu duoc giu tai $OLD"; fi
install -d -o soc -g soc -m 750 $APP
tar -xzf "$SRC/soc-agent.tar.gz" -C $APP
touch $APP/.setup-orch01
if [ -n "$OLD" ]; then
  if [ -f "$OLD/.env" ]; then cp -p "$OLD/.env" $APP/.env; fi
  if [ -d "$OLD/logs" ]; then cp -a "$OLD/logs" $APP/logs; fi
fi
if [ ! -f $APP/.env ]; then
cat > $APP/.env <<ENV
# ORCH01: chi chay Ticket/UI/SOAR. Agent va LLM chay tren Host B.
ES_MOCK_MODE=true
LLM_MOCK_MODE=true
SOAR_MOCK_MODE=true
SOAR_NET01_SSH_HOST=soar@10.10.30.254
SOAR_NET01_SSH_KEY=$KEY
DC01_WINRM_URL=https://dc01.soclab.internal:5986/wsman
DC01_WINRM_USER=
DC01_WINRM_PASSWORD=
DC01_WINRM_CERT=$CERT
LOG_DIR=logs
ENV
fi
install -d $APP/logs; chown -R soc:soc $APP; chmod 600 $APP/.env

mkdir -p /tmp/soc-wheels && cp "$SRC"/wheels/*.whl /tmp/soc-wheels/ && chmod -R a+rX /tmp/soc-wheels
sudo -u soc -H $VENV/bin/pip install -q --disable-pip-version-check --no-index --find-links /tmp/soc-wheels -r $APP/requirements.txt pywinrm setuptools wheel
(cd $APP && sudo -u soc -H $VENV/bin/pip install -q --disable-pip-version-check --no-index --no-deps --no-build-isolation -e .)
rm -rf /tmp/soc-wheels

# --- Khoa SSH rieng cho SOAR (khoa bi mat khong roi ORCH01) ---
install -d -o soc -g soc -m 700 /home/soc/.ssh /home/soc/certs
[ -f $KEY ] || sudo -u soc ssh-keygen -q -t ed25519 -N '' -C 'soar@orch01' -f $KEY

# --- Dich vu UI: khong co co --live-soar nen SOAR luon la mock; UI khong co dang nhap nen gioi han IP ---
cat > $UNIT <<'UNITEOF'
[Unit]
Description=SOC Analyst Command Center (SOAR mock)
After=network-online.target
Wants=network-online.target
[Service]
User=soc
WorkingDirectory=/home/soc/soc-agent
Environment=SOAR_MOCK_MODE=true
ExecStart=/home/soc/venv/bin/soc-agent ui --host 10.10.30.20 --port 8000 --mode live
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
PrivateTmp=yes
IPAddressDeny=any
IPAddressAllow=localhost 10.10.30.1 10.10.30.2 10.10.30.3 10.10.30.20
[Install]
WantedBy=multi-user.target
UNITEOF
systemctl daemon-reload; systemctl enable -q soc-ui; systemctl restart soc-ui
for _ in $(seq 20); do curl -fsS -m 2 http://10.10.30.20:8000/health >/dev/null 2>&1 && break; sleep 1; done
if [ -d $APP/tests ]; then echo "== Test (bo 2 test can kho git, ORCH01 khong co .git)"; (cd $APP && sudo -u soc -H env SOAR_MOCK_MODE=true $VENV/bin/python -m pytest -q -p no:cacheprovider --deselect tests/test_phase10.py::test_git_metadata_reads_repo_and_falls_back_safely_outside_git --deselect tests/test_phase10.py::test_harness_writes_run_manifest_and_keeps_blind_package_100_percent_clean 2>&1 | tail -4) || true; fi
check
echo "== Chay tren NET01 neu chua lam: sudo bash setup-net01-soar.sh '$(cat $KEY.pub)'"
curl -fsS -m 5 http://10.10.30.20:8000/health >/dev/null && echo "XONG: http://10.10.30.20:8000" || { echo "UI CHUA CHAY:"; journalctl -u soc-ui -n 20 --no-pager; exit 1; }
