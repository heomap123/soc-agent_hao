#!/bin/bash
# sudo bash live-test.sh   chay THAT: chan ATK01 va khoa user judy, moi viec hoan tac ngay sau do vai giay
set -euo pipefail
SRC="$(cd "$(dirname "$0")" && pwd)"; cd /; APP=/home/soc/soc-agent
[ "$(id -u)" = 0 ] || { echo "Hay chay bang sudo"; exit 1; }
echo "Se chay THAT: (1) chan ATK01 10.10.40.10 tren NET01 roi bo chan; (2) khoa AD user 'judy' roi mo lai."
read -rp "Go CHAY THAT de tiep tuc: " a; [ "$a" = "CHAY THAT" ] || { echo "Da huy, chua thay doi gi."; exit 1; }
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT; install -m 644 "$SRC/live_test.py" "$t/live_test.py"; chmod 755 "$t"
cd $APP && sudo -u soc -H env SUDO_USER="${SUDO_USER:-operator}" PYTHONPATH=$APP PYTHONWARNINGS=ignore /home/soc/venv/bin/python "$t/live_test.py" && rc=0 || rc=$?
grep -x 'SOAR_MOCK_MODE=true' $APP/.env; exit $rc
