#!/bin/bash
# ORCH01: khai bao tai khoan svc_soar va thu ket noi CHI DOC toi NET01, DC01. Giu SOAR_MOCK_MODE=true.
#   sudo bash connect-soar.sh              hoi mat khau svc_soar roi kiem tra
#   sudo bash connect-soar.sh --check      chi kiem tra
set -euo pipefail
cd /
APP=/home/soc/soc-agent; PY=/home/soc/venv/bin/python; KEY=/home/soc/.ssh/soar_net01; KH=/home/soc/.ssh/known_hosts
[ "$(id -u)" = 0 ] || { echo "Hay chay bang sudo"; exit 1; }
[ -f $APP/.env ] && [ -f $KEY ] || { echo "DUNG: chua chay setup-orch01.sh"; exit 1; }
grep -qx 'SOAR_MOCK_MODE=true' $APP/.env || { echo "DUNG: SOAR_MOCK_MODE khong phai true"; exit 1; }

if [ "${1:-}" != "--check" ]; then
  U='SOCLAB\svc_soar'; echo "Tai khoan co dinh: $U"
  read -rsp "Mat khau svc_soar (khong hien khi go): " P; echo
  [ -n "$P" ] || { echo "DUNG: mat khau trong"; exit 1; }
  U="$U" P="$P" python3 - $APP/.env <<'PYEOF'
import os, sys
p, u, pw = sys.argv[1], os.environ["U"], os.environ["P"]
if pw != pw.strip().strip('"').strip("'"):
    sys.exit("DUNG: mat khau bat dau/ket thuc bang dau nhay hoac khoang trang, soc-agent se doc sai")
new = {"DC01_WINRM_USER": u, "DC01_WINRM_PASSWORD": pw}
out = []
for l in open(p, encoding="utf-8").read().splitlines():
    k = l.split("=", 1)[0].strip()
    out.append(f"{k}={new.pop(k)}" if k in new else l)
out += [f"{k}={v}" for k, v in new.items()]
with open(p, "r+", encoding="utf-8") as f:
    f.write("\n".join(out) + "\n"); f.truncate()
PYEOF
  unset P; chown soc:soc $APP/.env; chmod 600 $APP/.env; echo "Da luu vao $APP/.env (quyen 600)"
fi

t=$(mktemp); ssh-keyscan -T 5 -t ed25519 10.10.30.254 2>/dev/null > "$t" || true
[ -s "$t" ] || { echo "DUNG: khong lay duoc khoa may cua NET01"; exit 1; }
if ! grep -qsF "$(awk '{print $3}' "$t")" $KH; then
  if [ -f $KH ] && ssh-keygen -F 10.10.30.254 -f $KH >/dev/null; then
    echo "DUNG: khoa may cua NET01 da THAY DOI so voi lan truoc. Kiem tra truoc khi tin."; exit 1
  fi
  echo "Ma may NET01: $(ssh-keygen -lf "$t" | awk '{print $2}')"
  echo "So voi lenh chay tren NET01: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"
  read -rp "Go 'dung' neu hai ma giong nhau: " a; [ "$a" = "dung" ] || { echo "Da huy."; exit 1; }
  cat "$t" >> $KH; chown soc:soc $KH; chmod 600 $KH
fi

echo "== NET01: xin chan IP cua DC01, ket qua DUNG la bi tu choi"
r=$(sudo -u soc ssh -n -o BatchMode=yes -o ConnectTimeout=6 -i $KEY soar@10.10.30.254 soar-block block-ip 10.10.10.10 2>&1) && rc=0 || rc=$?
echo "$r"; case "$r" in *"duoc bao ve: 10.10.10.10"*) echo "NET01: PASS";; *) echo "NET01: FAIL (ma $rc)";; esac

echo "== DC01: dang nhap WinRM HTTPS va chi DOC thong tin"
(cd $APP && sudo -u soc -H timeout 90 $PY - <<'PYEOF'
from config.loader import load_dotenv
load_dotenv()
from orch.soar.soar_disable_user import ALLOWED_USER_OU, _ps_single_quoted, _run_winrm_powershell
ps = "\n".join(["$ErrorActionPreference='Stop'", "$ProgressPreference='SilentlyContinue'", "Import-Module ActiveDirectory",
  "Write-Output ('Dang nhap: ' + (whoami))",
  "$us = Get-ADUser -Filter * -SearchBase " + _ps_single_quoted(ALLOWED_USER_OU) + " -Properties allowedAttributesEffective",
  "foreach ($u in $us) { Write-Output ('{0,-12} Enabled={1,-5} doi trang thai duoc={2}' -f $u.SamAccountName, $u.Enabled, ($u.allowedAttributesEffective -contains 'userAccountControl')) }"])
try:
    print(_run_winrm_powershell(ps)["stdout"]); print("DC01: PASS")
except Exception as e:
    print("DC01: FAIL", type(e).__name__, str(e)[:400])
PYEOF
)
grep -x 'SOAR_MOCK_MODE=true' $APP/.env
