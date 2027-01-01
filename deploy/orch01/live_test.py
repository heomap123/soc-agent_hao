"""Chay that 2 hanh dong SOAR qua dung API duyet/rollback cua Analyst UI. Luon hoan tac, ke ca khi loi hoac Ctrl+C."""
import os, sys
MOCK = "--mock" in sys.argv
IP, USER, TID = "10.10.40.10", "judy", "LIVE-312-SOAR"
os.environ["SOAR_MOCK_MODE"] = "true" if MOCK else "false"   # chi trong tien trinh nay, khong sua .env
from config.loader import load_dotenv
load_dotenv()
from fastapi.testclient import TestClient
from orch.app import create_orch_app
from orch.soar.soar_disable_user import ALLOWED_USER_OU, _ps_single_quoted, _run_winrm_powershell
from orch.soar.soar_block import _run_ssh_soar_block

def enabled():
    if MOCK: return "True"
    s = ("$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; Import-Module ActiveDirectory; "
         "$u = Get-ADUser -Identity " + _ps_single_quoted(USER) + "; if (-not $u.DistinguishedName.EndsWith(" +
         _ps_single_quoted("," + ALLOWED_USER_OU) + ")) { throw 'ngoai OU' }; Write-Output $u.Enabled")
    return _run_winrm_powershell(s)["stdout"].strip()

who = os.environ.get("SUDO_USER") or "operator"
c = TestClient(create_orch_app(mode="live", soar_mock_mode=MOCK, **({"db_path": ":memory:"} if MOCK else {})), raise_server_exceptions=False)
ok = True
def step(name, cond, detail=""):
    global ok; ok &= bool(cond); print(f"[{'PASS' if cond else 'FAIL'}] {name}: {detail}", flush=True)
def call(aid, verb):
    r = c.post(f"/api/tickets/{TID}/actions/{aid}/{verb}", json={"approver": who})
    try: j = r.json()
    except Exception: j = {"detail": r.text[:300]}
    res = j.get("result") or {}
    return r.status_code == 200 and res.get("mock_mode") is MOCK, (res.get("details") or {}).get("stdout") or (res.get("details") or {}).get("message") or j.get("detail") or str(j)[:300]

before = enabled()
if before != "True": sys.exit(f"DUNG: {USER} dang Enabled={before}, khong phai True. Chua thay doi gi.")
acts = [{"action_id": "LIVE-BLOCK", "type": "block_ip", "tier": 2, "target": IP}, {"action_id": "LIVE-DISABLE", "type": "disable_user", "tier": 3, "target": USER}]
r = c.post("/api/tickets", json={"ticket_id": TID, "priority": "low", "summary": "Nghiem thu muc 3.12: chay that roi hoan tac ngay", "scenario": "TEST", "proposed_actions": acts})
if r.status_code != 200: sys.exit("DUNG: khong tao duoc ticket. Chua thay doi gi.")
print("CHE DO:", "MOCK" if MOCK else "THAT")
for aid, label, verify in (("LIVE-BLOCK", f"chan {IP}", None), ("LIVE-DISABLE", f"khoa {USER}", enabled)):
    try:
        good, d = call(aid, "approve"); step(label, good, d)
        if good and verify and not MOCK: v = verify(); step(f"doc lai {USER} tren DC01", v == "False", f"Enabled={v}")
    except BaseException as e:
        step(label, False, f"{type(e).__name__}: {str(e)[:200]}")
    finally:
        for n in range(3):   # thu hoan tac toi da 3 lan
            try: good, d = call(aid, "rollback")
            except Exception as e: good, d = False, str(e)[:200]
            if good: break
        step(f"HOAN TAC {label}", good, d)
if not MOCK:
    d = _run_ssh_soar_block("unblock-ip", IP)["stdout"]; step(f"{IP} da ra khoi tap chan", "khong con trong tap" in d, d)
    v = enabled(); step(f"{USER} ve trang thai dau", v == "True", f"Enabled={v}")
print("KET QUA:", "DAT" if ok else "KHONG DAT"); 
if not ok: print(f"Neu can, hoan tac tay: NET01: sudo soar-block unblock-ip {IP} | DC01: Enable-ADAccount {USER}")
sys.exit(0 if ok else 1)
