"""Offline contract tests for the live SOAR paths (fake nft, stubbed AD cmdlets; no network, no lab host)."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from config.loader import PROJECT_ROOT
from orch.soar import soar_block, soar_disable_user

SCRIPT = PROJECT_ROOT / "deploy" / "net01" / "soar-block"
ATK01 = "10.10.40.10"
ALICE_DN = "CN=alice,OU=Users,OU=Lab,DC=soclab,DC=internal"


def _find_bash() -> str | None:
    """Prefer Git Bash on Windows: System32/WindowsApps bash.exe is the WSL launcher."""
    if os.name != "nt":
        return shutil.which("bash")
    git = shutil.which("git")
    for parent in Path(git).resolve().parents if git else []:
        candidate = parent / "usr" / "bin" / "bash.exe"
        if candidate.is_file():
            return str(candidate)
    return None


BASH = _find_bash()
POWERSHELL = shutil.which("powershell") or shutil.which("pwsh")

FAKE_NFT = r"""#!/bin/bash
# State file: one "<ip> <ttl>" per line.
state="$FAKE_NFT_STATE"
apply() {  # <verb> element inet filter blocked { <ip> [timeout <ttl>] }
  [[ "$2 $3 $4 $5" == "element inet filter blocked" ]] || exit 1
  if [[ "$1" == add ]]; then
    grep -q "^$7 " "$state" || echo "$7 $9" >> "$state"   # like nft: re-add keeps the old timeout
  else
    grep -q "^$7 " "$state" || exit 1
    grep -v "^$7 " "$state" > "$state.new"; mv "$state.new" "$state"
  fi
}
case "$1" in
  -f) while read -r line; do apply $line; done ;;
  list) [[ -f "$state" ]] ;;
  get) read -r _ ip _ <<< "$6"; grep -q "^$ip " "$state" ;;
  delete) apply $* ;;
  *) exit 1 ;;
esac
"""


class FakeNet01:
    def __init__(self, tmp_path: Path) -> None:
        self.bin = tmp_path / "bin"
        self.bin.mkdir()
        self.state = tmp_path / "blocked.txt"
        self.state.write_bytes(b"")
        self.syslog = tmp_path / "syslog.txt"
        for name, body in {
            "nft": FAKE_NFT,
            "logger": '#!/bin/bash\necho "$*" >> "$FAKE_SYSLOG"\n',
        }.items():
            target = self.bin / name
            target.write_bytes(body.encode("utf-8"))
            target.chmod(0o755)

    def run(self, *args: str) -> subprocess.CompletedProcess[str]:
        assert BASH is not None
        env = {
            **os.environ,
            "PATH": os.pathsep.join([str(self.bin), str(Path(BASH).parent), os.environ.get("PATH", "")]),
            "FAKE_NFT_STATE": self.state.as_posix(),
            "FAKE_SYSLOG": self.syslog.as_posix(),
            "SUDO_USER": "soar",
        }
        return subprocess.run(
            [BASH, SCRIPT.as_posix(), *args], capture_output=True, text=True, env=env, timeout=60, check=False
        )

    def blocked(self) -> dict[str, str]:
        return dict(line.split() for line in self.state.read_text().splitlines())


@pytest.fixture
def net01(tmp_path: Path) -> FakeNet01:
    if BASH is None:
        pytest.skip("bash is not available")
    return FakeNet01(tmp_path)


def test_soar_block_script_has_lf_line_endings() -> None:
    assert b"\r" not in SCRIPT.read_bytes()


def test_python_client_and_net01_script_agree_on_all_four_commands(
    net01: FakeNet01, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Feed the exact SSH command of soar_block.py to the script, as the forced command would."""
    monkeypatch.setenv("SOAR_NET01_SSH_HOST", "soar@net01.invalid")
    monkeypatch.setenv("SOAR_NET01_SSH_KEY", "")

    def fake_ssh(cmd: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        host_at = cmd.index("soar@net01.invalid")
        return net01.run(*" ".join(cmd[host_at + 1 :]).split())

    monkeypatch.setattr(soar_block, "subprocess", SimpleNamespace(run=fake_ssh))

    for execute, rollback in (
        (soar_block.execute_block_ip, soar_block.rollback_block_ip),
        (soar_block.execute_isolate_host, soar_block.rollback_isolate_host),
    ):
        assert execute(ATK01, mock_mode=False)["status"] == "executed"
        assert net01.blocked() == {ATK01: "1h"}
        assert rollback(ATK01, mock_mode=False)["status"] == "rolled_back"
        assert net01.blocked() == {}

    log = net01.syslog.read_text()
    assert log.count("UNBLOCK action=") == 2 and "by soar" in log


def test_soar_block_keeps_guide_form_refreshes_ttl_and_rollback_is_idempotent(net01: FakeNet01) -> None:
    assert net01.run(ATK01).returncode == 0
    assert net01.run("block-ip", ATK01, "15m").returncode == 0
    assert net01.blocked() == {ATK01: "15m"}
    assert net01.run("unblock-ip", ATK01).returncode == 0
    assert net01.run("unblock-ip", ATK01).returncode == 0  # TTL already expired
    assert net01.blocked() == {}


@pytest.mark.parametrize(
    "args",
    [
        (),
        ("flush", ATK01),
        ("block-ip",),
        ("block-ip", "10.10.10.10"),
        ("block-ip", "10.10.10.012"),  # octal spelling of DC01
        ("block-ip", "10.10.30.1"),
        ("block-ip", "10.10.30.2"),
        ("block-ip", "10.10.30.10"),
        ("isolate-host", "10.10.30.20"),
        ("unblock-ip", "10.10.40.254"),
        ("block-ip", "10.10.40.999"),
        ("block-ip", "8.8.8.8"),
        ("block-ip", ATK01 + ";id"),
        ("block-ip", ATK01, "1h};flush"),
        ("block-ip", ATK01, "1h", "extra"),
        ("unblock-ip", ATK01, "1h"),
    ],
)
def test_soar_block_rejects_bad_or_protected_input(net01: FakeNet01, args: tuple[str, ...]) -> None:
    res = net01.run(*args)
    assert res.returncode == 1
    assert res.stderr.startswith("ERROR:")
    assert net01.blocked() == {}


def test_soar_block_fails_when_nft_set_is_missing(net01: FakeNet01) -> None:
    net01.state.unlink()
    assert net01.run("block-ip", ATK01).returncode != 0
    assert net01.run("unblock-ip", ATK01).returncode != 0


# Stubs declare only the parameters the script may use, so e.g. -SearchBase fails to bind.
AD_STUBS = r"""
$script:enabled = __ENABLED__
function Import-Module { param($Name) }
function Get-ADUser { [CmdletBinding()] param([Parameter(Mandatory)]$Identity)
  [pscustomobject]@{ SamAccountName = '__SAM__'; DistinguishedName = '__DN__'; Enabled = $script:enabled } }
function Disable-ADAccount { [CmdletBinding()] param($Identity, [switch]$Confirm)
  if (__APPLY__) { $script:enabled = $false }; Write-Output 'CALLED' }
function Enable-ADAccount { [CmdletBinding()] param($Identity, [switch]$Confirm)
  if (__APPLY__) { $script:enabled = $true }; Write-Output 'CALLED' }
"""


def _run_on_fake_dc(
    script: str, tmp_path: Path, *, sam: str = "alice", dn: str = ALICE_DN, enabled: bool = True, apply: bool = True
) -> subprocess.CompletedProcess[str]:
    if POWERSHELL is None:
        pytest.skip("PowerShell is not available")
    stubs = (
        AD_STUBS.replace("__SAM__", sam)
        .replace("__DN__", dn)
        .replace("__ENABLED__", "$true" if enabled else "$false")
        .replace("__APPLY__", "$true" if apply else "$false")
    )
    path = tmp_path / "fake_dc.ps1"
    path.write_text(stubs + script, encoding="utf-8-sig")
    return subprocess.run(
        [POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(path)],
        capture_output=True,
        text=True,
        errors="replace",
        timeout=60,
        check=False,
    )


@pytest.mark.parametrize("disable", [True, False])
def test_live_disable_and_rollback_send_working_ad_script(
    disable: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent: list[str] = []
    monkeypatch.setattr(
        soar_disable_user, "_run_winrm_powershell", lambda ps: sent.append(ps) or {"stdout": "", "status_code": 0}
    )
    call = soar_disable_user.execute_disable_user if disable else soar_disable_user.rollback_disable_user
    call("SOCLAB\\Alice", mock_mode=False)

    res = _run_on_fake_dc(sent[0], tmp_path, enabled=disable)
    assert res.returncode == 0, res.stderr
    assert f"OK:alice:Enabled={not disable}" in res.stdout


@pytest.mark.parametrize(
    "case",
    [
        {"dn": "CN=alice,OU=Admins,OU=Lab,DC=soclab,DC=internal"},
        {"dn": "CN=alice,OU=NotUsers,OU=Lab,DC=soclab,DC=internal"},
        {"sam": "adm.it"},  # a GUID or SID that resolves to another account
    ],
)
def test_ad_script_refuses_wrong_ou_or_identity(case: dict[str, str], tmp_path: Path) -> None:
    script = soar_disable_user._build_set_user_enabled_script("alice", enabled=False)
    res = _run_on_fake_dc(script, tmp_path, **case)
    assert res.returncode != 0
    assert "DENIED" in res.stderr
    assert "CALLED" not in res.stdout


def test_ad_script_fails_when_account_state_does_not_change(tmp_path: Path) -> None:
    script = soar_disable_user._build_set_user_enabled_script("alice", enabled=False)
    res = _run_on_fake_dc(script, tmp_path, apply=False)
    assert res.returncode != 0
    assert "VERIFY FAILED" in res.stderr


def test_ps_literal_quoting_cannot_be_closed_by_policy_values() -> None:
    assert soar_disable_user._ps_single_quoted("OU=O'Brien\u2019s") == "'OU=O''Brien\u2019\u2019s'"


def test_net01_setup_expects_the_soar_block_version_in_this_repo() -> None:
    setup = (PROJECT_ROOT / "deploy" / "net01" / "setup-net01-soar.sh").read_text(encoding="utf-8")
    digest = hashlib.sha256(SCRIPT.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    assert f"SHA={digest}" in setup


def test_deploy_scripts_contain_no_keys_or_passwords() -> None:
    for path in (PROJECT_ROOT / "deploy").rglob("*"):
        if path.is_file():
            text = path.read_text(encoding="utf-8")
            assert "PRIVATE KEY" not in text, path
            assert not re.search(r"AAAAC3NzaC1lZDI1NTE5AAAA\w", text), path
            assert not re.search(r"^DC01_WINRM_PASSWORD=.", text, re.MULTILINE), path
