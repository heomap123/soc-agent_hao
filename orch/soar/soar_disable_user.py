"""SOAR AD Account Containment Executor (Tier 3 disable_user + Rollback via WinRM HTTPS 5986)."""

from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from collectors.alert_reader import normalize_user_name
from config.loader import load_dotenv
from orch.soar.soar_block import SOARPolicyError, load_soar_policy

_DEFAULT_PROTECTED_ACCOUNTS: tuple[str, ...] = (
    "administrator",
    "adm.it",
    "krbtgt",
    "guest",
    "svc_soar",
    "svc_sql",
    "svc_backup",
)
_DEFAULT_ALLOWED_USER_OU = "OU=Users,OU=Lab,DC=soclab,DC=internal"

PROTECTED_ACCOUNTS: frozenset[str] = frozenset(_DEFAULT_PROTECTED_ACCOUNTS)
ALLOWED_USER_OU: str = _DEFAULT_ALLOWED_USER_OU
_LOADED_USER_POLICY_ENV: str | None = None
_SAFE_SAM_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def reload_soar_user_policy(path: str | Path | None = None) -> dict[str, Any]:
    """Reload AD user containment policy from YAML (or SOC_SOAR_POLICY_FILE)."""
    global PROTECTED_ACCOUNTS, ALLOWED_USER_OU, _LOADED_USER_POLICY_ENV
    loaded = load_soar_policy(path)
    raw = loaded.get("raw") or {}

    raw_accounts = raw.get("protected_accounts")
    if isinstance(raw_accounts, list):
        PROTECTED_ACCOUNTS = frozenset(
            normalize_user_name(str(a)) for a in raw_accounts if str(a).strip()
        )
    else:
        PROTECTED_ACCOUNTS = frozenset(_DEFAULT_PROTECTED_ACCOUNTS)

    raw_ou = raw.get("allowed_user_ou")
    if isinstance(raw_ou, str) and raw_ou.strip():
        ALLOWED_USER_OU = raw_ou.strip()
    else:
        ALLOWED_USER_OU = _DEFAULT_ALLOWED_USER_OU

    _LOADED_USER_POLICY_ENV = os.getenv("SOC_SOAR_POLICY_FILE", "").strip()
    return {
        "path": loaded["path"],
        "protected_accounts": PROTECTED_ACCOUNTS,
        "allowed_user_ou": ALLOWED_USER_OU,
    }


def _ensure_user_policy_synced() -> None:
    current_env = os.getenv("SOC_SOAR_POLICY_FILE", "").strip()
    if _LOADED_USER_POLICY_ENV is None or current_env != _LOADED_USER_POLICY_ENV:
        reload_soar_user_policy()


def get_protected_accounts() -> frozenset[str]:
    _ensure_user_policy_synced()
    return PROTECTED_ACCOUNTS


def get_allowed_user_ou() -> str:
    _ensure_user_policy_synced()
    return ALLOWED_USER_OU


reload_soar_user_policy()


def _is_mock_mode(mock_mode: bool | None) -> bool:
    if mock_mode is not None:
        return mock_mode
    load_dotenv(override=False)
    return os.getenv("SOAR_MOCK_MODE", "true").strip().lower() in {"1", "true", "yes", "on"}


def validate_disable_user_target(username: str, *, user_dn: str | None = None) -> str:
    """Hard-block protected AD accounts and any user outside the configured allowed OU."""
    _ensure_user_policy_synced()
    norm = normalize_user_name(username)
    if not norm or not _SAFE_SAM_RE.fullmatch(norm):
        raise SOARPolicyError(f"Invalid AD username for disable_user: {username!r}")

    if norm in PROTECTED_ACCOUNTS:
        raise SOARPolicyError(
            f"Blocked by SOAR safety policy: '{norm}' is a protected Active Directory account."
        )

    if user_dn is not None:
        dn_clean = user_dn.strip()
        if not dn_clean.lower().endswith(f",{ALLOWED_USER_OU.lower()}"):
            raise SOARPolicyError(
                f"Blocked by SOAR safety policy: DN '{dn_clean}' is outside allowed OU '{ALLOWED_USER_OU}'."
            )

    return norm


def _run_winrm_powershell(ps_script: str) -> dict[str, Any]:
    """Lazy-import winrm only when executing live WinRM HTTPS (5986) against DC01."""
    import winrm  # type: ignore[import-not-found]

    endpoint = os.getenv("DC01_WINRM_URL", "https://10.10.10.10:5986/wsman")
    winrm_user = os.getenv("DC01_WINRM_USER", "")
    winrm_pass = os.getenv("DC01_WINRM_PASSWORD", "")
    ca_cert = os.getenv("DC01_WINRM_CERT", "dc01-winrm.pem")

    if not winrm_user or not winrm_pass:
        raise ValueError("DC01_WINRM_USER and DC01_WINRM_PASSWORD must be set when SOAR_MOCK_MODE=false")

    session = winrm.Session(
        endpoint,
        auth=(winrm_user, winrm_pass),
        transport="ntlm",
        server_cert_validation="validate",
        ca_trust_path=ca_cert,
    )
    res = session.run_ps(ps_script)
    if res.status_code != 0:
        raise RuntimeError(f"WinRM PowerShell failed ({res.status_code}): {res.std_err.decode('utf-8', 'ignore')}")
    return {
        "stdout": res.std_out.decode("utf-8", "ignore").strip(),
        "status_code": res.status_code,
    }


def _ps_single_quoted(value: str) -> str:
    """Quote a value as a PowerShell single-quoted literal (curly quotes also end a literal there)."""
    return "'" + re.sub("(['\u2018\u2019\u201a\u201b])", r"\1\1", value) + "'"


def _build_set_user_enabled_script(norm_user: str, *, enabled: bool) -> str:
    """Build the DC01 script: resolve user, re-check name and OU on the live object, change, then verify.

    Get-ADUser does not accept -Identity together with -SearchBase, so the OU scope is enforced on
    the returned DistinguishedName. The SamAccountName check stops a GUID/SID passed as the username
    from resolving to an account that the protected-account list would otherwise have blocked.
    """
    action_cmd = "Enable-ADAccount" if enabled else "Disable-ADAccount"
    wanted = "$true" if enabled else "$false"
    return "\n".join(
        [
            "$ErrorActionPreference = 'Stop'",
            "$ProgressPreference = 'SilentlyContinue'",
            "Import-Module ActiveDirectory",
            f"$name = {_ps_single_quoted(norm_user)}",
            f"$ouSuffix = {_ps_single_quoted(',' + ALLOWED_USER_OU)}",
            "$u = Get-ADUser -Identity $name",
            "if ($u.SamAccountName -ne $name) { throw 'DENIED: identity does not match SamAccountName' }",
            "if (-not $u.DistinguishedName.EndsWith($ouSuffix, [StringComparison]::OrdinalIgnoreCase)) "
            "{ throw 'DENIED: user is outside the allowed OU' }",
            f"{action_cmd} -Identity $u.DistinguishedName -Confirm:$false",
            "$after = Get-ADUser -Identity $u.DistinguishedName",
            f"if ($after.Enabled -ne {wanted}) {{ throw 'VERIFY FAILED: account state did not change' }}",
            "Write-Output ('OK:' + $after.SamAccountName + ':Enabled=' + $after.Enabled)",
        ]
    )


def execute_disable_user(
    username: str,
    *,
    user_dn: str | None = None,
    mock_mode: bool | None = None,
) -> dict[str, Any]:
    """Tier 3: Disable AD account via DC01 WinRM HTTPS 5986 (or mock)."""
    norm_user = validate_disable_user_target(username, user_dn=user_dn)
    use_mock = _is_mock_mode(mock_mode)

    if use_mock:
        details = {
            "message": f"[MOCK] AD account '{norm_user}' disabled in {ALLOWED_USER_OU} via WinRM:5986",
            "cert": "dc01-winrm.pem",
        }
    else:
        details = _run_winrm_powershell(_build_set_user_enabled_script(norm_user, enabled=False))

    return {
        "action": "disable_user",
        "tier": 3,
        "target": norm_user,
        "status": "executed",
        "mock_mode": use_mock,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "details": details,
    }


def rollback_disable_user(
    username: str,
    *,
    user_dn: str | None = None,
    mock_mode: bool | None = None,
) -> dict[str, Any]:
    """Rollback Tier 3 disable_user via DC01 WinRM HTTPS 5986 (or mock)."""
    norm_user = validate_disable_user_target(username, user_dn=user_dn)
    use_mock = _is_mock_mode(mock_mode)

    if use_mock:
        details = {
            "message": f"[MOCK] AD account '{norm_user}' re-enabled in {ALLOWED_USER_OU} via WinRM:5986",
            "cert": "dc01-winrm.pem",
        }
    else:
        details = _run_winrm_powershell(_build_set_user_enabled_script(norm_user, enabled=True))

    return {
        "action": "rollback_disable_user",
        "tier": 3,
        "target": norm_user,
        "status": "rolled_back",
        "mock_mode": use_mock,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "details": details,
    }
