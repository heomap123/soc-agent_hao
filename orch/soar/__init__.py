"""SOAR Executors package (Phase 5 - Khối D)."""

from orch.soar.soar_block import (
    PROTECTED_INFRA_IPS,
    SOARPolicyError,
    execute_block_ip,
    execute_isolate_host,
    get_protected_infra_ips,
    reload_soar_block_policy,
    rollback_block_ip,
    rollback_isolate_host,
    validate_block_ip_target,
)
from orch.soar.soar_disable_user import (
    ALLOWED_USER_OU,
    PROTECTED_ACCOUNTS,
    execute_disable_user,
    get_allowed_user_ou,
    get_protected_accounts,
    reload_soar_user_policy,
    rollback_disable_user,
    validate_disable_user_target,
)


def reload_soar_policy(path: str | None = None) -> dict[str, object]:
    """Reload both network and AD SOAR policies from YAML / SOC_SOAR_POLICY_FILE."""
    net_cfg = reload_soar_block_policy(path)
    user_cfg = reload_soar_user_policy(path)
    return {"network": net_cfg, "user": user_cfg}


__all__ = [
    "SOARPolicyError",
    "PROTECTED_INFRA_IPS",
    "PROTECTED_ACCOUNTS",
    "ALLOWED_USER_OU",
    "get_protected_infra_ips",
    "get_protected_accounts",
    "get_allowed_user_ou",
    "reload_soar_block_policy",
    "reload_soar_user_policy",
    "reload_soar_policy",
    "validate_block_ip_target",
    "execute_block_ip",
    "rollback_block_ip",
    "execute_isolate_host",
    "rollback_isolate_host",
    "validate_disable_user_target",
    "execute_disable_user",
    "rollback_disable_user",
]
