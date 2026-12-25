"""Unified SOAR Dispatcher (delegates to orch.soar.soar_block & soar_disable_user, mock-safe)."""

from __future__ import annotations

from typing import Any

from orch.soar.soar_block import (
    SOARPolicyError,
    execute_block_ip,
    execute_isolate_host,
    rollback_block_ip,
    rollback_isolate_host,
)
from orch.soar.soar_disable_user import (
    execute_disable_user,
    rollback_disable_user,
)


def execute_soar_action(
    action_type: str,
    target: str,
    *,
    user_dn: str | None = None,
    mock_mode: bool | None = None,
) -> dict[str, Any]:
    """Dispatch a Tier 2/3 containment action with hard safety policy enforcement."""
    if action_type == "block_ip":
        return execute_block_ip(target, mock_mode=mock_mode)
    if action_type == "isolate_host":
        return execute_isolate_host(target, mock_mode=mock_mode)
    if action_type == "disable_user":
        return execute_disable_user(target, user_dn=user_dn, mock_mode=mock_mode)
    raise SOARPolicyError(f"Unsupported SOAR action type: {action_type!r}")


def rollback_soar_action(
    action_type: str,
    target: str,
    *,
    user_dn: str | None = None,
    mock_mode: bool | None = None,
) -> dict[str, Any]:
    """Rollback a previously executed Tier 2/3 containment action."""
    if action_type == "block_ip":
        return rollback_block_ip(target, mock_mode=mock_mode)
    if action_type == "isolate_host":
        return rollback_isolate_host(target, mock_mode=mock_mode)
    if action_type == "disable_user":
        return rollback_disable_user(target, user_dn=user_dn, mock_mode=mock_mode)
    raise SOARPolicyError(f"Unsupported SOAR rollback type: {action_type!r}")
