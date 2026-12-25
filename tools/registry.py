"""Unified read-only ToolRegistry binding the 5 core + 3 helper tools through ToolSandbox."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from tools.core_tools import (
    get_asset_info,
    get_logon_sessions,
    get_process_tree,
    get_threat_intel,
    query_logs_by_entity,
)
from tools.helper_tools import get_alert, get_network_links, lookup_attack
from tools.sandbox import ALLOWED_TOOLS, CORE_TOOL_NAMES, HELPER_TOOL_NAMES, ToolSandbox


class ToolRegistry:
    """Dispatches read-only tool calls with mandatory sandbox validation and seen_log_ids tracking."""

    def __init__(
        self,
        es_client: Any,
        *,
        sandbox: ToolSandbox | None = None,
        attack_path: str | Path | None = None,
    ) -> None:
        self.es_client = es_client
        self.sandbox = sandbox or ToolSandbox()
        self.attack_path = attack_path

    def list_tools(self) -> list[str]:
        """Return sorted allow-listed tool names (5 core + 3 helper)."""
        return sorted(ALLOWED_TOOLS)

    def execute(self, tool_name: str, **kwargs: Any) -> dict[str, Any]:
        """Validate via sandbox, execute read-only tool, cap rows <= 50, and track seen_log_ids."""
        validated = self.sandbox.validate_call(tool_name, kwargs)
        params = validated.model_dump()

        if tool_name == "query_logs_by_entity":
            rows = self.sandbox.record_rows(query_logs_by_entity(self.es_client, **params))
            return {"tool": tool_name, "count": len(rows), "rows": rows}

        if tool_name == "get_process_tree":
            rows = self.sandbox.record_rows(get_process_tree(self.es_client, **params))
            return {"tool": tool_name, "count": len(rows), "rows": rows}

        if tool_name == "get_logon_sessions":
            rows = self.sandbox.record_rows(get_logon_sessions(self.es_client, **params))
            return {"tool": tool_name, "count": len(rows), "rows": rows}

        if tool_name == "get_asset_info":
            data = get_asset_info(**params)
            return {"tool": tool_name, "data": data}

        if tool_name == "get_threat_intel":
            data = get_threat_intel(**params)
            return {"tool": tool_name, "data": data}

        if tool_name == "get_alert":
            data = get_alert(self.es_client, **params)
            if data.get("found") and isinstance(data.get("alert"), dict):
                ev_res = data["alert"].get("evidence_resolution", {})
                for log_id in ev_res.get("log_ids", []):
                    self.sandbox.seen_log_ids.add(str(log_id))
            return {"tool": tool_name, "data": data}

        if tool_name == "get_network_links":
            rows = self.sandbox.record_rows(get_network_links(self.es_client, **params))
            return {"tool": tool_name, "count": len(rows), "rows": rows}

        if tool_name == "lookup_attack":
            data = lookup_attack(attack_path=self.attack_path, **params)
            return {"tool": tool_name, "data": data}

        raise ValueError(f"Unhandled tool: {tool_name}")


__all__ = [
    "ALLOWED_TOOLS",
    "CORE_TOOL_NAMES",
    "HELPER_TOOL_NAMES",
    "ToolRegistry",
]
