"""Re-export single-pass repair protocol from verify.repair for Master Context layout compatibility."""

from verify.repair import (
    ALLOWED_REPAIR_ACTIONS,
    REPAIRABLE_LABELS,
    RepairManager,
    build_repair_message,
)

__all__ = [
    "ALLOWED_REPAIR_ACTIONS",
    "REPAIRABLE_LABELS",
    "RepairManager",
    "build_repair_message",
]
