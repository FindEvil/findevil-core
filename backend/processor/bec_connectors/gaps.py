"""Per-source connection test results and analyst-facing gap reporting."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional


class SourceCheckStatus(str, Enum):
    OK = "ok"
    MISSING_PERMISSION = "missing_permission"
    NOT_LICENSED = "not_licensed"
    AUDITING_OFF = "auditing_off"
    NOT_PROPAGATED = "not_propagated"
    ERROR = "error"
    NOT_IMPLEMENTED = "not_implemented"
    GAP = "gap"


@dataclass(frozen=True)
class SourceCheckResult:
    source_id: str
    status: SourceCheckStatus
    message: str = ""
    detail: Optional[dict[str, Any]] = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "source_id": self.source_id,
            "status": self.status.value,
            "message": self.message,
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }
        if self.detail:
            out["detail"] = self.detail
        return out


def merge_source_gaps(
    existing: Optional[dict[str, Any]],
    updates: list[SourceCheckResult],
) -> dict[str, Any]:
    """Merge new probe results into stored ``source_gaps`` JSON."""
    base: dict[str, Any] = dict(existing or {})
    sources = dict(base.get("sources") or {})
    for row in updates:
        sources[row.source_id] = row.to_dict()
    base["sources"] = sources
    base["updated_at"] = datetime.now(timezone.utc).isoformat()
    return base


def overall_connection_status(source_gaps: dict[str, Any]) -> str:
    """
    Map per-source gaps to umbrella status (#830). Returns only model choice values.
    """
    sources = source_gaps.get("sources") or {}
    if not sources:
        return "not_connected"
    statuses = [str((row or {}).get("status") or "") for row in sources.values()]
    # Ignore documented gaps when judging connectivity (still visible in source_gaps).
    actionable = [
        s
        for sid, s in zip(sources.keys(), statuses)
        if s != SourceCheckStatus.GAP.value
        and not str(sid).endswith("powershell_forwarding_delegates")
    ]
    if not actionable:
        actionable = statuses
    if all(s == SourceCheckStatus.OK.value for s in actionable):
        return "connected"
    if any(s == SourceCheckStatus.OK.value for s in actionable):
        return "partially_connected"
    if actionable and all(s == SourceCheckStatus.NOT_PROPAGATED.value for s in actionable):
        return "awaiting_admin"
    if any(s == SourceCheckStatus.OK.value for s in statuses):
        return "partially_connected"
    return "not_connected"
