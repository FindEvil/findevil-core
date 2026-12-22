"""
Provider-neutral FileVault EDR acquire helpers.

SentinelOne threat-file fetch (#470) is the first implementer. CrowdStrike Falcon
can reuse the same request/response shapes and Celery progress pattern later
without changing the FileVault storage path (``.dontrun`` + quota).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, List, Optional


@dataclass
class FileVaultEdrAcquireResult:
    """Outcome of an EDR → FileVault acquisition."""

    success: bool
    filevault_file_id: Optional[int] = None
    filename: str = ""
    original_path: str = ""
    size_bytes: int = 0
    sha256: str = ""
    source: str = ""
    error: str = ""
    error_code: str = ""
    metadata: dict = field(default_factory=dict)


ProgressCallback = Callable[[str, str], None]


def feature_reason_from_snapshot(
    snapshot: Any,
    feature_id: str,
) -> Optional[str]:
    """
    Return a plain unavailable reason for ``feature_id``, or None if available.

    When the snapshot is missing the feature, treat as unknown (blocked with a
    plain message) rather than silently allowing the action.
    """
    if not isinstance(snapshot, dict):
        return "SentinelOne capabilities have not been probed yet. Open the integration and refresh capabilities."
    features = snapshot.get("features") or []
    if not isinstance(features, list):
        return "SentinelOne capabilities are unavailable."
    for row in features:
        if not isinstance(row, dict):
            continue
        if row.get("id") != feature_id:
            continue
        if row.get("available") is True or row.get("status") == "available":
            return None
        reason = row.get("reason") or row.get("status") or "unavailable"
        return str(reason)
    return "File Fetch is not listed in the capability snapshot."


def collect_progress(callbacks: Optional[List[ProgressCallback]], phase: str, message: str) -> None:
    if not callbacks:
        return
    for cb in callbacks:
        try:
            cb(phase, message)
        except Exception:
            pass
