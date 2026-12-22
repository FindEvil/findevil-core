"""Computed agent and pipeline display fields for System rows."""

from __future__ import annotations

from datetime import datetime

from django.utils.dateparse import parse_datetime

from .edr_connectivity import resolve_edr_agent_display
from .models import System

PROCESSING_STATUSES = frozenset(
    {
        "Pending",
        "Uploading",
        "Extracting",
        "Processing",
        "Parsing Files",
        "Parsing in Progress",
        "Scanning Files",
        "System Info Ready",
    }
)

ERROR_STATUSES = frozenset(
    {
        "Extraction Failed",
        "No Scanners Found",
        "No Files Matched",
        "Parsing Failed",
    }
)

EDR_IDLE_CONNECTIVITY_STATUSES = frozenset({"Online", "Offline", "Unknown"})

AGENT_STATUS_LABELS = {
    "online": "Online",
    "offline": "Offline",
    "unknown": "Unknown",
    "no_agent": "No agent",
}


def is_edr_managed_system(system: System) -> bool:
    """Return True when the system is managed by an EDR integration."""
    if system.system_info_source == "edr_api":
        return True
    meta = system.system_metadata or {}
    return bool(meta.get("edr_platform") or meta.get("edr_system_id"))


def derive_agent_status(system: System) -> str:
    """Return agent_status enum: online, offline, unknown, or no_agent."""
    status, _label = resolve_edr_agent_display(system)
    return status


def derive_agent_status_label(agent_status: str) -> str:
    return AGENT_STATUS_LABELS.get(agent_status, "Unknown")


def derive_agent_status_label_for_system(system: System) -> str:
    """Return analyst-facing connectivity label including staleness hints."""
    _status, label = resolve_edr_agent_display(system)
    return label


def derive_last_seen_at(system: System) -> str | None:
    """Return ISO 8601 last seen timestamp when EDR-managed and parseable."""
    if not is_edr_managed_system(system):
        return None

    meta = system.system_metadata or {}
    raw = meta.get("last_edr_sync")
    if not isinstance(raw, str) or not raw.strip():
        return None

    parsed = parse_datetime(raw.strip())
    if parsed is None:
        try:
            normalized = raw.strip().replace("Z", "+00:00")
            datetime.fromisoformat(normalized)
            return raw.strip()
        except ValueError:
            return None

    if parsed.tzinfo is None:
        return parsed.isoformat() + "Z"
    iso = parsed.isoformat()
    if iso.endswith("+00:00"):
        return iso[:-6] + "Z"
    return iso


def derive_pipeline_status(legacy_status: str) -> str:
    """Map legacy System.status to pipeline_status enum."""
    status = (legacy_status or "").strip()
    if not status:
        return "idle"
    if status in PROCESSING_STATUSES:
        return "processing"
    if status == "Ready for Analysis":
        return "ready"
    if status in ERROR_STATUSES:
        return "error"
    if status in EDR_IDLE_CONNECTIVITY_STATUSES:
        return "idle"
    return "idle"


def derive_pipeline_status_label(legacy_status: str, pipeline_status: str) -> str:
    """Human label for pipeline status; empty for idle EDR connectivity labels."""
    status = (legacy_status or "").strip()
    if pipeline_status == "idle":
        if status in EDR_IDLE_CONNECTIVITY_STATUSES or not status:
            return ""
        return status
    if pipeline_status in {"processing", "ready", "error"}:
        return status
    return status
