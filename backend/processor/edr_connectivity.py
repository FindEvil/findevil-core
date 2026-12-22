"""EDR agent connectivity mapping and sync staleness (#576 / #584).

Vendor facts are written during Falcon / SentinelOne sync into ``system_metadata``:

+----------------------+------------------------------------------+
| Field                | Meaning                                  |
+======================+==========================================+
| ``edr_online_state`` | ``online`` | ``offline`` | ``unknown``   |
|                      | or ``decommissioned`` (SentinelOne)      |
+----------------------+------------------------------------------+
| ``edr_status``       | Title-case mirror from sync (fallback)   |
+----------------------+------------------------------------------+
| ``last_edr_sync``    | ISO 8601 sensor last-seen from vendor    |
+----------------------+------------------------------------------+

Display rules (analyst-facing ``agent_status`` / ``agent_status_label``):

- **Offline** when vendor state is ``offline`` (even if sync is stale).
- **Decommissioned** when vendor state is ``decommissioned``.
- **Unknown** when vendor state is ``unknown``.
- **Online** only when vendor state is ``online`` **and** ``last_edr_sync`` is
  parseable and within ``EDR_SYNC_STALE_HOURS`` (default 24).
- When vendor says ``online`` but sync is stale or missing, show
  **Unknown (stale sync)** — never unqualified Online.
- When vendor is ``unknown`` and sync is stale, label **Unknown (stale sync)**.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from django.utils.dateparse import parse_datetime

from .models import System


def _is_edr_managed_system(system: System) -> bool:
    if system.system_info_source == "edr_api":
        return True
    meta = system.system_metadata or {}
    return bool(meta.get("edr_platform") or meta.get("edr_system_id"))


EDR_SYNC_STALE_HOURS = 24

STALE_SYNC_LABEL_SUFFIX = "(stale sync)"

_VENDOR_STATE_FROM_LABEL = {
    "online": "online",
    "offline": "offline",
    "unknown": "unknown",
    "decommissioned": "decommissioned",
}


def _parse_last_edr_sync(raw: object) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    parsed = parse_datetime(text)
    if parsed is None:
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed


def is_edr_sync_stale(
    last_edr_sync: object,
    *,
    now: datetime | None = None,
    stale_hours: int = EDR_SYNC_STALE_HOURS,
) -> bool:
    """Return True when last_edr_sync is missing, invalid, or older than *stale_hours*."""
    parsed = _parse_last_edr_sync(last_edr_sync)
    if parsed is None:
        return True
    reference = now or datetime.now(timezone.utc)
    if reference.tzinfo is None:
        reference = reference.replace(tzinfo=timezone.utc)
    return parsed < reference - timedelta(hours=stale_hours)


def vendor_edr_online_state(meta: dict) -> str:
    """Normalize vendor connectivity from metadata (``online`` | ``offline`` | …)."""
    raw = (meta.get("edr_online_state") or "").strip().lower()
    if raw in _VENDOR_STATE_FROM_LABEL:
        return raw
    label = (meta.get("edr_status") or "").strip()
    mapped = _VENDOR_STATE_FROM_LABEL.get(label)
    if mapped:
        return mapped
    return "unknown"


def resolve_edr_agent_display(
    system: System,
    *,
    now: datetime | None = None,
    stale_hours: int = EDR_SYNC_STALE_HOURS,
) -> tuple[str, str]:
    """Return ``(agent_status, agent_status_label)`` for API and UI."""
    if not _is_edr_managed_system(system):
        return "no_agent", "No agent"

    meta = system.system_metadata or {}
    vendor = vendor_edr_online_state(meta)
    stale = is_edr_sync_stale(meta.get("last_edr_sync"), now=now, stale_hours=stale_hours)

    if vendor == "offline":
        return "offline", "Offline"
    if vendor == "decommissioned":
        return "unknown", "Decommissioned"
    if vendor == "unknown":
        if stale:
            return "unknown", f"Unknown {STALE_SYNC_LABEL_SUFFIX}"
        return "unknown", "Unknown"
    if vendor == "online":
        if stale:
            return "unknown", f"Unknown {STALE_SYNC_LABEL_SUFFIX}"
        return "online", "Online"
    if stale:
        return "unknown", f"Unknown {STALE_SYNC_LABEL_SUFFIX}"
    return "unknown", "Unknown"
