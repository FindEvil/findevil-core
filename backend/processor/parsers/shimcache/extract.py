"""Build ``shimcache`` index documents from a SYSTEM hive.

Uses :func:`fetch_appcompat_cache_values` + the pure decoder. Never raises for
corrupt/unsupported AppCompatCache data — counters report problems and the
registry parse continues.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Optional, Tuple

from .decoder import ShimCacheCounters, ShimCacheEntry, decode_appcompat_cache
from .hive import SystemHiveAccess, adapt_system_hive, fetch_appcompat_cache_values

# OCSF File Query (same family as Amcache file inventory): presence / query of a
# file path — not Process Activity / Launch.
METADATA = {
    "version": "1.7.0",
    "product": {"name": "FindEvil ShimCache Parser", "version": "1.0"},
    "profiles": ["host"],
}


@dataclass
class ShimCacheWireCounters:
    """Parse-result counters for RegistryParser (aggregates every ControlSet)."""

    shimcache_entries_decoded: int = 0
    shimcache_control_sets_decoded: int = 0
    shimcache_unsupported_layout: int = 0
    shimcache_truncated_or_corrupt: int = 0
    shimcache_errors: int = 0
    shimcache_skipped_truncated: int = 0
    # Per-ControlSet entry counts for tests / PR oracle notes (not required in ES).
    per_control_set: Dict[str, int] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "shimcache_entries_decoded": self.shimcache_entries_decoded,
            "shimcache_control_sets_decoded": self.shimcache_control_sets_decoded,
            "shimcache_unsupported_layout": self.shimcache_unsupported_layout,
            "shimcache_truncated_or_corrupt": self.shimcache_truncated_or_corrupt,
            "shimcache_errors": self.shimcache_errors,
            "shimcache_skipped_truncated": self.shimcache_skipped_truncated,
        }

    def absorb_decoder(self, counters: ShimCacheCounters) -> None:
        self.shimcache_entries_decoded += counters.entries_decoded
        self.shimcache_unsupported_layout += counters.unsupported_layout
        self.shimcache_truncated_or_corrupt += counters.truncated_or_corrupt


def _basename(path: str) -> str:
    cleaned = (path or "").replace("/", "\\")
    return cleaned.rsplit("\\", 1)[-1] if cleaned else ""


def _iso_z(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _ms_since_epoch(dt: Optional[datetime]) -> Optional[int]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return int(dt.timestamp() * 1000)


def entry_to_document(
    entry: ShimCacheEntry,
    *,
    control_set: str,
    is_current_control_set: bool,
    case_name: str,
    system_name: str,
    source_path: str,
    hive_source: str,
    recovered_from_logs: bool,
) -> Dict[str, Any]:
    """Map one decoder entry to an OCSF-aligned ``shimcache`` document.

    ``last_modified`` is the file's modified time (NTFS ``$STANDARD_INFORMATION``),
    never an execution or run time. Win10/11 ``executed`` stays null.
    """
    last_mod_iso = _iso_z(entry.last_modified)
    time_ms = _ms_since_epoch(entry.last_modified)
    file_obj: Dict[str, Any] = {
        "path": entry.path,
        "name": _basename(entry.path),
        "type_id": 1,
    }
    if time_ms is not None:
        # OCSF file.modified_time is epoch millis — file modified, not a run time.
        file_obj["modified_time"] = time_ms

    unmapped: Dict[str, Any] = {
        "position": entry.position,
        "layout": entry.layout,
        "control_set": control_set,
        "is_current_control_set": bool(is_current_control_set),
        # Explicit label: file last-modified FILETIME, not execution/run time.
        "file_last_modified": last_mod_iso,
        "executed": entry.executed,
    }

    doc: Dict[str, Any] = {
        "class_uid": 5007,
        "type_uid": 500701,
        "activity_id": 1,
        "category_uid": 5,
        "severity_id": 1,
        "query_result_id": 1,
        "metadata": dict(METADATA),
        "file": file_obj,
        "device": {
            "name": system_name or None,
            "hostname": system_name or None,
            "type_id": 1,
        },
        "unmapped": unmapped,
        "type": "shimcache",
        "case_name": case_name or None,
        "system_name": system_name or None,
        "source_path": source_path or None,
        "hive_source": hive_source or None,
        "recovered_from_logs": bool(recovered_from_logs),
        "position": entry.position,
        "path": entry.path,
        "last_modified": last_mod_iso,
        "executed": entry.executed,
        "layout": entry.layout,
        "control_set": control_set,
        "is_current_control_set": bool(is_current_control_set),
    }
    if time_ms is not None and last_mod_iso is not None:
        doc["time"] = time_ms
        doc["@timestamp"] = last_mod_iso
    return doc


def iter_shimcache_docs(
    hive: Any,
    *,
    case_name: str = "",
    system_name: str = "WS-01",
    source_path: str = "",
    hive_source: str = "primary",
    recovered_from_logs: bool = False,
    counters: Optional[ShimCacheWireCounters] = None,
) -> Iterator[Dict[str, Any]]:
    """Yield shimcache documents for every ControlSet that has AppCompatCache."""
    wire = counters if counters is not None else ShimCacheWireCounters()
    access: SystemHiveAccess = adapt_system_hive(hive)
    try:
        values = fetch_appcompat_cache_values(access)
    except Exception:
        wire.shimcache_errors += 1
        return

    for value in values:
        result = decode_appcompat_cache(value.data)
        wire.absorb_decoder(result.counters)
        # Count a ControlSet as decoded when we attempted decode (even empty/corrupt).
        wire.shimcache_control_sets_decoded += 1
        wire.per_control_set[value.control_set] = len(result.entries)
        for entry in result.entries:
            try:
                yield entry_to_document(
                    entry,
                    control_set=value.control_set,
                    is_current_control_set=value.is_current_control_set,
                    case_name=case_name,
                    system_name=system_name,
                    source_path=source_path,
                    hive_source=hive_source,
                    recovered_from_logs=recovered_from_logs,
                )
            except Exception:
                wire.shimcache_errors += 1


def decode_shimcache(
    hive: Any,
    *,
    case_name: str = "",
    system_name: str = "WS-01",
    source_path: str = "",
    hive_source: str = "primary",
    recovered_from_logs: bool = False,
) -> Tuple[List[Dict[str, Any]], ShimCacheWireCounters]:
    """Materialize all shimcache docs + counters (tests / offline decode)."""
    counters = ShimCacheWireCounters()
    docs = list(
        iter_shimcache_docs(
            hive,
            case_name=case_name,
            system_name=system_name,
            source_path=source_path,
            hive_source=hive_source,
            recovered_from_logs=recovered_from_logs,
            counters=counters,
        )
    )
    return docs, counters
