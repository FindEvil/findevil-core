"""
Normalize, merge, and extract hostname history entries for ``System.hostname_history``.

Sources supported:
- EVTX Event ID 6011 (``old_name`` -> ``new_name``): records both
  ``evtx_6011`` (``renamed_from``) and ``evtx_6011_new`` (``renamed_to``).
- Windows Registry ``ComputerName`` key ``LastWriteTime``, ``InstallTime`` /
  ``InstallDate``, alternate control sets, and pending rename diffs.
- EVTX ``device.hostname.keyword`` observed window (``evtx_observed``).
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List

from .models import System

logger = logging.getLogger(__name__)

_MIN_VALID_YEAR = 1990
_MAX_VALID_YEAR = 2100
_MIN_UNIX_S = 631_152_000  # 1990-01-01T00:00:00Z
_MAX_UNIX_S = 4_102_444_800  # 2100-01-01T00:00:00Z
_MIN_UNIX_MS = _MIN_UNIX_S * 1000
_MAX_UNIX_MS = _MAX_UNIX_S * 1000
_FILETIME_EPOCH_DIFF_S = 11_644_473_600
_MIN_FILETIME = (_MIN_UNIX_S + _FILETIME_EPOCH_DIFF_S) * 10_000_000


def _sanitize_hostname(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        text = value.decode("utf-8", errors="ignore")
    else:
        text = str(value)
    return text.replace("\x00", "").strip()


def _format_utc_dt(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    if dt.year < _MIN_VALID_YEAR or dt.year > _MAX_VALID_YEAR:
        return "Unknown"
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_utc_iso(value: Any) -> str:
    """Normalize a datetime, ISO string, Unix s/ms, or Windows FILETIME to UTC ISO-8601.

    Returns ``"Unknown"`` for missing, unparseable, or sentinel timestamps
    outside ``[1990, 2100]`` (for example ``1700-01-01T00:00:00``).
    """
    if value is None or isinstance(value, bool):
        return "Unknown"

    if isinstance(value, datetime):
        return _format_utc_dt(value)

    if isinstance(value, (int, float)):
        num = float(value)
        if num >= _MIN_FILETIME:
            seconds = (num / 10_000_000.0) - _FILETIME_EPOCH_DIFF_S
        elif _MIN_UNIX_MS <= num <= _MAX_UNIX_MS:
            seconds = num / 1000.0
        elif _MIN_UNIX_S <= num <= _MAX_UNIX_S:
            seconds = num
        else:
            return "Unknown"
        try:
            return _format_utc_dt(datetime.fromtimestamp(seconds, tz=timezone.utc))
        except (ValueError, TypeError, OSError, OverflowError):
            return "Unknown"

    if isinstance(value, str):
        text = value.replace("\x00", "").strip()
        if not text or text.lower() in {"unknown", "none", "null", "n/a", "-"}:
            return "Unknown"
        # Accept decimal string representation of Unix s/ms or FILETIME.
        if text.isdigit():
            return normalize_utc_iso(int(text))
        iso = text[:-1] + "+00:00" if text.endswith("Z") else text
        try:
            dt = datetime.fromisoformat(iso)
            return _format_utc_dt(dt)
        except ValueError:
            return "Unknown"

    return "Unknown"


def _normalize_entry(raw: Dict[str, Any]) -> Dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    hostname = _sanitize_hostname(raw.get("hostname"))
    if not hostname or hostname.lower() == "unknown":
        return None
    source = _sanitize_hostname(raw.get("source")) or "unknown"
    date_str = normalize_utc_iso(raw.get("date"))
    entry: Dict[str, Any] = {
        "hostname": hostname,
        "date": date_str,
        "source": source,
    }
    last_seen = normalize_utc_iso(raw.get("last_seen"))
    if last_seen != "Unknown":
        entry["last_seen"] = last_seen
    event_type = _sanitize_hostname(raw.get("event_type"))
    if event_type:
        entry["event_type"] = event_type
    return entry


_EVTX_RENAME_SOURCES = frozenset({"evtx_6011", "evtx_6011_new"})


def _merge_dedup_key(entry: Dict[str, Any]) -> tuple[str, ...]:
    """Dedup key: EVTX rename events keep distinct timestamps; other sources by hostname+source."""
    base: tuple[str, ...] = (entry["hostname"].lower(), entry["source"])
    if entry["source"] in _EVTX_RENAME_SOURCES:
        return (*base, entry["date"])
    return base


def merge_hostname_history_entries(
    existing: Iterable[Dict[str, Any]] | None,
    incoming: Iterable[Dict[str, Any]] | None,
) -> List[Dict[str, Any]]:
    """Merge hostname history entries without clobbering prior sources.

    Deduplicates by ``(hostname.lower(), source)``, except ``evtx_6011`` /
    ``evtx_6011_new`` also include ``date`` so repeated renames (e.g. A→B→A) stay distinct:
    - Prefers non-``"Unknown"`` dates over ``"Unknown"``.
    - For ``evtx_observed``, keeps the earliest ``date`` and latest ``last_seen``.
    - Sorts newest valid ``date`` first, with ``"Unknown"`` last.
    """
    merged: Dict[tuple[str, ...], Dict[str, Any]] = {}

    for collection in (existing or (), incoming or ()):
        for raw in collection:
            entry = _normalize_entry(raw)
            if entry is None:
                continue
            key = _merge_dedup_key(entry)
            prev = merged.get(key)
            if prev is None:
                merged[key] = entry
                continue

            if entry["source"] == "evtx_observed":
                if prev["date"] == "Unknown" and entry["date"] != "Unknown":
                    prev["date"] = entry["date"]
                elif (
                    prev["date"] != "Unknown"
                    and entry["date"] != "Unknown"
                    and entry["date"] < prev["date"]
                ):
                    prev["date"] = entry["date"]

                prev_last = prev.get("last_seen")
                new_last = entry.get("last_seen")
                if new_last and (not prev_last or new_last > prev_last):
                    prev["last_seen"] = new_last
            else:
                if prev["date"] == "Unknown" and entry["date"] != "Unknown":
                    prev["date"] = entry["date"]
                if not prev.get("last_seen") and entry.get("last_seen"):
                    prev["last_seen"] = entry["last_seen"]

            if not prev.get("event_type") and entry.get("event_type"):
                prev["event_type"] = entry["event_type"]

    dated: List[Dict[str, Any]] = []
    undated: List[Dict[str, Any]] = []
    for item in merged.values():
        if item["date"] == "Unknown":
            undated.append(item)
        else:
            dated.append(item)

    # Newest valid timestamp first; deterministic tie-breaker on hostname/source.
    dated.sort(key=lambda item: (item["hostname"].lower(), item["source"]))
    dated.sort(key=lambda item: item["date"], reverse=True)
    undated.sort(key=lambda item: (item["hostname"].lower(), item["source"]))
    return dated + undated


def merge_evtx_6011_into_hostname_history(
    system: System,
    entries: List[Dict[str, Any]],
) -> None:
    """Merge EVTX Event ID 6011 entries (both old_name and new_name) into ``hostname_history``."""
    if not entries:
        return

    incoming: List[Dict[str, Any]] = []
    for e in entries:
        time_ms = e.get("time_ms")
        date_str = normalize_utc_iso(time_ms)
        old_name = _sanitize_hostname(e.get("old_name"))
        new_name = _sanitize_hostname(e.get("new_name"))

        if old_name:
            incoming.append(
                {
                    "hostname": old_name,
                    "date": date_str,
                    "source": "evtx_6011",
                    "event_type": "renamed_from",
                }
            )
        if new_name:
            incoming.append(
                {
                    "hostname": new_name,
                    "date": date_str,
                    "source": "evtx_6011_new",
                    "event_type": "renamed_to",
                }
            )

    if not incoming:
        return

    merged = merge_hostname_history_entries(system.hostname_history, incoming)
    system.hostname_history = merged
    system.save(update_fields=["hostname_history"])
    logger.info(
        "Merged %d evtx_6011 hostname event(s) for system id=%s; total history entries=%d",
        len(entries),
        system.id,
        len(merged),
    )


_HOSTNAME_OBSERVED_AGG_FIELDS = (
    "device.hostname.keyword",
    "device.hostname",
    "device.name.keyword",
    "device.name",
)


def _parse_observed_hostname_buckets(buckets: List[Any]) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    for bucket in buckets:
        if not isinstance(bucket, dict):
            continue
        hostname = _sanitize_hostname(bucket.get("key"))
        if not hostname or hostname.lower() == "unknown":
            continue
        first_raw = (bucket.get("first_seen") or {}).get("value_as_string") or (
            bucket.get("first_seen") or {}
        ).get("value")
        last_raw = (bucket.get("last_seen") or {}).get("value_as_string") or (
            bucket.get("last_seen") or {}
        ).get("value")
        first_iso = normalize_utc_iso(first_raw)
        last_iso = normalize_utc_iso(last_raw)
        entry: Dict[str, Any] = {
            "hostname": hostname,
            "date": first_iso,
            "source": "evtx_observed",
            "event_type": "observed",
        }
        if last_iso != "Unknown":
            entry["last_seen"] = last_iso
        results.append(entry)
    return results


def extract_evtx_observed_hostnames_from_es(
    es: Any,
    case_name: str,
    system_name: str,
    timeout_s: int = 5,
) -> List[Dict[str, Any]]:
    """Aggregate observed hostnames and min/max ``@timestamp`` from ``evtx*`` in ES."""
    if not case_name or not system_name or es is None:
        return []

    query_filter = [
        {"term": {"case_name": case_name}},
        {"term": {"system_name": system_name}},
    ]

    for field in _HOSTNAME_OBSERVED_AGG_FIELDS:
        body = {
            "size": 0,
            "query": {"bool": {"filter": query_filter}},
            "aggs": {
                "by_hostname": {
                    "terms": {"field": field, "size": 50},
                    "aggs": {
                        "first_seen": {"min": {"field": "@timestamp"}},
                        "last_seen": {"max": {"field": "@timestamp"}},
                    },
                }
            },
        }
        try:
            resp = es.search(
                index="evtx*",
                body=body,
                ignore_unavailable=True,
                request_timeout=timeout_s,
            )
        except Exception as exc:
            logger.warning(
                "evtx observed hostname agg failed for case=%s system=%s field=%s: %s",
                case_name,
                system_name,
                field,
                exc,
            )
            return []

        buckets = (resp or {}).get("aggregations", {}).get("by_hostname", {}).get("buckets", [])
        if not isinstance(buckets, list) or not buckets:
            continue
        return _parse_observed_hostname_buckets(buckets)

    return []


def _pair_from_6011_data_blob(blob: Any) -> tuple[str, str]:
    if not isinstance(blob, str) or not blob.strip():
        return "", ""
    parts = [p.strip() for p in blob.replace("\r\n", "\n").split("\n") if p.strip()]
    if len(parts) >= 2:
        return _sanitize_hostname(parts[0]), _sanitize_hostname(parts[1])
    return "", ""


def _pair_from_6011_event_data_dict(data: Dict[str, Any]) -> tuple[str, str]:
    raw_list = data.get("Data")
    if isinstance(raw_list, (list, tuple)) and len(raw_list) >= 2:
        return _sanitize_hostname(raw_list[0]), _sanitize_hostname(raw_list[1])
    if isinstance(raw_list, dict):
        old_val = raw_list.get("param1") or raw_list.get("OldName") or ""
        new_val = raw_list.get("param2") or raw_list.get("NewName") or ""
        return _sanitize_hostname(old_val), _sanitize_hostname(new_val)

    preserved = data.get("_data_raw")
    if isinstance(preserved, (list, tuple)) and len(preserved) >= 2:
        return _sanitize_hostname(preserved[0]), _sanitize_hostname(preserved[1])
    if isinstance(preserved, str):
        return _pair_from_6011_data_blob(preserved)

    blob = data.get("_data_blob")
    if blob is not None:
        if isinstance(blob, (list, tuple)) and len(blob) >= 2:
            return _sanitize_hostname(blob[0]), _sanitize_hostname(blob[1])
        return _pair_from_6011_data_blob(blob)

    old_val = data.get("param1") or data.get("OldName") or data.get("old_name") or ""
    new_val = data.get("param2") or data.get("NewName") or data.get("new_name") or ""
    return _sanitize_hostname(old_val), _sanitize_hostname(new_val)


def _extract_6011_names_from_source(src: Dict[str, Any]) -> tuple[str, str]:
    unmapped = src.get("unmapped")
    if isinstance(unmapped, dict):
        evtx_data = unmapped.get("evtx_event_data")
        if isinstance(evtx_data, dict):
            old_name, new_name = _pair_from_6011_event_data_dict(evtx_data)
            if old_name or new_name:
                return old_name, new_name

    event_data = src.get("event_data")
    if isinstance(event_data, dict):
        data = event_data.get("Data")
        if isinstance(data, (list, tuple)) and len(data) >= 2:
            return _sanitize_hostname(data[0]), _sanitize_hostname(data[1])
        old_val = (
            event_data.get("param1")
            or event_data.get("OldName")
            or event_data.get("old_name")
            or ""
        )
        new_val = (
            event_data.get("param2")
            or event_data.get("NewName")
            or event_data.get("new_name")
            or ""
        )
        return _sanitize_hostname(old_val), _sanitize_hostname(new_val)
    return "", ""


def extract_evtx_6011_from_es(
    es: Any,
    case_name: str,
    system_name: str,
    timeout_s: int = 5,
) -> List[Dict[str, Any]]:
    """Query ``evtx*`` for Event ID 6011 (computer name change) documents in ES."""
    if not case_name or not system_name or es is None:
        return []

    body = {
        "size": 25,
        "_source": [
            "@timestamp",
            "time",
            "metadata.event_code",
            "event_data",
            "unmapped.evtx_event_data",
            "unmapped.evtx_event_data._data_raw",
            "unmapped.evtx_event_data._data_blob",
        ],
        "query": {
            "bool": {
                "filter": [
                    {"term": {"case_name": case_name}},
                    {"term": {"system_name": system_name}},
                    {"term": {"metadata.event_code": "6011"}},
                ]
            }
        },
    }
    try:
        resp = es.search(
            index="evtx*",
            body=body,
            ignore_unavailable=True,
            request_timeout=timeout_s,
        )
    except Exception as exc:
        logger.warning(
            "evtx 6011 lookup failed for case=%s system=%s: %s",
            case_name,
            system_name,
            exc,
        )
        return []

    hits = (resp or {}).get("hits", {}).get("hits", [])
    if not isinstance(hits, list):
        return []

    results: List[Dict[str, Any]] = []
    for hit in hits:
        if not isinstance(hit, dict):
            continue
        src = hit.get("_source") or {}
        if not isinstance(src, dict):
            continue
        event_code = str((src.get("metadata") or {}).get("event_code") or "").strip()
        if event_code != "6011":
            continue
        old_name, new_name = _extract_6011_names_from_source(src)
        if not old_name and not new_name:
            continue
        date_str = normalize_utc_iso(src.get("@timestamp") or src.get("time"))
        if old_name:
            results.append(
                {
                    "hostname": old_name,
                    "date": date_str,
                    "source": "evtx_6011",
                    "event_type": "renamed_from",
                }
            )
        if new_name:
            results.append(
                {
                    "hostname": new_name,
                    "date": date_str,
                    "source": "evtx_6011_new",
                    "event_type": "renamed_to",
                }
            )
    return results
