"""EVTX stage-detail objects for testbed results (#556).

``dump`` / ``bulk`` come from the existing stage recorder. ``loads`` / ``map`` /
``blob`` come from the opt-in EVTX recorder. Python CPU is parent ``RUSAGE_SELF``
user+sys over the parse. Shares are percent of wall time.
"""

from __future__ import annotations

from typing import Any, Optional

from processor.testbed.stages import SMALL_SAMPLE_WALL_MS


def _ms(value: float | None) -> float | None:
    if value is None:
        return None
    return round(max(0.0, float(value)), 3)


def _pct(part: float | None, wall: float) -> float | None:
    if part is None or wall <= 0:
        return None
    return round(100.0 * float(part) / float(wall), 1)


def build_file_evtx_stages(
    *,
    wall_ms: float,
    dump_ms: float | None,
    loads_ms: float,
    map_ms: float,
    blob_ms: float,
    bulk_ms: float | None,
    python_cpu_ms: float,
) -> dict[str, Any]:
    """Content-free per-file EVTX stage detail (milliseconds, 3 places)."""
    wall = round(max(0.0, float(wall_ms)), 3)
    dump = _ms(dump_ms)
    loads = _ms(loads_ms)
    mapped = _ms(map_ms)
    blob = _ms(blob_ms)
    bulk = _ms(bulk_ms)
    python_cpu = _ms(python_cpu_ms)
    return {
        "wall_ms": wall,
        "dump_ms": dump,
        "loads_ms": loads,
        "map_ms": mapped,
        "blob_ms": blob,
        "bulk_ms": bulk,
        "python_cpu_ms": python_cpu,
        "dump_pct": _pct(dump, wall),
        "loads_pct": _pct(loads, wall),
        "map_pct": _pct(mapped, wall),
        "blob_pct": _pct(blob, wall),
        "bulk_pct": _pct(bulk, wall),
        "python_cpu_pct": _pct(python_cpu, wall),
    }


def _sum_optional(rows: list[dict[str, Any]], key: str) -> float | None:
    values = [row.get(key) for row in rows]
    if all(value is None for value in values):
        return None
    return sum(float(value or 0.0) for value in values)


def build_summary_evtx_stages(rows: list[dict[str, Any]]) -> Optional[dict[str, Any]]:
    """Sum COMPLETED/PARTIAL rows that recorded EVTX stage detail."""
    counted: list[dict[str, Any]] = []
    for row in rows:
        status = str(row.get("status") or "")
        if status not in ("COMPLETED", "PARTIAL"):
            continue
        detail = row.get("evtx_stages")
        if isinstance(detail, dict):
            counted.append(detail)
    if not counted:
        return None

    wall = sum(float(item.get("wall_ms") or 0.0) for item in counted)
    dump = _sum_optional(counted, "dump_ms")
    loads = _sum_optional(counted, "loads_ms")
    mapped = _sum_optional(counted, "map_ms")
    blob = _sum_optional(counted, "blob_ms")
    bulk = _sum_optional(counted, "bulk_ms")
    python_cpu = _sum_optional(counted, "python_cpu_ms")
    wall_r = round(wall, 3)
    return {
        "files": len(counted),
        "wall_ms": wall_r,
        "dump_ms": None if dump is None else round(dump, 3),
        "loads_ms": None if loads is None else round(loads, 3),
        "map_ms": None if mapped is None else round(mapped, 3),
        "blob_ms": None if blob is None else round(blob, 3),
        "bulk_ms": None if bulk is None else round(bulk, 3),
        "python_cpu_ms": None if python_cpu is None else round(python_cpu, 3),
        "dump_pct": _pct(dump, wall),
        "loads_pct": _pct(loads, wall),
        "map_pct": _pct(mapped, wall),
        "blob_pct": _pct(blob, wall),
        "bulk_pct": _pct(bulk, wall),
        "python_cpu_pct": _pct(python_cpu, wall),
        "small_sample": wall_r < SMALL_SAMPLE_WALL_MS,
    }
