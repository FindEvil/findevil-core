"""Per-parser stage models for testbed dump/map/bulk timing (#361 / #386).

Every key in ``parser_registry.PARSER_MODULE_PATHS`` must appear in
``STAGE_MODELS``. The model labels what ``dump_ms`` means for that parser.
"""

from __future__ import annotations

from typing import Any, Optional

# Exclusive wall-time models (grill Q3 + code verification). Amendments do not
# change these four names; new registry keys must pick one.
STAGE_MODEL_STREAM_CHILD = "stream_child"
STAGE_MODEL_STREAM_CHILD_OCSF = "stream_child_ocsf"
STAGE_MODEL_CHILD_FILE = "child_file"
STAGE_MODEL_IN_PROCESS = "in_process"

STAGE_MODEL_VALUES = frozenset(
    {
        STAGE_MODEL_STREAM_CHILD,
        STAGE_MODEL_STREAM_CHILD_OCSF,
        STAGE_MODEL_CHILD_FILE,
        STAGE_MODEL_IN_PROCESS,
    }
)

# Keyed by registry name (same keys as PARSER_MODULE_PATHS).
STAGE_MODELS: dict[str, str] = {
    # Native stdout stream (Rust dumpers).
    "mft": STAGE_MODEL_STREAM_CHILD,
    "mft2es": STAGE_MODEL_STREAM_CHILD,
    "evtx": STAGE_MODEL_STREAM_CHILD,
    # Child already emits OCSF JSONL on stdout.
    "ual2es": STAGE_MODEL_STREAM_CHILD_OCSF,
    "shellbags2es": STAGE_MODEL_STREAM_CHILD_OCSF,
    # Child writes a temp JSONL / dump file; wait is dump_ms.
    "prefetch2es": STAGE_MODEL_CHILD_FILE,
    "usn": STAGE_MODEL_CHILD_FILE,
    "lnk2es": STAGE_MODEL_CHILD_FILE,
    "logfile": STAGE_MODEL_CHILD_FILE,
    "logfile2es": STAGE_MODEL_CHILD_FILE,
    "jumplist2es": STAGE_MODEL_CHILD_FILE,
    # No separable native wait; dump_ms is null.
    "registry": STAGE_MODEL_IN_PROCESS,
    "browser_activity": STAGE_MODEL_IN_PROCESS,
    "browser_activity2es": STAGE_MODEL_IN_PROCESS,
    "activities_cache": STAGE_MODEL_IN_PROCESS,
    "activities_cache2es": STAGE_MODEL_IN_PROCESS,
    "mplog": STAGE_MODEL_IN_PROCESS,
    "console_history": STAGE_MODEL_IN_PROCESS,
    "srum": STAGE_MODEL_IN_PROCESS,
    "srum2es": STAGE_MODEL_IN_PROCESS,
    "memory2es": STAGE_MODEL_IN_PROCESS,
    "mpenginedb": STAGE_MODEL_IN_PROCESS,
    "mpenginedb2es": STAGE_MODEL_IN_PROCESS,
    "iis": STAGE_MODEL_IN_PROCESS,
    "iis2es": STAGE_MODEL_IN_PROCESS,
}

SMALL_SAMPLE_WALL_MS = 200.0


def stage_model_for(parser_name: Optional[str]) -> Optional[str]:
    """Return the stage model for a registry (or logical) parser name."""
    if not parser_name:
        return None
    name = str(parser_name).strip().lower()
    if name in STAGE_MODELS:
        return STAGE_MODELS[name]
    # Logical testbed labels (e.g. mft-csv) share the FE mft model.
    if name == "mft-csv":
        return STAGE_MODELS.get("mft")
    return None


def build_file_stages(
    *,
    model: str,
    wall_ms: float,
    dump_ms: float,
    map_ms: float,
    bulk_ms: float,
    child_cpu_ms: float,
) -> dict[str, Any]:
    """Build a content-free file-row ``stages`` object (ms to 3 places).

    Always preserves ``dump + map + bulk + other = wall_ms`` (dump treated as 0
    when null). Over-attribution (hooks summing above wall) is clamped by
    scaling dump/map/bulk down so they fit; ``other_ms`` is then 0.
    """
    wall = round(max(0.0, float(wall_ms)), 3)
    map_v = max(0.0, float(map_ms))
    bulk_v = max(0.0, float(bulk_ms))
    child_v = round(max(0.0, float(child_cpu_ms)), 3)
    if model == STAGE_MODEL_IN_PROCESS:
        dump_v: float | None = None
        dump_for_sum = 0.0
    else:
        dump_for_sum = max(0.0, float(dump_ms))
        dump_v = dump_for_sum
    attributed = dump_for_sum + map_v + bulk_v
    over = attributed > wall and attributed > 0
    if over:
        scale = wall / attributed
        dump_for_sum *= scale
        map_v *= scale
        bulk_v *= scale
        if dump_v is not None:
            dump_v = dump_for_sum
    if dump_v is not None:
        dump_v = round(dump_v, 3)
    map_v = round(map_v, 3)
    bulk_v = round(bulk_v, 3)
    known = (0.0 if dump_v is None else dump_v) + map_v + bulk_v
    other_v = round(wall - known, 3)
    if other_v < 0 or over:
        # Absorb leftover rounding into bulk so the identity still holds.
        # After over-attribution clamp, other must be exactly 0.
        bulk_v = round(bulk_v + other_v, 3)
        other_v = 0.0
        known = (0.0 if dump_v is None else dump_v) + map_v + bulk_v
        if known != wall:
            bulk_v = round(bulk_v + (wall - known), 3)
    return {
        "model": model,
        "wall_ms": wall,
        "dump_ms": dump_v,
        "map_ms": map_v,
        "bulk_ms": bulk_v,
        "other_ms": other_v,
        "child_cpu_ms": child_v,
    }


def _pct(part: float, wall: float) -> float:
    if wall <= 0:
        return 0.0
    return round(100.0 * float(part) / float(wall), 1)


def build_summary_stages(rows: list[dict[str, Any]]) -> Optional[dict[str, Any]]:
    """Sum COMPLETED/PARTIAL rows that have stages (A3); null when none (A4)."""
    counted: list[dict[str, Any]] = []
    for row in rows:
        status = str(row.get("status") or "")
        if status not in ("COMPLETED", "PARTIAL"):
            continue
        stages = row.get("stages")
        if not isinstance(stages, dict):
            continue
        counted.append(stages)

    if not counted:
        return None

    model = str(counted[0].get("model") or STAGE_MODEL_IN_PROCESS)
    wall = sum(float(s.get("wall_ms") or 0.0) for s in counted)
    map_ms = sum(float(s.get("map_ms") or 0.0) for s in counted)
    bulk_ms = sum(float(s.get("bulk_ms") or 0.0) for s in counted)
    other_ms = sum(float(s.get("other_ms") or 0.0) for s in counted)
    child_cpu_ms = sum(float(s.get("child_cpu_ms") or 0.0) for s in counted)

    in_process = model == STAGE_MODEL_IN_PROCESS
    if in_process:
        dump_ms: float | None = None
        dump_pct: float | None = None
    else:
        dump_ms = sum(float(s.get("dump_ms") or 0.0) for s in counted)
        dump_pct = _pct(dump_ms, wall)

    wall_r = round(wall, 3)
    out: dict[str, Any] = {
        "model": model,
        "files": len(counted),
        "wall_ms": wall_r,
        "dump_ms": None if dump_ms is None else round(dump_ms, 3),
        "map_ms": round(map_ms, 3),
        "bulk_ms": round(bulk_ms, 3),
        "other_ms": round(other_ms, 3),
        "child_cpu_ms": round(child_cpu_ms, 3),
        "dump_pct": dump_pct,
        "map_pct": _pct(map_ms, wall),
        "bulk_pct": _pct(bulk_ms, wall),
        "other_pct": _pct(other_ms, wall),
        "small_sample": wall_r < SMALL_SAMPLE_WALL_MS,
    }
    return out


def format_stages_console_line(summary: dict[str, Any]) -> str:
    """A2 console line (≤ 160 chars). One line per summary, even when stages is null."""
    from processor.testbed.progress import parser_display_name

    cores = int(summary.get("cores") or 1)
    label = parser_display_name(summary.get("parser"))
    stages = summary.get("stages")
    if not isinstance(stages, dict):
        return f"stages [{cores}c] {label}: —"

    wall_s = float(stages.get("wall_ms") or 0.0) / 1000.0
    files = int(stages.get("files") or 0)
    map_ms = float(stages.get("map_ms") or 0.0)
    bulk_ms = float(stages.get("bulk_ms") or 0.0)
    map_pct = stages.get("map_pct")
    bulk_pct = stages.get("bulk_pct")
    other_pct = stages.get("other_pct")

    dump_ms = stages.get("dump_ms")
    dump_pct = stages.get("dump_pct")
    if dump_ms is None or dump_pct is None:
        dump_bit = "dump —"
    else:
        dump_bit = f"dump {float(dump_ms):.1f}ms {float(dump_pct):.1f}%"

    line = (
        f"stages [{cores}c] {label}: {dump_bit} | "
        f"map {map_ms:.1f}ms {float(map_pct or 0):.1f}% | "
        f"bulk {bulk_ms:.1f}ms {float(bulk_pct or 0):.1f}% | "
        f"other {float(other_pct or 0):.1f}% "
        f"(wall {wall_s:.1f}s, {files} files)"
    )
    if stages.get("small_sample"):
        line = f"{line} small"
    if len(line) > 160:
        line = line[:159] + "…"
    return line


def format_dmb_token(stages: Optional[dict[str, Any]]) -> Optional[str]:
    """Progress ``d/m/b`` token from a file-row stages object."""
    if not isinstance(stages, dict):
        return None
    wall = float(stages.get("wall_ms") or 0.0)
    if wall <= 0:
        dump_s = "-" if stages.get("dump_ms") is None else "0"
        return f"d/m/b {dump_s}/0/0%"
    dump_ms = stages.get("dump_ms")
    if dump_ms is None:
        dump_s = "-"
    else:
        dump_s = str(int(round(100.0 * float(dump_ms) / wall)))
    map_s = int(round(100.0 * float(stages.get("map_ms") or 0.0) / wall))
    bulk_s = int(round(100.0 * float(stages.get("bulk_ms") or 0.0) / wall))
    return f"d/m/b {dump_s}/{map_s}/{bulk_s}%"
