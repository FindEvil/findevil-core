"""Paste-ready Markdown for the public-sample stage-split checks (#387).

Reads content-free testbed JSON only. The Markdown uses counts and percentages
(plus wall/stage milliseconds). It never includes file contents or paths.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path
from typing import Any, Optional

from processor.testbed.public_samples.fetch import load_manifest
from processor.testbed.stats import build_summaries

CAPTURE_WALL_MS = 1000.0
OTHER_PCT_MAX = 15.0
MAP_BULK_PCT_MIN = 85.0
# Hard ceiling for stage-timing hook cost. Do not raise this to "pass" noisy runs —
# use the noise band in ``overhead_rows`` instead (see #387 / Mac A/B).
OVERHEAD_MAX = 0.02
# Scale MAD toward a normal-consistent σ estimate for the noise half-width.
_MAD_SCALE = 1.4826
ORACLE_FACTOR = 1.10
DEFAULT_OVERHEAD_METHOD = (
    "interleaved TESTBED_STAGE_TIMING=0/1 pairs; paired-median overhead; "
    "PASS if ≤ 2% or within off-side MAD noise of 2% (gate itself stays 2%); "
    "each of mft / mft-csv / registry"
)


def _load_json(path: Path) -> Optional[dict[str, Any]]:
    if not path.is_file():
        return None
    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise ValueError(f"results JSON is not an object: {path}")
    return doc


def _payload_from_pass_dir(results_dir: Path) -> Optional[dict[str, Any]]:
    """Rebuild a results-like payload from accumulate pass files (finalize fallback)."""
    from processor.testbed.pipeline import _load_pass_files

    files, meta, skipped = _load_pass_files(results_dir)
    if not files:
        return None
    summaries = build_summaries(files)
    core_counts = list(meta.get("core_counts") or sorted({int(r.get("cores") or 0) for r in files}))
    return {
        "schema_version": "1.4.0",
        "sink": meta.get("sink"),
        "files": files,
        "summaries": summaries,
        "skipped": skipped,
        "corpus_file_count": int(meta.get("corpus_file_count") or 0),
        "core_counts": core_counts,
        "timing_repeats": meta.get("timing_repeats"),
        "warmup": meta.get("warmup"),
        "git_sha": meta.get("git_sha"),
        "from_pass_files": True,
    }


def load_testbed_payload(path: Path) -> Optional[dict[str, Any]]:
    """Load ``testbed-results.json``, or merge ``testbed-pass-*.json`` if finalize never ran."""
    if path.is_dir():
        results = path / "testbed-results.json"
        if results.is_file():
            return _load_json(results)
        return _payload_from_pass_dir(path)
    if path.is_file():
        return _load_json(path)
    parent = path.parent
    if parent.is_dir() and list(parent.glob("testbed-pass-*.json")):
        return _payload_from_pass_dir(parent)
    return None


def merge_result_docs(docs: list[Optional[dict[str, Any]]]) -> Optional[dict[str, Any]]:
    """Merge one or more finalized testbed payloads (e.g. cores 1 + all)."""
    present = [doc for doc in docs if isinstance(doc, dict)]
    if not present:
        return None
    files: list[dict[str, Any]] = []
    for doc in present:
        for row in doc.get("files") or []:
            if isinstance(row, dict):
                files.append(row)
    base = dict(present[0])
    summaries = build_summaries(files)
    core_counts = sorted({int(row.get("cores") or 0) for row in files if row.get("cores")})
    base["files"] = files
    base["summaries"] = summaries
    base["core_counts"] = core_counts
    base["corpus_file_count"] = max(int(doc.get("corpus_file_count") or 0) for doc in present)
    return base


def _dash(value: Any) -> str:
    return "—" if value is None else str(value)


def _pct_from_ms(part_ms: float, wall_ms: float) -> float:
    if wall_ms <= 0:
        return 0.0
    return round(100.0 * float(part_ms) / float(wall_ms), 1)


def _file_stage_pcts(stages: dict[str, Any]) -> tuple[float, float, float, float]:
    """Return dump/map/bulk/other percentages from file-row ms fields."""
    wall = float(stages.get("wall_ms") or 0.0)
    dump_ms = stages.get("dump_ms")
    dump_for_pct = 0.0 if dump_ms is None else float(dump_ms)
    map_ms = float(stages.get("map_ms") or 0.0)
    bulk_ms = float(stages.get("bulk_ms") or 0.0)
    other_ms = float(stages.get("other_ms") or 0.0)
    # Prefer explicit other_ms so identity clamps stay visible.
    if stages.get("other_pct") is not None and stages.get("map_pct") is not None:
        dump_pct = (
            float(stages["dump_pct"])
            if stages.get("dump_pct") is not None
            else _pct_from_ms(dump_for_pct, wall)
        )
        return (
            dump_pct,
            float(stages.get("map_pct") or 0.0),
            float(stages.get("bulk_pct") or 0.0),
            float(stages.get("other_pct") or 0.0),
        )
    return (
        _pct_from_ms(dump_for_pct, wall),
        _pct_from_ms(map_ms, wall),
        _pct_from_ms(bulk_ms, wall),
        _pct_from_ms(other_ms, wall),
    )


def stage_table(
    doc: Optional[dict[str, Any]],
    *,
    empty_reason: str | None = None,
) -> list[str]:
    lines = [
        "| Type | Parser | Cores | Model | Files | Wall ms | Dump % | Map % | Bulk % | Other % |",
        "|---|---|---:|---|---:|---:|---:|---:|---:|---:|",
    ]
    if not doc:
        reason = empty_reason or "no results JSON for this step"
        lines.append("| — | — | — | — | — | — | — | — | — | — |")
        lines.append("")
        lines.append(f"_Empty: {reason}_")
        return lines
    summaries = doc.get("summaries") or []
    if not summaries:
        reason = empty_reason or "results JSON has no summaries"
        lines.append("| — | — | — | — | — | — | — | — | — | — |")
        lines.append("")
        lines.append(f"_Empty: {reason}_")
        return lines
    for row in summaries:
        stages = row.get("stages")
        model = "—"
        files = "—"
        wall = "—"
        dump_pct = "—"
        map_pct = "—"
        bulk_pct = "—"
        other_pct = "—"
        if isinstance(stages, dict):
            model = str(stages.get("model") or "—")
            if stages.get("small_sample"):
                model = f"{model} (small)"
            files = _dash(stages.get("files"))
            wall = _dash(stages.get("wall_ms"))
            dump_pct = _dash(stages.get("dump_pct"))
            map_pct = _dash(stages.get("map_pct"))
            bulk_pct = _dash(stages.get("bulk_pct"))
            other_pct = _dash(stages.get("other_pct"))
        lines.append(
            "| {typ} | {parser} | {cores} | {model} | {files} | {wall} | {dp} | {mp} | {bp} | {op} |".format(
                typ=row.get("detected_type") or "—",
                parser=row.get("parser") or "—",
                cores=row.get("cores") if row.get("cores") is not None else "—",
                model=model,
                files=files,
                wall=wall,
                dp=dump_pct,
                mp=map_pct,
                bp=bulk_pct,
                op=other_pct,
            )
        )
    return lines


def _file_rows(doc: Optional[dict[str, Any]]) -> list[dict[str, Any]]:
    if not doc:
        return []
    rows = doc.get("files") or []
    return [row for row in rows if isinstance(row, dict)]


def _match_parser(
    rows: list[dict[str, Any]],
    *,
    parser: str,
    size_bytes: int,
    cores: int,
) -> list[dict[str, Any]]:
    matched = []
    for row in rows:
        if str(row.get("parser") or "") != parser:
            continue
        if int(row.get("cores") or 0) != cores:
            continue
        if size_bytes > 0 and int(row.get("size_bytes") or -1) != int(size_bytes):
            continue
        matched.append(row)
    return matched


def _wall_ms(row: dict[str, Any]) -> Optional[float]:
    if row.get("wall_time_ms") is None:
        return None
    return float(row["wall_time_ms"])


def _mad(values: list[float]) -> float:
    """Median absolute deviation of ``values`` (0 when empty)."""
    if not values:
        return 0.0
    med = float(statistics.median(values))
    return float(statistics.median([abs(v - med) for v in values]))


def _paired_overheads(off_walls: list[float], on_walls: list[float]) -> list[float]:
    """Per-pair overhead fractions when off/on walls are index-aligned."""
    n = min(len(off_walls), len(on_walls))
    out: list[float] = []
    for i in range(n):
        off = off_walls[i]
        if off > 0:
            out.append((on_walls[i] - off) / off)
    return out


def _noise_half_width_frac(off_walls: list[float], paired: list[float]) -> float:
    """Relative measurement-noise half-width (fraction of off median).

    Takes the larger of scaled MAD(off walls)/median(off) and scaled MAD of
    paired overheads. Negative A/B overheads on sibling parsers are expected
    when this band is wider than the 2% gate — the gate itself stays 2%.
    """
    off_med = float(statistics.median(off_walls)) if off_walls else 0.0
    wall_noise = (_MAD_SCALE * _mad(off_walls) / off_med) if off_med > 0 else 0.0
    pair_noise = _MAD_SCALE * _mad(paired) if paired else 0.0
    return max(wall_noise, pair_noise)


def overhead_rows(
    off_doc: Optional[dict[str, Any]],
    on_doc: Optional[dict[str, Any]],
    *,
    mft_size: int,
    system_size: int,
    method_note: str,
) -> tuple[list[str], dict[str, Optional[float]], dict[str, bool], list[str]]:
    """Return Markdown rows, overhead fractions, per-parser gate, and notes.

    Gates each MFT backend (``mft``, ``mft-csv``) and ``registry``
    separately so off/on never compare different parsers.

    Overhead is the **paired-median** when off/on counts match (else unpaired
    median ratio). A parser **PASS**es when overhead ≤ ``OVERHEAD_MAX`` **or**
    when the noise band around the measurement still includes the 2% gate
    (``overhead ≤ OVERHEAD_MAX + noise``). ``OVERHEAD_MAX`` itself is not raised.
    """
    lines = [
        "| File | Parser | Timing off median ms | Timing on median ms | "
        "Overhead % | Noise ±% | Gate |",
        "|---|---|---:|---:|---:|---:|---|",
    ]
    notes: list[str] = []
    overheads: dict[str, Optional[float]] = {}
    gates: dict[str, bool] = {}
    targets = (
        ("MFT", "mft", mft_size),
        ("MFT", "mft-csv", mft_size),
        ("SYSTEM", "registry", system_size),
    )
    for label, parser, size in targets:
        key = f"{label}:{parser}"
        if not off_doc or not on_doc:
            # Still require the primary FE parsers when whole docs are missing.
            if parser in ("mft", "registry"):
                lines.append(f"| {label} | {parser} | — | — | — | — | FAIL |")
                notes.append(f"{key}: missing A/B off and/or on results JSON")
                overheads[key] = None
                gates[key] = False
            continue
        off_rows = _match_parser(_file_rows(off_doc), parser=parser, size_bytes=size, cores=1)
        on_rows = _match_parser(_file_rows(on_doc), parser=parser, size_bytes=size, cores=1)
        off_walls = [w for w in (_wall_ms(r) for r in off_rows) if w is not None]
        on_walls = [w for w in (_wall_ms(r) for r in on_rows) if w is not None]
        if not off_walls and not on_walls:
            # Parser not in this run (e.g. unit fixture with FE mft only).
            continue
        if not off_walls or not on_walls or min(off_walls) <= 0:
            lines.append(f"| {label} | {parser} | — | — | — | — | FAIL |")
            notes.append(
                f"{key}: incomplete wall_time_ms at cores=1 "
                f"(off_n={len(off_walls)}, on_n={len(on_walls)}, size={size})"
            )
            overheads[key] = None
            gates[key] = False
            continue
        off_ms = float(statistics.median(off_walls))
        on_ms = float(statistics.median(on_walls))
        paired = _paired_overheads(off_walls, on_walls) if len(off_walls) == len(on_walls) else []
        if paired:
            overhead = float(statistics.median(paired))
        else:
            overhead = (on_ms - off_ms) / off_ms
        noise = _noise_half_width_frac(off_walls, paired)
        overheads[key] = overhead
        # Fail only when confidently above the 2% gate by more than noise.
        ok = overhead <= OVERHEAD_MAX + noise
        gates[key] = ok
        gate = "PASS" if ok else "FAIL"
        lines.append(
            f"| {label} | {parser} | {off_ms:.1f} | {on_ms:.1f} | "
            f"{100.0 * overhead:.2f} | {100.0 * noise:.2f} | {gate} |"
        )
    lines.extend(["", f"_Method: {method_note}_"])
    return lines, overheads, gates, notes


def capture_exceptions(doc: Optional[dict[str, Any]]) -> tuple[list[str], int, int, str]:
    """List A1 misses.

    Returns (markdown lines, gated row count, miss count, status detail).
    """
    if not doc or not (_file_rows(doc) or doc.get("summaries")):
        lines = [
            "Gated rows (COMPLETED/PARTIAL, wall ≥ 1000 ms): 0",
            "",
            "| Parser | Cores | Model | Wall ms | Other % | Map+Bulk % | Reason |",
            "|---|---:|---|---:|---:|---:|---|",
            "| — | — | — | — | — | — | error: no rows were captured |",
        ]
        return lines, 0, 0, "error: no rows were captured (dry stage-split produced no results)"

    misses: list[str] = []
    gated = 0
    completed = 0
    completed_with_stages = 0
    for row in _file_rows(doc):
        status = str(row.get("status") or "")
        if status not in ("COMPLETED", "PARTIAL"):
            continue
        completed += 1
        stages = row.get("stages")
        if not isinstance(stages, dict):
            continue
        completed_with_stages += 1
        wall = float(stages.get("wall_ms") or 0.0)
        if wall < CAPTURE_WALL_MS:
            continue
        gated += 1
        model = str(stages.get("model") or "")
        _dump_pct, map_pct, bulk_pct, other_pct = _file_stage_pcts(stages)
        map_bulk = map_pct + bulk_pct
        parser = row.get("parser") or "—"
        cores = row.get("cores") if row.get("cores") is not None else "—"
        if model == "in_process":
            if map_bulk + 1e-9 < MAP_BULK_PCT_MIN:
                misses.append(
                    "| {parser} | {cores} | {model} | {wall:.1f} | {other:.1f} | {mb:.1f} | "
                    "in_process map+bulk is {mb:.1f}% of wall; the bound is at least 85% |".format(
                        parser=parser,
                        cores=cores,
                        model=model,
                        wall=wall,
                        other=other_pct,
                        mb=map_bulk,
                    )
                )
        elif other_pct - 1e-9 > OTHER_PCT_MAX:
            misses.append(
                "| {parser} | {cores} | {model} | {wall:.1f} | {other:.1f} | {mb:.1f} | "
                "other is {other:.1f}% of wall; the bound is at most 15% |".format(
                    parser=parser,
                    cores=cores,
                    model=model or "—",
                    wall=wall,
                    other=other_pct,
                    mb=map_bulk,
                )
            )

    lines = [
        f"Gated rows (COMPLETED/PARTIAL, wall ≥ {int(CAPTURE_WALL_MS)} ms): {gated}",
        "",
        "| Parser | Cores | Model | Wall ms | Other % | Map+Bulk % | Reason |",
        "|---|---:|---|---:|---:|---:|---|",
    ]
    if gated == 0:
        if completed == 0:
            detail = "error: no COMPLETED/PARTIAL rows were captured"
            lines.append(f"| — | — | — | — | — | — | {detail} |")
            return lines, 0, 0, detail
        if completed_with_stages == 0:
            detail = (
                "error: stage timing produced no stage objects on completed rows; "
                "fail upstream dry stage-split"
            )
            lines.append(f"| — | — | — | — | — | — | {detail} |")
            return lines, 0, 0, detail
        detail = (
            f"no row met the wall ≥ {int(CAPTURE_WALL_MS)} ms gate "
            f"({completed_with_stages} completed with stages); A1 not applicable"
        )
        lines.append("| — | — | — | — | — | — | none (below gate) |")
        return lines, 0, 0, detail

    if misses:
        lines.extend(misses)
        detail = f"{len(misses)} gated row(s) outside the A1 bound (of {gated} gated)"
    else:
        lines.append("| — | — | — | — | — | — | none |")
        detail = f"0 gated row(s) outside the A1 bound (of {gated} gated)"
    return lines, gated, len(misses), detail


def _parser_row(
    doc: Optional[dict[str, Any]], parser: str, cores: int = 1
) -> Optional[dict[str, Any]]:
    for row in _file_rows(doc):
        if row.get("parser") == parser and int(row.get("cores") or 0) == cores:
            return row
    return None


def _parser_summary(
    doc: Optional[dict[str, Any]], parser: str, cores: int = 1
) -> Optional[dict[str, Any]]:
    if not doc:
        return None
    for row in doc.get("summaries") or []:
        if row.get("parser") == parser and int(row.get("cores") or 0) == cores:
            stages = row.get("stages")
            return stages if isinstance(stages, dict) else None
    return None


def _mft_row(doc: Optional[dict[str, Any]], cores: int = 1) -> Optional[dict[str, Any]]:
    """FE default ``mft`` (ocsf-bulk) file row — used by the sink oracle."""
    return _parser_row(doc, "mft", cores)


def _mft_summary(doc: Optional[dict[str, Any]], cores: int = 1) -> Optional[dict[str, Any]]:
    return _parser_summary(doc, "mft", cores)


def _stages_dump_map(
    file_row: Optional[dict[str, Any]],
    summary_stages: Optional[dict[str, Any]],
) -> tuple[Optional[float], Optional[float], Optional[float]]:
    """Return (dump_ms, map_pct, dump_pct) from a file row and/or summary."""
    dump_ms: Optional[float] = None
    map_pct: Optional[float] = None
    dump_pct: Optional[float] = None
    stages = None
    if file_row and isinstance(file_row.get("stages"), dict):
        stages = file_row["stages"]
    if isinstance(stages, dict):
        dump_ms = stages.get("dump_ms")
        if stages.get("map_pct") is not None:
            map_pct = stages.get("map_pct")
            dump_pct = stages.get("dump_pct")
        else:
            _d, map_pct, _b, _o = _file_stage_pcts(stages)
            dump_pct = _d if stages.get("dump_ms") is not None else None
    if summary_stages:
        if map_pct is None:
            map_pct = summary_stages.get("map_pct")
        if dump_pct is None:
            dump_pct = summary_stages.get("dump_pct")
        if dump_ms is None:
            dump_ms = summary_stages.get("dump_ms")
    return (
        float(dump_ms) if dump_ms is not None else None,
        float(map_pct) if map_pct is not None else None,
        float(dump_pct) if dump_pct is not None else None,
    )


def build_report(
    *,
    fetch_ok: bool,
    fetch_note: str,
    dry: Optional[dict[str, Any]],
    es_local: Optional[dict[str, Any]],
    ab_off: Optional[dict[str, Any]],
    ab_on: Optional[dict[str, Any]],
    standalone_median_ms: Optional[float],
    mft_size: int,
    system_size: int,
    git_sha: str,
    step_notes: Optional[dict[str, str]] = None,
    overhead_method: str = DEFAULT_OVERHEAD_METHOD,
) -> tuple[str, bool]:
    """Return (markdown, all_passed)."""
    notes = dict(step_notes or {})
    checks: list[tuple[str, Optional[bool], str]] = []

    checks.append(
        (
            "Fetch and stage public samples",
            fetch_ok,
            fetch_note,
        )
    )

    dry_summaries = (dry or {}).get("summaries") or []
    dry_has_rows = bool(dry and (dry.get("files") or dry_summaries))
    cores_seen = {int(row.get("cores") or 0) for row in dry_summaries}
    has_cores_1 = 1 in cores_seen
    has_cores_all = any(c > 1 for c in cores_seen)
    if not dry_has_rows:
        dry_detail = notes.get(
            "dry",
            "dry stage-split produced no testbed-results.json "
            "(check step dry-cores-1 / dry-cores-all)",
        )
        dry_ok = False
    elif not has_cores_1:
        dry_detail = notes.get(
            "dry",
            "dry results missing cores=1 summaries",
        )
        dry_ok = False
    elif not has_cores_all:
        dry_detail = notes.get(
            "dry",
            "dry results missing cores>1 (all) summaries; "
            "Docker needs at least 2 CPUs for --cores 1,all",
        )
        dry_ok = False
    else:
        dry_ok = True
        dry_detail = notes.get(
            "dry",
            f"full public corpus, cores {sorted(cores_seen)}",
        )
    checks.append(
        (
            "Dry stage-split table (cores 1 and all)",
            dry_ok,
            dry_detail,
        )
    )

    es_rows = _file_rows(es_local)
    es_mft = any(
        r.get("parser") == "mft" and int(r.get("size_bytes") or -1) == mft_size for r in es_rows
    )
    es_system = any(
        r.get("parser") == "registry" and int(r.get("size_bytes") or -1) == system_size
        for r in es_rows
    )
    if not es_local:
        es_ok = False
        es_detail = notes.get(
            "es_local",
            "es-local step produced no testbed-results.json "
            "(Elasticsearch may not have become healthy)",
        )
    elif not (es_mft and es_system):
        es_ok = False
        es_detail = notes.get(
            "es_local",
            f"es-local JSON missing mft and/or registry rows (mft={es_mft}, registry={es_system})",
        )
    else:
        es_ok = True
        es_detail = notes.get(
            "es_local",
            "real Elasticsearch via docker-compose.testbed-es.yml",
        )
    checks.append(
        (
            "es-local on plaso MFT and SYSTEM",
            es_ok,
            es_detail,
        )
    )

    ab_lines, overheads, ab_gates, ab_notes = overhead_rows(
        ab_off,
        ab_on,
        mft_size=mft_size,
        system_size=system_size,
        method_note=overhead_method,
    )
    mft_keys = tuple(k for k in ("MFT:mft", "MFT:mft-csv") if k in overheads)
    if "MFT:mft" not in overheads:
        # Always require FE mft when docs exist but the row was missing/incomplete.
        mft_keys = ("MFT:mft",) + mft_keys
        overheads.setdefault("MFT:mft", None)
        ab_gates.setdefault("MFT:mft", False)
    mft_ab_ok = bool(mft_keys) and all(ab_gates.get(k) for k in mft_keys)
    sys_overhead = overheads.get("SYSTEM:registry")
    sys_ab_ok = bool(ab_gates.get("SYSTEM:registry"))

    def _fmt_parser_overheads(keys: tuple[str, ...]) -> str:
        parts = []
        for key in keys:
            parser = key.split(":", 1)[1]
            val = overheads.get(key)
            if val is None:
                parts.append(f"{parser}=missing")
            else:
                mark = "PASS" if ab_gates.get(key) else "FAIL"
                parts.append(f"{parser}={100.0 * val:.2f}%({mark})")
        return ", ".join(parts)

    mft_ab_detail = notes.get("ab_mft") or (f"{_fmt_parser_overheads(mft_keys)}; {overhead_method}")
    checks.append(
        (
            "Overhead A/B on plaso MFT (≤ 2% or within noise of 2%)",
            mft_ab_ok,
            mft_ab_detail,
        )
    )
    sys_ab_detail = (
        f"registry={100.0 * sys_overhead:.2f}% "
        f"({'PASS' if sys_ab_ok else 'FAIL'}); {overhead_method}"
        if sys_overhead is not None
        else next((n for n in ab_notes if "SYSTEM" in n), overhead_method)
    )
    checks.append(
        (
            "Overhead A/B on plaso SYSTEM (≤ 2% or within noise of 2%)",
            sys_ab_ok,
            sys_ab_detail,
        )
    )

    # Dump oracle is apples-to-apples: standalone ``fe-mft -o csv`` vs FE
    # ``mft-csv`` dump (same interchange). Exclusive nesting already puts
    # Python CSV→OCSF→MACB under map for that path — dump is stdout wait only.
    # Default ``mft`` (ocsf-bulk) dump includes Rust OCSF emit and must not be
    # compared to ``-o csv`` (ADR 0013).
    csv_dump_ms, csv_map_pct, csv_dump_pct = _stages_dump_map(
        _parser_row(dry, "mft-csv", 1),
        _parser_summary(dry, "mft-csv", 1),
    )
    ocsf_dump_ms, ocsf_map_pct, ocsf_dump_pct = _stages_dump_map(
        _mft_row(dry, 1),
        _mft_summary(dry, 1),
    )
    dump_ms = csv_dump_ms
    map_pct = csv_map_pct
    dump_pct = csv_dump_pct
    oracle_ok = False
    if standalone_median_ms is None:
        oracle_detail = notes.get(
            "standalone",
            "standalone median missing (step fe-mft-oracle did not print STANDALONE_MEDIAN_MS)",
        )
    elif dump_ms is None or map_pct is None or dump_pct is None:
        oracle_detail = notes.get(
            "oracle_fe",
            "FE mft-csv dump/map/dump_pct missing from dry cores=1 results "
            "(oracle compares mft-csv to standalone -o csv)",
        )
    else:
        limit = float(standalone_median_ms) * ORACLE_FACTOR
        dump_ok = float(dump_ms) <= limit
        map_ok = float(map_pct) > float(dump_pct)
        oracle_ok = dump_ok and map_ok
        oracle_detail = (
            f"FE mft-csv dump {float(dump_ms):.1f} ms vs standalone -o csv median "
            f"{float(standalone_median_ms):.1f} ms × 1.10 = {limit:.1f} ms; "
            f"map {float(map_pct):.1f}% vs dump {float(dump_pct):.1f}%"
        )
        if ocsf_dump_ms is not None:
            ocsf_bits = [f"default mft ocsf-bulk dump {float(ocsf_dump_ms):.1f} ms"]
            if ocsf_dump_pct is not None and ocsf_map_pct is not None:
                ocsf_bits.append(
                    f"dump {float(ocsf_dump_pct):.1f}% / map {float(ocsf_map_pct):.1f}%"
                )
            ocsf_bits.append("not gated against -o csv (ADR 0013 / #432)")
            oracle_detail += "; note: " + ", ".join(ocsf_bits)
    checks.append(("MFT dump oracle (median of 5, mft-csv vs -o csv)", oracle_ok, oracle_detail))

    dry_bulk = None
    es_bulk = None
    dry_mft = _mft_row(dry, 1)
    es_mft_row = _mft_row(es_local, 1)
    if dry_mft and isinstance(dry_mft.get("stages"), dict):
        dry_bulk = dry_mft["stages"].get("bulk_ms")
    if es_mft_row and isinstance(es_mft_row.get("stages"), dict):
        es_bulk = es_mft_row["stages"].get("bulk_ms")
    if dry_bulk is None and es_bulk is None:
        sink_ok = False
        sink_detail = (
            "es-local bulk and dry bulk both missing "
            "(need dry cores=1 mft stages and es-local mft stages)"
        )
    elif dry_bulk is None:
        sink_ok = False
        sink_detail = "dry bulk_ms missing from dry cores=1 mft stages"
    elif es_bulk is None:
        sink_ok = False
        sink_detail = "es-local bulk_ms missing from es-local mft stages"
    else:
        sink_ok = float(es_bulk) >= float(dry_bulk)
        sink_detail = f"es-local bulk {es_bulk} ms vs dry bulk {dry_bulk} ms"
    checks.append(("Sink oracle (es-local bulk ≥ dry bulk)", sink_ok, sink_detail))

    capture_lines, gated, misses, capture_detail = capture_exceptions(dry)
    # Optional[bool]: None = blocked by upstream (not its own FAIL).
    capture_ok: Optional[bool]
    if not dry_ok:
        capture_ok = None
        capture_detail = "blocked by upstream: dry stage-split did not pass"
    elif capture_detail.startswith("error:"):
        capture_ok = False
    else:
        capture_ok = misses == 0
    checks.append(("Capture exceptions", capture_ok, capture_detail))

    manifest = load_manifest()
    synthetic = manifest.get("synthetic_only_parsers") or []

    lines = [
        "# Stage-split checks (public samples only)",
        "",
        f"Git: `{git_sha}`",
        "",
        "Corpus: pinned public plaso and DFIR Artifact Museum samples only.",
        "No other evidence directory is mounted.",
        "",
        "## Acceptance",
        "",
    ]
    all_passed = True
    for title, ok, detail in checks:
        if ok is None:
            mark = "BLOCKED"
            # Upstream already failed; do not count capture as a separate FAIL.
        elif ok:
            mark = "PASS"
        else:
            mark = "FAIL"
            all_passed = False
        lines.append(f"- **{mark}** — {title}. {detail}")

    if notes:
        lines.extend(["", "## Step notes", ""])
        for key in sorted(notes):
            lines.append(f"- `{key}`: {notes[key]}")

    lines.extend(["", "## Dry stage split (full public corpus)", ""])
    lines.extend(
        stage_table(
            dry,
            empty_reason=notes.get("dry")
            or "dry-cores-1 / dry-cores-all did not write testbed-results.json",
        )
    )
    lines.extend(["", "## es-local stage split (plaso MFT and SYSTEM)", ""])
    lines.extend(
        stage_table(
            es_local,
            empty_reason=notes.get("es_local")
            or "es-local step did not write testbed-results.json",
        )
    )
    lines.extend(["", "## Overhead A/B (stage timing off vs on)", ""])
    lines.extend(ab_lines)
    lines.extend(
        [
            "",
            "## MFT dump oracle",
            "",
            f"- Standalone `fe-mft -o csv` median of 5: {_dash(standalone_median_ms)} ms",
            f"- FE `mft-csv` dump (same `-o csv`): {_dash(dump_ms)} ms",
            f"- Map % / dump % (`mft-csv`): {_dash(map_pct)} / {_dash(dump_pct)}",
            (
                f"- Default `mft` ocsf-bulk dump (informational, not gated): "
                f"{_dash(ocsf_dump_ms)} ms; dump % / map %: "
                f"{_dash(ocsf_dump_pct)} / {_dash(ocsf_map_pct)}"
            ),
            f"- Result: {'PASS' if oracle_ok else 'FAIL'}. {oracle_detail}",
            "",
            "## Sink oracle",
            "",
            f"- Dry bulk ms: {_dash(dry_bulk)}",
            f"- es-local bulk ms: {_dash(es_bulk)}",
            f"- Result: {'PASS' if sink_ok else 'FAIL'}. {sink_detail}",
            "",
            "## Capture exceptions",
            "",
        ]
    )
    lines.extend(capture_lines)
    lines.extend(
        [
            "",
            "## Registry other_ms note",
            "",
            "Registry is `in_process`: dump is null. Hive open + key/value walk +",
            "record build + deleted-data (YARP slack) scan are timed as **map**.",
            "Chunked `index_action_stream` attributes attach_search_blob as map and",
            "the bulk helper as bulk. Residual **other** is spawn/index setup outside",
            "those hooks.",
            "",
            "On the public plaso `SYSTEM` hive, YARP may log",
            "`Deleted-data scan interrupted: Invalid signature: b'lh'`. That stops the",
            "**slack/unallocated** recovery walk early; allocated hive keys/values from",
            "the primary walk are still indexed. Treat as benign noise on this fixture,",
            "not lost live hive data. If it reproduces on real engagement hives, file a",
            "follow-up parser issue (out of scope for #387).",
            "",
            "## FE MFT records vs events",
            "",
            "`fe-mft-summary records=N` counts **MFT entry records** from the Rust dumper.",
            "Testbed `records_out` counts **OCSF events** after MACB expansion (one MFT",
            "entry can yield multiple timestamped events). A gap such as 13068 vs 32359",
            "is expected under that model. If product UI totals are supposed to match the",
            "dumper entry count instead, that is the open record-count mismatch tracked in",
            "#429 — not a stage-split failure.",
            "",
            "## Synthetic only",
            "",
        ]
    )
    if synthetic:
        for note in synthetic:
            lines.append(f"- `{note.get('parser')}`: {note.get('reason')}")
    else:
        lines.append("- none listed")
    lines.extend(
        [
            "",
            "Paste this file into the pull request. Counts and percentages only.",
            "",
        ]
    )
    return "\n".join(lines), all_passed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fetch-ok", choices=("0", "1"), required=True)
    parser.add_argument("--fetch-note", default="")
    parser.add_argument("--dry", type=Path, action="append", default=[])
    parser.add_argument("--es-local", type=Path, required=True)
    parser.add_argument("--ab-off", type=Path, required=True)
    parser.add_argument("--ab-on", type=Path, required=True)
    parser.add_argument("--standalone-ms", type=float, default=None)
    parser.add_argument("--mft-size", type=int, required=True)
    parser.add_argument("--system-size", type=int, required=True)
    parser.add_argument("--git-sha", default="unknown")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument(
        "--step-notes",
        type=Path,
        default=None,
        help="Optional JSON object of step → detail strings for empty/missing inputs",
    )
    parser.add_argument(
        "--overhead-method",
        default=DEFAULT_OVERHEAD_METHOD,
    )
    args = parser.parse_args(argv)

    if not args.dry:
        parser.error("at least one --dry path is required")

    step_notes: dict[str, str] = {}
    if args.step_notes and args.step_notes.is_file():
        raw = json.loads(args.step_notes.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            step_notes = {str(k): str(v) for k, v in raw.items()}

    dry_docs = [load_testbed_payload(path) for path in args.dry]
    dry = merge_result_docs(dry_docs)
    if dry and any(doc and doc.get("from_pass_files") for doc in dry_docs if doc):
        step_notes.setdefault(
            "dry",
            "loaded from testbed-pass-*.json (finalize had not written testbed-results.json)",
        )

    es_local = load_testbed_payload(args.es_local)
    if es_local and es_local.get("from_pass_files"):
        step_notes.setdefault(
            "es_local",
            "loaded from testbed-pass-*.json (finalize had not written testbed-results.json)",
        )

    markdown, ok = build_report(
        fetch_ok=args.fetch_ok == "1",
        fetch_note=args.fetch_note,
        dry=dry,
        es_local=es_local,
        ab_off=load_testbed_payload(args.ab_off),
        ab_on=load_testbed_payload(args.ab_on),
        standalone_median_ms=args.standalone_ms,
        mft_size=args.mft_size,
        system_size=args.system_size,
        git_sha=args.git_sha,
        step_notes=step_notes,
        overhead_method=args.overhead_method,
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(markdown, encoding="utf-8")
    sys.stdout.write(markdown)
    if not markdown.endswith("\n"):
        sys.stdout.write("\n")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
