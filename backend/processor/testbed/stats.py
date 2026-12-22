"""Aggregate file results into per type/parser/cores summaries and clusters."""

from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from typing import Any, Optional

from processor.testbed.evtx_stages import build_summary_evtx_stages
from processor.testbed.sanitize import cluster_description, structural_signature
from processor.testbed.stages import build_summary_stages


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    if len(values) == 1:
        return float(values[0])
    ordered = sorted(values)
    k = (len(ordered) - 1) * (pct / 100.0)
    f = int(k)
    c = min(f + 1, len(ordered) - 1)
    if f == c:
        return float(ordered[f])
    return float(ordered[f] + (ordered[c] - ordered[f]) * (k - f))


def build_summaries(files: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[tuple[Optional[str], Optional[str], int], list[dict[str, Any]]] = defaultdict(list)
    for row in files:
        cores = int(row.get("cores") or 1)
        key = (row.get("detected_type"), row.get("parser"), cores)
        groups[key].append(row)

    # Baseline p50 at 1 core for speedup lines
    baseline_p50: dict[tuple[Optional[str], Optional[str]], float] = {}
    for (detected_type, parser, cores), rows in groups.items():
        if cores != 1:
            continue
        times = [float(r.get("wall_time_ms") or 0.0) for r in rows]
        baseline_p50[(detected_type, parser)] = percentile(times, 50)

    summaries: list[dict[str, Any]] = []
    for (detected_type, parser, cores), rows in sorted(
        groups.items(), key=lambda x: (x[0][0] or "", x[0][1] or "", x[0][2])
    ):
        times = [float(r.get("wall_time_ms") or 0.0) for r in rows]
        total_bytes = sum(int(r.get("size_bytes") or 0) for r in rows)
        total_ms = sum(times)
        throughput = 0.0
        if total_ms > 0:
            throughput = (total_bytes / (1024.0 * 1024.0)) / (total_ms / 1000.0)

        status_counts = Counter(str(r.get("status") or "") for r in rows)
        err_counter: Counter[str] = Counter()
        for r in rows:
            ec = r.get("error_class") or ""
            if ec:
                err_counter[str(ec)] += 1
        top_errors = [
            {"error_class": name, "count": count} for name, count in err_counter.most_common(5)
        ]

        modes = {str(r.get("parallel_mode") or "single_core_only") for r in rows}
        parallel_mode = "multi" if "multi" in modes else "single_core_only"

        p50 = percentile(times, 50)
        base = baseline_p50.get((detected_type, parser))
        speedup = None
        if parallel_mode == "multi" and cores > 1 and base is not None and base > 0 and p50 > 0:
            speedup = round(base / p50, 4)

        summaries.append(
            {
                "detected_type": detected_type,
                "parser": parser,
                "cores": cores,
                "parallel_mode": parallel_mode,
                "speedup_vs_1_core": speedup,
                "file_count": len(rows),
                "completed": int(status_counts.get("COMPLETED", 0)),
                "partial": int(status_counts.get("PARTIAL", 0)),
                "failed": int(status_counts.get("FAILED", 0)),
                "unsupported": int(status_counts.get("UNSUPPORTED", 0)),
                "throughput_mib_s": round(throughput, 4),
                "p50_wall_time_ms": round(p50, 3),
                "p95_wall_time_ms": round(percentile(times, 95), 3),
                "peak_rss_bytes": max(int(r.get("peak_rss_bytes") or 0) for r in rows),
                "records_out": sum(int(r.get("records_out") or 0) for r in rows),
                "fe_skipped_empty": sum(int(r.get("fe_skipped_empty") or 0) for r in rows),
                "fe_bad_signature": sum(int(r.get("fe_bad_signature") or 0) for r in rows),
                "fe_fixup_mismatches": sum(int(r.get("fe_fixup_mismatches") or 0) for r in rows),
                "legacy_stderr_error_count": sum(
                    int(r.get("legacy_stderr_error_count") or 0) for r in rows
                ),
                "top_error_classes": top_errors,
                "stages": build_summary_stages(rows),
                "evtx_stages": build_summary_evtx_stages(rows),
            }
        )
    return summaries


def build_speedups(summaries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Per-parser speedup lines for the scorecard (multi-core only)."""
    rows: list[dict[str, Any]] = []
    for summary in summaries:
        if summary.get("parallel_mode") != "multi":
            continue
        if int(summary.get("cores") or 1) <= 1:
            continue
        rows.append(
            {
                "detected_type": summary.get("detected_type"),
                "parser": summary.get("parser"),
                "cores": int(summary.get("cores") or 0),
                "speedup_vs_1_core": summary.get("speedup_vs_1_core"),
                "parallel_mode": "multi",
            }
        )
    return rows


def build_clusters(files: list[dict[str, Any]]) -> list[dict[str, Any]]:
    buckets: dict[tuple[Optional[str], str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in files:
        status = row.get("status")
        if status not in ("FAILED", "PARTIAL", "UNSUPPORTED"):
            continue
        notes = list(row.get("structural_notes") or [])
        error_class = str(row.get("error_class") or "")
        sig = structural_signature(notes, error_class)
        key = (row.get("parser"), error_class, sig)
        buckets[key].append(row)

    clusters: list[dict[str, Any]] = []
    for (parser, error_class, sig), rows in sorted(
        buckets.items(), key=lambda item: (-len(item[1]), item[0][0] or "", item[0][1], item[0][2])
    ):
        sample_ids = list(dict.fromkeys(str(r["file_id"]) for r in rows))[:5]
        raw_id = f"{parser}|{error_class}|{sig}".encode("utf-8")
        cluster_id = hashlib.sha256(raw_id).hexdigest()[:16]
        sample_notes = list(rows[0].get("structural_notes") or [])
        # Prefer the most informative sanitized detail / stderr / exit code
        # from any row in the cluster (still content-free).
        failure_detail = ""
        stderr_tail = ""
        exit_code = None
        for row in rows:
            if not failure_detail and row.get("failure_detail"):
                failure_detail = str(row.get("failure_detail") or "")
            if not stderr_tail and row.get("sanitized_stderr_tail"):
                stderr_tail = str(row.get("sanitized_stderr_tail") or "")
            if exit_code is None and row.get("process_exit_code") is not None:
                try:
                    exit_code = int(row["process_exit_code"])
                except (TypeError, ValueError):
                    exit_code = None
        clusters.append(
            {
                "cluster_id": cluster_id,
                "parser": parser,
                "error_class": error_class,
                "structural_signature": sig,
                "description": cluster_description(
                    parser=parser,
                    error_class=error_class,
                    notes=sample_notes,
                    signature=sig,
                ),
                "file_count": len({r["file_id"] for r in rows}),
                "sample_file_ids": sample_ids,
                "process_exit_code": exit_code,
                "failure_detail": failure_detail,
                "sanitized_stderr_tail": stderr_tail,
            }
        )
    return clusters
