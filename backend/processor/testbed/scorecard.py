"""Markdown scorecard for humans reading testbed results."""

from __future__ import annotations

from typing import Any, Optional

from processor.testbed.baseline import unsuccessful_skip_reason
from processor.testbed.mft_backends import MFT_COMPARE_PARSERS


def render_scorecard(
    results: dict[str, Any],
    *,
    comparison: Optional[dict[str, Any]] = None,
    diff_previous: Optional[dict[str, Any]] = None,
    previous_comparison: Optional[dict[str, Any]] = None,
) -> str:
    sink = results.get("sink") or "dry"
    sink_label = {
        "dry": "dry (fake ES count sink — parse/serialize only, no network ingest)",
        "es-local": "es-local (real Elasticsearch on internal compose network)",
    }.get(str(sink), str(sink))
    lines = [
        "# Parser testbed scorecard",
        "",
        f"- Generated: `{results.get('generated_at')}`",
        f"- Schema: `{results.get('schema_version')}`",
        f"- Git: `{results.get('git_sha') or 'n/a'}`",
        f"- Sink: **{sink}** — {sink_label}",
        f"- Machine cores: **{results.get('machine_cores', 'n/a')}**",
        f"- Core counts measured: `{results.get('core_counts') or []}`",
        f"- Timing repeats (median of): **{results.get('timing_repeats', 1)}** "
        f"(warmup={'yes' if results.get('warmup') else 'no'})",
        f"- Corpus files: **{results.get('corpus_file_count', 0)}**",
        f"- Speed regression threshold: **{results.get('speed_regression_threshold')}×** previous p50",
    ]
    if str(sink) == "dry":
        lines.extend(
            [
                "- **Dry byte counting (#433):** when `_source` is already a serialized "
                "string (ocsf-bulk), the dry sink counts `len(_source)` plus action "
                "metadata instead of `json.dumps` of the whole action. Bytes-indexed "
                "totals may differ slightly from runs before this change — do not "
                "compare bytes indexed across that cut without saying so. Throughput "
                "(MiB/s) for FE `mft` dry runs is more truthful after the change.",
            ]
        )
    lines.extend(
        [
            "",
            "## By artifact type / parser / cores",
            "",
            "| Type | Parser | Cores | Mode | Files | Completed | Partial | Failed | Unsupported | MiB/s | p50 ms | p95 ms | Peak RSS | Records | Top errors |",
            "|---|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|",
        ]
    )
    for row in results.get("summaries") or []:
        errors = (
            ", ".join(
                f"{e.get('error_class')}×{e.get('count')}"
                for e in (row.get("top_error_classes") or [])
            )
            or "—"
        )
        mode = row.get("parallel_mode") or "single_core_only"
        mode_label = "multi" if mode == "multi" else "single-core only"
        lines.append(
            "| {typ} | {parser} | {cores} | {mode} | {n} | {c} | {p} | {f} | {u} | {t} | {p50} | {p95} | {rss} | {rec} | {err} |".format(
                typ=row.get("detected_type") or "—",
                parser=row.get("parser") or "—",
                cores=row.get("cores") if row.get("cores") is not None else 1,
                mode=mode_label,
                n=row.get("file_count"),
                c=row.get("completed"),
                p=row.get("partial"),
                f=row.get("failed"),
                u=row.get("unsupported"),
                t=row.get("throughput_mib_s"),
                p50=row.get("p50_wall_time_ms"),
                p95=row.get("p95_wall_time_ms"),
                rss=row.get("peak_rss_bytes"),
                rec=row.get("records_out"),
                err=errors,
            )
        )

    lines.extend(_mft_head_to_head(results.get("summaries") or []))
    lines.extend(_mft_skip_counters(results.get("summaries") or []))
    lines.extend(_stage_split_section(results.get("summaries") or []))
    lines.extend(_evtx_stage_section(results.get("summaries") or [], results.get("files") or []))

    skipped = results.get("skipped") or []
    lines.extend(["", "## Skipped core counts", ""])
    if not skipped:
        lines.append("No parsers skipped a requested core count.")
    else:
        lines.append("| Type | Parser | Cores | Reason |")
        lines.append("|---|---|---:|---|")
        for row in skipped:
            lines.append(
                "| {typ} | {parser} | {cores} | {label} |".format(
                    typ=row.get("detected_type") or "—",
                    parser=row.get("parser") or "—",
                    cores=row.get("cores") if row.get("cores") is not None else "—",
                    label=row.get("label") or row.get("reason") or "skipped",
                )
            )

    speedups = results.get("speedups") or []
    lines.extend(["", "## Speedup vs 1 core", ""])
    if not speedups:
        lines.append(
            "No multi-core parsers were measured above 1 core (or none support multi-core mode)."
        )
    else:
        for row in speedups:
            sp = row.get("speedup_vs_1_core")
            sp_text = f"{sp}×" if sp is not None else "n/a"
            lines.append(
                "- `{parser}` ({typ}) at **{cores}** cores: **{sp}** vs 1-core p50".format(
                    parser=row.get("parser") or "—",
                    typ=row.get("detected_type") or "—",
                    cores=row.get("cores"),
                    sp=sp_text,
                )
            )

    clusters = results.get("clusters") or []
    lines.extend(["", "## Failure clusters", ""])
    if not clusters:
        lines.append("No failure / partial / unsupported clusters.")
    else:
        lines.append(
            "| Cluster | Parser | Error class | Count | Exit | Detail | Stderr tail | Description |"
        )
        lines.append("|---|---|---|---:|---:|---|---|---|")
        for cluster in clusters:
            exit_code = cluster.get("process_exit_code")
            exit_text = "—" if exit_code is None else str(exit_code)
            detail = cluster.get("failure_detail") or "—"
            stderr = cluster.get("sanitized_stderr_tail") or "—"
            lines.append(
                "| `{cid}` | {parser} | {ec} | {n} | {ex} | {detail} | {stderr} | {desc} |".format(
                    cid=cluster.get("cluster_id"),
                    parser=cluster.get("parser") or "—",
                    ec=cluster.get("error_class") or "—",
                    n=cluster.get("file_count"),
                    ex=exit_text,
                    detail=_cell(detail),
                    stderr=_cell(stderr),
                    desc=cluster.get("description"),
                )
            )

    lines.extend(
        _render_diff_section(
            results.get("diff"),
            comparison=comparison,
            default_title="Diff vs comparison reference",
        )
    )
    if diff_previous is not None or previous_comparison is not None:
        lines.extend(
            _render_diff_section(
                diff_previous,
                comparison=previous_comparison,
                default_title="Diff vs previous run",
            )
        )

    lines.append("")
    lines.append(
        "_Files are identified only by salted hash in `testbed-results.json`. "
        "This scorecard never lists file names or paths. "
        "Parsers marked single-core only are not given fake multi-core timings. "
        "MFT head-to-head compares Rust FE (`mft`) and FE CSV (`mft-csv`) "
        "on the same files. "
        "Comparisons use a pinned baseline when set, otherwise the last successful run; "
        "failed or partial runs are never used as a comparison point._"
    )
    lines.append("")
    return "\n".join(lines)


def _render_diff_section(
    diff: Optional[dict[str, Any]],
    *,
    comparison: Optional[dict[str, Any]] = None,
    default_title: str,
) -> list[str]:
    meta = comparison or {}
    kind = str(meta.get("kind") or "")
    title = {
        "pinned_baseline": "Diff vs pinned baseline",
        "last_successful": "Diff vs last successful run",
        "previous_run": "Diff vs previous run",
    }.get(kind, default_title)

    lines = ["", f"## {title}", ""]
    skip_reason = meta.get("skip_reason") or unsuccessful_skip_reason()
    if meta.get("ignored_unreadable_pin"):
        lines.append("Ignored unreadable pinned baseline file.")

    if not diff:
        lines.append(
            "No successful comparison run yet — pin one with `--save-baseline` "
            "after a clean run, or wait for a successful prior result."
        )
        skipped = int(meta.get("skipped_unsuccessful") or 0)
        if skipped:
            lines.append(f"Skipped **{skipped}** unsuccessful prior run(s) ({skip_reason}).")
        return lines

    generated = meta.get("generated_at") or diff.get("previous_generated_at")
    git_sha = meta.get("git_sha")
    if kind == "pinned_baseline":
        label = "Pinned baseline"
    elif kind == "last_successful":
        label = "Last successful run"
    elif kind == "previous_run":
        label = "Previous successful run"
    else:
        label = "Comparison run"
    sha_text = f" (git `{git_sha}`)" if git_sha else ""
    lines.append(f"{label}: `{generated}`{sha_text}")
    skipped = int(meta.get("skipped_unsuccessful") or 0)
    if skipped:
        lines.append(
            f"Skipped **{skipped}** unsuccessful prior run(s) ({skip_reason}) "
            "when choosing this comparison point."
        )
    lines.append("")
    lines.append(
        "| Type | Parser | Cores | Verdict | Speed regress | p50 ratio | Δ completed | Δ failed |"
    )
    lines.append("|---|---|---:|---|---|---:|---:|---:|")
    for row in diff.get("parsers") or []:
        delta = row.get("status_delta") or {}
        lines.append(
            "| {typ} | {parser} | {cores} | {verdict} | {sr} | {ratio} | {dc} | {df} |".format(
                typ=row.get("detected_type") or "—",
                parser=row.get("parser") or "—",
                cores=row.get("cores") if row.get("cores") is not None else 1,
                verdict=row.get("verdict"),
                sr="yes" if row.get("speed_regression") else "no",
                ratio=row.get("p50_ratio") if row.get("p50_ratio") is not None else "—",
                dc=delta.get("completed"),
                df=delta.get("failed"),
            )
        )
    return lines


def _cell(value: str) -> str:
    text = str(value).replace("|", "/").strip()
    if len(text) > 80:
        return text[:79] + "…"
    return text


def _mft_head_to_head(summaries: list[dict[str, Any]]) -> list[str]:
    """Side-by-side FE MFT rows for the same core counts when present."""
    mft_rows = [
        row
        for row in summaries
        if row.get("detected_type") == "mft" and row.get("parser") in MFT_COMPARE_PARSERS
    ]
    lines = [
        "",
        "## MFT head-to-head (Rust FE `mft` / FE CSV `mft-csv`)",
        "",
    ]
    if not mft_rows:
        lines.append(
            "No MFT rows in this run — point the corpus at `$MFT` / FILE-signature artifacts "
            "to compare FE stream and FE CSV modes."
        )
        return lines

    lines.append(
        "| Parser | Backend | Cores | Mode | Completed | Failed | Records | MiB/s | p50 ms | p95 ms | Peak RSS |"
    )
    lines.append("|---|---|---:|---|---:|---:|---:|---:|---:|---:|---:|")
    backend_label = {
        "mft": "Rust FE fe-mft",
        "mft-csv": "Rust FE fe-mft (CSV)",
    }
    for row in sorted(
        mft_rows,
        key=lambda r: (str(r.get("parser") or ""), int(r.get("cores") or 1)),
    ):
        mode = row.get("parallel_mode") or "single_core_only"
        mode_label = "multi" if mode == "multi" else "single-core only"
        parser = str(row.get("parser") or "")
        lines.append(
            "| {parser} | {backend} | {cores} | {mode} | {c} | {f} | {rec} | {t} | {p50} | {p95} | {rss} |".format(
                parser=parser or "—",
                backend=backend_label.get(parser, "—"),
                cores=row.get("cores") if row.get("cores") is not None else 1,
                mode=mode_label,
                c=row.get("completed"),
                f=row.get("failed"),
                rec=row.get("records_out"),
                t=row.get("throughput_mib_s"),
                p50=row.get("p50_wall_time_ms"),
                p95=row.get("p95_wall_time_ms"),
                rss=row.get("peak_rss_bytes"),
            )
        )
    return lines


def _mft_skip_counters(summaries: list[dict[str, Any]]) -> list[str]:
    """Surface FE skip counters and legacy stderr error counts (#347)."""
    mft_rows = [
        row
        for row in summaries
        if row.get("detected_type") == "mft" and row.get("parser") in MFT_COMPARE_PARSERS
    ]
    lines = ["", "## MFT skip / stderr counters", ""]
    if not mft_rows:
        lines.append("No MFT rows — skip counters appear when MFT backends run.")
        return lines

    lines.append(
        "| Parser | Cores | FE empty skips | FE bad signature | FE fix-up mismatch | Legacy stderr errors |"
    )
    lines.append("|---|---:|---:|---:|---:|---:|")
    for row in sorted(
        mft_rows,
        key=lambda r: (str(r.get("parser") or ""), int(r.get("cores") or 1)),
    ):
        lines.append(
            "| {parser} | {cores} | {empty} | {bad} | {fixup} | {legacy} |".format(
                parser=row.get("parser") or "—",
                cores=row.get("cores") if row.get("cores") is not None else 1,
                empty=int(row.get("fe_skipped_empty") or 0),
                bad=int(row.get("fe_bad_signature") or 0),
                fixup=int(row.get("fe_fixup_mismatches") or 0),
                legacy=int(row.get("legacy_stderr_error_count") or 0),
            )
        )
    return lines


def _dash(value: Any) -> str:
    return "—" if value is None else str(value)


def _stage_split_section(summaries: list[dict[str, Any]]) -> list[str]:
    """Scorecard section for dump / map / bulk splits (#361 / #386)."""
    lines = [
        "",
        "## Stage split (dump / map / bulk)",
        "",
        "| Type | Parser | Cores | Model | Files | Wall ms | Dump ms | Dump % | "
        "Map ms | Map % | Bulk ms | Bulk % | Other % | Child CPU ms |",
        "|---|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    any_row = False
    missing_stages = 0
    for row in summaries:
        stages = row.get("stages")
        if not isinstance(stages, dict):
            missing_stages += 1
            lines.append(
                "| {typ} | {parser} | {cores} | — | — | — | — | — | — | — | — | — | — | — |".format(
                    typ=row.get("detected_type") or "—",
                    parser=row.get("parser") or "—",
                    cores=row.get("cores") if row.get("cores") is not None else 1,
                )
            )
            any_row = True
            continue
        model = str(stages.get("model") or "—")
        if stages.get("small_sample"):
            model = f"{model} (small)"
        lines.append(
            "| {typ} | {parser} | {cores} | {model} | {files} | {wall} | {dump} | {dp} | "
            "{mmap} | {mp} | {bulk} | {bp} | {op} | {child} |".format(
                typ=row.get("detected_type") or "—",
                parser=row.get("parser") or "—",
                cores=row.get("cores") if row.get("cores") is not None else 1,
                model=model,
                files=_dash(stages.get("files")),
                wall=_dash(stages.get("wall_ms")),
                dump=_dash(stages.get("dump_ms")),
                dp=_dash(stages.get("dump_pct")),
                mmap=_dash(stages.get("map_ms")),
                mp=_dash(stages.get("map_pct")),
                bulk=_dash(stages.get("bulk_ms")),
                bp=_dash(stages.get("bulk_pct")),
                op=_dash(stages.get("other_pct")),
                child=_dash(stages.get("child_cpu_ms")),
            )
        )
        any_row = True
    if not any_row:
        lines.append("No summary rows in this run.")
    elif missing_stages == len(summaries):
        lines.extend(
            [
                "",
                "_Note: every Stage split cell is — because this run has no `stages` objects "
                "(typical when `TESTBED_STAGE_TIMING=0` for the overhead A/B off side). "
                "Use the timing-on scorecard for dump/map/bulk percentages._",
            ]
        )
    elif missing_stages:
        lines.extend(
            [
                "",
                f"_Note: {missing_stages} summary row(s) have no `stages` object "
                "(shown as —); the rest recorded dump/map/bulk._",
            ]
        )
    lines.extend(
        [
            "",
            "_Models:_ `stream_child` = wait on native stdout; `stream_child_ocsf` = wait on a "
            "child that already emits OCSF (child-side mapping counts as dump); `child_file` = "
            "wall time of a child that writes a temp file; `in_process` = no separable dump "
            "(Dump ms / Dump % show —). "
            "`(small)` marks groups whose summed wall is under 200 ms — percentages there are noise. "
            "At N cores, Child CPU ms can exceed Wall ms when the native dumper uses multiple threads._",
        ]
    )
    return lines


def _evtx_stage_section(summaries: list[dict[str, Any]], files: list[dict[str, Any]]) -> list[str]:
    """Opt-in EVTX dump / loads / map / blob / bulk plus Python CPU (#556)."""
    lines = [
        "",
        "## EVTX stage detail (dump / loads / map / blob / bulk)",
        "",
        "| Type | Parser | Cores | Files | Wall ms | Dump ms | Dump % | Loads ms | Loads % | "
        "Map ms | Map % | Blob ms | Blob % | Bulk ms | Bulk % | Py CPU ms | Py CPU % |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    evtx_rows = [row for row in summaries if row.get("parser") == "evtx"]
    any_detail = False
    if not evtx_rows:
        lines.append("| — | evtx | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — |")
    for row in evtx_rows:
        detail = row.get("evtx_stages")
        if not isinstance(detail, dict):
            lines.append(
                "| {typ} | {parser} | {cores} | — | — | — | — | — | — | — | — | — | — | — | — | — | — |".format(
                    typ=row.get("detected_type") or "—",
                    parser=row.get("parser") or "evtx",
                    cores=row.get("cores") if row.get("cores") is not None else 1,
                )
            )
            continue
        any_detail = True
        wall = _dash(detail.get("wall_ms"))
        if detail.get("small_sample"):
            wall = f"{wall} (small)"
        lines.append(
            "| {typ} | {parser} | {cores} | {files} | {wall} | {dump} | {dp} | {loads} | {lp} | "
            "{mmap} | {mp} | {blob} | {bpct} | {bulk} | {bulkp} | {py} | {pyp} |".format(
                typ=row.get("detected_type") or "—",
                parser=row.get("parser") or "evtx",
                cores=row.get("cores") if row.get("cores") is not None else 1,
                files=_dash(detail.get("files")),
                wall=wall,
                dump=_dash(detail.get("dump_ms")),
                dp=_dash(detail.get("dump_pct")),
                loads=_dash(detail.get("loads_ms")),
                lp=_dash(detail.get("loads_pct")),
                mmap=_dash(detail.get("map_ms")),
                mp=_dash(detail.get("map_pct")),
                blob=_dash(detail.get("blob_ms")),
                bpct=_dash(detail.get("blob_pct")),
                bulk=_dash(detail.get("bulk_ms")),
                bulkp=_dash(detail.get("bulk_pct")),
                py=_dash(detail.get("python_cpu_ms")),
                pyp=_dash(detail.get("python_cpu_pct")),
            )
        )
    lines.extend(
        [
            "",
            "### EVTX files by size",
            "",
            "| Cores | Size bytes | Records | Wall ms | Dump % | Loads % | Map % | Blob % | "
            "Bulk % | Py CPU % |",
            "|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    file_rows = [
        row
        for row in files
        if row.get("parser") == "evtx" and isinstance(row.get("evtx_stages"), dict)
    ]
    file_rows.sort(key=lambda row: (int(row.get("cores") or 0), int(row.get("size_bytes") or 0)))
    if not file_rows:
        lines.append("| — | — | — | — | — | — | — | — | — | — |")
    for row in file_rows:
        detail = row["evtx_stages"]
        lines.append(
            "| {cores} | {size} | {records} | {wall} | {dp} | {lp} | {mp} | {bp} | {bulkp} | {pyp} |".format(
                cores=row.get("cores") if row.get("cores") is not None else 1,
                size=int(row.get("size_bytes") or 0),
                records=int(row.get("records_out") or 0),
                wall=_dash(detail.get("wall_ms")),
                dp=_dash(detail.get("dump_pct")),
                lp=_dash(detail.get("loads_pct")),
                mp=_dash(detail.get("map_pct")),
                bp=_dash(detail.get("blob_pct")),
                bulkp=_dash(detail.get("bulk_pct")),
                pyp=_dash(detail.get("python_cpu_pct")),
            )
        )
    if not any_detail:
        lines.extend(
            [
                "",
                "_No EVTX stage detail in this run. Set `FE_EVTX_STAGES=1` to record "
                "dump / loads / map / blob / bulk and Python CPU share. When the variable is "
                "unset, those timers are not installed._",
            ]
        )
    lines.extend(
        [
            "",
            "_Shares are percent of that row's wall time. `loads` is `json.loads`. `map` is the "
            "OCSF converter, baseline, sanitize, timestamps, and document id. `blob` is "
            "`search_blob`. `bulk` is the sink write. Python CPU is parent user+sys "
            "(`RUSAGE_SELF`) and is not a slice of wall time. File rows are identified by size "
            "and record count only._",
        ]
    )
    return lines
