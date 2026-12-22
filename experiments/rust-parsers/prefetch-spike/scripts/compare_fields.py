#!/usr/bin/env python3
"""Compare libscca vs frnsc-prefetch dumps for record_to_ocsf fields.

Writes JSON + Markdown reports. Comparison-only; not part of make check.
"""

from __future__ import annotations

import argparse
import json
import statistics
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

FILETIME_EPOCH_DIFF = 116444736000000000


def filetime_to_utc_seconds(filetime: int) -> str:
    if filetime <= 0:
        return "N/A"
    unix = (filetime - FILETIME_EPOCH_DIFF) / 10_000_000
    return datetime.fromtimestamp(unix, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def filetime_to_utc_raw(filetime: int) -> str:
    if filetime <= 0:
        return "N/A"
    unix = (filetime - FILETIME_EPOCH_DIFF) / 10_000_000
    return datetime.fromtimestamp(unix, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def pad8(times: list[str]) -> list[str]:
    out = list(times)
    while len(out) < 8:
        out.append("N/A")
    return out[:8]


def verdict(a: Any, b: Any) -> str:
    if a == "unsupported" or b == "unsupported":
        return "unsupported"
    return "match" if a == b else "mismatch"


def compare_sample(libscca: dict[str, Any], frnsc: dict[str, Any]) -> dict[str, Any]:
    sample_id = libscca.get("sample_id") or frnsc.get("sample_id")
    rows: list[dict[str, str]] = []

    def add(field: str, left: Any, right: Any, note: str = "", ocsf_gate: bool = True) -> None:
        rows.append(
            {
                "field": field,
                "libscca": _short(left),
                "frnsc": _short(right),
                "result": verdict(left, right)
                if left != "unsupported" and right != "unsupported"
                else "unsupported",
                "note": note,
                "ocsf_gate": ocsf_gate,
            }
        )

    if libscca.get("status") != "ok" and frnsc.get("status") != "ok":
        return {
            "sample_id": sample_id,
            "overall": "unsupported",
            "ocsf_identical_seconds": False,
            "rows": [
                {
                    "field": "(parse)",
                    "libscca": libscca.get("error") or libscca.get("status"),
                    "frnsc": frnsc.get("error") or frnsc.get("status"),
                    "result": "unsupported",
                    "note": "both readers failed",
                }
            ],
            "precision_gap": [],
        }

    if libscca.get("status") != "ok":
        return {
            "sample_id": sample_id,
            "overall": "unsupported",
            "ocsf_identical_seconds": False,
            "rows": [
                {
                    "field": "(parse)",
                    "libscca": libscca.get("error") or "unsupported",
                    "frnsc": "ok",
                    "result": "unsupported",
                    "note": "libscca could not parse",
                }
            ],
            "precision_gap": [],
        }

    if frnsc.get("status") != "ok":
        return {
            "sample_id": sample_id,
            "overall": "unsupported",
            "ocsf_identical_seconds": False,
            "rows": [
                {
                    "field": "(parse)",
                    "libscca": "ok",
                    "frnsc": frnsc.get("error") or "unsupported",
                    "result": "unsupported",
                    "note": "frnsc-prefetch could not parse (e.g. MAM on Linux)",
                }
            ],
            "precision_gap": [],
        }

    add("executable_name", libscca["executable_name"], frnsc["executable_name"])
    add("prefetch_hash", libscca["prefetch_hash"], frnsc.get("prefetch_hash"))
    add("format_version", libscca["format_version"], frnsc["format_version"])
    add("run_count", libscca["run_count"], frnsc["run_count"])

    # Raw FILETIMEs (order-sensitive; production emits one OCSF row per valid time).
    add(
        "last_run_filetimes",
        libscca.get("last_run_filetimes"),
        frnsc.get("last_run_filetimes"),
        note="exact 100ns FILETIME integers",
    )

    # Production second precision from libscca strftime vs correct UTC from frnsc FILETIMEs.
    prod_times = pad8(libscca.get("last_run_times_production") or [])
    frnsc_ft = frnsc.get("last_run_filetimes") or []
    frnsc_as_prod = pad8([filetime_to_utc_seconds(ft) for ft in frnsc_ft])
    add(
        "last_run_times_seconds (OCSF/production)",
        prod_times,
        frnsc_as_prod,
        note="libscca production strftime vs UTC-from-FILETIME for frnsc",
    )

    # Sub-second / raw truncated display (precision gap; not the OCSF second gate).
    libscca_raw = pad8(libscca.get("last_run_times_raw") or [])
    frnsc_raw = pad8(
        [
            filetime_to_utc_raw(ft) if isinstance(ft, int) and ft > 0 else "N/A"
            for ft in frnsc_ft
        ]
    )
    add(
        "last_run_times_raw (sub-second)",
        libscca_raw,
        frnsc_raw,
        note="precision gap vs production seconds; not part of OCSF-identical gate",
        ocsf_gate=False,
    )

    # forensic-rs Display/Filetime second strings (integration risk if used naively).
    # Informational only — does not gate OCSF-identical (adapters should convert FILETIME).
    frnsc_display = pad8(frnsc.get("last_run_times_seconds_forensic_rs") or [])
    display_result = "match" if prod_times == frnsc_display else "mismatch"
    rows.append(
        {
            "field": "last_run_times_seconds (forensic-rs Filetime)",
            "libscca": _short(prod_times),
            "frnsc": _short(frnsc_display),
            "result": display_result,
            "note": "informational; not part of OCSF-identical gate",
            "ocsf_gate": False,
        }
    )

    add(
        "loaded_files",
        libscca.get("loaded_files"),
        frnsc.get("loaded_files"),
        note="order-sensitive filename list",
    )
    add(
        "file_metrics_filenames",
        libscca.get("file_metrics_filenames"),
        frnsc.get("file_metrics_filenames"),
        note="order-sensitive; frnsc metrics[].file",
    )

    # Volumes: device_path, serial, creation (seconds + raw FILETIME when available).
    lv = libscca.get("volumes") or []
    fv = frnsc.get("volumes") or []
    add("volumes.count", len(lv), len(fv))
    n = max(len(lv), len(fv))
    for i in range(n):
        left = lv[i] if i < len(lv) else None
        right = fv[i] if i < len(fv) else None
        if left is None or right is None:
            add(f"volumes[{i}]", left, right, note="missing volume on one side")
            continue
        add(f"volumes[{i}].device_path", left.get("device_path"), right.get("device_path"))
        add(
            f"volumes[{i}].serial_number",
            left.get("serial_number"),
            right.get("serial_number"),
        )
        add(
            f"volumes[{i}].creation_filetime",
            left.get("creation_filetime"),
            right.get("creation_filetime"),
        )
        left_sec = left.get("creation_time_production") or left.get("creation_time_seconds")
        right_sec = (
            filetime_to_utc_seconds(int(right["creation_filetime"]))
            if right.get("creation_filetime")
            else right.get("creation_time_seconds_forensic_rs")
        )
        add(
            f"volumes[{i}].creation_time_seconds",
            left_sec,
            right_sec,
            note="production seconds vs UTC-from-FILETIME",
        )

    precision_gap: list[str] = []
    raw_l = libscca.get("last_run_times_raw") or []
    raw_f = frnsc.get("last_run_times_raw_forensic_rs") or []
    # Sub-second: production drops them; frnsc retains via FILETIME.
    if any(t not in ("N/A", "") and "." in str(t) for t in raw_f):
        precision_gap.append(
            "frnsc-prefetch / forensic-rs expose sub-second FILETIME precision; "
            "production prefetch.py truncates to whole seconds (%Y-%m-%d %H:%M:%S)."
        )
    if prod_times != frnsc_display and prod_times == frnsc_as_prod:
        precision_gap.append(
            "forensic-rs Filetime calendar conversion disagrees with correct UTC "
            "for at least one run time on this sample (off-by-one day). Raw "
            "FILETIME integers still match production when last_run_filetimes matches."
        )
    elif prod_times != frnsc_as_prod:
        precision_gap.append(
            "Second-truncated OCSF times differ even with correct UTC conversion "
            "from frnsc FILETIMEs (see last_run_filetimes)."
        )

    gated = [r for r in rows if r.get("ocsf_gate", True)]
    mismatches = [r for r in gated if r["result"] == "mismatch"]
    unsupported = [r for r in gated if r["result"] == "unsupported"]
    fields_match = (
        not mismatches
        and not unsupported
        and prod_times == frnsc_as_prod
        and libscca.get("executable_name") == frnsc.get("executable_name")
        and libscca.get("prefetch_hash") == frnsc.get("prefetch_hash")
        and libscca.get("format_version") == frnsc.get("format_version")
        and libscca.get("run_count") == frnsc.get("run_count")
        and libscca.get("loaded_files") == frnsc.get("loaded_files")
        and libscca.get("file_metrics_filenames") == frnsc.get("file_metrics_filenames")
        and len(lv) == len(fv)
        and all(
            lv[i].get("device_path") == fv[i].get("device_path")
            and lv[i].get("serial_number") == fv[i].get("serial_number")
            and (
                lv[i].get("creation_filetime") == fv[i].get("creation_filetime")
                or filetime_to_utc_seconds(int(fv[i]["creation_filetime"]))
                == (lv[i].get("creation_time_production") or lv[i].get("creation_time_seconds"))
            )
            for i in range(len(lv))
        )
    )

    # Exclude from the OCSF-identical switch gate only when the libscca baseline
    # reports that production's unpatched range(8) last-run loop raises
    # (production_last_run_loop_raises). That flag clears on its own once
    # production stops raising (e.g. after #490 prefetch2es last-run index fix).
    # Harness padding of those slots is informational only — not production.
    excluded_from_ocsf_gate = bool(libscca.get("production_last_run_loop_raises"))
    if excluded_from_ocsf_gate:
        raise_indices = libscca.get("production_last_run_raise_indices") or []
        precision_gap.append(
            "EXCLUDED from OCSF-identical switch gate: production prefetch.py "
            "`range(8)` last-run loop raises OSError on out-of-bounds slots "
            f"(indices {raise_indices}) with libscca 20260527 "
            "(see #490). Harness pads those slots for an informational field "
            "dump only — not identical to production."
        )
        ocsf_identical = False
        overall = "revisit" if fields_match else ("unsupported" if unsupported else "mismatch")
    else:
        ocsf_identical = bool(fields_match)
        if unsupported:
            overall = "unsupported"
        elif mismatches or not ocsf_identical:
            overall = "mismatch"
        else:
            overall = "match"

    return {
        "sample_id": sample_id,
        "overall": overall,
        "ocsf_identical_seconds": bool(ocsf_identical),
        "excluded_from_ocsf_gate": bool(excluded_from_ocsf_gate),
        "fields_match_informational": bool(fields_match) if excluded_from_ocsf_gate else None,
        "rows": rows,
        "precision_gap": precision_gap,
        "libscca_wall": libscca.get("parse_wall_seconds"),
        "frnsc_wall": frnsc.get("parse_wall_seconds"),
    }


def _short(value: Any, limit: int = 120) -> str:
    if value is None:
        return "null"
    text = json.dumps(value, ensure_ascii=False) if not isinstance(value, str) else value
    if len(text) > limit:
        return text[: limit - 3] + "..."
    return text


def median(xs: list[float]) -> float | None:
    xs = [x for x in xs if x is not None]
    return float(statistics.median(xs)) if xs else None


def render_md(
    compares: list[dict[str, Any]],
    benches: dict[str, Any],
    recommendation: str,
    recommendation_detail: str,
) -> str:
    lines: list[str] = []
    lines.append("## Prefetch frnsc vs libscca field comparison")
    lines.append("")
    lines.append("Public samples only. Generated by `scripts/run-harness.sh`.")
    lines.append("")
    for c in compares:
        lines.append(f"### Sample `{c['sample_id']}` — **{c['overall']}**")
        lines.append("")
        if c.get("excluded_from_ocsf_gate"):
            lines.append(
                "OCSF-identical at production second precision: **no** "
                "(excluded from switch gate — production Win7 last-run loop raises)"
            )
            if c.get("fields_match_informational"):
                lines.append("")
                lines.append(
                    "Informational field dump (harness-padded last-run slots): "
                    "**match** between readers — not a production-identity claim."
                )
        else:
            lines.append(
                f"OCSF-identical at production second precision: "
                f"**{'yes' if c.get('ocsf_identical_seconds') else 'no'}**"
            )
        lines.append("")
        lines.append("| Field | libscca | frnsc-prefetch | Result | Note |")
        lines.append("| --- | --- | --- | --- | --- |")
        for r in c["rows"]:
            lines.append(
                f"| `{r['field']}` | {r['libscca']} | {r['frnsc']} | "
                f"{r['result']} | {r.get('note', '')} |"
            )
        lines.append("")
        if c.get("precision_gap"):
            lines.append("Precision / formatting notes:")
            lines.append("")
            for note in c["precision_gap"]:
                lines.append(f"- {note}")
            lines.append("")

    lines.append("### Speed (median wall seconds)")
    lines.append("")
    lines.append("| Mode | Sample / batch | libscca | frnsc-prefetch |")
    lines.append("| --- | --- | ---: | ---: |")
    for row in benches.get("rows") or []:
        lines.append(
            f"| {row['mode']} | {row['label']} | "
            f"{_fmt(row.get('libscca_median_s'))} | "
            f"{_fmt(row.get('frnsc_median_s'))} |"
        )
    lines.append("")
    lines.append(
        f"Repeats: {benches.get('repeats')}; machine: `{benches.get('machine', 'n/a')}`. "
        "Single = one process per file; batch = one process walking all samples."
    )
    lines.append("")
    lines.append("### Recommendation")
    lines.append("")
    lines.append(f"**{recommendation}** — {recommendation_detail}")
    lines.append("")
    return "\n".join(lines)


def _fmt(v: float | None) -> str:
    return f"{v:.6f}" if isinstance(v, float) else "n/a"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--libscca-dir", type=Path, required=True)
    ap.add_argument("--frnsc-dir", type=Path, required=True)
    ap.add_argument("--bench-json", type=Path, required=True)
    ap.add_argument("--report-json", type=Path, required=True)
    ap.add_argument("--report-md", type=Path, required=True)
    args = ap.parse_args()

    libscca_files = sorted(args.libscca_dir.glob("*.json"))
    compares: list[dict[str, Any]] = []
    for lf in libscca_files:
        sample_id = lf.stem
        ff = args.frnsc_dir / f"{sample_id}.json"
        libscca = json.loads(lf.read_text(encoding="utf-8"))
        frnsc = (
            json.loads(ff.read_text(encoding="utf-8"))
            if ff.is_file()
            else {"status": "unsupported", "sample_id": sample_id, "error": "missing dump"}
        )
        compares.append(compare_sample(libscca, frnsc))

    benches = json.loads(args.bench_json.read_text(encoding="utf-8"))

    gated = [c for c in compares if not c.get("excluded_from_ocsf_gate")]
    excluded = [c for c in compares if c.get("excluded_from_ocsf_gate")]
    all_identical = bool(gated) and all(c.get("ocsf_identical_seconds") for c in gated)
    any_unsupported = any(c.get("overall") == "unsupported" for c in compares)
    any_mismatch = any(c.get("overall") == "mismatch" for c in compares)
    # Ticket #399: "switch" only if identical on every sample. Win7 is excluded
    # from the gate, so a blanket switch is never allowed while it remains.
    if excluded:
        matched = [c["sample_id"] for c in gated if c.get("ocsf_identical_seconds")]
        gaps = [c["sample_id"] for c in excluded]
        mismatch_gaps = [
            c["sample_id"]
            for c in gated
            if not c.get("ocsf_identical_seconds")
        ]
        recommendation = "revisit"
        detail = (
            "Cannot recommend switch under #399 (requires OCSF-identical on every "
            "sample). Win7 format 23 is excluded from the OCSF-identical gate "
            f"({', '.join(gaps)}): production prefetch.py `range(8)` raises "
            "OSError on out-of-bounds last-run slots with libscca 20260527; "
            "harness padding is informational only — recommendation for Win7 is "
            "revisit/stay until production last-run handling is fixed and "
            "re-compared. "
            + (
                f"Win10/Win11 gated samples matched: {', '.join(matched)}. "
                if matched
                else ""
            )
            + (
                f"Other gated gaps: {', '.join(mismatch_gaps)}. "
                if mismatch_gaps
                else ""
            )
            + "Integration caveats if revisiting a partial switch: correct UTC "
            "FILETIME conversion (not forensic-rs Display), prefetch_hash from "
            "header/filename, keep second truncation."
        )
    elif all_identical and not any_unsupported:
        recommendation = "switch"
        detail = (
            "OCSF Process Activity fields matched at production second precision "
            "on every public sample in this harness. A production follow-up must "
            "convert FILETIME with a correct UTC path (not forensic-rs Display/"
            "Filetime calendar helpers — off-by-one day on some values), map "
            "prefetch_hash from the SCCA header or filename (frnsc does not expose "
            "it), and keep second truncation to match today's OCSF time field."
        )
    elif any_unsupported and not any_mismatch and not all_identical:
        recommendation = "revisit"
        detail = (
            "At least one sample was unsupported on a reader; fix gaps before switching."
        )
    elif any_mismatch or not all_identical:
        gaps = []
        for c in compares:
            if not c.get("ocsf_identical_seconds"):
                gaps.append(c["sample_id"])
        recommendation = "stay"
        detail = (
            "Do not switch: OCSF-identical second-precision output was not achieved "
            f"on every sample (gaps: {', '.join(gaps)}). See field tables. "
            "Also weigh LGPL→MIT licence desire against forensic-rs Filetime display "
            "quirks if integrating frnsc-prefetch."
        )
    else:
        recommendation = "revisit"
        detail = "Inconclusive; re-run after addressing harness gaps."

    report = {
        "compares": compares,
        "benchmarks": benches,
        "recommendation": recommendation,
        "recommendation_detail": detail,
    }
    args.report_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    args.report_md.write_text(
        render_md(compares, benches, recommendation, detail), encoding="utf-8"
    )
    print(f"wrote {args.report_json}")
    print(f"wrote {args.report_md}")
    print(f"recommendation={recommendation}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
