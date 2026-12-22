#!/usr/bin/env python3
"""Record-level comparison of registry JSONL from yarp / fe-registry / notatin.

Compare key: (key_path, value_name, type, sha256, is_deleted, deleted_kind).
Writes a JSON report and a Markdown table fragment (public sample ids only).
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not path.is_file():
        return rows
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        rows.append(json.loads(line))
    return rows


def compare_key(row: dict[str, Any]) -> tuple:
    path = str(row.get("key_path") or "").replace("/", "\\")
    if path and not path.startswith("\\"):
        path = "\\" + path
    return (
        path,
        str(row.get("value_name") or ""),
        str(row.get("type") or ""),
        str(row.get("sha256") or ""),
        bool(row.get("is_deleted")),
        str(row.get("deleted_kind") or "") if row.get("is_deleted") else "",
    )


def counts(rows: list[dict[str, Any]]) -> dict[str, int]:
    active = deleted = unalloc = slack = 0
    for r in rows:
        if r.get("is_deleted"):
            deleted += 1
            kind = r.get("deleted_kind") or ""
            if kind == "unallocated":
                unalloc += 1
            elif kind == "slack":
                slack += 1
        else:
            active += 1
    return {
        "active": active,
        "deleted": deleted,
        "deleted_unallocated": unalloc,
        "deleted_slack": slack,
        "total": len(rows),
    }


def within_one_percent(a: int, b: int) -> bool:
    if a == b:
        return True
    base = max(a, b)
    if base == 0:
        return True
    return abs(a - b) / base <= 0.01


def diff_sets(
    left: set[tuple], right: set[tuple], *, limit: int = 10
) -> dict[str, Any]:
    only_left = sorted(left - right)
    only_right = sorted(right - left)
    return {
        "only_left": len(only_left),
        "only_right": len(only_right),
        "examples_only_left": [list(x) for x in only_left[:limit]],
        "examples_only_right": [list(x) for x in only_right[:limit]],
    }


def compare_group(
    group: str,
    paths: dict[str, Path],
    *,
    example_limit: int = 10,
) -> dict[str, Any]:
    loaded = {name: load_jsonl(path) for name, path in paths.items() if path}
    keyed = {name: {compare_key(r) for r in rows} for name, rows in loaded.items()}
    count_map = {name: counts(rows) for name, rows in loaded.items()}

    report: dict[str, Any] = {
        "group": group,
        "counts": count_map,
        "active_within_1pct": {},
        "deleted_diffs": {},
        "pairwise": {},
    }

    names = sorted(loaded.keys())
    if "yarp" in count_map:
        baseline_active = count_map["yarp"]["active"]
        for name, c in count_map.items():
            if name == "yarp":
                continue
            ok = within_one_percent(baseline_active, c["active"])
            report["active_within_1pct"][f"yarp_vs_{name}"] = {
                "ok": ok,
                "yarp_active": baseline_active,
                "other_active": c["active"],
            }

    for name, c in count_map.items():
        for other, c2 in count_map.items():
            if other <= name:
                continue
            pair = f"{name}_vs_{other}"
            report["pairwise"][pair] = diff_sets(
                keyed[name], keyed[other], limit=example_limit
            )
            if c["deleted"] != c2["deleted"] or (
                c["deleted_unallocated"] != c2["deleted_unallocated"]
                or c["deleted_slack"] != c2["deleted_slack"]
            ):
                report["deleted_diffs"][pair] = {
                    name: {
                        "deleted": c["deleted"],
                        "unallocated": c["deleted_unallocated"],
                        "slack": c["deleted_slack"],
                    },
                    other: {
                        "deleted": c2["deleted"],
                        "unallocated": c2["deleted_unallocated"],
                        "slack": c2["deleted_slack"],
                    },
                    "examples": report["pairwise"][pair],
                }

    # Stable example keys for PR tables (paths + value names only; public data).
    for pair, diff in report["pairwise"].items():
        report["pairwise"][pair]["example_keys"] = [
            {"key_path": e[0], "value_name": e[1], "type": e[2], "is_deleted": e[4]}
            for e in (diff["examples_only_left"] + diff["examples_only_right"])[:example_limit]
        ]

    report["readers_present"] = names
    return report


def markdown_table(reports: list[dict[str, Any]]) -> str:
    lines = [
        "### Correctness counts (public samples)",
        "",
        "| Group | Reader | Active | Deleted | Unallocated | Slack | Active≤1% vs YARP |",
        "| --- | --- | ---: | ---: | ---: | ---: | --- |",
    ]
    for rep in reports:
        group = rep["group"]
        for reader, c in sorted(rep["counts"].items()):
            flag = "—"
            key = f"yarp_vs_{reader}"
            if reader == "yarp":
                flag = "baseline"
            elif key in rep.get("active_within_1pct", {}):
                flag = "yes" if rep["active_within_1pct"][key]["ok"] else "NO (explained below)"
            lines.append(
                f"| {group} | {reader} | {c['active']} | {c['deleted']} | "
                f"{c['deleted_unallocated']} | {c['deleted_slack']} | {flag} |"
            )
    lines.append("")
    lines.append("### Deleted / replay differences (public key paths only)")
    lines.append("")
    any_diff = False
    for rep in reports:
        diffs = rep.get("deleted_diffs") or {}
        if not diffs:
            continue
        any_diff = True
        lines.append(f"**{rep['group']}**")
        for pair, body in diffs.items():
            lines.append(f"- `{pair}`: `{json.dumps(body, sort_keys=True)[:500]}`")
        lines.append("")
    if not any_diff:
        lines.append("No deleted-count differences across readers for the compared groups.")
        lines.append("")
    return "\n".join(lines) + "\n"


REQUIRED_READERS = ("yarp", "fe-registry", "notatin")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--out-dir",
        type=Path,
        required=True,
        help="Directory containing <group>.<reader>.jsonl files",
    )
    ap.add_argument(
        "--groups",
        nargs="*",
        help="Group names (default: discover from *.yarp.jsonl)",
    )
    ap.add_argument("--report-json", type=Path, help="Write full JSON report")
    ap.add_argument("--report-md", type=Path, help="Write Markdown tables")
    ap.add_argument(
        "--allow-partial",
        action="store_true",
        help="Allow groups missing one or more reader JSONL files (default: require all three)",
    )
    args = ap.parse_args(argv)

    out_dir: Path = args.out_dir
    if args.groups:
        groups = args.groups
    else:
        groups = sorted({p.name.split(".", 1)[0] for p in out_dir.glob("*.yarp.jsonl")})
        if not groups:
            groups = sorted(
                {
                    p.name.rsplit(".", 2)[0]
                    for p in out_dir.glob("*.fe-registry.jsonl")
                }
            )

    reports = []
    for group in groups:
        paths = {
            "yarp": out_dir / f"{group}.yarp.jsonl",
            "fe-registry": out_dir / f"{group}.fe-registry.jsonl",
            "notatin": out_dir / f"{group}.notatin.jsonl",
        }
        present = {k: v for k, v in paths.items() if v.is_file()}
        missing = [name for name in REQUIRED_READERS if name not in present]
        if missing and not args.allow_partial:
            print(
                f"error: {group}: missing reader JSONL: {', '.join(missing)} "
                f"(pass --allow-partial to continue)",
                file=sys.stderr,
            )
            return 1
        if len(present) < 2:
            print(f"skip {group}: need ≥2 reader JSONL files", file=sys.stderr)
            continue
        reports.append(compare_group(group, present))

    if args.report_json:
        args.report_json.parent.mkdir(parents=True, exist_ok=True)
        args.report_json.write_text(
            json.dumps({"groups": reports}, indent=2) + "\n", encoding="utf-8"
        )
        print(f"wrote {args.report_json}", file=sys.stderr)

    md = markdown_table(reports)
    if args.report_md:
        args.report_md.parent.mkdir(parents=True, exist_ok=True)
        args.report_md.write_text(md, encoding="utf-8")
        print(f"wrote {args.report_md}", file=sys.stderr)
    else:
        sys.stdout.write(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
