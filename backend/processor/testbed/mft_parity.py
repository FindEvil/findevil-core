"""Content-free FE ``fe-mft`` thread parity diff (#347).

Runs ``fe-mft`` (threads 1 vs 4 via ``mft_backends``) on the same ``$MFT``
and reports category counts at two layers:

- CSV rows (key = entry + sequence + row kind + ADS ordinal)
- OCSF events after ``mft.py`` fan-out (CSV key + activity_id + timestamp fields)

Default output is content-free: counts and category names only. Parser stderr is
bucketed, never echoed. Optional ``--examples N`` prints entry numbers only and
is documented as public-samples-only.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping, Optional, Sequence, TextIO

from processor.parsers.mft.mft import (
    FIELD_TO_ACTIVITY_ID,
    _parse_bool,
    _parse_timestamps,
    _row_to_ocsf_events,
)
from processor.testbed.mft_backends import (
    MFT_FE_PARSER,
    mft_backend_environment,
)

# Content-free category labels (no paths / names / timestamps / entry numbers).
CATEGORY_ADS = "ads"
CATEGORY_BAAD = "baad"
CATEGORY_EXTENSION = "extension_record"
CATEGORY_DELETED_DIR = "deleted_directory"
CATEGORY_DELETED_FILE = "deleted_file"
CATEGORY_DIR_IN_USE = "directory_in_use"
CATEGORY_FILE_IN_USE = "file_in_use"
CATEGORY_DOS_NAME = "dos_name"
CATEGORY_WIN32_NAME = "win32_name"
CATEGORY_TIMESTAMP_FANOUT = "timestamp_fanout"
CATEGORY_OTHER = "other"

ROW_KIND_PARENT = "parent"
ROW_KIND_ADS = "ads"

FE_SUMMARY_PREFIX = "fe-mft-summary"
_FE_SUMMARY_RE = re.compile(
    r"fe-mft-summary\s+"
    r"records=(?P<records>\d+)\s+"
    r"skipped_empty=(?P<skipped_empty>\d+)\s+"
    r"bad_signature=(?P<bad_signature>\d+)\s+"
    r"fixup_mismatches=(?P<fixup_mismatches>\d+)"
)
# 8.3-ish short name (uppercase letters/digits, optional ~N, optional .EXT).
_DOS_NAME_RE = re.compile(r"^[A-Z0-9]{1,8}(~[0-9]+)?(\.[A-Z0-9]{1,3})?$")


@dataclass(frozen=True)
class CsvKey:
    entry: int
    sequence: int
    row_kind: str
    ads_ordinal: int

    def as_tuple(self) -> tuple[int, int, str, int]:
        return (self.entry, self.sequence, self.row_kind, self.ads_ordinal)


@dataclass(frozen=True)
class OcsfKey:
    entry: int
    sequence: int
    row_kind: str
    ads_ordinal: int
    activity_id: int
    timestamp_fields: tuple[str, ...]

    def as_tuple(self) -> tuple[Any, ...]:
        return (
            self.entry,
            self.sequence,
            self.row_kind,
            self.ads_ordinal,
            self.activity_id,
            self.timestamp_fields,
        )


@dataclass
class SideDump:
    """One side's dump result (CSV rows + stderr buckets). Content-free."""

    csv_keys: dict[CsvKey, str] = field(default_factory=dict)
    ocsf_keys: dict[OcsfKey, str] = field(default_factory=dict)
    # entry -> event count for OCSF layer "same key, different event count"
    ocsf_events_by_csv: dict[CsvKey, int] = field(default_factory=dict)
    fe_skipped_empty: int = 0
    fe_bad_signature: int = 0
    fe_fixup_mismatches: int = 0
    fe_records: int = 0
    stderr_error_count: int = 0
    stderr_buckets: dict[str, int] = field(default_factory=dict)
    exit_code: int = 0


@dataclass
class LayerDiff:
    totals: dict[str, int]
    only_left: Counter
    only_right: Counter
    same_key_different_count: Counter
    examples_only_left: dict[str, list[int]] = field(default_factory=dict)
    examples_only_right: dict[str, list[int]] = field(default_factory=dict)


def parse_entry_id(raw: str | None) -> Optional[int]:
    if raw is None or not str(raw).strip():
        return None
    try:
        return int(str(raw).strip())
    except ValueError:
        return None


def _basename_for_category(full_path: str) -> str:
    text = (full_path or "").replace("\\", "/").rstrip("/")
    if not text:
        return ""
    return text.rsplit("/", 1)[-1]


def categorize_csv_row(row: Mapping[str, str]) -> str:
    """Assign a content-free category from CSV columns (values never emitted)."""
    if _parse_bool(row.get("IsAds")):
        return CATEGORY_ADS
    signature = (row.get("Signature") or "").strip().upper()
    if signature == "BAAD":
        return CATEGORY_BAAD
    flags = row.get("Flags") or ""
    base_entry = parse_entry_id(row.get("BaseEntryId")) or 0
    if base_entry != 0 or "IS_EXTENSION" in flags:
        return CATEGORY_EXTENSION
    is_deleted = _parse_bool(row.get("IsDeleted"))
    is_dir = _parse_bool(row.get("IsADirectory"))
    if is_deleted and is_dir:
        return CATEGORY_DELETED_DIR
    if is_deleted:
        return CATEGORY_DELETED_FILE
    # Approximate DOS vs Win32 from basename shape only (never emitted).
    name = _basename_for_category(row.get("FullPath") or "")
    if name and _DOS_NAME_RE.match(name):
        return CATEGORY_DOS_NAME
    if is_dir:
        return CATEGORY_DIR_IN_USE
    if name:
        return CATEGORY_WIN32_NAME
    return CATEGORY_FILE_IN_USE


def build_csv_key(
    entry: int,
    sequence: int,
    *,
    is_ads: bool,
    ads_ordinal: int,
) -> CsvKey:
    return CsvKey(
        entry=entry,
        sequence=sequence,
        row_kind=ROW_KIND_ADS if is_ads else ROW_KIND_PARENT,
        ads_ordinal=int(ads_ordinal) if is_ads else 0,
    )


def build_ocsf_key(
    csv_key: CsvKey,
    *,
    activity_id: int,
    timestamp_fields: Iterable[str],
) -> OcsfKey:
    fields = tuple(sorted({str(f) for f in timestamp_fields if f}))
    return OcsfKey(
        entry=csv_key.entry,
        sequence=csv_key.sequence,
        row_kind=csv_key.row_kind,
        ads_ordinal=csv_key.ads_ordinal,
        activity_id=int(activity_id),
        timestamp_fields=fields,
    )


def iter_csv_rows(text: str) -> Iterator[dict[str, str]]:
    reader = csv.DictReader(io.StringIO(text))
    for row in reader:
        yield {k: (v if v is not None else "") for k, v in row.items()}


def index_csv_dump(text: str) -> tuple[dict[CsvKey, str], dict[OcsfKey, str], dict[CsvKey, int]]:
    """Build CSV and OCSF key maps from dump CSV text. Values are categories."""
    csv_keys: dict[CsvKey, str] = {}
    ocsf_keys: dict[OcsfKey, str] = {}
    events_by_csv: dict[CsvKey, int] = defaultdict(int)
    ads_ordinals: dict[tuple[int, int], int] = defaultdict(int)

    for row in iter_csv_rows(text):
        entry = parse_entry_id(row.get("EntryId"))
        sequence = parse_entry_id(row.get("Sequence"))
        if entry is None or sequence is None:
            continue
        is_ads = _parse_bool(row.get("IsAds"))
        if is_ads:
            ads_ordinal = ads_ordinals[(entry, sequence)]
            ads_ordinals[(entry, sequence)] = ads_ordinal + 1
        else:
            ads_ordinal = 0
        csv_key = build_csv_key(entry, sequence, is_ads=is_ads, ads_ordinal=ads_ordinal)
        category = categorize_csv_row(row)
        csv_keys[csv_key] = category

        # OCSF fan-out: reuse mapper logic for activity_id + event_types only.
        events = _row_to_ocsf_events(row)
        events_by_csv[csv_key] = len(events)
        if not events:
            # Still record a synthetic key when timestamps missing (ADS or parent).
            if is_ads:
                continue
            parsed = _parse_timestamps(row)
            if not parsed:
                ocsf_key = build_ocsf_key(
                    csv_key,
                    activity_id=99,
                    timestamp_fields=(),
                )
                ocsf_keys[ocsf_key] = CATEGORY_TIMESTAMP_FANOUT
            continue
        for event in events:
            activity_id = int(event.get("activity_id") or FIELD_TO_ACTIVITY_ID.get("", 99))
            unmapped = event.get("unmapped") or {}
            fields = unmapped.get("event_types") or []
            ocsf_key = build_ocsf_key(
                csv_key,
                activity_id=activity_id,
                timestamp_fields=fields,
            )
            # Fan-out differences get their own category when multiple events.
            cat = CATEGORY_TIMESTAMP_FANOUT if len(events) > 1 else category
            ocsf_keys[ocsf_key] = cat

    return csv_keys, ocsf_keys, dict(events_by_csv)


def parse_fe_summary(stderr: str) -> dict[str, int]:
    """Extract FE skip counters from stderr. Never returns stderr text."""
    out = {
        "records": 0,
        "skipped_empty": 0,
        "bad_signature": 0,
        "fixup_mismatches": 0,
    }
    for line in (stderr or "").splitlines():
        match = _FE_SUMMARY_RE.search(line)
        if match:
            out = {k: int(match.group(k)) for k in out}
            break
    return out


def bucket_stderr(stderr: str, *, is_fe: bool) -> dict[str, int]:
    """Count stderr lines into content-free buckets (never echo content)."""
    buckets: Counter[str] = Counter()
    for line in (stderr or "").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if _FE_SUMMARY_RE.search(stripped):
            buckets["fe_summary"] += 1
            continue
        lower = stripped.lower()
        if "error" in lower or "failed" in lower or "panic" in lower:
            buckets["error"] += 1
        elif "warn" in lower:
            buckets["warning"] += 1
        else:
            buckets["other"] += 1
    if is_fe:
        # FE summary is expected, not an error.
        buckets.pop("fe_summary", None)
    return dict(buckets)


def resolve_fe_mft_path(parser_name: str = MFT_FE_PARSER) -> Path:
    """Resolve ``fe-mft`` binary the same way the testbed does."""
    with mft_backend_environment(parser_name):
        env = os.environ.get("FE_MFT_PATH", "").strip()
        if env and Path(env).is_file():
            return Path(env)
        from processor.parsers.mft.mft2es import _resolve_fe_mft_path

        return _resolve_fe_mft_path()


def run_fe_mft(
    bin_path: Path,
    mft_path: Path,
    *,
    threads: Optional[int] = None,
    timeout_s: int = 3600,
) -> tuple[str, str, int]:
    """Run ``fe-mft -o csv``; return (stdout, stderr, exit_code)."""
    cmd = [str(bin_path), "-o", "csv", str(mft_path)]
    if threads is not None and threads > 0:
        cmd.extend(["--threads", str(threads)])
    try:
        os.chmod(bin_path, 0o755)
    except OSError:
        pass
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_s,
        check=False,
    )
    return proc.stdout or "", proc.stderr or "", int(proc.returncode)


def load_side_from_csv_text(
    text: str,
    *,
    stderr: str = "",
    is_fe: bool = True,
    exit_code: int = 0,
) -> SideDump:
    csv_keys, ocsf_keys, events_by_csv = index_csv_dump(text)
    side = SideDump(
        csv_keys=csv_keys,
        ocsf_keys=ocsf_keys,
        ocsf_events_by_csv=events_by_csv,
        exit_code=exit_code,
        stderr_buckets=bucket_stderr(stderr, is_fe=is_fe),
    )
    if is_fe:
        summary = parse_fe_summary(stderr)
        side.fe_records = summary["records"]
        side.fe_skipped_empty = summary["skipped_empty"]
        side.fe_bad_signature = summary["bad_signature"]
        side.fe_fixup_mismatches = summary["fixup_mismatches"]
    return side


def dump_side(
    parser_name: str,
    mft_path: Path,
    *,
    threads: Optional[int] = None,
) -> SideDump:
    bin_path = resolve_fe_mft_path(parser_name)
    if not bin_path.is_file():
        raise FileNotFoundError(f"fe-mft binary not found for {parser_name} (tried {bin_path})")
    with mft_backend_environment(parser_name):
        bin_path = resolve_fe_mft_path(parser_name)
        stdout, stderr, code = run_fe_mft(bin_path, mft_path, threads=threads)
    return load_side_from_csv_text(
        stdout,
        stderr=stderr,
        is_fe=True,
        exit_code=code,
    )


def _diff_key_maps(
    left: Mapping[Any, str],
    right: Mapping[Any, str],
    *,
    examples: int = 0,
    entry_of=lambda k: getattr(k, "entry", None),
) -> tuple[Counter, Counter, dict[str, list[int]], dict[str, list[int]]]:
    only_left: Counter = Counter()
    only_right: Counter = Counter()
    ex_left: dict[str, list[int]] = defaultdict(list)
    ex_right: dict[str, list[int]] = defaultdict(list)
    left_keys = set(left)
    right_keys = set(right)
    for key in left_keys - right_keys:
        cat = left[key]
        only_left[cat] += 1
        if examples > 0:
            entry = entry_of(key)
            if entry is not None and len(ex_left[cat]) < examples:
                ex_left[cat].append(int(entry))
    for key in right_keys - left_keys:
        cat = right[key]
        only_right[cat] += 1
        if examples > 0:
            entry = entry_of(key)
            if entry is not None and len(ex_right[cat]) < examples:
                ex_right[cat].append(int(entry))
    return only_left, only_right, dict(ex_left), dict(ex_right)


def diff_csv_layer(
    left: SideDump,
    right: SideDump,
    *,
    examples: int = 0,
) -> LayerDiff:
    only_left, only_right, ex_l, ex_r = _diff_key_maps(
        left.csv_keys, right.csv_keys, examples=examples
    )
    return LayerDiff(
        totals={"left": len(left.csv_keys), "right": len(right.csv_keys)},
        only_left=only_left,
        only_right=only_right,
        same_key_different_count=Counter(),
        examples_only_left=ex_l,
        examples_only_right=ex_r,
    )


def diff_ocsf_layer(
    left: SideDump,
    right: SideDump,
    *,
    examples: int = 0,
) -> LayerDiff:
    only_left, only_right, ex_l, ex_r = _diff_key_maps(
        left.ocsf_keys, right.ocsf_keys, examples=examples
    )
    # Same CSV key, different OCSF event count → timestamp fan-out category.
    different_count: Counter = Counter()
    shared_csv = set(left.ocsf_events_by_csv) & set(right.ocsf_events_by_csv)
    for key in shared_csv:
        if left.ocsf_events_by_csv[key] != right.ocsf_events_by_csv[key]:
            different_count[CATEGORY_TIMESTAMP_FANOUT] += 1
    return LayerDiff(
        totals={"left": len(left.ocsf_keys), "right": len(right.ocsf_keys)},
        only_left=only_left,
        only_right=only_right,
        same_key_different_count=different_count,
        examples_only_left=ex_l,
        examples_only_right=ex_r,
    )


def _counter_to_dict(counter: Counter) -> dict[str, int]:
    return {str(k): int(v) for k, v in sorted(counter.items()) if v}


def layer_diff_to_dict(diff: LayerDiff, *, left_label: str, right_label: str) -> dict[str, Any]:
    out: dict[str, Any] = {
        "totals": {left_label: diff.totals["left"], right_label: diff.totals["right"]},
        f"only_in_{left_label}": _counter_to_dict(diff.only_left),
        f"only_in_{right_label}": _counter_to_dict(diff.only_right),
        "same_key_different_event_count": _counter_to_dict(diff.same_key_different_count),
    }
    if diff.examples_only_left or diff.examples_only_right:
        out["examples"] = {
            "note": "entry numbers only; public samples only — never use on client files",
            f"only_in_{left_label}": {k: v for k, v in sorted(diff.examples_only_left.items())},
            f"only_in_{right_label}": {k: v for k, v in sorted(diff.examples_only_right.items())},
        }
    return out


def compare_sides(
    left: SideDump,
    right: SideDump,
    *,
    left_label: str,
    right_label: str,
    examples: int = 0,
) -> dict[str, Any]:
    csv_diff = diff_csv_layer(left, right, examples=examples)
    ocsf_diff = diff_ocsf_layer(left, right, examples=examples)
    return {
        "csv_layer": layer_diff_to_dict(csv_diff, left_label=left_label, right_label=right_label),
        "ocsf_layer": layer_diff_to_dict(ocsf_diff, left_label=left_label, right_label=right_label),
        "skips": {
            left_label: {
                "fe_skipped_empty": left.fe_skipped_empty,
                "fe_bad_signature": left.fe_bad_signature,
                "fe_fixup_mismatches": left.fe_fixup_mismatches,
                "fe_records": left.fe_records,
                "stderr_error_count": left.stderr_error_count,
                "stderr_buckets": dict(sorted(left.stderr_buckets.items())),
                "exit_code": left.exit_code,
            },
            right_label: {
                "fe_skipped_empty": right.fe_skipped_empty,
                "fe_bad_signature": right.fe_bad_signature,
                "fe_fixup_mismatches": right.fe_fixup_mismatches,
                "fe_records": right.fe_records,
                "stderr_error_count": right.stderr_error_count,
                "stderr_buckets": dict(sorted(right.stderr_buckets.items())),
                "exit_code": right.exit_code,
            },
        },
    }


def compare_fe_threads(mft_path: Path, *, examples: int = 0) -> dict[str, Any]:
    t1 = dump_side(MFT_FE_PARSER, mft_path, threads=1)
    t4 = dump_side(MFT_FE_PARSER, mft_path, threads=4)
    report = compare_sides(
        t1, t4, left_label="threads_1", right_label="threads_4", examples=examples
    )
    report["mode"] = "fe_threads_1_vs_4"
    report["content_free"] = True
    # Convenience boolean for CI / public sample assertion.
    csv = report["csv_layer"]
    ocsf = report["ocsf_layer"]
    report["identical"] = (
        not csv.get("only_in_threads_1")
        and not csv.get("only_in_threads_4")
        and not ocsf.get("only_in_threads_1")
        and not ocsf.get("only_in_threads_4")
        and not ocsf.get("same_key_different_event_count")
    )
    return report


def render_human_summary(report: dict[str, Any]) -> str:
    """Short human summary: counts and categories only."""
    lines: list[str] = []
    mode = report.get("mode") or "parity"
    lines.append(f"MFT parity ({mode})")
    for layer_name in ("csv_layer", "ocsf_layer"):
        layer = report.get(layer_name) or {}
        totals = layer.get("totals") or {}
        lines.append(f"  {layer_name}: totals " + ", ".join(f"{k}={v}" for k, v in totals.items()))
        for key, label in (
            (k, k)
            for k in layer
            if k.startswith("only_in_") or k == "same_key_different_event_count"
        ):
            counts = layer.get(key) or {}
            if not counts:
                lines.append(f"    {label}: (none)")
            else:
                parts = ", ".join(f"{cat}={n}" for cat, n in sorted(counts.items()))
                lines.append(f"    {label}: {parts}")
    skips = report.get("skips") or {}
    for side, data in sorted(skips.items()):
        lines.append(
            "  skips[{side}]: empty={e} bad_sig={b} fixup={f} stderr_errors={le}".format(
                side=side,
                e=data.get("fe_skipped_empty", 0),
                b=data.get("fe_bad_signature", 0),
                f=data.get("fe_fixup_mismatches", 0),
                le=data.get("stderr_error_count", 0),
            )
        )
    if "identical" in report:
        lines.append(f"  identical: {bool(report['identical'])}")
    return "\n".join(lines) + "\n"


def assert_content_free(output: str, forbidden: Sequence[str]) -> None:
    """Raise AssertionError if any forbidden fixture string appears in output."""
    lower = output.lower()
    hits = [s for s in forbidden if s and s.lower() in lower]
    if hits:
        raise AssertionError(f"content leak in parity output: {hits[:5]!r}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mft_parity",
        description=(
            "Content-free FE fe-mft thread parity diff. "
            "Default output is counts and categories only (no paths, names, "
            "timestamps, hashes, or entry numbers). "
            "--examples is for public samples only — never use on client files."
        ),
    )
    parser.add_argument(
        "mft",
        type=str,
        help="Path to an $MFT file (public samples / synthetic only in CI)",
    )
    parser.add_argument(
        "--mode",
        choices=("fe-threads",),
        default="fe-threads",
        help="fe-threads (FE --threads 1 vs 4)",
    )
    parser.add_argument(
        "--examples",
        type=int,
        default=0,
        metavar="N",
        help=(
            "Include up to N entry numbers per category (public samples only; "
            "never use on client files)"
        ),
    )
    parser.add_argument(
        "--json-only",
        action="store_true",
        help="Print JSON only (no human summary)",
    )
    parser.add_argument(
        "--summary-only",
        action="store_true",
        help="Print human summary only (no JSON)",
    )
    return parser


def main(argv: list[str] | None = None, *, stdout: TextIO | None = None) -> int:
    args = build_parser().parse_args(argv)
    out = stdout or sys.stdout
    mft_path = Path(args.mft)
    if not mft_path.is_file():
        print(f"error: MFT file not found: {mft_path}", file=sys.stderr)
        return 1
    if args.examples < 0:
        print("error: --examples must be >= 0", file=sys.stderr)
        return 1

    try:
        report = compare_fe_threads(mft_path, examples=args.examples)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except subprocess.TimeoutExpired:
        print("error: fe-mft timed out", file=sys.stderr)
        return 1

    if not args.summary_only:
        json.dump(report, out, indent=2, sort_keys=True)
        out.write("\n")
    if not args.json_only:
        if not args.summary_only:
            out.write("\n")
        out.write(render_human_summary(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
