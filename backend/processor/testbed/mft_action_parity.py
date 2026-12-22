"""MFT bulk-action stream parity harness (#350 / #339 T1 → T3).

Compares two ordered lists of Elasticsearch bulk actions produced from the same
``$MFT`` input. T3 (#352) compares the FE CSV → Python path against the Rust
``ocsf-bulk`` stream (same ordered ``_id`` list, deep-equal ``_source``,
byte-identical ``search_blob``).

Public / synthetic samples only (``contoso``, ``WS-01``). No client data.
"""

from __future__ import annotations

import argparse
import copy
import io
import json
import os
import subprocess
import sys
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional, Sequence

from processor.parsers.mft.mft2es import MFTParser, _resolve_fe_mft_path
from processor.testbed.mft_backends import MFT_FE_PARSER, mft_backend_environment
from processor.testbed.mft_fixtures.builder import (
    build_action_parity_fixtures,
    build_all_fixtures,
)

CASE_NAME = "contoso"
SYSTEM_NAME = "WS-01"

# Normalized placeholder when ``time`` is 0 / missing (``@timestamp`` uses now()).
_NORMALIZED_NOW = "<normalized-time-zero>"


def repo_root() -> Path:
    """Find Evil Core repo root (host checkout or ``FE_REPO_ROOT`` mount in CI).

    The backend image only copies ``backend/`` to ``/app``, so the public e2e
    zip and fuzz corpus are mounted and located via ``FE_REPO_ROOT``.
    """
    from processor.fe_env import fe_env

    env = fe_env("FE_REPO_ROOT").strip()
    if env:
        return Path(env)
    here = Path(__file__).resolve()
    # In-tree: backend/processor/testbed/this.py → parents[3] == repo root.
    candidate = here.parents[3]
    if (candidate / "experiments").is_dir() or (
        candidate / "frontend" / "findevilanalyzer"
    ).exists():
        return candidate
    return candidate


def public_mft_zip() -> Path:
    env = os.environ.get("MFT_PUBLIC_ZIP", "").strip()
    if env:
        return Path(env)
    return (
        repo_root() / "frontend" / "findevilanalyzer" / "e2e" / "fixtures" / "public-evtx-mft.zip"
    )


def fuzz_corpus_dir() -> Path:
    env = os.environ.get("MFT_FUZZ_CORPUS", "").strip()
    if env:
        return Path(env)
    return repo_root() / "experiments" / "rust-parsers" / "fuzz" / "corpus" / "fe_mft_fuzz"


@dataclass
class ActionStream:
    """One side's bulk-action capture (ordered)."""

    exit_code: int
    actions: list[dict[str, Any]] = field(default_factory=list)
    stderr_bytes: int = 0


@dataclass
class ParityMismatch:
    kind: str
    detail: str
    index: Optional[int] = None


@dataclass
class ParityResult:
    label: str
    threads: int
    left: ActionStream
    right: ActionStream
    mismatches: list[ParityMismatch] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.mismatches


def parity_required() -> bool:
    return os.environ.get("MFT_PARITY_REQUIRED", "").strip() == "1"


def resolve_fe_mft() -> Optional[Path]:
    """Resolve ``fe-mft``. Returns None when missing (caller decides fail/skip)."""
    with mft_backend_environment(MFT_FE_PARSER):
        try:
            path = _resolve_fe_mft_path()
        except Exception:  # noqa: BLE001 — resolver may raise on missing binary
            path = None
        if path is not None and path.is_file():
            return path
        env = os.environ.get("FE_MFT_PATH", "").strip()
        if env and Path(env).is_file():
            return Path(env)
    return None


def require_fe_mft() -> Path:
    """Return ``fe-mft`` path or raise ``FileNotFoundError`` when missing."""
    path = resolve_fe_mft()
    if path is not None:
        return path
    msg = (
        "fe-mft binary not found (set FE_MFT_PATH or install /usr/local/bin/fe-mft). "
        "Parity harness cannot run."
    )
    if parity_required():
        raise FileNotFoundError(f"{msg} (MFT_PARITY_REQUIRED=1)")
    raise FileNotFoundError(msg)


def run_fe_mft_csv(
    bin_path: Path,
    mft_path: Path,
    *,
    threads: int = 1,
    timeout_s: int = 3600,
) -> tuple[str, str, int]:
    """Run ``fe-mft -o csv``; return (stdout, stderr, exit_code)."""
    cmd = [str(bin_path), "-o", "csv", str(mft_path), "--threads", str(threads)]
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


def run_fe_mft_ocsf_bulk(
    bin_path: Path,
    mft_path: Path,
    *,
    threads: int = 1,
    case_name: str = CASE_NAME,
    system_name: str = SYSTEM_NAME,
    drive_letter: str = "",
    search_blob_max_bytes: int | None = None,
    timeout_s: int = 3600,
) -> tuple[str, str, int]:
    """Run ``fe-mft -o ocsf-bulk``; return (stdout, stderr, exit_code)."""
    from processor.parsers.search_blob import SEARCH_BLOB_MAX_BYTES

    max_bytes = SEARCH_BLOB_MAX_BYTES if search_blob_max_bytes is None else search_blob_max_bytes
    cmd = [
        str(bin_path),
        "-o",
        "ocsf-bulk",
        "--case",
        case_name,
        "--system",
        system_name,
    ]
    if drive_letter:
        cmd.extend(["--drive", drive_letter])
    cmd.extend(
        [
            "--search-blob-max-bytes",
            str(max_bytes),
            "--threads",
            str(threads),
            str(mft_path),
        ]
    )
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


def actions_from_csv_text(
    csv_text: str,
    *,
    case_name: str = CASE_NAME,
    system_name: str = SYSTEM_NAME,
    drive_letter: str = "",
) -> list[dict[str, Any]]:
    """Convert fe-mft CSV text into bulk actions via the production Python path."""
    parser = MFTParser()
    return list(
        parser._iter_actions_from_csv(
            io.StringIO(csv_text),
            case_name,
            system_name,
            drive_letter=drive_letter,
        )
    )


def actions_from_ocsf_bulk_text(stream_text: str) -> list[dict[str, Any]]:
    """Parse ``ocsf-bulk`` stdout into bulk actions for parity comparison.

    Each line is ``<_id JSON string>\\t<_source JSON>``. The harness parses
    ``_source`` into a dict so typed deep-equal works; production ingest (T5)
    will keep ``_source`` as a string.
    """
    actions: list[dict[str, Any]] = []
    for line_no, raw in enumerate(stream_text.splitlines(), start=1):
        line = raw.strip("\r")
        if not line:
            continue
        if "\t" not in line:
            raise ValueError(f"ocsf-bulk line {line_no}: missing tab separator")
        id_json, source_json = line.split("\t", 1)
        doc_id = json.loads(id_json)
        if not isinstance(doc_id, str):
            raise ValueError(f"ocsf-bulk line {line_no}: _id is not a JSON string")
        source = json.loads(source_json)
        if not isinstance(source, dict):
            raise ValueError(f"ocsf-bulk line {line_no}: _source is not a JSON object")
        actions.append(
            {
                "_index": MFTParser.INDEX_NAME,
                "_id": doc_id,
                "_source": source,
            }
        )
    return actions


def collect_csv_action_stream(
    mft_path: Path,
    *,
    threads: int = 1,
    case_name: str = CASE_NAME,
    system_name: str = SYSTEM_NAME,
    drive_letter: str = "",
    dump_path: Optional[Path] = None,
) -> ActionStream:
    """Run FE CSV dump → Python OCSF → bulk actions for one ``$MFT``."""
    dump = dump_path or require_fe_mft()
    stdout, stderr, code = run_fe_mft_csv(dump, mft_path, threads=threads)
    if code != 0:
        return ActionStream(exit_code=code, actions=[], stderr_bytes=len(stderr.encode("utf-8")))
    actions = actions_from_csv_text(
        stdout,
        case_name=case_name,
        system_name=system_name,
        drive_letter=drive_letter,
    )
    return ActionStream(
        exit_code=0,
        actions=actions,
        stderr_bytes=len(stderr.encode("utf-8")),
    )


def collect_stream_action_stream(
    mft_path: Path,
    *,
    threads: int = 1,
    case_name: str = CASE_NAME,
    system_name: str = SYSTEM_NAME,
    drive_letter: str = "",
    dump_path: Optional[Path] = None,
) -> ActionStream:
    """Run FE ``ocsf-bulk`` dump and parse lines into bulk actions."""
    dump = dump_path or require_fe_mft()
    stdout, stderr, code = run_fe_mft_ocsf_bulk(
        dump,
        mft_path,
        threads=threads,
        case_name=case_name,
        system_name=system_name,
        drive_letter=drive_letter,
    )
    if code != 0:
        return ActionStream(exit_code=code, actions=[], stderr_bytes=len(stderr.encode("utf-8")))
    try:
        actions = actions_from_ocsf_bulk_text(stdout)
    except (ValueError, json.JSONDecodeError) as exc:
        return ActionStream(
            exit_code=1,
            actions=[],
            stderr_bytes=len(stderr.encode("utf-8")) + len(str(exc)),
        )
    return ActionStream(
        exit_code=0,
        actions=actions,
        stderr_bytes=len(stderr.encode("utf-8")),
    )


def _normalize_source(source: dict[str, Any]) -> dict[str, Any]:
    """Deep-copy ``_source``; normalize ``@timestamp`` when ``time`` is 0 / missing."""
    doc = copy.deepcopy(source)
    time_val = doc.get("time")
    if not time_val:
        doc["@timestamp"] = _NORMALIZED_NOW
    return doc


def normalize_emitted_search_blob(blob: Optional[str], source: dict[str, Any]) -> Optional[str]:
    """Return the emitted ``search_blob`` for comparison.

    When ``time`` is 0 / missing, ``@timestamp`` was filled with ``now()`` and is
    embedded inside ``search_blob`` (``json.dumps`` of the doc). We keep the
    *emitted* blob bytes and replace only that side's exact
    ``"@timestamp":"<iso>"`` JSON fragment with a shared sentinel — every other
    byte still participates in the compare. Non-zero ``time`` docs are compared
    as emitted, with no rewriting.
    """
    if blob is None:
        return None
    if source.get("time"):
        return blob
    ts = source.get("@timestamp")
    if not isinstance(ts, str) or not ts:
        return blob
    # Match the separators used by ``build_search_blob`` / ``json.dumps``.
    needle = json.dumps({"@timestamp": ts}, ensure_ascii=False, separators=(",", ":"))[1:-1]
    replacement = json.dumps(
        {"@timestamp": _NORMALIZED_NOW}, ensure_ascii=False, separators=(",", ":")
    )[1:-1]
    if needle not in blob:
        # Still compare as-is; typed ``_source`` compare will surface timestamp drift.
        return blob
    return blob.replace(needle, replacement)


def _type_name(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if isinstance(value, str):
        return "str"
    if isinstance(value, list):
        return "list"
    if isinstance(value, dict):
        return "dict"
    return type(value).__name__


def deep_equal_typed(left: Any, right: Any, path: str = "$") -> Optional[str]:
    """Return an error string when values differ (including JSON / Python types)."""
    if left is None or right is None:
        if left is right:
            return None
        return f"{path}: null mismatch ({_type_name(left)} vs {_type_name(right)})"

    # bool before int (bool is a subclass of int).
    if isinstance(left, bool) or isinstance(right, bool):
        if type(left) is not type(right) or left != right:
            return f"{path}: {_type_name(left)}={left!r} vs {_type_name(right)}={right!r}"
        return None

    if type(left) is not type(right):
        return f"{path}: type {_type_name(left)} vs {_type_name(right)}"

    if isinstance(left, dict):
        left_keys = set(left)
        right_keys = set(right)
        if left_keys != right_keys:
            only_l = sorted(left_keys - right_keys)
            only_r = sorted(right_keys - left_keys)
            return f"{path}: key mismatch only_left={only_l[:8]} only_right={only_r[:8]}"
        for key in left:
            err = deep_equal_typed(left[key], right[key], f"{path}.{key}")
            if err:
                return err
        return None

    if isinstance(left, list):
        if len(left) != len(right):
            return f"{path}: list length {len(left)} vs {len(right)}"
        for i, (a, b) in enumerate(zip(left, right)):
            err = deep_equal_typed(a, b, f"{path}[{i}]")
            if err:
                return err
        return None

    if left != right:
        return f"{path}: {left!r} != {right!r}"
    return None


def compare_action_streams(
    left: ActionStream,
    right: ActionStream,
    *,
    label: str = "",
    threads: int = 1,
) -> ParityResult:
    """Compare ordered ``_id`` lists and deep-equal ``_source`` (typed + search_blob)."""
    result = ParityResult(label=label, threads=threads, left=left, right=right)

    # Same outcome for invalid / empty inputs (fuzz corpus): equal exit + zero
    # actions, or identical non-empty actions.
    if left.exit_code != right.exit_code:
        result.mismatches.append(
            ParityMismatch(
                kind="exit_code",
                detail=f"exit {left.exit_code} vs {right.exit_code}",
            )
        )
        return result

    if left.exit_code != 0:
        # Both failed the same way — treat as same outcome (no actions expected).
        if left.actions or right.actions:
            result.mismatches.append(
                ParityMismatch(
                    kind="actions_on_error",
                    detail=(
                        f"non-zero exit but actions present "
                        f"({len(left.actions)} vs {len(right.actions)})"
                    ),
                )
            )
        return result

    left_ids = [a.get("_id") for a in left.actions]
    right_ids = [a.get("_id") for a in right.actions]
    if left_ids != right_ids:
        result.mismatches.append(
            ParityMismatch(
                kind="id_order",
                detail=(
                    f"ordered _id mismatch: len {len(left_ids)} vs {len(right_ids)}; "
                    f"first_diff_at={_first_diff_index(left_ids, right_ids)}"
                ),
            )
        )
        # Still compare overlapping prefix for richer diagnostics.
    n = min(len(left.actions), len(right.actions))
    for i in range(n):
        la = left.actions[i]
        ra = right.actions[i]
        if la.get("_id") != ra.get("_id"):
            result.mismatches.append(
                ParityMismatch(
                    kind="id_at_index",
                    detail=f"_id {la.get('_id')!r} vs {ra.get('_id')!r}",
                    index=i,
                )
            )
            continue
        raw_left = la.get("_source") or {}
        raw_right = ra.get("_source") or {}
        ls = _normalize_source(raw_left)
        rs = _normalize_source(raw_right)
        left_blob = normalize_emitted_search_blob(ls.pop("search_blob", None), raw_left)
        right_blob = normalize_emitted_search_blob(rs.pop("search_blob", None), raw_right)
        if left_blob != right_blob:
            result.mismatches.append(
                ParityMismatch(
                    kind="search_blob",
                    detail=(
                        f"search_blob bytes differ "
                        f"(len {len(left_blob or '')} vs {len(right_blob or '')})"
                    ),
                    index=i,
                )
            )
        err = deep_equal_typed(ls, rs)
        if err:
            result.mismatches.append(ParityMismatch(kind="source", detail=err, index=i))
    if len(left.actions) != len(right.actions) and left_ids == right_ids:
        # Defensive: identical ids but different lengths should not happen.
        result.mismatches.append(
            ParityMismatch(
                kind="length",
                detail=f"action count {len(left.actions)} vs {len(right.actions)}",
            )
        )
    return result


def _first_diff_index(a: Sequence[Any], b: Sequence[Any]) -> int:
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            return i
    return min(len(a), len(b))


def csv_vs_csv_parity(
    mft_path: Path,
    *,
    threads: int = 1,
    case_name: str = CASE_NAME,
    system_name: str = SYSTEM_NAME,
    drive_letter: str = "",
    dump_path: Optional[Path] = None,
    label: str = "",
) -> ParityResult:
    """Run the FE CSV path twice and compare (kept for harness self-checks)."""
    dump = dump_path or require_fe_mft()
    left = collect_csv_action_stream(
        mft_path,
        threads=threads,
        case_name=case_name,
        system_name=system_name,
        drive_letter=drive_letter,
        dump_path=dump,
    )
    right = collect_csv_action_stream(
        mft_path,
        threads=threads,
        case_name=case_name,
        system_name=system_name,
        drive_letter=drive_letter,
        dump_path=dump,
    )
    return compare_action_streams(
        left,
        right,
        label=label or mft_path.name,
        threads=threads,
    )


def csv_vs_stream_parity(
    mft_path: Path,
    *,
    threads: int = 1,
    case_name: str = CASE_NAME,
    system_name: str = SYSTEM_NAME,
    drive_letter: str = "",
    dump_path: Optional[Path] = None,
    label: str = "",
) -> ParityResult:
    """Compare FE CSV → Python actions vs Rust ``ocsf-bulk`` stream (T3)."""
    dump = dump_path or require_fe_mft()
    left = collect_csv_action_stream(
        mft_path,
        threads=threads,
        case_name=case_name,
        system_name=system_name,
        drive_letter=drive_letter,
        dump_path=dump,
    )
    right = collect_stream_action_stream(
        mft_path,
        threads=threads,
        case_name=case_name,
        system_name=system_name,
        drive_letter=drive_letter,
        dump_path=dump,
    )
    return compare_action_streams(
        left,
        right,
        label=label or mft_path.name,
        threads=threads,
    )


def stream_threads_byte_identical(
    mft_path: Path,
    *,
    case_name: str = CASE_NAME,
    system_name: str = SYSTEM_NAME,
    drive_letter: str = "",
    dump_path: Optional[Path] = None,
    label: str = "",
) -> ParityResult:
    """AC2: ``ocsf-bulk`` stdout is byte-identical at ``--threads 1`` and ``4``."""
    dump = dump_path or require_fe_mft()
    out1, err1, code1 = run_fe_mft_ocsf_bulk(
        dump,
        mft_path,
        threads=1,
        case_name=case_name,
        system_name=system_name,
        drive_letter=drive_letter,
    )
    out4, err4, code4 = run_fe_mft_ocsf_bulk(
        dump,
        mft_path,
        threads=4,
        case_name=case_name,
        system_name=system_name,
        drive_letter=drive_letter,
    )
    left = ActionStream(exit_code=code1, actions=[], stderr_bytes=len(err1.encode("utf-8")))
    right = ActionStream(exit_code=code4, actions=[], stderr_bytes=len(err4.encode("utf-8")))
    result = ParityResult(
        label=label or f"{mft_path.name}@stream_threads",
        threads=4,
        left=left,
        right=right,
    )
    if code1 != code4:
        result.mismatches.append(
            ParityMismatch(
                kind="exit_code",
                detail=f"stream threads exit {code1} vs {code4}",
            )
        )
        return result
    if code1 != 0:
        return result
    if out1 != out4:
        result.mismatches.append(
            ParityMismatch(
                kind="stream_bytes",
                detail=(
                    f"ocsf-bulk stdout differs at threads 1 vs 4 (len {len(out1)} vs {len(out4)})"
                ),
            )
        )
    return result


def extract_public_mft(dest_dir: Path) -> Path:
    """Extract ``WS-PARSER/$MFT`` from the public e2e zip into ``dest_dir``."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    zip_path = public_mft_zip()
    if not zip_path.is_file():
        raise FileNotFoundError(f"public MFT zip missing: {zip_path}")
    with zipfile.ZipFile(zip_path) as zf:
        # Keep the WS-PARSER folder name out of committed outputs; write flat.
        target = dest_dir / "public_WS01_MFT"
        with zf.open("WS-PARSER/$MFT") as src, target.open("wb") as out:
            out.write(src.read())
    return target


def iter_fuzz_corpus(corpus_dir: Optional[Path] = None) -> list[Path]:
    root = corpus_dir if corpus_dir is not None else fuzz_corpus_dir()
    if not root.is_dir():
        if parity_required():
            raise FileNotFoundError(
                f"fuzz corpus directory missing: {root} (MFT_PARITY_REQUIRED=1)"
            )
        return []
    return sorted(p for p in root.iterdir() if p.is_file())


def prepare_inputs(work_dir: Path) -> dict[str, Path]:
    """Build public + synthetic + action-parity fixtures under ``work_dir``."""
    work_dir.mkdir(parents=True, exist_ok=True)
    paths: dict[str, Path] = {}
    paths["public_mft"] = extract_public_mft(work_dir / "public")
    synthetic = build_all_fixtures(work_dir / "synthetic_348")
    for name, path in synthetic.items():
        paths[f"synthetic_348/{name}"] = path
    action = build_action_parity_fixtures(work_dir / "synthetic_339")
    for name, path in action.items():
        paths[f"synthetic_339/{name}"] = path
    for fuzz in iter_fuzz_corpus():
        paths[f"fuzz/{fuzz.name}"] = fuzz
    return paths


def drive_letter_for_label(label: str) -> str:
    """Fixtures that exercise the drive prefix use ``C:/``."""
    if "drive_prefix" in label:
        return "C:/"
    return ""


def run_suite(
    *,
    work_dir: Path,
    thread_counts: Sequence[int] = (1, 4),
    dump_path: Optional[Path] = None,
) -> list[ParityResult]:
    """CSV-vs-stream parity on every prepared input; plus stream threads AC2."""
    dump = dump_path or require_fe_mft()
    inputs = prepare_inputs(work_dir)
    results: list[ParityResult] = []
    for label, path in sorted(inputs.items()):
        drive = drive_letter_for_label(label)
        # drive_prefix fixture may live under a single-letter parent in CI; the
        # explicit drive_letter covers the ingest path without relying on layout.
        for threads in thread_counts:
            results.append(
                csv_vs_stream_parity(
                    path,
                    threads=threads,
                    drive_letter=drive,
                    dump_path=dump,
                    label=f"{label}@threads={threads}",
                )
            )
        results.append(
            stream_threads_byte_identical(
                path,
                drive_letter=drive,
                dump_path=dump,
                label=f"{label}@stream_threads_1_vs_4",
            )
        )
    return results


def result_to_dict(result: ParityResult) -> dict[str, Any]:
    return {
        "label": result.label,
        "threads": result.threads,
        "ok": result.ok,
        "left_exit": result.left.exit_code,
        "right_exit": result.right.exit_code,
        "left_actions": len(result.left.actions),
        "right_actions": len(result.right.actions),
        "mismatches": [
            {"kind": m.kind, "detail": m.detail, "index": m.index} for m in result.mismatches
        ],
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mft_action_parity",
        description=(
            "Compare MFT bulk-action streams (T3: CSV vs ocsf-bulk). "
            "Public/synthetic samples only (contoso / WS-01)."
        ),
    )
    parser.add_argument(
        "mft",
        nargs="?",
        default="",
        help="Optional single $MFT path (public/synthetic only)",
    )
    parser.add_argument(
        "--suite",
        action="store_true",
        help="Run public + synthetic_339 + synthetic_348 + fuzz corpus at threads 1 and 4",
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=1,
        help="Thread count for a single-file run (default 1)",
    )
    parser.add_argument(
        "--drive",
        default="",
        help="Optional drive prefix (e.g. C:/) passed to the CSV→OCSF mapper",
    )
    parser.add_argument(
        "--work-dir",
        default="",
        help="Working directory for --suite fixtures (default: temp dir)",
    )
    parser.add_argument(
        "--json-only",
        action="store_true",
        help="Print JSON only",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        dump = require_fe_mft()
    except FileNotFoundError as exc:
        if parity_required():
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(f"skip: {exc}", file=sys.stderr)
        return 0

    results: list[ParityResult]
    try:
        if args.suite:
            work = (
                Path(args.work_dir)
                if args.work_dir
                else Path(tempfile.mkdtemp(prefix="mft-action-parity-"))
            )
            results = run_suite(work_dir=work, dump_path=dump)
        else:
            if not args.mft:
                parser.error("provide an $MFT path or --suite")
            mft_path = Path(args.mft)
            if not mft_path.is_file():
                print(f"error: MFT file not found: {mft_path}", file=sys.stderr)
                return 2
            results = [
                csv_vs_stream_parity(
                    mft_path,
                    threads=args.threads,
                    drive_letter=args.drive,
                    dump_path=dump,
                    label=mft_path.name,
                )
            ]
    except FileNotFoundError as exc:
        # Missing public zip / fuzz corpus under MFT_PARITY_REQUIRED=1.
        print(f"error: {exc}", file=sys.stderr)
        return 1

    payload = {
        "mode": "csv_vs_stream",
        "case_name": CASE_NAME,
        "system_name": SYSTEM_NAME,
        "results": [result_to_dict(r) for r in results],
        "failed": sum(1 for r in results if not r.ok),
        "passed": sum(1 for r in results if r.ok),
    }
    # Content-free guard: never echo fixture tree names from the e2e zip.
    blob = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    if "WS-PARSER" in blob:
        print("error: content leak (WS-PARSER) in parity output", file=sys.stderr)
        return 1

    if args.json_only:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(
            "MFT action parity (csv_vs_stream): "
            f"passed={payload['passed']} failed={payload['failed']}"
        )
        for r in results:
            status = "ok" if r.ok else "FAIL"
            print(f"  [{status}] {r.label} actions={len(r.left.actions)} exit={r.left.exit_code}")
            for m in r.mismatches[:5]:
                idx = f"@{m.index}" if m.index is not None else ""
                print(f"    - {m.kind}{idx}: {m.detail}")
        print(json.dumps(payload, indent=2, sort_keys=True))

    return 0 if payload["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
