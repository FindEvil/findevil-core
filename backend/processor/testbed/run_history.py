"""Per-run folder helpers for the parser testbed (#427 / #476 / #477).

Ticket 1: resolve ``--run-dir`` under ``<results>/runs/``, normalize folder
sha tokens, and (for unit tests) point ``latest`` the same way the host script
does.

Ticket 2: append-only ``index.jsonl``, history-based comparison candidates,
and leak-checked index rows.
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from processor.testbed.leak_check import _PATHISH_RE

RUNS_SUBDIR = "runs"
LATEST_NAME = "latest"
LATEST_TXT_NAME = "latest.txt"
INDEX_FILENAME = "index.jsonl"

_HEX_RE = re.compile(r"^[0-9a-f]+$")

# Fixed keys only for testbed index rows (Spec v2 item 4 / #477).
INDEX_KEYS = (
    "timestamp",
    "sink",
    "cores",
    "repeats",
    "limit",
    "git_sha",
    "corpus_fp",
    "files",
    "failed",
    "successful",
    "folder",
)


class IndexLeakError(ValueError):
    """Raised when an index row contains a path-like string."""


def folder_git_sha(raw: str | None) -> str:
    """``GIT_SHA`` cut to 12 lowercase hex chars, else ``nogit``."""
    text = str(raw or "").strip().lower()
    if not text or not _HEX_RE.fullmatch(text):
        return "nogit"
    return text[:12]


def run_folder_basename(*, stamp: str, sink: str, git_sha: str | None) -> str:
    """``<YYYY-MM-DD_HHMMSS>_<sink>_<sha>`` (no ``runs/`` prefix)."""
    sha = folder_git_sha(git_sha)
    sink_token = str(sink or "dry").strip().lower() or "dry"
    return f"{stamp}_{sink_token}_{sha}"


def allocate_run_dir(
    results_root: Path,
    *,
    stamp: str,
    sink: str,
    git_sha: str | None = None,
) -> Path:
    """Create ``runs/<stamp>_<sink>_<sha>/`` with ``-2``, ``-3``, … on collision.

    Mirrors the host ``scripts/testbed`` mkdir loop (never reuses a folder).
    """
    root = results_root.resolve()
    runs = root / RUNS_SUBDIR
    runs.mkdir(parents=True, exist_ok=True)
    base = run_folder_basename(stamp=stamp, sink=sink, git_sha=git_sha)
    candidate = runs / base
    if not candidate.exists():
        candidate.mkdir(parents=True, exist_ok=False)
        return candidate
    suffix = 2
    while True:
        alt = runs / f"{base}-{suffix}"
        if not alt.exists():
            alt.mkdir(parents=True, exist_ok=False)
            return alt
        suffix += 1
        if suffix > 1000:
            raise RuntimeError("could not allocate unique testbed run folder")


def resolve_run_dir(results_root: Path, run_dir: str | None) -> Path | None:
    """Resolve ``--run-dir`` relative to ``results_root``.

    Unset / empty → ``None`` (flat layout, today's behaviour).
    Must be relative, must not contain ``..``, and must resolve inside
    ``<results_root>/runs/``.
    """
    raw = (run_dir or "").strip()
    if not raw:
        return None
    candidate = Path(raw)
    if candidate.is_absolute():
        raise ValueError("--run-dir must be a relative path under runs/ (absolute paths rejected)")
    if ".." in candidate.parts:
        raise ValueError("--run-dir must not contain '..'")
    root = results_root.resolve()
    runs = (root / RUNS_SUBDIR).resolve()
    resolved = (root / candidate).resolve()
    try:
        resolved.relative_to(runs)
    except ValueError as exc:
        raise ValueError(
            f"--run-dir must resolve inside <results-dir>/runs/ (got {raw!r})"
        ) from exc
    return resolved


def split_results_dirs(
    results_dir: Path,
    run_dir: str | None,
) -> tuple[Path, Path]:
    """Return ``(results_root, output_dir)``.

    Salt and pinned baselines stay at ``results_root``. Pass files, results
    JSON, scorecard, and run-log fallbacks use ``output_dir`` (the run folder
    when ``--run-dir`` is set, otherwise the root).
    """
    root = results_dir.resolve()
    root.mkdir(parents=True, exist_ok=True)
    out = resolve_run_dir(root, run_dir)
    if out is None:
        return root, root
    out.mkdir(parents=True, exist_ok=True)
    return root, out


def point_latest(results_root: Path, run_rel: str) -> Path:
    """Point ``latest`` at ``run_rel`` (``runs/<name>``), matching host rules.

    - If ``latest`` exists and is **not** a symlink → raise (refuse).
    - Else ``symlink`` to ``run_rel`` and remove stale ``latest.txt``.
    - If symlink fails → write ``latest.txt`` with ``run_rel``.
    """
    root = results_root.resolve()
    root.mkdir(parents=True, exist_ok=True)
    rel = run_rel.strip().replace("\\", "/")
    if not rel.startswith(f"{RUNS_SUBDIR}/"):
        raise ValueError(f"latest target must be under runs/ (got {rel!r})")
    if ".." in Path(rel).parts:
        raise ValueError("latest target must not contain '..'")

    link = root / LATEST_NAME
    if link.exists() and not link.is_symlink():
        raise FileExistsError(
            f"{link} exists and is not a symlink; refuse to replace a real directory/file"
        )

    try:
        if link.is_symlink() or link.exists():
            link.unlink()
        link.symlink_to(rel)
        txt = root / LATEST_TXT_NAME
        if txt.is_file():
            try:
                txt.unlink()
            except OSError:
                pass
        return link
    except OSError:
        pointer = root / LATEST_TXT_NAME
        pointer.write_text(rel + "\n", encoding="utf-8")
        return pointer


def read_latest_rel(results_root: Path) -> str | None:
    """Return ``runs/<name>`` from ``latest`` symlink or ``latest.txt``, if any."""
    root = results_root.resolve()
    link = root / LATEST_NAME
    if link.is_symlink():
        return os.path.normpath(os.readlink(link)).replace("\\", "/")
    txt = root / LATEST_TXT_NAME
    if txt.is_file():
        line = txt.read_text(encoding="utf-8").strip().splitlines()
        if line:
            return line[0].strip()
    return None


def index_timestamp_from_env() -> str:
    """``TESTBED_RUN_STAMP`` with ``TESTBED_RUN_TZ``, else local ISO with offset."""
    stamp = (os.environ.get("TESTBED_RUN_STAMP") or "").strip()
    tz = (os.environ.get("TESTBED_RUN_TZ") or "").strip()
    if stamp and tz:
        return f"{stamp}{tz}"
    if stamp:
        return stamp
    return datetime.now().astimezone().strftime("%Y-%m-%dT%H:%M:%S%z")


def _reject_pathish_strings(node: Any, *, path: str = "$") -> None:
    """Raise ``IndexLeakError`` if any string looks path-like (``_PATHISH_RE``)."""
    if isinstance(node, dict):
        for key, value in node.items():
            _reject_pathish_strings(value, path=f"{path}.{key}")
    elif isinstance(node, list):
        for i, value in enumerate(node):
            _reject_pathish_strings(value, path=f"{path}[{i}]")
    elif isinstance(node, str):
        if _PATHISH_RE.search(node):
            raise IndexLeakError(f"path-like string at {path}")


def build_index_row(
    *,
    sink: str,
    cores: list[int],
    repeats: int,
    limit: Optional[int],
    git_sha: Optional[str],
    corpus_fp: str,
    files: int,
    failed: int,
    successful: bool,
    folder: str,
    timestamp: Optional[str] = None,
) -> dict[str, Any]:
    """Build a fixed-key index row (content-free; caller leak-checks before write)."""
    return {
        "timestamp": timestamp or index_timestamp_from_env(),
        "sink": str(sink or "dry").strip().lower() or "dry",
        "cores": [int(c) for c in cores],
        "repeats": int(repeats),
        "limit": None if limit is None else int(limit),
        "git_sha": git_sha,
        "corpus_fp": str(corpus_fp or ""),
        "files": int(files),
        "failed": int(failed),
        "successful": bool(successful),
        "folder": str(folder).replace("\\", "/"),
    }


def append_index_row(results_root: Path, row: dict[str, Any]) -> Path:
    """Append one index line (single write + flush + fsync). Rejects path-like strings."""
    # Keep only fixed keys so accidental extras never land on disk.
    payload = {key: row.get(key) for key in INDEX_KEYS}
    _reject_pathish_strings(payload)
    root = results_root.resolve()
    root.mkdir(parents=True, exist_ok=True)
    path = root / INDEX_FILENAME
    line = json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n"
    with path.open("a", encoding="utf-8") as handle:
        handle.write(line)
        handle.flush()
        os.fsync(handle.fileno())
    return path


def read_index_rows(results_root: Path) -> list[dict[str, Any]]:
    """Read ``index.jsonl`` in append order; skip unparseable / torn lines."""
    path = results_root.resolve() / INDEX_FILENAME
    if not path.is_file():
        return []
    rows: list[dict[str, Any]] = []
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return []
    for line in text.splitlines():
        raw = line.strip()
        if not raw:
            continue
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict):
            rows.append(data)
    return rows


def iter_history_results(
    results_root: Path,
    *,
    sink: str,
    corpus_fp: str,
    exclude_folder: str | None = None,
):
    """Yield ``(index_row, results_or_None)`` newest-first for matching sink+corpus.

    Rows whose folder is missing ``testbed-results.json`` yield ``results_or_None``
    as ``None`` (callers skip them as candidates). ``exclude_folder`` skips the
    current run (``runs/<name>``).
    """
    from processor.testbed import RESULTS_FILENAME
    from processor.testbed.baseline import load_results_file

    root = results_root.resolve()
    sink_key = str(sink or "dry").strip().lower() or "dry"
    fp_key = str(corpus_fp or "")
    exclude = (exclude_folder or "").strip().replace("\\", "/") or None

    rows = read_index_rows(root)
    for row in reversed(rows):
        if not isinstance(row, dict):
            continue
        row_sink = str(row.get("sink") or "").strip().lower()
        if row_sink and row_sink != sink_key:
            continue
        if str(row.get("corpus_fp") or "") != fp_key:
            continue
        folder = str(row.get("folder") or "").replace("\\", "/")
        if not folder:
            continue
        if exclude and folder == exclude:
            continue
        data = load_results_file(root / folder / RESULTS_FILENAME)
        yield row, data
