"""Pinned baselines and successful-run selection for testbed scorecards (#373).

Baselines and history stay under the gitignored results directory only.
Filenames use sink + a corpus path fingerprint (never the path itself).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

_FP_RE = re.compile(r"^[0-9a-f]{8,64}$")


def corpus_fingerprint(
    corpus_dir: Path | None = None,
    *,
    explicit: str | None = None,
) -> str:
    """Stable content-free id for a corpus root (host path hash or env override)."""
    raw = (explicit or os.environ.get("TESTBED_CORPUS_FP") or "").strip().lower()
    if raw:
        if not _FP_RE.match(raw):
            raise ValueError("TESTBED_CORPUS_FP must be 8–64 lowercase hex characters")
        return raw[:16]
    if corpus_dir is None:
        raise ValueError("corpus directory is required to compute a corpus fingerprint")
    digest = hashlib.sha256(str(corpus_dir.resolve()).encode("utf-8")).hexdigest()
    return digest[:16]


def baseline_filename(*, sink: str, corpus_fp: str) -> str:
    sink_key = str(sink or "dry").strip().lower() or "dry"
    return f"testbed-baseline-{sink_key}-{corpus_fp}.json"


def baseline_path(results_dir: Path, *, sink: str, corpus_fp: str) -> Path:
    return results_dir / baseline_filename(sink=sink, corpus_fp=corpus_fp)


def is_successful_run(results: Optional[dict[str, Any]]) -> bool:
    """True when the run is eligible as a comparison point.

    A run is unsuccessful when any measured parser row has failures/partials
    or 0 records. Pure unsupported rows (no completed/partial/failed) are ignored.
    """
    if not isinstance(results, dict):
        return False
    summaries = results.get("summaries")
    if not isinstance(summaries, list) or not summaries:
        return False

    measured = False
    for row in summaries:
        if not isinstance(row, dict):
            continue
        completed = int(row.get("completed") or 0)
        partial = int(row.get("partial") or 0)
        failed = int(row.get("failed") or 0)
        unsupported = int(row.get("unsupported") or 0)
        records = int(row.get("records_out") or 0)
        if completed == 0 and partial == 0 and failed == 0:
            # Unsupported-only (or empty) row — not a measured parser outcome.
            if unsupported > 0:
                continue
            continue
        measured = True
        if failed > 0 or partial > 0:
            return False
        if records <= 0:
            return False
    return measured


def unsuccessful_skip_reason() -> str:
    """Content-free reason shown when a prior run is skipped."""
    return "failures or 0 records"


@dataclass(frozen=True)
class ComparisonRef:
    """Reference run chosen for a scorecard diff."""

    results: dict[str, Any]
    kind: str  # pinned_baseline | last_successful | previous_run
    generated_at: Optional[str]
    git_sha: Optional[str]
    skipped_unsuccessful: int = 0
    ignored_unreadable_pin: bool = False


def load_results_file(path: Path) -> Optional[dict[str, Any]]:
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if isinstance(data, dict) and data.get("summaries") is not None:
        return data
    return None


def load_baseline(
    results_dir: Path,
    *,
    sink: str,
    corpus_fp: str,
) -> Optional[dict[str, Any]]:
    return load_results_file(baseline_path(results_dir, sink=sink, corpus_fp=corpus_fp))


def save_baseline(
    results_dir: Path,
    results: dict[str, Any],
    *,
    sink: str,
    corpus_fp: str,
    baseline_source: Optional[dict[str, Any]] = None,
) -> Path:
    if not is_successful_run(results):
        raise ValueError(
            f"refusing to save baseline: run is not successful ({unsuccessful_skip_reason()})"
        )
    results_sink = str(results.get("sink") or sink).strip().lower()
    if results_sink and results_sink != str(sink).strip().lower():
        raise ValueError(
            f"refusing to save baseline: results sink {results_sink!r} "
            f"does not match requested sink {sink!r}"
        )
    path = baseline_path(results_dir, sink=sink, corpus_fp=corpus_fp)
    results_dir.mkdir(parents=True, exist_ok=True)
    # Write a copy without nested diffs so the pin stays a clean snapshot.
    snapshot = dict(results)
    snapshot["diff"] = None
    if baseline_source is not None:
        snapshot["baseline_source"] = baseline_source
    path.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")
    return path


def corpus_fp_for_run_folder(
    results_root: Path,
    run_folder_rel: str,
    *,
    explicit: Optional[str] = None,
) -> str:
    """Resolve corpus_fp for pinning a historical run (index row or ``TESTBED_CORPUS_FP``)."""
    from processor.testbed.run_history import read_index_rows

    if explicit:
        return corpus_fingerprint(explicit=explicit)
    env = (os.environ.get("TESTBED_CORPUS_FP") or "").strip().lower()
    if env:
        return corpus_fingerprint(explicit=env)
    folder_key = str(run_folder_rel or "").strip().replace("\\", "/")
    for row in reversed(read_index_rows(results_root)):
        if str(row.get("folder") or "").replace("\\", "/") == folder_key:
            fp = str(row.get("corpus_fp") or "").strip()
            if fp:
                return fp[:16] if _FP_RE.match(fp) else fp
    raise ValueError(
        "corpus fingerprint unknown for this run folder; set TESTBED_CORPUS_FP "
        "to the same value used when that run was indexed"
    )


def save_baseline_from_folder(
    results_root: Path,
    run_folder: str,
    *,
    sink: Optional[str] = None,
) -> Path:
    """Pin ``testbed-results.json`` from an existing run folder (#478 / Spec v2 §6)."""
    from processor.testbed import RESULTS_FILENAME
    from processor.testbed.run_history import resolve_run_dir

    root = results_root.resolve()
    resolved = resolve_run_dir(root, run_folder)
    if resolved is None:
        raise ValueError("--save-baseline-from must be a relative path under runs/")

    run_folder_rel = resolved.relative_to(root).as_posix()
    data = load_results_file(resolved / RESULTS_FILENAME)
    if data is None:
        raise FileNotFoundError(f"testbed-results.json not found in {run_folder_rel}")

    sink_key = str(sink or data.get("sink") or "dry").strip().lower() or "dry"
    corpus_fp = corpus_fp_for_run_folder(root, run_folder_rel)
    baseline_source = {
        "run_folder": run_folder_rel,
        "generated_at": data.get("generated_at"),
        "git_sha": data.get("git_sha"),
    }
    return save_baseline(
        root,
        data,
        sink=sink_key,
        corpus_fp=corpus_fp,
        baseline_source=baseline_source,
    )


def clear_baseline(
    results_dir: Path,
    *,
    sink: str,
    corpus_fp: str,
) -> bool:
    """Remove the pinned baseline for corpus+sink. Returns True if a file was removed."""
    path = baseline_path(results_dir, sink=sink, corpus_fp=corpus_fp)
    if not path.is_file():
        return False
    path.unlink()
    return True


def _candidate_runs(
    results_dir: Path,
    *,
    prefer_current: Optional[dict[str, Any]] = None,
    sink: Optional[str] = None,
    corpus_fp: Optional[str] = None,
    exclude_folder: Optional[str] = None,
    use_history: bool = False,
) -> list[tuple[dict[str, Any], Optional[bool]]]:
    """Newest-first candidates as ``(results, index_successful_or_None)``.

    When ``use_history`` is true, walk ``index.jsonl`` (same sink + corpus_fp,
    excluding the current folder) before the flat results files. Unsuccessful
    index rows that still have ``testbed-results.json`` are included so callers
    can count skips. Flat files are always appended as fallback.
    """
    from processor.testbed import PREVIOUS_RESULTS_FILENAME, RESULTS_FILENAME
    from processor.testbed.run_history import iter_history_results

    out: list[tuple[dict[str, Any], Optional[bool]]] = []
    seen: set[str] = set()

    def _add(
        data: Optional[dict[str, Any]],
        *,
        index_successful: Optional[bool],
    ) -> None:
        if not data:
            return
        key = str(data.get("generated_at") or "") + "|" + str(data.get("git_sha") or "")
        if key in seen:
            return
        seen.add(key)
        out.append((data, index_successful))

    _add(prefer_current, index_successful=None)

    if use_history and sink is not None and corpus_fp is not None:
        for row, data in iter_history_results(
            results_dir,
            sink=sink,
            corpus_fp=corpus_fp,
            exclude_folder=exclude_folder,
        ):
            if data is None:
                # Folder missing results — not a candidate (Spec: must contain JSON).
                continue
            _add(data, index_successful=bool(row.get("successful")))

    _add(load_results_file(results_dir / RESULTS_FILENAME), index_successful=None)
    _add(
        load_results_file(results_dir / PREVIOUS_RESULTS_FILENAME),
        index_successful=None,
    )
    return out


def _sink_matches(candidate: dict[str, Any], sink: str) -> bool:
    cand_sink = str(candidate.get("sink") or sink).strip().lower()
    return not cand_sink or cand_sink == str(sink).strip().lower()


def _is_successful_candidate(
    candidate: dict[str, Any],
    index_successful: Optional[bool],
) -> bool:
    """Prefer index ``successful`` when present, else ``is_successful_run``."""
    if index_successful is not None:
        return bool(index_successful)
    return is_successful_run(candidate)


def select_comparison_ref(
    results_dir: Path,
    *,
    sink: str,
    corpus_fp: str,
    prefer_current: Optional[dict[str, Any]] = None,
    exclude_folder: Optional[str] = None,
    use_history: bool = False,
) -> tuple[Optional[ComparisonRef], int, bool]:
    """Pick pinned baseline, else last successful run.

    Returns ``(ref, skipped_unsuccessful_count, ignored_unreadable_pin)``.
    """
    skipped = 0
    ignored_unreadable_pin = False

    pin_path = baseline_path(results_dir, sink=sink, corpus_fp=corpus_fp)
    if pin_path.is_file():
        pinned = load_results_file(pin_path)
        if pinned is None:
            # Present but unreadable / missing summaries — do not use as a pin.
            ignored_unreadable_pin = True
        elif is_successful_run(pinned):
            return (
                ComparisonRef(
                    results=pinned,
                    kind="pinned_baseline",
                    generated_at=pinned.get("generated_at"),
                    git_sha=pinned.get("git_sha"),
                    skipped_unsuccessful=0,
                    ignored_unreadable_pin=False,
                ),
                0,
                False,
            )
        else:
            # Stale pin that is no longer successful — skip and fall through.
            skipped += 1

    for candidate, index_ok in _candidate_runs(
        results_dir,
        prefer_current=prefer_current,
        sink=sink,
        corpus_fp=corpus_fp,
        exclude_folder=exclude_folder,
        use_history=use_history,
    ):
        if not _sink_matches(candidate, sink):
            continue
        if _is_successful_candidate(candidate, index_ok):
            return (
                ComparisonRef(
                    results=candidate,
                    kind="last_successful",
                    generated_at=candidate.get("generated_at"),
                    git_sha=candidate.get("git_sha"),
                    skipped_unsuccessful=skipped,
                    ignored_unreadable_pin=ignored_unreadable_pin,
                ),
                skipped,
                ignored_unreadable_pin,
            )
        skipped += 1

    return None, skipped, ignored_unreadable_pin


def select_previous_run_ref(
    results_dir: Path,
    *,
    sink: str,
    corpus_fp: str = "",
    prefer_current: Optional[dict[str, Any]] = None,
    exclude_folder: Optional[str] = None,
    use_history: bool = False,
) -> tuple[Optional[ComparisonRef], int]:
    """Last successful chronological run (for optional --compare-previous)."""
    skipped = 0
    for candidate, index_ok in _candidate_runs(
        results_dir,
        prefer_current=prefer_current,
        sink=sink,
        corpus_fp=corpus_fp,
        exclude_folder=exclude_folder,
        use_history=use_history,
    ):
        if not _sink_matches(candidate, sink):
            continue
        if _is_successful_candidate(candidate, index_ok):
            return (
                ComparisonRef(
                    results=candidate,
                    kind="previous_run",
                    generated_at=candidate.get("generated_at"),
                    git_sha=candidate.get("git_sha"),
                    skipped_unsuccessful=skipped,
                ),
                skipped,
            )
        skipped += 1
    return None, skipped


def rotate_previous_if_successful(results_dir: Path) -> None:
    """Copy current results to previous only when the current run is successful."""
    from processor.testbed import PREVIOUS_RESULTS_FILENAME, RESULTS_FILENAME

    current = results_dir / RESULTS_FILENAME
    previous = results_dir / PREVIOUS_RESULTS_FILENAME
    data = load_results_file(current)
    if data is None:
        return
    if not is_successful_run(data):
        return
    shutil.copy2(current, previous)
