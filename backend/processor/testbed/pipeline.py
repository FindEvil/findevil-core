"""End-to-end testbed run: inventory → parse → summarize → leak-check → write."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from processor.testbed import (
    DEFAULT_CORES_SPEC,
    DEFAULT_SINK,
    DEFAULT_TIMING_REPEATS,
    HASH_ALGORITHM,
    PASS_FILENAME_TEMPLATE,
    PREVIOUS_RESULTS_FILENAME,
    RESULTS_FILENAME,
    SCHEMA_VERSION,
    SCORECARD_FILENAME,
    SPEED_REGRESSION_THRESHOLD,
)
from processor.testbed.baseline import (
    clear_baseline,
    corpus_fingerprint,
    is_successful_run,
    load_results_file,
    rotate_previous_if_successful,
    save_baseline,
    save_baseline_from_folder,
    select_comparison_ref,
    select_previous_run_ref,
    unsuccessful_skip_reason,
)
from processor.testbed.cores import (
    cores_for_parser,
    machine_core_count,
    parse_cores_spec,
    parser_parallel_mode,
    skipped_cores_for_parser,
)
from processor.testbed.diff import build_diff
from processor.testbed.hash_id import file_id_for_path, load_or_create_salt
from processor.testbed.inventory import inventory_corpus, primary_parser
from processor.testbed.leak_check import LeakCheckError, leak_check
from processor.testbed.mft_backends import expand_testbed_parsers
from processor.testbed.progress import ProgressReporter
from processor.testbed.run_history import (
    IndexLeakError,
    append_index_row,
    build_index_row,
    split_results_dirs,
)
from processor.testbed.runner import make_work_root, resolve_sink, run_one
from processor.testbed.sanitize import sanitize_failure_text
from processor.testbed.scorecard import render_scorecard
from processor.testbed.stages import format_stages_console_line
from processor.testbed.stats import build_clusters, build_speedups, build_summaries
from processor.testbed.types import implied_detected_type

ProgressCb = Optional[Callable[[str], None]]


def _iso_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _git_sha() -> Optional[str]:
    env = os.environ.get("GIT_SHA") or os.environ.get("SENTRY_RELEASE")
    if env and len(env) >= 7:
        return env[:40]
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--short=12", "HEAD"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        ).strip()
        return out or None
    except (OSError, subprocess.SubprocessError):
        return None


def load_previous_results(results_dir: Path) -> Optional[dict[str, Any]]:
    """Load the newest on-disk results file (may be unsuccessful — callers filter)."""
    for name in (RESULTS_FILENAME, PREVIOUS_RESULTS_FILENAME):
        data = load_results_file(results_dir / name)
        if data is not None:
            return data
    return None


def _comparison_meta(
    ref: Any,
    skipped: int,
    *,
    ignored_unreadable_pin: bool = False,
) -> dict[str, Any]:
    skipped_n = int((getattr(ref, "skipped_unsuccessful", 0) if ref is not None else 0) or skipped)
    ignored = bool(
        ignored_unreadable_pin
        or (getattr(ref, "ignored_unreadable_pin", False) if ref is not None else False)
    )
    meta = {
        "kind": None if ref is None else ref.kind,
        "generated_at": None if ref is None else ref.generated_at,
        "git_sha": None if ref is None else ref.git_sha,
        "skipped_unsuccessful": skipped_n,
        "skip_reason": unsuccessful_skip_reason() if skipped_n else None,
        "ignored_unreadable_pin": ignored,
    }
    return meta


def _pass_path(results_dir: Path, cores: int) -> Path:
    return results_dir / PASS_FILENAME_TEMPLATE.format(cores=cores)


def _load_pass_files(
    results_dir: Path,
) -> tuple[list[dict[str, Any]], dict[str, Any], list[dict[str, Any]]]:
    files: list[dict[str, Any]] = []
    meta: dict[str, Any] = {}
    skipped: list[dict[str, Any]] = []
    skipped_seen: set[tuple[Any, Any, Any]] = set()
    for path in sorted(results_dir.glob("testbed-pass-*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        for row in data.get("files") or []:
            if isinstance(row, dict):
                files.append(row)
        for row in data.get("skipped") or []:
            if not isinstance(row, dict):
                continue
            key = (row.get("detected_type"), row.get("parser"), row.get("cores"))
            if key in skipped_seen:
                continue
            skipped_seen.add(key)
            skipped.append(row)
        for key in (
            "corpus_file_count",
            "machine_cores",
            "timing_repeats",
            "warmup",
            "git_sha",
            "sink",
            "limit",
        ):
            if key in data and key not in meta:
                meta[key] = data[key]
        if "core_counts" in data:
            prev = set(meta.get("core_counts") or [])
            prev.update(int(c) for c in (data.get("core_counts") or []))
            meta["core_counts"] = sorted(prev)
        if "pass_cores" in data:
            prev = set(meta.get("core_counts") or [])
            prev.add(int(data["pass_cores"]))
            meta["core_counts"] = sorted(prev)
    return files, meta, skipped


def _run_folder_rel(results_root: Path, output_dir: Path) -> Optional[str]:
    """Return ``runs/<name>`` when output is under the results root, else None."""
    if output_dir.resolve() == results_root.resolve():
        return None
    try:
        return str(output_dir.resolve().relative_to(results_root.resolve())).replace("\\", "/")
    except ValueError:
        return None


def finalize_passes(
    *,
    results_dir: Path,
    progress: ProgressCb = None,
    corpus_dir: Optional[Path] = None,
    save_baseline_flag: bool = False,
    compare_previous: bool = False,
    run_dir: Optional[str] = None,
) -> dict[str, Any]:
    """Merge ``testbed-pass-*.json`` from host docker --cpus loops into final results."""
    results_root, output_dir = split_results_dirs(results_dir, run_dir)

    file_results, meta, skipped = _load_pass_files(output_dir)
    pass_glob = sorted(output_dir.glob("testbed-pass-*.json"))
    if not pass_glob:
        raise FileNotFoundError(f"No testbed-pass-*.json files found under {output_dir}")
    corpus_seen = int(meta.get("corpus_file_count") or 0)
    if not file_results and corpus_seen == 0:
        raise ValueError(
            f"testbed-pass-*.json under {output_dir} contain 0 file rows "
            f"and corpus_file_count=0. Refusing to finalize an empty corpus pass — "
            "fix corpus staging/mount first."
        )

    run_folder = _run_folder_rel(results_root, output_dir)
    use_history = bool(run_folder)
    # Flat mode: prefer on-disk current. Run-dir mode: history supplies candidates
    # (Spec v2 item 5); do not treat stale flat root JSON as prefer_current.
    prefer_current: Optional[dict[str, Any]] = None
    if not use_history:
        prefer_current = load_results_file(results_root / RESULTS_FILENAME)
    machine = int(meta.get("machine_cores") or machine_core_count())
    core_counts = list(
        meta.get("core_counts") or sorted({int(r.get("cores") or 1) for r in file_results})
    )
    timing_repeats = int(meta.get("timing_repeats") or DEFAULT_TIMING_REPEATS)
    warmup = bool(meta.get("warmup", True))
    corpus_file_count = int(
        meta.get("corpus_file_count") or len({r.get("file_id") for r in file_results})
    )
    sink = str(meta.get("sink") or resolve_sink())
    corpus_fp = corpus_fingerprint(corpus_dir)
    limit_raw = meta.get("limit")
    limit_val: Optional[int]
    if limit_raw is None:
        limit_val = None
    else:
        try:
            limit_val = int(limit_raw)
        except (TypeError, ValueError):
            limit_val = None

    return _finalize_payload(
        file_results=file_results,
        results_root=results_root,
        output_dir=output_dir,
        prefer_current=prefer_current,
        machine_cores=machine,
        core_counts=core_counts,
        timing_repeats=timing_repeats,
        warmup=warmup,
        corpus_file_count=corpus_file_count,
        git_sha=meta.get("git_sha") or _git_sha(),
        progress=progress,
        sink=sink,
        skipped=skipped,
        corpus_fp=corpus_fp,
        save_baseline_flag=save_baseline_flag,
        compare_previous=compare_previous,
        skip_rotate=bool(run_dir),
        run_folder=run_folder,
        use_history=use_history,
        limit=limit_val,
    )


def _build_skipped_rows(
    *,
    items: list[Any],
    plan: list[int],
) -> list[dict[str, Any]]:
    """Explicit scorecard rows for core counts a parser does not measure."""
    seen: set[tuple[Optional[str], Optional[str], int]] = set()
    rows: list[dict[str, Any]] = []
    for item in items:
        routed = primary_parser(item.decision)
        detected = item.decision.detected_type
        for parser_name in expand_testbed_parsers(routed):
            if detected is None and parser_name:
                detected = implied_detected_type(parser_name) or detected
            for cores in skipped_cores_for_parser(parser_name, plan):
                key = (detected, parser_name, cores)
                if key in seen:
                    continue
                seen.add(key)
                rows.append(
                    {
                        "detected_type": detected,
                        "parser": parser_name,
                        "cores": cores,
                        "parallel_mode": parser_parallel_mode(parser_name),
                        "reason": "single_core_only",
                        "label": "skipped (single-core only)",
                    }
                )
    return sorted(rows, key=lambda r: (r.get("parser") or "", int(r.get("cores") or 0)))


def _finalize_payload(
    *,
    file_results: list[dict[str, Any]],
    results_root: Path,
    output_dir: Path,
    prefer_current: Optional[dict[str, Any]],
    machine_cores: int,
    core_counts: list[int],
    timing_repeats: int,
    warmup: bool,
    corpus_file_count: int,
    git_sha: Optional[str],
    progress: ProgressCb = None,
    sink: str = DEFAULT_SINK,
    skipped: Optional[list[dict[str, Any]]] = None,
    corpus_fp: str = "",
    save_baseline_flag: bool = False,
    compare_previous: bool = False,
    skip_rotate: bool = False,
    run_folder: Optional[str] = None,
    use_history: bool = False,
    limit: Optional[int] = None,
) -> dict[str, Any]:
    summaries = build_summaries(file_results)
    speedups = build_speedups(summaries)
    clusters = build_clusters(file_results)

    # Baselines at results root; history (+ flat fallback) when --run-dir (#477).
    primary_ref, primary_skipped, ignored_pin = select_comparison_ref(
        results_root,
        sink=sink,
        corpus_fp=corpus_fp,
        prefer_current=prefer_current,
        exclude_folder=run_folder,
        use_history=use_history,
    )
    previous_payload = primary_ref.results if primary_ref else None
    diff = build_diff(summaries, previous_payload, threshold=SPEED_REGRESSION_THRESHOLD)
    comparison_meta = _comparison_meta(
        primary_ref, primary_skipped, ignored_unreadable_pin=ignored_pin
    )

    diff_previous_payload: Optional[dict[str, Any]] = None
    previous_meta: Optional[dict[str, Any]] = None
    if compare_previous:
        prev_ref, prev_skipped = select_previous_run_ref(
            results_root,
            sink=sink,
            corpus_fp=corpus_fp,
            prefer_current=prefer_current,
            exclude_folder=run_folder,
            use_history=use_history,
        )
        # Avoid duplicating the same reference (e.g. pin is still the only prior run).
        if (
            prev_ref is not None
            and primary_ref is not None
            and prev_ref.generated_at == primary_ref.generated_at
        ):
            previous_meta = None
            diff_previous_payload = None
        elif prev_ref is not None:
            diff_previous_payload = build_diff(
                summaries, prev_ref.results, threshold=SPEED_REGRESSION_THRESHOLD
            )
            previous_meta = _comparison_meta(prev_ref, prev_skipped)
        else:
            previous_meta = _comparison_meta(None, prev_skipped)
            diff_previous_payload = None

    payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": _iso_now(),
        "git_sha": git_sha,
        "hash_algorithm": HASH_ALGORITHM,
        "speed_regression_threshold": SPEED_REGRESSION_THRESHOLD,
        "machine_cores": machine_cores,
        "core_counts": core_counts,
        "timing_repeats": timing_repeats,
        "warmup": warmup,
        "sink": sink,
        "corpus_file_count": corpus_file_count,
        "files": file_results,
        "summaries": summaries,
        "speedups": speedups,
        "clusters": clusters,
        "skipped": list(skipped or []),
        "diff": diff,
    }

    # Re-scrub failure text so a parser that stuffed a traceback into the
    # exception message cannot block finalize (owner dry cores=1 regression).
    for row in file_results:
        if isinstance(row, dict) and row.get("failure_detail"):
            row["failure_detail"] = sanitize_failure_text(str(row.get("failure_detail") or ""))
        if isinstance(row, dict) and row.get("sanitized_stderr_tail"):
            row["sanitized_stderr_tail"] = sanitize_failure_text(
                str(row.get("sanitized_stderr_tail") or "")
            )
    for cluster in clusters:
        if isinstance(cluster, dict) and cluster.get("failure_detail"):
            cluster["failure_detail"] = sanitize_failure_text(
                str(cluster.get("failure_detail") or "")
            )
        if isinstance(cluster, dict) and cluster.get("sanitized_stderr_tail"):
            cluster["sanitized_stderr_tail"] = sanitize_failure_text(
                str(cluster.get("sanitized_stderr_tail") or "")
            )

    leak_check(payload)

    # Flat mode: promote prior successful current → previous. Run-dir mode skips
    # rotate (each run keeps its own results.json; history compare is #477).
    if not skip_rotate:
        rotate_previous_if_successful(results_root)
    results_path = output_dir / RESULTS_FILENAME
    results_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    scorecard = render_scorecard(
        payload,
        comparison=comparison_meta,
        diff_previous=diff_previous_payload,
        previous_comparison=previous_meta,
    )
    scorecard_path = output_dir / SCORECARD_FILENAME
    scorecard_path.write_text(scorecard, encoding="utf-8")

    # A2: one content-free stages line per summary row (ms + %, or "—" when null).
    for summary in summaries:
        line = format_stages_console_line(summary)
        if progress:
            progress(line)
        _mirror_run_log(output_dir, line)

    # Spec v2 item 4 / #477: append one index row per finished run folder.
    if run_folder:
        failed_n = sum(
            1 for f in file_results if isinstance(f, dict) and f.get("status") == "FAILED"
        )
        index_row = build_index_row(
            sink=sink,
            cores=list(core_counts),
            repeats=timing_repeats,
            limit=limit,
            git_sha=git_sha,
            corpus_fp=corpus_fp,
            files=corpus_file_count,
            failed=failed_n,
            successful=is_successful_run(payload),
            folder=run_folder,
        )
        try:
            append_index_row(results_root, index_row)
        except IndexLeakError:
            raise

    if save_baseline_flag:
        if not is_successful_run(payload):
            raise ValueError(
                "refusing --save-baseline: this run is not successful "
                f"({unsuccessful_skip_reason()})"
            )
        baseline_source = None
        if run_folder:
            baseline_source = {
                "run_folder": run_folder,
                "generated_at": payload.get("generated_at"),
                "git_sha": payload.get("git_sha"),
            }
        path = save_baseline(
            results_root,
            payload,
            sink=sink,
            corpus_fp=corpus_fp,
            baseline_source=baseline_source,
        )
        if progress:
            progress(f"Pinned baseline: {path.name}")

    # Spec v2 / #476: keep pass JSON after finalize (no automatic deletion).

    if progress:
        progress(f"Wrote {results_path.name} and {scorecard_path.name}")

    return payload


def _mirror_run_log(results_dir: Path, message: str) -> None:
    """Append a line to the active run log when one is configured (A2)."""
    env = (os.environ.get("TESTBED_RUN_LOG") or "").strip()
    path = Path(env) if env else None
    if path is None:
        # Prefer the newest testbed-run-*.log in this results / run dir.
        candidates = sorted(results_dir.glob("testbed-run-*.log"))
        path = candidates[-1] if candidates else None
    if path is None:
        return
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(message.rstrip("\n") + "\n")
    except OSError:
        return


def run_testbed(
    *,
    corpus_dir: Path,
    results_dir: Path,
    limit: Optional[int] = None,
    progress: ProgressCb = None,
    cores_spec: str = DEFAULT_CORES_SPEC,
    core_counts: Optional[list[int]] = None,
    timing_repeats: int = DEFAULT_TIMING_REPEATS,
    warmup: bool = True,
    accumulate: bool = False,
    finalize_only: bool = False,
    quiet: bool = False,
    save_baseline_flag: bool = False,
    compare_previous: bool = False,
    clear_baseline_flag: bool = False,
    run_dir: Optional[str] = None,
    save_baseline_from: Optional[str] = None,
) -> dict[str, Any]:
    results_root, output_dir = split_results_dirs(results_dir, run_dir)
    use_run_dir = output_dir != results_root

    sink = resolve_sink()

    def _fp(for_corpus: Optional[Path] = corpus_dir) -> str:
        usable = for_corpus if for_corpus is not None and Path(for_corpus).is_dir() else None
        return corpus_fingerprint(usable)

    if save_baseline_from:
        if save_baseline_flag or clear_baseline_flag or accumulate or finalize_only:
            raise ValueError(
                "--save-baseline-from cannot be combined with parsing or other baseline flags"
            )
        path = save_baseline_from_folder(results_root, save_baseline_from, sink=sink)
        return {
            "schema_version": SCHEMA_VERSION,
            "save_baseline_from": True,
            "pinned_baseline": path.name,
            "sink": sink,
            "corpus_file_count": 0,
            "files": [],
            "clusters": [],
            "diff": None,
        }

    if clear_baseline_flag:
        removed = clear_baseline(results_root, sink=sink, corpus_fp=_fp())
        return {
            "schema_version": SCHEMA_VERSION,
            "cleared_baseline": removed,
            "sink": sink,
            "corpus_file_count": 0,
            "files": [],
            "clusters": [],
            "diff": None,
        }

    if finalize_only:
        return finalize_passes(
            results_dir=results_root,
            progress=progress,
            corpus_dir=corpus_dir if corpus_dir and Path(corpus_dir).is_dir() else None,
            save_baseline_flag=save_baseline_flag,
            compare_previous=compare_previous,
            run_dir=run_dir,
        )

    corpus_dir = corpus_dir.resolve()
    corpus_fp = _fp(corpus_dir)
    machine = machine_core_count()
    plan = (
        core_counts
        if core_counts is not None
        else parse_cores_spec(cores_spec, machine_cores=machine)
    )
    repeats = max(1, int(timing_repeats))

    items = inventory_corpus(corpus_dir)
    if limit is not None and limit >= 0:
        items = items[:limit]

    # Salt stays at the results root so file ids are stable across run folders.
    salt = load_or_create_salt(results_root)
    skipped_rows = _build_skipped_rows(items=items, plan=plan)

    # Prefer the on-disk current results as the comparison candidate (filtered later).
    # Run-dir mode uses history inside select_* (#477); flat mode keeps today's files.
    prefer_current: Optional[dict[str, Any]] = None
    if not accumulate and not use_run_dir:
        prefer_current = load_results_file(results_root / RESULTS_FILENAME)
        if prefer_current is None:
            prefer_current = load_previous_results(results_root)

    # (item, logical_parser_name, cores)
    scheduled: list[tuple[Any, Optional[str], int]] = []
    for item in items:
        routed = primary_parser(item.decision)
        for parser_name in expand_testbed_parsers(routed):
            for cores in cores_for_parser(parser_name, plan):
                scheduled.append((item, parser_name, cores))
    total_steps = len(scheduled)

    work_root = make_work_root()
    file_results: list[dict[str, Any]] = []
    reporter: Optional[ProgressReporter] = None
    try:
        reporter = ProgressReporter(
            results_dir=output_dir,
            total_steps=total_steps,
            quiet=quiet,
        )

        # Keep legacy progress callback for high-level banners.
        def _banner(message: str) -> None:
            reporter.header(message)
            if progress:
                progress(message)

        if not items:
            # Empty inventory is the Docker symlink/mount bug (0 readable files).
            # Do not confuse this with a multi-only pass that skips single-core
            # parsers (items > 0, scheduled == 0) — that is a normal host-smoke path.
            raise ValueError(
                f"Starting pass: 0 file-steps under {corpus_dir} (0 readable files). "
                "The corpus mount has no readable files (common cause: absolute "
                "symlinks to a sibling blobs/ dir that are invisible inside Docker). "
                "Re-stage with hardlinks or ./scripts/fetch-testbed-public-samples --copy."
            )

        _banner(
            f"Starting pass: {total_steps} file-steps, "
            f"cores={plan} machine={machine} repeats={repeats} "
            f"warmup={warmup} sink={sink}"
        )
        if reporter.log_path:
            _banner(f"Run log: {reporter.log_path.name}")

        for index, (item, parser_name, cores) in enumerate(scheduled, start=1):
            file_id = file_id_for_path(item.path, salt)
            attempts_seen = {"n": 0}

            def on_attempt(
                *,
                kind: str,
                attempt: int,
                attempts: int,
                row: dict[str, Any],
                file_id: str = file_id,
                _parser: Optional[str] = parser_name,
                _cores: int = cores,
                _index: int = index,
            ) -> None:
                assert reporter is not None
                attempts_seen["n"] += 1
                stages = row.get("stages")
                reporter.step_line(
                    cores=_cores,
                    parser=_parser,
                    file_index=_index,
                    file_total=total_steps,
                    file_id=file_id,
                    kind=kind,
                    attempt=attempt,
                    attempts=attempts,
                    seconds=float(row.get("wall_time_ms") or 0.0) / 1000.0,
                    records=int(row.get("records_out") or 0),
                    status=str(row.get("status") or ""),
                    stages=stages if isinstance(stages, dict) else None,
                )

            row = run_one(
                item,
                salt=salt,
                work_root=work_root,
                cores=cores,
                timing_repeats=repeats,
                warmup=warmup,
                parser_name=parser_name,
                on_attempt=on_attempt,
            )
            # Unsupported / pre-parse failures never enter the parse loop.
            if attempts_seen["n"] == 0:
                stages = row.get("stages")
                reporter.step_line(
                    cores=cores,
                    parser=parser_name,
                    file_index=index,
                    file_total=total_steps,
                    file_id=file_id,
                    kind="repeat",
                    attempt=1,
                    attempts=1,
                    seconds=float(row.get("wall_time_ms") or 0.0) / 1000.0,
                    records=int(row.get("records_out") or 0),
                    status=str(row.get("status") or ""),
                    stages=stages if isinstance(stages, dict) else None,
                )

            reporter.after_file(row)
            file_results.append(row)

        reporter.footer()
        run_log_name = reporter.log_path.name
    finally:
        if reporter is not None:
            reporter.close()
        shutil.rmtree(work_root, ignore_errors=True)

    if accumulate:
        # Host docker --cpus loop: write this pass only; finalize later.
        pass_cores = plan[0] if len(plan) == 1 else max(plan)
        # Prefer explicit single-core pass from env
        env_pass = os.environ.get("TESTBED_PASS_CORES", "").strip()
        if env_pass.isdigit():
            pass_cores = int(env_pass)

        pass_payload = {
            "schema_version": SCHEMA_VERSION,
            "generated_at": _iso_now(),
            "git_sha": _git_sha(),
            "machine_cores": machine,
            "core_counts": plan,
            "timing_repeats": repeats,
            "warmup": warmup,
            "sink": sink,
            "corpus_file_count": len(items),
            "pass_cores": pass_cores,
            "limit": limit,
            "files": file_results,
            "skipped": skipped_rows,
            "run_log": run_log_name,
        }
        path = _pass_path(output_dir, pass_cores)
        path.write_text(json.dumps(pass_payload, indent=2) + "\n", encoding="utf-8")
        if progress:
            progress(f"Wrote accumulate pass {path.name} ({len(file_results)} rows)")
        return pass_payload

    run_folder = _run_folder_rel(results_root, output_dir)
    payload = _finalize_payload(
        file_results=file_results,
        results_root=results_root,
        output_dir=output_dir,
        prefer_current=prefer_current,
        machine_cores=machine,
        core_counts=plan,
        timing_repeats=repeats,
        warmup=warmup,
        corpus_file_count=len(items),
        git_sha=_git_sha(),
        progress=progress,
        sink=sink,
        skipped=skipped_rows,
        corpus_fp=corpus_fp,
        save_baseline_flag=save_baseline_flag,
        compare_previous=compare_previous,
        skip_rotate=use_run_dir,
        run_folder=run_folder,
        use_history=use_run_dir,
        limit=limit,
    )
    payload["run_log"] = run_log_name
    return payload


def run_testbed_safe(
    *,
    corpus_dir: Path,
    results_dir: Path,
    limit: Optional[int] = None,
    progress: ProgressCb = None,
    cores_spec: str = DEFAULT_CORES_SPEC,
    core_counts: Optional[list[int]] = None,
    timing_repeats: int = DEFAULT_TIMING_REPEATS,
    warmup: bool = True,
    accumulate: bool = False,
    finalize_only: bool = False,
    quiet: bool = False,
    save_baseline_flag: bool = False,
    compare_previous: bool = False,
    clear_baseline_flag: bool = False,
    run_dir: Optional[str] = None,
    save_baseline_from: Optional[str] = None,
) -> tuple[int, str]:
    """CLI-friendly wrapper: return (exit_code, message)."""
    try:
        payload = run_testbed(
            corpus_dir=corpus_dir,
            results_dir=results_dir,
            limit=limit,
            progress=progress,
            cores_spec=cores_spec,
            core_counts=core_counts,
            timing_repeats=timing_repeats,
            warmup=warmup,
            accumulate=accumulate,
            finalize_only=finalize_only,
            quiet=quiet,
            save_baseline_flag=save_baseline_flag,
            compare_previous=compare_previous,
            clear_baseline_flag=clear_baseline_flag,
            run_dir=run_dir,
            save_baseline_from=save_baseline_from,
        )
    except LeakCheckError as exc:
        return 2, f"Leak check failed: {exc}"
    except IndexLeakError as exc:
        return 2, f"Index leak check failed: {exc}"
    except FileNotFoundError as exc:
        return 1, str(exc)
    except ValueError as exc:
        return 1, str(exc)
    except OSError as exc:
        return 1, f"I/O error: {exc}"

    if clear_baseline_flag:
        if payload.get("cleared_baseline"):
            return 0, f"Cleared pinned baseline for sink={payload.get('sink')}"
        return 0, f"No pinned baseline to clear for sink={payload.get('sink')}"

    if payload.get("save_baseline_from"):
        return (
            0,
            f"Pinned baseline from run folder: {payload.get('pinned_baseline')}",
        )

    run_log = payload.get("run_log") or ""
    log_suffix = f" log={run_log}" if run_log else ""

    if accumulate:
        n = len(payload.get("files") or [])
        return (
            0,
            f"Accumulate pass written. rows={n} cores={payload.get('pass_cores')}{log_suffix}",
        )

    failed = sum(1 for f in payload.get("files") or [] if f.get("status") == "FAILED")
    clusters = len(payload.get("clusters") or [])
    regress = 0
    diff = payload.get("diff") or {}
    for row in diff.get("parsers") or []:
        if row.get("speed_regression"):
            regress += 1
    msg = (
        f"Done. files={payload.get('corpus_file_count')} failed={failed} "
        f"clusters={clusters} speed_regressions={regress} "
        f"cores={payload.get('core_counts')} machine_cores={payload.get('machine_cores')}"
        f"{log_suffix}"
    )
    code = 0
    if failed or regress:
        code = 3
    return code, msg
