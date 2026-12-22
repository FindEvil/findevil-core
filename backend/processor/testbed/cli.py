"""Argument parsing for ``python -m processor.testbed`` / manage.py testbed."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from processor.testbed import DEFAULT_CORES_SPEC, DEFAULT_SINK, DEFAULT_TIMING_REPEATS
from processor.testbed.pipeline import run_testbed_safe
from processor.testbed.runner import resolve_sink


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="testbed",
        description=(
            "Mass-test Find Evil Core artifact parsers against a private corpus. "
            "Output is content-free (salted hashes only). "
            "Supports fair single- vs multi-core timing via --cores."
        ),
    )
    parser.add_argument(
        "--corpus",
        default=os.environ.get("TESTBED_CORPUS", "/corpus"),
        help="Corpus root inside the container (default: $TESTBED_CORPUS or /corpus)",
    )
    parser.add_argument(
        "--results-dir",
        default=os.environ.get("TESTBED_RESULTS_DIR", "/results"),
        help="Directory for testbed-results.json and scorecard (default: /results)",
    )
    parser.add_argument(
        "--run-dir",
        default=os.environ.get("TESTBED_RUN_DIR") or None,
        help=(
            "Optional relative run folder under <results-dir>/runs/ "
            "(e.g. runs/2026-12-13_120000_dry_abc1234deadb). "
            "Unset keeps today's flat layout. Salt and pinned baselines stay at "
            "the results root."
        ),
    )
    parser.add_argument(
        "--cores",
        default=os.environ.get("TESTBED_CORES", DEFAULT_CORES_SPEC),
        help=(
            "Comma-separated core counts to measure, e.g. 1,4 or 1,all "
            f"(default: {DEFAULT_CORES_SPEC}). "
            "Single-core-only parsers run once at 1 core and are not faked at N."
        ),
    )
    parser.add_argument(
        "--repeats",
        type=int,
        default=int(os.environ.get("TESTBED_REPEATS", str(DEFAULT_TIMING_REPEATS))),
        help=f"Timed repeats per file/core; median is recorded (default: {DEFAULT_TIMING_REPEATS})",
    )
    parser.add_argument(
        "--no-warmup",
        action="store_true",
        help="Skip the unmeasured warm-up parse (tests / debugging)",
    )
    parser.add_argument(
        "--accumulate",
        action="store_true",
        help=(
            "Write testbed-pass-<N>.json for this core pass only "
            "(used by scripts/testbed with docker --cpus per pass)"
        ),
    )
    parser.add_argument(
        "--finalize-only",
        action="store_true",
        help="Merge testbed-pass-*.json into final results + scorecard",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Optional cap on number of files (for smoke tests)",
    )
    parser.add_argument(
        "--sink",
        default=os.environ.get("TESTBED_SINK", DEFAULT_SINK),
        help=(
            "Indexing sink: dry (fake ES count sink, default) or "
            "es-local (real Elasticsearch on an internal compose network)"
        ),
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress progress lines",
    )
    parser.add_argument(
        "--save-baseline",
        action="store_true",
        help=(
            "After a successful run, pin this scorecard as the baseline for "
            "this corpus fingerprint + sink (stored under the results dir only)"
        ),
    )
    parser.add_argument(
        "--save-baseline-from",
        metavar="RUN_FOLDER",
        default=None,
        help=(
            "Pin testbed-results.json from an existing runs/<name> folder without "
            "re-running parsers (path must stay under runs/)"
        ),
    )
    parser.add_argument(
        "--clear-baseline",
        action="store_true",
        help="Remove the pinned baseline for this corpus fingerprint + sink and exit",
    )
    parser.add_argument(
        "--compare-previous",
        action="store_true",
        help=(
            "Also show a scorecard diff against the previous successful run "
            "(in addition to the pinned baseline / last-successful default)"
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    corpus = Path(args.corpus)
    results_dir = Path(args.results_dir)

    save_baseline_from = (args.save_baseline_from or "").strip() or None

    if args.clear_baseline and args.save_baseline:
        print("error: use only one of --save-baseline or --clear-baseline", file=sys.stderr)
        return 1
    if save_baseline_from and (args.save_baseline or args.clear_baseline):
        print(
            "error: --save-baseline-from cannot be combined with --save-baseline "
            "or --clear-baseline",
            file=sys.stderr,
        )
        return 1

    if (
        not args.finalize_only
        and not args.clear_baseline
        and not save_baseline_from
        and not corpus.is_dir()
    ):
        print(f"error: corpus directory not found: {corpus}", file=sys.stderr)
        return 1

    if args.repeats < 1:
        print("error: --repeats must be >= 1", file=sys.stderr)
        return 1

    try:
        sink = resolve_sink(args.sink)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    os.environ["TESTBED_SINK"] = sink
    if sink == "dry":
        os.environ["FE_TESTBED_DRY"] = "1"
    else:
        os.environ["FE_TESTBED_DRY"] = "0"

    def progress(message: str) -> None:
        if not args.quiet:
            print(message, flush=True)

    code, message = run_testbed_safe(
        corpus_dir=corpus,
        results_dir=results_dir,
        limit=args.limit,
        progress=None if args.quiet else progress,
        cores_spec=args.cores,
        timing_repeats=args.repeats,
        warmup=not args.no_warmup,
        accumulate=bool(args.accumulate),
        finalize_only=bool(args.finalize_only),
        quiet=bool(args.quiet),
        save_baseline_flag=bool(args.save_baseline),
        compare_previous=bool(args.compare_previous),
        clear_baseline_flag=bool(args.clear_baseline),
        run_dir=args.run_dir,
        save_baseline_from=save_baseline_from,
    )
    stream = sys.stderr if code else sys.stdout
    print(message, file=stream)
    return code
