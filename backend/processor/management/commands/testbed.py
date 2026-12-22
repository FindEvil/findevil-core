"""Django entrypoint for the local parser testbed (#320)."""

from __future__ import annotations

import os
from pathlib import Path

from django.core.management.base import BaseCommand

from processor.testbed import DEFAULT_CORES_SPEC, DEFAULT_SINK, DEFAULT_TIMING_REPEATS
from processor.testbed.pipeline import run_testbed_safe
from processor.testbed.runner import resolve_sink


class Command(BaseCommand):
    help = (
        "Mass-test artifact parsers against a mounted corpus. "
        "Writes content-free testbed-results.json and a Markdown scorecard. "
        "Supports fair single- vs multi-core timing via --cores."
    )
    # Offline container uses network_mode=none. Default Django system checks
    # import URLconf → pySigma MITRE data, which tries DNS and fails offline.
    requires_system_checks = []

    def add_arguments(self, parser):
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
                "Unset keeps today's flat layout. Salt and pinned baselines stay "
                "at the results root."
            ),
        )
        parser.add_argument(
            "--cores",
            default=os.environ.get("TESTBED_CORES", DEFAULT_CORES_SPEC),
            help=(
                f"Comma-separated core counts, e.g. 1,4 or 1,all (default: {DEFAULT_CORES_SPEC})"
            ),
        )
        parser.add_argument(
            "--repeats",
            type=int,
            default=int(os.environ.get("TESTBED_REPEATS", str(DEFAULT_TIMING_REPEATS))),
            help=f"Timed repeats per file/core; median recorded (default: {DEFAULT_TIMING_REPEATS})",
        )
        parser.add_argument(
            "--no-warmup",
            action="store_true",
            help="Skip the unmeasured warm-up parse",
        )
        parser.add_argument(
            "--accumulate",
            action="store_true",
            help="Write testbed-pass-<N>.json only (host compose CPU-cap loop)",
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
            help="Indexing sink: dry (default) or es-local",
        )
        parser.add_argument(
            "--quiet",
            action="store_true",
            help="Suppress progress lines",
        )
        parser.add_argument(
            "--save-baseline",
            action="store_true",
            help="Pin this successful run as the baseline for corpus+sink",
        )
        parser.add_argument(
            "--save-baseline-from",
            metavar="RUN_FOLDER",
            default=None,
            help=(
                "Pin testbed-results.json from an existing run folder under runs/ "
                "(e.g. runs/2026-12-13_120000_dry_abc1234deadb) without re-running"
            ),
        )
        parser.add_argument(
            "--clear-baseline",
            action="store_true",
            help="Remove the pinned baseline for corpus+sink and exit",
        )
        parser.add_argument(
            "--compare-previous",
            action="store_true",
            help="Also diff against the previous successful run",
        )

    def handle(self, *args, **options):
        corpus = Path(options["corpus"])
        results_dir = Path(options["results_dir"])
        finalize_only = bool(options.get("finalize_only"))
        clear_baseline_flag = bool(options.get("clear_baseline"))
        save_baseline_flag = bool(options.get("save_baseline"))
        save_baseline_from = (options.get("save_baseline_from") or "").strip() or None
        if save_baseline_flag and clear_baseline_flag:
            self.stderr.write(
                self.style.ERROR("Use only one of --save-baseline or --clear-baseline")
            )
            raise SystemExit(1)
        if save_baseline_from and (save_baseline_flag or clear_baseline_flag):
            self.stderr.write(
                self.style.ERROR(
                    "--save-baseline-from cannot be combined with --save-baseline "
                    "or --clear-baseline"
                )
            )
            raise SystemExit(1)
        if (
            not finalize_only
            and not clear_baseline_flag
            and not save_baseline_from
            and not corpus.is_dir()
        ):
            self.stderr.write(self.style.ERROR(f"Corpus directory not found: {corpus}"))
            raise SystemExit(1)

        quiet = bool(options.get("quiet"))
        repeats = int(options.get("repeats") or DEFAULT_TIMING_REPEATS)
        if repeats < 1:
            self.stderr.write(self.style.ERROR("--repeats must be >= 1"))
            raise SystemExit(1)

        try:
            sink = resolve_sink(options.get("sink"))
        except ValueError as exc:
            self.stderr.write(self.style.ERROR(str(exc)))
            raise SystemExit(1) from exc
        os.environ["TESTBED_SINK"] = sink
        os.environ["FE_TESTBED_DRY"] = "1" if sink == "dry" else "0"

        def progress(message: str) -> None:
            if not quiet:
                self.stdout.write(message)

        code, message = run_testbed_safe(
            corpus_dir=corpus,
            results_dir=results_dir,
            limit=options.get("limit"),
            progress=None if quiet else progress,
            cores_spec=options.get("cores") or DEFAULT_CORES_SPEC,
            timing_repeats=repeats,
            warmup=not bool(options.get("no_warmup")),
            accumulate=bool(options.get("accumulate")),
            finalize_only=finalize_only,
            quiet=quiet,
            save_baseline_flag=save_baseline_flag,
            compare_previous=bool(options.get("compare_previous")),
            clear_baseline_flag=clear_baseline_flag,
            run_dir=options.get("run_dir"),
            save_baseline_from=save_baseline_from,
        )
        if code:
            self.stderr.write(self.style.ERROR(message))
        else:
            self.stdout.write(self.style.SUCCESS(message))
        raise SystemExit(code)
