"""Django entrypoint for EVTX bulk-action stream parity (#364 E3)."""

from __future__ import annotations

from django.core.management.base import BaseCommand, CommandError

from processor.testbed import evtx_action_parity as parity


class Command(BaseCommand):
    help = (
        "Compare EVTX Elasticsearch bulk-action streams: Python oracle vs "
        "future fe-evtx ocsf-bulk. Public/synthetic samples only (contoso / WS-01)."
    )
    requires_system_checks = []

    def add_arguments(self, parser):
        parser.add_argument(
            "evtx",
            nargs="?",
            default="",
            help="Optional path to a .evtx file (public/synthetic only)",
        )
        parser.add_argument(
            "--suite",
            action="store_true",
            help="Run in-repo public + tier1 JSONL fixtures",
        )
        parser.add_argument(
            "--corpus-dir",
            default="",
            help="Directory tree of .evtx files for local corpus runs",
        )
        parser.add_argument(
            "--threads",
            type=int,
            default=1,
            help="Thread count for a single-file run (default 1)",
        )
        parser.add_argument(
            "--work-dir",
            default="",
            help="Working directory for --suite extraction",
        )
        parser.add_argument(
            "--json-only",
            action="store_true",
            help="Print JSON only",
        )

    def handle(self, *args, **options):
        argv: list[str] = []
        evtx = (options.get("evtx") or "").strip()
        if evtx:
            argv.append(evtx)
        if options.get("suite"):
            argv.append("--suite")
        if options.get("corpus_dir"):
            argv.extend(["--corpus-dir", options["corpus_dir"]])
        if options.get("threads") is not None and not options.get("suite"):
            argv.extend(["--threads", str(options["threads"])])
        if options.get("work_dir"):
            argv.extend(["--work-dir", options["work_dir"]])
        if options.get("json_only"):
            argv.append("--json-only")
        code = parity.main(argv)
        if code:
            raise CommandError(f"evtx_action_parity exited with code {code}")
