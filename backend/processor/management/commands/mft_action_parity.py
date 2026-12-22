"""Django entrypoint for MFT bulk-action stream parity (#350 / #352)."""

from __future__ import annotations

from django.core.management.base import BaseCommand, CommandError

from processor.testbed import mft_action_parity as parity


class Command(BaseCommand):
    help = (
        "Compare MFT Elasticsearch bulk-action streams: FE CSV → Python vs "
        "Rust ocsf-bulk. Public/synthetic samples only (contoso / WS-01)."
    )
    requires_system_checks = []

    def add_arguments(self, parser):
        parser.add_argument(
            "mft",
            nargs="?",
            default="",
            help="Optional path to an $MFT file (public/synthetic only)",
        )
        parser.add_argument(
            "--suite",
            action="store_true",
            help="Run public + synthetic + fuzz corpus at threads 1 and 4",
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
            help="Optional drive prefix (e.g. C:/)",
        )
        parser.add_argument(
            "--work-dir",
            default="",
            help="Working directory for --suite fixtures",
        )
        parser.add_argument(
            "--json-only",
            action="store_true",
            help="Print JSON only",
        )

    def handle(self, *args, **options):
        argv: list[str] = []
        mft = (options.get("mft") or "").strip()
        if mft:
            argv.append(mft)
        if options.get("suite"):
            argv.append("--suite")
        if options.get("threads") is not None and not options.get("suite"):
            argv.extend(["--threads", str(options["threads"])])
        if options.get("drive"):
            argv.extend(["--drive", options["drive"]])
        if options.get("work_dir"):
            argv.extend(["--work-dir", options["work_dir"]])
        if options.get("json_only"):
            argv.append("--json-only")
        code = parity.main(argv)
        if code:
            raise CommandError(f"mft_action_parity exited with code {code}")
