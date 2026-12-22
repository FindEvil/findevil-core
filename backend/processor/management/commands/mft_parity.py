"""Django entrypoint for content-free MFT FE thread parity (#347)."""

from __future__ import annotations

from django.core.management.base import BaseCommand, CommandError

from processor.testbed import mft_parity as parity


class Command(BaseCommand):
    help = (
        "Content-free FE fe-mft thread parity diff. "
        "Reports CSV and OCSF category counts only. "
        "--examples is for public samples only — never use on client files."
    )
    requires_system_checks = []

    def add_arguments(self, parser):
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
                "Include up to N entry numbers per category "
                "(public samples only; never use on client files)"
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

    def handle(self, *args, **options):
        argv = [options["mft"], "--mode", options["mode"]]
        if options.get("examples"):
            argv.extend(["--examples", str(options["examples"])])
        if options.get("json_only"):
            argv.append("--json-only")
        if options.get("summary_only"):
            argv.append("--summary-only")
        code = parity.main(argv)
        if code:
            raise CommandError(f"mft_parity exited with code {code}")
