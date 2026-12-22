#!/usr/bin/env python3
"""
Management command to test UAL parser with OCSF output.

Usage:
    python manage.py test_ual_parser
    python manage.py test_ual_parser --file path/to/file.mdb
"""

from pathlib import Path

from django.core.management.base import BaseCommand, CommandError

from processor.parsers.UAL.ual2es import UALParser


class Command(BaseCommand):
    help = "Parse a local UAL .mdb and verify OCSF output. Skips when no file is given and the default path is absent."

    def add_arguments(self, parser):
        parser.add_argument(
            "--file",
            type=str,
            default=None,
            help="Path to a local .mdb file. Omit to use processor/parsers/UAL/test_ual.mdb when that file exists.",
        )

    def handle(self, *args, **options):
        if options["file"]:
            input_path = Path(options["file"]).resolve()
        else:
            base = Path(__file__).resolve().parent.parent.parent.parent
            input_path = base / "processor" / "parsers" / "UAL" / "test_ual.mdb"

        if not input_path.exists():
            if options["file"]:
                raise CommandError(f"File not found: {input_path}")
            self.stdout.write(
                self.style.WARNING(
                    "No UAL database is shipped with the repo. "
                    "Skipping. Pass --file with a local .mdb to parse one."
                )
            )
            return

        self.stdout.write(f"Parsing {input_path}...")
        parser = UALParser()
        result = parser.parse(input_path, Path.cwd())

        if result.success:
            self.stdout.write(
                self.style.SUCCESS(
                    f"Success! Indexed {result.parsed_data.get('total_records', 0)} OCSF records to Elasticsearch."
                )
            )
            self.stdout.write(f"Stats: {result.parsed_data}")
        else:
            self.stderr.write(self.style.ERROR(f"Failed: {result.error}"))
