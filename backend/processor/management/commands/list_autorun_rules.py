"""List Sigma rules that autorun executes after EVTX ingest."""

from __future__ import annotations

from django.core.management.base import BaseCommand

from processor.parsers.detection.autorun import select_autorun_rules


class Command(BaseCommand):
    help = "List enabled Sigma rules that run automatically after EVTX parse."

    def handle(self, *args, **options):
        rules = select_autorun_rules()
        if not rules:
            self.stdout.write(
                self.style.WARNING("No autorun rules in service (zero enabled sigma rules).")
            )
            return

        self.stdout.write(
            self.style.SUCCESS(
                f"{len(rules)} autorun rule(s) in service "
                "(Hayabusa Windows EVTX-compatible; Sysmon excluded by default):"
            )
        )
        for detection in rules:
            rule_id = detection.stable_rule_id() or "—"
            source = detection.source_path or "—"
            self.stdout.write(
                f"  id={detection.id} rule_id={rule_id} source={source} name={detection.name}"
            )
