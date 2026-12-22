"""Load the synthetic Contoso demo so a new install is not empty."""

from django.core.management.base import BaseCommand

from processor.demo_case import DEMO_HOST, load_demo_case


class Command(BaseCommand):
    help = (
        "Load a fake Contoso organization (host WS-01, users alice and bob) "
        "and a handful of synthetic events. Not real evidence."
    )

    def handle(self, *args, **options):
        org, _system, evtx_count, finding_count = load_demo_case()
        self.stdout.write(
            "Loaded the synthetic Contoso demo "
            f"(organization {org.id}, host {DEMO_HOST}, {evtx_count} events, "
            f"{finding_count} detection finding). This is fake data."
        )
