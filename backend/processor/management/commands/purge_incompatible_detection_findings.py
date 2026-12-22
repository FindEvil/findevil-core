"""Remove findings emitted by non-Windows logsource Sigma rules against EVTX."""

from __future__ import annotations

from django.core.management.base import BaseCommand, CommandError

from processor.models import Organization
from processor.parsers.base_parser import elasticsearch_client_from_settings
from processor.parsers.detection.autorun import (
    incompatible_sigma_rule_ids,
    purge_incompatible_findings,
)
from processor.parsers.detection.findings_es import ensure_findings_index_and_alias
from processor.user_artifacts import get_case_name_for_es


class Command(BaseCommand):
    help = (
        "Delete detection findings whose Sigma logsource.product is not Windows "
        "(stale FPs from EVTX autorun)."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--organization-id",
            type=int,
            required=True,
            help="Organization whose findings index case_name will be purged",
        )
        parser.add_argument(
            "--system-name",
            type=str,
            default=None,
            help="Optional host folder_path / system_name filter",
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Only print incompatible rule counts; do not delete",
        )

    def handle(self, *args, **options):
        org_id = options["organization_id"]
        try:
            organization = Organization.objects.get(id=org_id)
        except Organization.DoesNotExist as exc:
            raise CommandError(f"Organization {org_id} not found") from exc

        case_name = get_case_name_for_es(organization)
        rule_ids = incompatible_sigma_rule_ids()
        self.stdout.write(
            f"case_name={case_name} incompatible_rule_ids={len(rule_ids)} "
            f"system_name={options['system_name'] or '*'}"
        )
        if options["dry_run"]:
            self.stdout.write(self.style.WARNING("Dry run; no deletes."))
            return

        es = elasticsearch_client_from_settings()
        ensure_findings_index_and_alias(es)
        deleted = purge_incompatible_findings(
            es,
            case_name=case_name,
            system_name=options["system_name"],
        )
        self.stdout.write(self.style.SUCCESS(f"Deleted {deleted} finding document(s)."))
