"""Backfill FileVault resident LNK blobs into the lnk parse pipeline."""

from django.core.management.base import BaseCommand, CommandError

from processor.filevault_tasks import filevault_recover_resident_lnk_backfill_task
from processor.models import Organization, System


class Command(BaseCommand):
    help = (
        "Queue FileVault resident LNK recovery for an organization "
        "(writes raw/recovered/lnk/ + lnk2es; hash-deduped)."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--organization-id",
            type=int,
            required=True,
            help="Organization.id with filevault_enabled.",
        )
        parser.add_argument(
            "--system-id",
            type=int,
            default=None,
            help="Optional System.id to limit backfill.",
        )
        parser.add_argument(
            "--sync",
            action="store_true",
            help="Run the backfill task inline instead of .delay().",
        )

    def handle(self, *args, **options):
        org_id = options["organization_id"]
        system_id = options["system_id"]
        sync = options["sync"]

        try:
            org = Organization.objects.get(id=org_id)
        except Organization.DoesNotExist as exc:
            raise CommandError(f"Organization {org_id} not found") from exc

        if not org.filevault_enabled:
            raise CommandError(f"Organization {org_id} does not have filevault_enabled=true")

        if (
            system_id is not None
            and not System.objects.filter(id=system_id, organization_id=org_id).exists()
        ):
            raise CommandError(f"System {system_id} not found in organization {org_id}")

        if sync:
            result = filevault_recover_resident_lnk_backfill_task(org_id, system_id=system_id)
            self.stdout.write(self.style.SUCCESS(f"Backfill result: {result}"))
        else:
            async_result = filevault_recover_resident_lnk_backfill_task.delay(
                org_id, system_id=system_id
            )
            self.stdout.write(
                self.style.SUCCESS(
                    f"Queued filevault_recover_resident_lnk_backfill_task "
                    f"task_id={async_result.id} org={org_id} system={system_id}"
                )
            )
