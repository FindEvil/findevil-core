"""Restore a case Elasticsearch archive snapshot back into shared indices (#667)."""

from __future__ import annotations

from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from processor.es_case_lifecycle import (
    case_filter,
    count_documents,
    default_snapshot_repo,
    get_es_client,
    list_system_names_for_case,
    recreate_case_and_system_aliases,
    reindex_archive_into_shared,
    restore_snapshot_indices,
)
from processor.identity_artifacts import get_case_name_for_es
from processor.models import CaseElasticsearchArchive


class Command(BaseCommand):
    help = (
        "Restore a case archive snapshot, reindex documents into shared live indices "
        "(idempotent), recreate filtered aliases, verify counts, and remove temporary "
        "archive indices. Dry-run by default; pass --confirm to execute."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--archive-id",
            type=int,
            required=True,
            help="CaseElasticsearchArchive.id to restore.",
        )
        parser.add_argument(
            "--confirm",
            action="store_true",
            help="Execute restore (default: dry-run only).",
        )

    def handle(self, *args, **options):
        archive_id = options["archive_id"]
        confirm: bool = options["confirm"]

        try:
            archive_row = CaseElasticsearchArchive.objects.select_related("organization").get(
                id=archive_id
            )
        except CaseElasticsearchArchive.DoesNotExist as exc:
            raise CommandError(f"Archive {archive_id} not found") from exc

        if archive_row.status != CaseElasticsearchArchive.STATUS_COMPLETED:
            raise CommandError(
                f"Archive {archive_id} status is {archive_row.status!r}; "
                "only completed archives can be restored."
            )

        org = archive_row.organization
        case_name = archive_row.case_name or get_case_name_for_es(org)
        stats = dict(archive_row.index_stats or {})
        es = get_es_client()

        pairs: list[tuple[str, str]] = []
        for source_index, entry in stats.items():
            if source_index.startswith("_") or not isinstance(entry, dict):
                continue
            if not entry.get("copied"):
                continue
            archive_index = entry.get("archive_index")
            if archive_index:
                pairs.append((source_index, archive_index))

        if not pairs:
            raise CommandError(f"Archive {archive_id} has no index_stats to restore.")

        if not confirm:
            self.stdout.write(self.style.WARNING("Dry run — no changes will be made."))
            self.stdout.write(
                f"Would restore snapshot {archive_row.snapshot_name!r} "
                f"from repo {archive_row.snapshot_repo!r} for case {case_name!r}"
            )
            for source_index, archive_index in pairs:
                self.stdout.write(f"  {archive_index} → {source_index}")
            return

        archive_indices = [a for _, a in pairs]
        restore_snapshot_indices(
            es,
            snapshot_repo=archive_row.snapshot_repo or default_snapshot_repo(),
            snapshot_name=archive_row.snapshot_name,
            archive_indices=archive_indices,
        )

        for source_index, archive_index in pairs:
            reindex_archive_into_shared(
                es,
                archive_index=archive_index,
                dest_index=source_index,
                case_name=case_name,
            )
            live_count = count_documents(es, source_index, query=case_filter(case_name))
            archive_count = count_documents(es, archive_index, query=case_filter(case_name))
            expected = int((stats.get(source_index) or {}).get("archive_count") or archive_count)
            if expected and live_count < expected:
                raise CommandError(
                    f"Count verify failed on {source_index}: live={live_count} expected>={expected}"
                )
            systems = list_system_names_for_case(es, source_index, case_name)
            if not systems:
                systems = list_system_names_for_case(es, archive_index, case_name)
            recreate_case_and_system_aliases(
                es,
                concrete_index=source_index,
                case_name=case_name,
                system_names=systems,
            )

        es.indices.delete(index=",".join(archive_indices), ignore_unavailable=True)
        archive_row.completed_at = archive_row.completed_at or timezone.now()
        archive_row.save(update_fields=["completed_at"])
        self.stdout.write(
            self.style.SUCCESS(
                f"Restored case {case_name!r} from snapshot {archive_row.snapshot_name!r}"
            )
        )
