"""Archive one case's Elasticsearch documents to per-case indices and S3 snapshot (#667)."""

from __future__ import annotations

from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from processor.es_case_lifecycle import (
    build_archive_plan,
    copy_case_to_archive_index,
    create_case_snapshot,
    default_snapshot_repo,
    delete_case_from_live_index,
    get_es_client,
)
from processor.identity_artifacts import get_case_name_for_es
from processor.models import CaseElasticsearchArchive, Organization


class Command(BaseCommand):
    help = (
        "Copy one case's documents from shared artifact indices into per-case archive "
        "indices, snapshot them to the S3 repository, verify counts, then delete from live "
        "shared indices. Dry-run by default; pass --confirm to execute."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--organization-id",
            type=int,
            required=True,
            help="Organization.id (case) to archive.",
        )
        parser.add_argument(
            "--confirm",
            action="store_true",
            help="Execute copy, snapshot, and live deletion (default: dry-run only).",
        )
        parser.add_argument(
            "--snapshot-repo",
            default="",
            help=f"S3 snapshot repository name (default: {default_snapshot_repo()}).",
        )
        parser.add_argument(
            "--resume-archive-id",
            type=int,
            default=None,
            help="Resume a prior CaseElasticsearchArchive row by id.",
        )

    def handle(self, *args, **options):
        org_id = options["organization_id"]
        confirm: bool = options["confirm"]
        resume_id = options["resume_archive_id"]
        snapshot_repo = (options["snapshot_repo"] or "").strip() or default_snapshot_repo()

        try:
            org = Organization.objects.get(id=org_id)
        except Organization.DoesNotExist as exc:
            raise CommandError(f"Organization {org_id} not found") from exc

        case_name = get_case_name_for_es(org)
        es = get_es_client()

        archive_row: CaseElasticsearchArchive | None = None
        if resume_id:
            archive_row = CaseElasticsearchArchive.objects.filter(
                id=resume_id, organization=org
            ).first()
            if archive_row is None:
                raise CommandError(f"Archive id {resume_id} not found for organization {org_id}")

        plan = build_archive_plan(
            es,
            organization_id=org.id,
            case_name=case_name,
            snapshot_name=archive_row.snapshot_name if archive_row else None,
            snapshot_repo=snapshot_repo,
        )

        if not confirm:
            self.stdout.write(self.style.WARNING("Dry run — no changes will be made."))
            self.stdout.write(f"Case ES key: {case_name!r} (org {org.id} {org.name!r})")
            self.stdout.write(f"Snapshot repo: {plan.snapshot_repo}")
            self.stdout.write(f"Snapshot name: {plan.snapshot_name}")
            total_docs = 0
            for item in plan.indices:
                if item.source_count:
                    total_docs += item.source_count
                    self.stdout.write(
                        f"  {item.source_index}: {item.source_count} docs → {item.archive_index}"
                    )
            self.stdout.write(f"Would snapshot {len(plan.archive_index_names())} archive indices.")
            self.stdout.write(f"Would delete {total_docs} documents from live shared indices.")
            return

        if archive_row is None:
            archive_row = CaseElasticsearchArchive.objects.create(
                organization=org,
                case_name=case_name,
                snapshot_name=plan.snapshot_name,
                snapshot_repo=plan.snapshot_repo,
                status=CaseElasticsearchArchive.STATUS_COPYING,
                index_stats={},
            )
        stats: dict = dict(archive_row.index_stats or {})

        try:
            for item in plan.indices:
                entry = stats.get(item.source_index, {})
                if entry.get("live_deleted"):
                    continue
                if not entry.get("copied") or entry.get("source_count") != item.source_count:
                    archive_row.status = CaseElasticsearchArchive.STATUS_COPYING
                    archive_row.save(update_fields=["status"])
                    archive_index, src_n, arch_n = copy_case_to_archive_index(
                        es,
                        organization_id=org.id,
                        case_name=case_name,
                        source_index=item.source_index,
                    )
                    entry.update(
                        {
                            "archive_index": archive_index,
                            "source_count": src_n,
                            "archive_count": arch_n,
                            "copied": True,
                        }
                    )
                    stats[item.source_index] = entry
                    archive_row.index_stats = stats
                    archive_row.save(update_fields=["index_stats"])

            archive_indices = [
                entry["archive_index"]
                for entry in stats.values()
                if entry.get("copied") and entry.get("source_count", 0) > 0
            ]
            if archive_indices and not stats.get("_snapshot_done"):
                archive_row.status = CaseElasticsearchArchive.STATUS_SNAPSHOTTING
                archive_row.save(update_fields=["status"])
                create_case_snapshot(
                    es,
                    snapshot_repo=plan.snapshot_repo,
                    snapshot_name=plan.snapshot_name,
                    indices=archive_indices,
                )
                stats["_snapshot_done"] = True
                archive_row.index_stats = stats
                archive_row.save(update_fields=["index_stats"])

            archive_row.status = CaseElasticsearchArchive.STATUS_LIVE_DELETE
            archive_row.save(update_fields=["status"])
            for item in plan.indices:
                entry = stats.get(item.source_index, {})
                if not entry.get("copied") or entry.get("source_count", 0) == 0:
                    continue
                if entry.get("live_deleted"):
                    continue
                delete_case_from_live_index(es, source_index=item.source_index, case_name=case_name)
                entry["live_deleted"] = True
                stats[item.source_index] = entry
                archive_row.index_stats = stats
                archive_row.save(update_fields=["index_stats"])

            archive_row.status = CaseElasticsearchArchive.STATUS_COMPLETED
            archive_row.completed_at = timezone.now()
            archive_row.error_message = ""
            archive_row.save(
                update_fields=["status", "completed_at", "error_message", "index_stats"]
            )
            self.stdout.write(
                self.style.SUCCESS(
                    f"Archive completed for case {case_name!r}; snapshot={plan.snapshot_name}"
                )
            )
        except Exception as exc:
            archive_row.status = CaseElasticsearchArchive.STATUS_FAILED
            archive_row.error_message = str(exc)
            archive_row.save(update_fields=["status", "error_message", "index_stats"])
            raise CommandError(str(exc)) from exc
