"""Delete demo cases older than a retention window (DB + media; ES cleanup via existing helper)."""

import logging
import os
import shutil
import threading
from datetime import timedelta

from django.conf import settings
from django.core.management.base import BaseCommand
from django.utils import timezone

from processor.identity_artifacts import get_case_name_for_es
from processor.models import Organization

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    help = (
        "Delete Organization rows (and cascaded data) with created_at older than RETENTION_DAYS. "
        "Triggers Elasticsearch cleanup in background threads per case."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--days",
            type=int,
            default=int(os.environ.get("DEMO_RETENTION_DAYS", "30")),
            help="Delete cases older than this many days (default: DEMO_RETENTION_DAYS or 30).",
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="List cases that would be deleted without deleting.",
        )

    def handle(self, *args, **options):
        days = options["days"]
        dry_run = options["dry_run"]
        cutoff = timezone.now() - timedelta(days=days)
        qs = Organization.objects.filter(created_at__lt=cutoff).order_by("id")
        count = qs.count()
        self.stdout.write(f"Cases with created_at before {cutoff.isoformat()}: {count}")
        if dry_run:
            for c in qs[:100]:
                self.stdout.write(f"  would delete: id={c.id} name={c.name!r}")
            if count > 100:
                self.stdout.write(f"  ... and {count - 100} more")
            return

        for case in qs.iterator():
            case_name = case.name
            es_case_name = get_case_name_for_es(case)
            folder_rel = case.folder_path
            case_folder = os.path.join(settings.MEDIA_ROOT, folder_rel)
            case.delete()
            if os.path.exists(case_folder):
                try:
                    shutil.rmtree(case_folder)
                except OSError as e:
                    logger.error("Failed to remove folder %s: %s", case_folder, e)

            def cleanup_es(name: str):
                try:
                    from processor.views import delete_elasticsearch_case_data

                    delete_elasticsearch_case_data(name)
                except Exception as e:
                    logger.error("ES cleanup failed for %s: %s", name, e)

            t = threading.Thread(target=cleanup_es, args=(es_case_name,))
            t.daemon = True
            t.start()
            self.stdout.write(
                self.style.SUCCESS(f"Deleted case {case_name!r} (DB + folder); ES cleanup started.")
            )
