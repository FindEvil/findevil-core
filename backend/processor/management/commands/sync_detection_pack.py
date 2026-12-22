"""Sync Sigma YAML rules from detections-as-code directories into the Detection library."""

from __future__ import annotations

from pathlib import Path

from django.core.management.base import BaseCommand, CommandError

from processor.models import DetectionGroup, Organization
from processor.parsers.detection.import_rules import import_sigma_rules_from_directory


class Command(BaseCommand):
    help = "Import or update Sigma detection rules from a directory (detections-as-code)."

    def add_arguments(self, parser):
        parser.add_argument(
            "--path",
            type=str,
            help="Directory containing .yml/.yaml Sigma rules (recursive).",
        )
        parser.add_argument(
            "--file",
            type=str,
            help="Single rule file to import.",
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Validate only; do not write to database.",
        )
        parser.add_argument(
            "--group",
            type=str,
            help="Optional DetectionGroup name for UI browsing (does not affect autorun).",
        )
        parser.add_argument(
            "--organization-id",
            type=int,
            help="Organization id for --group (required when --group is set).",
        )
        parser.add_argument(
            "--enable-autorun",
            action="store_true",
            help="Set autorun_enabled=True on the target group (UI only; autorun uses the global catalog).",
        )
        parser.add_argument(
            "--reset-enabled",
            action="store_true",
            help="Reset Detection.is_enabled=True on updated rules.",
        )
        parser.add_argument(
            "--source-repo",
            type=str,
            default=None,
            help="Optional source_repo label stored on Detection rows (e.g. hayabusa).",
        )
        parser.add_argument(
            "--exclude-dir",
            action="append",
            default=[],
            help="Directory name(s) to skip under --path (repeatable), e.g. unsupported.",
        )

    def handle(self, *args, **options):
        path = options.get("path")
        file_path = options.get("file")
        if not path and not file_path:
            raise CommandError("Provide --path or --file")

        if file_path:
            from processor.parsers.detection.import_rules import import_sigma_rule_from_yaml

            content = Path(file_path).read_text(encoding="utf-8")
            if options["dry_run"]:
                self.stdout.write(self.style.SUCCESS(f"Dry run OK: {file_path}"))
                return
            detection, created = import_sigma_rule_from_yaml(
                content,
                source_path=str(Path(file_path).name),
                source_repo=options.get("source_repo"),
                reset_enabled=options["reset_enabled"],
            )
            self.stdout.write(
                self.style.SUCCESS(
                    f"{'Created' if created else 'Updated'} detection id={detection.id} {detection.name}"
                )
            )
            result = {"imported": [{"id": detection.id}], "errors": [], "count": 1}
        else:
            result = import_sigma_rules_from_directory(
                path,
                dry_run=options["dry_run"],
                source_repo=options.get("source_repo"),
                exclude_dir_names=frozenset(options.get("exclude_dir") or []),
            )

        for err in result.get("errors") or []:
            self.stderr.write(self.style.WARNING(err))

        self.stdout.write(self.style.SUCCESS(f"Processed {result.get('count', 0)} rule(s)"))

        try:
            from processor.parsers.detection.autorun import invalidate_autorun_rule_caches

            invalidate_autorun_rule_caches()
        except Exception:
            pass

        if options["dry_run"] or not options.get("group"):
            return

        org_id = options.get("organization_id")
        if not org_id:
            raise CommandError("--organization-id is required with --group")

        org = Organization.objects.get(id=org_id)
        group, _ = DetectionGroup.objects.get_or_create(
            organization=org,
            name=options["group"],
            defaults={"description": f"Synced from {path or file_path}"},
        )
        if options["enable_autorun"]:
            group.autorun_enabled = True
            group.save(update_fields=["autorun_enabled", "updated_at"])

        from processor.models import Detection

        detection_ids = [item["id"] for item in result.get("imported") or [] if item.get("id")]
        if detection_ids:
            group.detections.add(*Detection.objects.filter(id__in=detection_ids))
        self.stdout.write(
            self.style.SUCCESS(f"Attached rules to group '{group.name}' (id={group.id})")
        )
