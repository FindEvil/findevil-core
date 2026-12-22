"""Seed synthetic Contoso + empty Fabrikam for signed-in frontend smoke tests."""

from __future__ import annotations

from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from processor.demo_case import DEMO_HOST, ensure_demo_records, index_demo_documents
from processor.edition import is_core_edition
from processor.models import (
    DiskImageFileListing,
    InvestigationCase,
    Organization,
    System,
    VeeamBackupProvenance,
)

# Stable synthetic case id for e2e workflows (placeholders only).
SMOKE_CASE_ID = "case_contoso_ws01"
SMOKE_CASE_TITLE = "Unusual logon on WS-01"
SMOKE_CASE_SUMMARY = (
    "Synthetic case: alice signed on to WS-01 outside normal hours. Not a real investigation."
)


class Command(BaseCommand):
    help = (
        "Create Contoso (with systems) and empty Fabrikam, plus a smoke login user. "
        "Synthetic placeholders only."
    )

    def add_arguments(self, parser):
        parser.add_argument("--username", default="smoke")
        parser.add_argument("--password", required=True)
        parser.add_argument(
            "--skip-elasticsearch",
            action="store_true",
            help="Skip indexing demo EVTX/findings when Elasticsearch is unavailable.",
        )

    def handle(self, *args, **options):
        username = options["username"]
        password = options["password"]
        User = get_user_model()
        user, created = User.objects.get_or_create(
            username=username,
            defaults={"email": f"{username}@example.com", "is_staff": True, "is_superuser": True},
        )
        user.set_password(password)
        user.is_staff = True
        user.is_superuser = True
        user.save()
        self.stdout.write(f"{'Created' if created else 'Updated'} smoke user {username!r} (staff).")

        try:
            org, system = ensure_demo_records()
        except Exception as exc:  # noqa: BLE001 — re-seed must be idempotent in CI
            org = Organization.objects.filter(folder_path="contoso").first()
            if org is None:
                raise CommandError(f"Could not ensure Contoso demo records: {exc}") from exc
            system = System.objects.filter(organization=org, name=DEMO_HOST).first()
            if system is None:
                raise CommandError(f"Contoso exists but {DEMO_HOST} is missing: {exc}") from exc
            self.stdout.write(self.style.WARNING(f"Reusing Contoso after ensure conflict: {exc}"))

        if hasattr(org, "investigation_ai_enabled") and not is_core_edition():
            org.investigation_ai_enabled = True
            org.save(update_fields=["investigation_ai_enabled"])

        case, case_created = InvestigationCase.objects.get_or_create(
            id=SMOKE_CASE_ID,
            defaults={
                "organization": org,
                "title": SMOKE_CASE_TITLE,
                "summary": SMOKE_CASE_SUMMARY,
                "status": InvestigationCase.STATUS_OPEN,
                "severity": InvestigationCase.SEVERITY_MEDIUM,
                "source": InvestigationCase.SOURCE_HUMAN_CREATED,
                "created_by": user,
            },
        )
        if case.organization_id != org.id or case.title != SMOKE_CASE_TITLE:
            case.organization = org
            case.title = SMOKE_CASE_TITLE
            case.summary = SMOKE_CASE_SUMMARY
            case.status = InvestigationCase.STATUS_OPEN
            case.severity = InvestigationCase.SEVERITY_MEDIUM
            case.save(
                update_fields=[
                    "organization",
                    "title",
                    "summary",
                    "status",
                    "severity",
                    "updated_at",
                ]
            )
        self.stdout.write(
            f"{'Created' if case_created else 'Updated'} investigation case {SMOKE_CASE_ID}."
        )

        system.status = "Completed"
        system.processing_progress = 100
        # Synthetic Option B Host panel facts (RFC1918 + documentation IPs only).
        # Fresh sync timestamp so connectivity stays Online and Last seen stays short.
        fresh_sync = timezone.now().isoformat()
        system.ip_addresses = ["10.0.0.8", "192.0.2.47"]
        system.network_interfaces = [
            {
                "description": "Ethernet",
                "ip_addresses": ["10.0.0.8"],
                "subnet_masks": ["255.255.255.0"],
                "mac_address": "00:11:22:33:44:55",
            },
            {
                "description": "Wi-Fi",
                "ip_addresses": ["192.168.1.40"],
                "subnet_masks": ["255.255.255.0"],
                "mac_address": "00:11:22:33:44:66",
            },
        ]
        system.system_info_source = "edr_api"
        system.system_metadata = {
            "edr_platform": "SentinelOne",
            "edr_agent_version": "23.4.2",
            "edr_os_arch": "64 bit",
            "edr_agent_uuid": "11111111-2222-3333-4444-555555555555",
            "edr_online_state": "online",
            "edr_external_ip": "192.0.2.47",
            "edr_last_ip_to_mgmt": "10.0.0.8",
            "last_edr_sync": fresh_sync,
            "edr_last_seen": fresh_sync,
        }
        system.save()

        # Synthetic disk-image file listing for WS-01 (e2e File listing tab; placeholders only).
        DiskImageFileListing.objects.filter(system=system, image_id="smoke-ws01").delete()
        smoke_rows = [
            ("/.", ".", DiskImageFileListing.TYPE_FOLDER, 0, False, 5),
            ("/Windows", "Windows", DiskImageFileListing.TYPE_FOLDER, 0, False, 10),
            (
                "/Windows/System32/cmd.exe",
                "cmd.exe",
                DiskImageFileListing.TYPE_FILE,
                300_000,
                False,
                20,
            ),
            (
                "/Users/alice/deleted.tmp",
                "deleted.tmp",
                DiskImageFileListing.TYPE_FILE,
                42,
                True,
                30,
            ),
        ]
        DiskImageFileListing.objects.bulk_create(
            [
                DiskImageFileListing(
                    organization=org,
                    system=system,
                    image_id="smoke-ws01",
                    partition_index=0,
                    entry_number=entry,
                    sequence=1,
                    full_path=path,
                    name=name,
                    type=row_type,
                    size=size,
                    is_deleted=deleted,
                    source=DiskImageFileListing.SOURCE_MFT,
                )
                for path, name, row_type, size, deleted, entry in smoke_rows
            ]
        )
        VeeamBackupProvenance.objects.update_or_create(
            system=system,
            defaults={
                "file_name": "smoke-backup.vbk",
                "size_bytes": 2_112_512,
                "sha256": "a" * 64,
                "format_version": 13,
                "metadata_checksum_verified": True,
                "machine_name": "WS-01",
            },
        )

        # Extra Contoso systems: online / offline / no-agent shapes via metadata.
        extras = [
            ("WS-02", {"edr_vendor": "crowdstrike", "edr_online_state": "offline"}),
            ("HOST-A", {"edr_vendor": "crowdstrike", "edr_online_state": "online"}),
            ("HOST-B", {}),
        ]
        for name, meta in extras:
            sys_obj, _ = System.objects.get_or_create(
                organization=org,
                name=name,
                defaults={"os": "Windows", "hostname": name},
            )
            sys_obj.hostname = name
            sys_obj.os = "Windows"
            sys_obj.system_metadata = meta
            sys_obj.save()
            if name == "WS-02":
                # Minimal listing so WS-02 shows File listing without Veeam provenance (e2e AC 17).
                DiskImageFileListing.objects.filter(system=sys_obj, image_id="smoke-ws02").delete()
                DiskImageFileListing.objects.create(
                    organization=org,
                    system=sys_obj,
                    image_id="smoke-ws02",
                    partition_index=0,
                    entry_number=10,
                    sequence=1,
                    full_path="/Windows/notepad.exe",
                    name="notepad.exe",
                    type=DiskImageFileListing.TYPE_FILE,
                    size=100_000,
                    is_deleted=False,
                    source=DiskImageFileListing.SOURCE_MFT,
                )

        fabrikam = None
        if not is_core_edition():
            fabrikam, _ = Organization.objects.get_or_create(
                folder_path="fabrikam",
                defaults={
                    "name": "Fabrikam",
                    "description": (
                        "Synthetic empty organization for smoke tests. Not a real client."
                    ),
                },
            )
            if fabrikam.name != "Fabrikam":
                fabrikam.name = "Fabrikam"
                fabrikam.description = (
                    "Synthetic empty organization for smoke tests. Not a real client."
                )
                fabrikam.save(update_fields=["name", "description"])

        evtx_count = finding_count = 0
        if not options["skip_elasticsearch"]:
            try:
                evtx_count, finding_count = index_demo_documents()
            except (CommandError, TypeError, Exception) as exc:  # noqa: BLE001
                self.stdout.write(self.style.WARNING(f"Elasticsearch seed skipped: {exc}"))
        else:
            self.stdout.write("Skipping Elasticsearch seed.")

        fabrikam_summary = (
            f"Fabrikam id={fabrikam.id} (0 systems)"
            if fabrikam is not None
            else "Fabrikam skipped (single-org Core edition)"
        )
        self.stdout.write(
            "Smoke data ready: "
            f"Contoso id={org.id} host={DEMO_HOST}/{system.name}, "
            f"{fabrikam_summary}, "
            f"case={SMOKE_CASE_ID}, "
            f"evtx={evtx_count}, findings={finding_count}."
        )
