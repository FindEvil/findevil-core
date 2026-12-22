"""Tests for offline evidence wizard deferred upload and confirm flow."""

import os
import tempfile
import zipfile
from unittest.mock import MagicMock, patch

from django.conf import settings
from django.contrib.auth.models import User
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from processor.models import (
    AcquisitionJob,
    CompressedFile,
    Organization,
    ProcessedFile,
    System,
    UserProfile,
)
from processor.registry_info_parser import sanitize_registry_text
from processor.tasks import (
    SYSTEM_STATUS_AWAITING_CONFIRMATION,
    _dispatch_parser_task,
    _get_processed_file_for_parser_task,
    _scan_and_parse_raw_folder,
    extract_and_enrich_system_task,
    finalize_offline_evidence_task,
    pick_assignable_ip,
)


@override_settings(MEDIA_ROOT=tempfile.mkdtemp())
class OfflineEvidenceWizardTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.user = User.objects.create_user(username="analyst", password="pass")
        self.client.force_authenticate(user=self.user)

        self.org = Organization.objects.create(name="TestOrg", folder_path="TestOrg")
        profile, _ = UserProfile.get_or_create_for_user(self.user)
        profile.organization = self.org
        profile.save(update_fields=["organization"])
        self.system = System.objects.create(
            organization=self.org,
            name="staging-host",
            os="Windows",
            folder_path="staging-host",
            status=SYSTEM_STATUS_AWAITING_CONFIRMATION,
        )

        case_folder = os.path.join(settings.MEDIA_ROOT, self.org.folder_path)
        system_folder = os.path.join(case_folder, self.system.folder_path)
        os.makedirs(os.path.join(system_folder, "raw"), exist_ok=True)

    @patch("processor.tasks._extract_system_info_from_raw")
    @patch("processor.tasks.extract_files")
    @patch("processor.tasks.CompressedFile.objects.get")
    def test_extract_and_enrich_stops_before_scan(self, mock_get, mock_extract, mock_enrich):
        compressed = MagicMock()
        compressed.system = self.system
        compressed.id = 99
        mock_get.return_value = compressed
        mock_extract.return_value = "/tmp/raw"

        result = extract_and_enrich_system_task(99)

        self.system.refresh_from_db()
        self.assertEqual(self.system.status, SYSTEM_STATUS_AWAITING_CONFIRMATION)
        self.assertIn("awaiting confirmation", result["message"].lower())
        mock_enrich.assert_called_once()

    def test_confirm_rejects_non_staging_system(self):
        self.system.status = "Pending"
        self.system.save(update_fields=["status"])

        response = self.client.post(
            f"/api/systems/{self.system.id}/confirm-offline-evidence/",
            {"name": "confirmed-host"},
            format="json",
        )
        self.assertEqual(response.status_code, 409)

    @patch("processor.tasks.finalize_offline_evidence_task.delay")
    def test_confirm_returns_202_and_queues_finalize_task(self, mock_finalize_delay):
        mock_finalize_delay.return_value = MagicMock(id="task-abc-123")

        response = self.client.post(
            f"/api/systems/{self.system.id}/confirm-offline-evidence/",
            {
                "name": "WORKSTATION-01",
                "hostname": "WORKSTATION-01",
                "os": "Windows",
                "ip_address": "10.0.0.5",
                "upload_filename": "collection.zip",
            },
            format="json",
        )

        self.assertEqual(response.status_code, 202)
        data = response.json()
        self.assertEqual(data["celery_task_id"], "task-abc-123")
        self.assertEqual(data["acquisition_display_id"], f"ACQ-{data['acquisition_job_id']:06d}")
        self.assertIn("background", data["message"].lower())
        self.assertEqual(data["system"]["name"], "WORKSTATION-01")
        self.assertEqual(data["acquisition_job"]["status"], "running")
        self.assertEqual(data["acquisition_job"]["summary"]["phase"], "discovering")

        self.system.refresh_from_db()
        self.assertEqual(self.system.hostname, "WORKSTATION-01")
        self.assertEqual(str(self.system.ip_address), "10.0.0.5")
        self.assertEqual(self.system.status, "Scanning Files")

        job = AcquisitionJob.objects.get(id=data["acquisition_job_id"])
        self.assertEqual(job.celery_task_id, "task-abc-123")
        self.assertEqual(job.status, AcquisitionJob.STATUS_RUNNING)

        mock_finalize_delay.assert_called_once()
        call_args = mock_finalize_delay.call_args
        self.assertEqual(call_args.args[0], self.system.id)
        self.assertEqual(call_args.args[1], job.id)
        self.assertEqual(call_args.kwargs["upload_filename"], "collection.zip")
        self.assertEqual(call_args.kwargs["initiated_by_id"], self.user.id)

    @patch("processor.tasks._scan_and_parse_raw_folder")
    @patch("processor.acquisition_job_service.populate_offline_acquisition_after_discovery")
    @patch("processor.scanner_discovery.discover_scannable_artifacts")
    def test_finalize_offline_evidence_task_runs_pipeline(
        self, mock_discover, mock_populate, mock_scan_parse
    ):
        from processor.acquisition_job_service import create_pending_offline_acquisition_job

        job = create_pending_offline_acquisition_job(
            self.system,
            upload_filename="collection.zip",
            initiated_by=self.user,
        )
        raw_folder = os.path.join(
            settings.MEDIA_ROOT,
            self.org.folder_path,
            self.system.folder_path,
            "raw",
        )
        mock_discover.return_value = [{"label": "Registry (SYSTEM)", "remote_path": "SYSTEM"}]
        mock_populate.return_value = job
        mock_scan_parse.return_value = {"parsing_tasks": [], "files_matched": 1}

        result = finalize_offline_evidence_task(
            self.system.id,
            job.id,
            upload_filename="collection.zip",
            initiated_by_id=self.user.id,
        )

        mock_discover.assert_called_once_with(raw_folder)
        mock_populate.assert_called_once()
        mock_scan_parse.assert_called_once()
        self.assertEqual(result["files_matched"], 1)

    def test_confirm_creates_scanner_discovered_artifacts(self):
        from processor.acquisition_job_service import create_pending_offline_acquisition_job

        job = create_pending_offline_acquisition_job(
            self.system,
            upload_filename="collection.zip",
            initiated_by=self.user,
        )
        raw_folder = os.path.join(
            settings.MEDIA_ROOT,
            self.org.folder_path,
            self.system.folder_path,
            "raw",
        )
        with open(os.path.join(raw_folder, "SYSTEM"), "wb") as handle:
            handle.write(b"\x00" * 16)

        with patch(
            "processor.tasks._scan_and_parse_raw_folder", return_value={"parsing_tasks": []}
        ):
            finalize_offline_evidence_task(
                self.system.id,
                job.id,
                upload_filename="collection.zip",
                initiated_by_id=self.user.id,
            )

        job = AcquisitionJob.objects.get(id=job.id)
        artifacts = list(job.artifacts.order_by("id"))
        self.assertGreater(len(artifacts), 0)
        self.assertTrue(any("Registry" in artifact.label for artifact in artifacts))
        self.assertEqual(job.summary.get("upload_filename"), "collection.zip")
        self.assertNotEqual(artifacts[0].label, "collection.zip")

    def test_confirm_uploads_zip_to_cloud_when_configured(self):
        zip_dir = os.path.join(
            settings.MEDIA_ROOT,
            self.org.folder_path,
            self.system.folder_path,
            "compressed_files",
        )
        os.makedirs(zip_dir, exist_ok=True)
        zip_path = os.path.join(zip_dir, "collection.zip")
        with open(zip_path, "wb") as handle:
            handle.write(b"zip-bytes")

        compressed = CompressedFile.objects.create(
            organization=self.org,
            system=self.system,
            status="Extracted",
        )
        compressed.file.name = os.path.join(
            self.org.folder_path,
            self.system.folder_path,
            "compressed_files",
            "collection.zip",
        )
        compressed.save(update_fields=["file"])

        with patch(
            "processor.tasks._scan_and_parse_raw_folder", return_value={"parsing_tasks": []}
        ):
            with patch(
                "processor.acquisition_job_service.attach_offline_collection_cloud_upload"
            ) as mock_attach:
                from processor.acquisition_job_service import (
                    create_pending_offline_acquisition_job,
                )

                job = create_pending_offline_acquisition_job(
                    self.system,
                    upload_filename="collection.zip",
                    initiated_by=self.user,
                )
                finalize_offline_evidence_task(
                    self.system.id,
                    job.id,
                    upload_filename="collection.zip",
                    initiated_by_id=self.user.id,
                )

        mock_attach.assert_called_once()

    @patch("processor.tasks.finalize_offline_evidence_task.delay")
    def test_confirm_strips_null_characters_from_os_display_name(self, mock_finalize_delay):
        mock_finalize_delay.return_value = MagicMock(id="task-1")

        response = self.client.post(
            f"/api/systems/{self.system.id}/confirm-offline-evidence/",
            {
                "os_display_name": "Windows\x0010 Pro",
                "upload_filename": "a11_aherrera.zip",
            },
            format="json",
        )

        self.assertEqual(response.status_code, 202)
        self.system.refresh_from_db()
        self.assertEqual(self.system.os_display_name, "Windows10 Pro")
        mock_finalize_delay.assert_called_once()

    def test_sanitize_registry_text_removes_null_bytes(self):
        self.assertEqual(sanitize_registry_text("Windows\x0010"), "Windows10")

    @patch("processor.tasks.finalize_offline_evidence_task.delay")
    def test_confirm_resolves_ip_from_addresses_when_payload_empty(self, mock_finalize_delay):
        mock_finalize_delay.return_value = MagicMock(id="task-1")
        self.system.ip_addresses = ["192.168.10.3"]
        self.system.ip_address = "0.0.0.0"
        self.system.save(update_fields=["ip_addresses", "ip_address"])

        response = self.client.post(
            f"/api/systems/{self.system.id}/confirm-offline-evidence/",
            {
                "name": self.system.name,
                "hostname": "A11_AHERRERA",
                "os": "Windows",
                "ip_address": "",
                "os_display_name": "Windows 10 Pro",
                "upload_filename": "a11_aherrera.zip",
            },
            format="json",
        )

        self.assertEqual(response.status_code, 202)
        self.system.refresh_from_db()
        self.assertEqual(str(self.system.ip_address), "192.168.10.3")
        mock_finalize_delay.assert_called_once()

    @patch("processor.tasks.find_scanner_configs", return_value={})
    def test_scan_and_parse_without_scanners_sets_status(self, _mock_scanners):
        raw_folder = os.path.join(
            settings.MEDIA_ROOT,
            self.org.folder_path,
            self.system.folder_path,
            "raw",
        )
        os.makedirs(raw_folder, exist_ok=True)

        result = _scan_and_parse_raw_folder(self.system, raw_folder)

        self.system.refresh_from_db()
        self.assertEqual(self.system.status, "No Scanners Found")
        self.assertIn("parsing_tasks", result)

    @patch("processor.tasks.process_parser_task.delay")
    def test_dispatch_parser_skips_already_completed_artifact(self, mock_delay):
        file_path = os.path.join(
            settings.MEDIA_ROOT,
            self.org.folder_path,
            self.system.folder_path,
            "raw",
            "Security.evtx",
        )
        ProcessedFile.objects.create(
            system=self.system,
            file_name="Security.evtx",
            file_path=file_path,
            file_type="evtx",
            parser_name="evtx",
            status="COMPLETED",
            records_processed=10,
        )

        task_id = _dispatch_parser_task(
            self.system,
            {
                "full_path": file_path,
                "scanner": "evtx",
                "file_type": "evtx",
                "parser_info": {"parser": "evtx", "parser_params": ""},
            },
        )

        self.assertIsNone(task_id)
        mock_delay.assert_not_called()
        self.assertEqual(ProcessedFile.objects.filter(file_path=file_path).count(), 1)

    @patch("processor.tasks.process_parser_task.delay")
    @patch("processor.tasks.discover_scannable_artifacts")
    @patch(
        "processor.tasks.find_scanner_configs",
        return_value=[
            {
                "name": "evtx",
                "scan_type": "REGEX",
                "pattern": r".*\.evtx$",
                "file_type": "evtx",
                "parser": "evtx",
            }
        ],
    )
    def test_scan_and_parse_all_completed_promotes_ready(
        self, _mock_scanners, mock_discover, mock_delay
    ):
        raw_folder = os.path.join(
            settings.MEDIA_ROOT,
            self.org.folder_path,
            self.system.folder_path,
            "raw",
        )
        os.makedirs(raw_folder, exist_ok=True)
        file_path = os.path.join(raw_folder, "Security.evtx")
        with open(file_path, "wb") as handle:
            handle.write(b"evtx")

        ProcessedFile.objects.create(
            system=self.system,
            file_name="Security.evtx",
            file_path=file_path,
            file_type="evtx",
            parser_name="evtx",
            status="COMPLETED",
            records_processed=10,
        )
        self.system.status = "Ready for Analysis"
        self.system.save(update_fields=["status"])

        mock_discover.return_value = [
            {
                "full_path": file_path,
                "scanner": "evtx",
                "file_type": "evtx",
                "parser_info": {"parser": "evtx", "parser_params": ""},
            }
        ]

        result = _scan_and_parse_raw_folder(
            self.system, raw_folder, discovered=mock_discover.return_value
        )

        self.assertEqual(result["parsing_tasks"], [])
        mock_delay.assert_not_called()
        self.system.refresh_from_db()
        self.assertEqual(self.system.status, "Ready for Analysis")

    def test_parser_task_lookup_uses_queued_processed_file_id(self):
        file_path = os.path.join(
            settings.MEDIA_ROOT,
            self.org.folder_path,
            self.system.folder_path,
            "raw",
            "Security.evtx",
        )
        ProcessedFile.objects.create(
            system=self.system,
            file_name="Security.evtx",
            file_path=file_path,
            file_type="evtx",
            parser_name="evtx",
            status="COMPLETED",
            records_processed=10,
        )
        queued = ProcessedFile.objects.create(
            system=self.system,
            file_name="Security.evtx",
            file_path=file_path,
            file_type="evtx",
            parser_name="evtx",
            status="PARSING",
        )

        resolved = _get_processed_file_for_parser_task(
            self.system,
            file_path,
            "evtx",
            queued.id,
        )

        self.assertEqual(resolved.id, queued.id)

    @patch("processor.views_upload.stream_upload_file", return_value=("deadbeef", 100))
    @patch("processor.tasks.ingest_from_cloud_task.delay")
    @override_settings(
        PLATFORM_STORAGE_PROVIDER="aws_s3",
        PLATFORM_STORAGE_BUCKET="pilot-bucket",
        PLATFORM_STORAGE_REGION="us-east-1",
        PLATFORM_STORAGE_ACCESS_KEY_ID="AKIATEST",
        PLATFORM_STORAGE_SECRET_ACCESS_KEY="secret",
    )
    def test_upload_with_defer_parsing(self, mock_task, _mock_upload):
        case_folder = os.path.join(settings.MEDIA_ROOT, self.org.folder_path)
        system_folder = os.path.join(case_folder, "upload-target")
        os.makedirs(os.path.join(system_folder, "raw"), exist_ok=True)
        target = System.objects.create(
            organization=self.org,
            name="upload-target",
            os="Windows",
            folder_path="upload-target",
        )

        zip_path = tempfile.NamedTemporaryFile(suffix=".zip", delete=False)
        with zipfile.ZipFile(zip_path.name, "w") as zf:
            zf.writestr("data.txt", "x")
        zip_path.close()

        with open(zip_path.name, "rb") as handle:
            response = self.client.post(
                f"/api/systems/{target.id}/upload/",
                {"file": handle, "defer_parsing": "true"},
                format="multipart",
            )

        self.assertEqual(response.status_code, 201)
        target.refresh_from_db()
        self.assertEqual(target.status, "Extracting")
        self.assertEqual(target.ingest_progress.get("phase"), "queued")
        mock_task.assert_called_once()

        os.unlink(zip_path.name)

    def test_pick_assignable_ip_skips_placeholder(self):
        self.assertEqual(
            pick_assignable_ip(["0.0.0.0", "10.20.30.40"]),
            "10.20.30.40",
        )
        self.assertIsNone(pick_assignable_ip(["0.0.0.0", "127.0.0.1"]))
