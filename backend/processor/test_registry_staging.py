"""Tests for EDR artifact staging into raw/."""

from __future__ import annotations

import os
import tempfile
import unittest
from unittest.mock import patch

from django.conf import settings
from django.test import TestCase, override_settings

from processor.models import AcquisitionJob, Organization, System, SystemAcquisition
from processor.registry_staging import (
    _resolve_source_file,
    remote_path_to_raw_relative,
    stage_edr_job_to_raw,
)


class RemotePathMappingTest(unittest.TestCase):
    def test_maps_windows_drive_to_content_path(self) -> None:
        rel = remote_path_to_raw_relative("C:\\Windows\\System32\\config\\SOFTWARE")
        self.assertEqual(rel, "Content/C/Windows/System32/config/SOFTWARE")

    def test_rejects_traversal(self) -> None:
        self.assertIsNone(remote_path_to_raw_relative("C:\\Windows\\..\\secret"))


@override_settings(MEDIA_ROOT=tempfile.mkdtemp())
class RegistryStagingIntegrationTest(TestCase):
    def setUp(self) -> None:
        self.org = Organization.objects.create(name="StageOrg", folder_path="StageOrg")
        self.system = System.objects.create(
            name="HOST01",
            organization=self.org,
            folder_path="HOST01",
        )
        self.job = AcquisitionJob.objects.create(
            system=self.system,
            organization=self.org,
            status=AcquisitionJob.STATUS_COMPLETE,
        )
        self.acquisitions_dir = os.path.join(
            settings.MEDIA_ROOT,
            self.org.folder_path,
            self.system.folder_path,
            "acquisitions",
        )
        os.makedirs(self.acquisitions_dir, exist_ok=True)

    def test_stage_uses_job_storage_folder_when_set(self) -> None:
        self.job.storage_folder = "job_42_20260820_120000"
        self.job.save(update_fields=["storage_folder"])

        hive_path = os.path.join(self.acquisitions_dir, "SOFTWARE")
        with open(hive_path, "wb") as handle:
            handle.write(b"regf" + b"\x00" * 100)

        SystemAcquisition.objects.create(
            system=self.system,
            organization=self.org,
            job=self.job,
            remote_path="C:\\Windows\\System32\\config\\SOFTWARE",
            local_path=hive_path,
            status=SystemAcquisition.STATUS_SUCCESS,
        )

        with patch(
            "processor.registry_staging._resolve_source_file",
            side_effect=lambda acq, _: acq.local_path,
        ):
            result = stage_edr_job_to_raw(self.job, self.system)

        expected_suffix = os.path.join("raw", self.job.storage_folder)
        self.assertTrue(result["raw_folder"].endswith(expected_suffix))
        self.job.refresh_from_db()
        self.assertEqual(self.job.storage_folder, "job_42_20260820_120000")

    def test_stage_copies_extracted_hive_beside_logs(self) -> None:
        extract_dir = os.path.join(self.acquisitions_dir, "extracted_test")
        os.makedirs(extract_dir, exist_ok=True)
        hive_path = os.path.join(extract_dir, "SOFTWARE")
        log_path = os.path.join(extract_dir, "SOFTWARE.LOG1")
        with open(hive_path, "wb") as handle:
            handle.write(b"regf" + b"\x00" * 100)
        with open(log_path, "wb") as handle:
            handle.write(b"HvLE" + b"\x00" * 20)

        SystemAcquisition.objects.create(
            system=self.system,
            organization=self.org,
            job=self.job,
            remote_path="C:\\Windows\\System32\\config\\SOFTWARE",
            local_path=hive_path,
            status=SystemAcquisition.STATUS_SUCCESS,
        )
        SystemAcquisition.objects.create(
            system=self.system,
            organization=self.org,
            job=self.job,
            remote_path="C:\\Windows\\System32\\config\\SOFTWARE.LOG1",
            local_path=log_path,
            status=SystemAcquisition.STATUS_SUCCESS,
        )

        with patch(
            "processor.registry_staging._resolve_source_file",
            side_effect=lambda acq, _: acq.local_path,
        ):
            result = stage_edr_job_to_raw(self.job, self.system)

        self.assertIn(result["staging_status"], ("complete", "partial"))
        staged_hive = os.path.join(
            result["raw_folder"],
            "Content/C/Windows/System32/config/SOFTWARE",
        )
        staged_log = os.path.join(
            result["raw_folder"],
            "Content/C/Windows/System32/config/SOFTWARE.LOG1",
        )
        self.assertTrue(os.path.isfile(staged_hive))
        self.assertTrue(os.path.isfile(staged_log))

    def test_resolve_source_prefers_acquisition_local_path_over_newer_extract(self) -> None:
        """Same basename in multiple extracted_* dirs must not cross-match acquisitions."""
        older_dir = os.path.join(self.acquisitions_dir, "extracted_20260101_120000")
        newer_dir = os.path.join(self.acquisitions_dir, "extracted_20260101_130000")
        os.makedirs(older_dir, exist_ok=True)
        os.makedirs(newer_dir, exist_ok=True)

        alice_payload = os.path.join(older_dir, "payload.bin")
        temp_payload = os.path.join(newer_dir, "payload.bin")
        with open(alice_payload, "wb") as handle:
            handle.write(b"alice-bytes")
        with open(temp_payload, "wb") as handle:
            handle.write(b"temp-bytes")

        acquisition = SystemAcquisition.objects.create(
            system=self.system,
            organization=self.org,
            job=self.job,
            remote_path="C:\\Users\\alice\\payload.bin",
            local_path=alice_payload,
            status=SystemAcquisition.STATUS_SUCCESS,
        )

        resolved = _resolve_source_file(acquisition, self.acquisitions_dir)
        self.assertEqual(resolved, alice_payload)
        with open(resolved, "rb") as handle:
            self.assertEqual(handle.read(), b"alice-bytes")


if __name__ == "__main__":
    unittest.main()
