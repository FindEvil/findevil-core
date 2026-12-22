"""Tests for SystemSerializer agent and pipeline computed fields."""

from datetime import datetime, timedelta, timezone

from django.contrib.auth.models import User
from django.test import TestCase
from rest_framework.test import APIClient

from processor.models import Organization, System, UserProfile
from processor.serializers import SystemSerializer
from processor.system_display import (
    derive_agent_status,
    derive_pipeline_status,
    derive_pipeline_status_label,
)


def _fresh_edr_sync_iso() -> str:
    return (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat().replace("+00:00", "Z")


class SystemDisplayHelperTests(TestCase):
    def test_derive_pipeline_status_mapping(self):
        self.assertEqual(derive_pipeline_status("Pending"), "processing")
        self.assertEqual(derive_pipeline_status("Parsing Files"), "processing")
        self.assertEqual(derive_pipeline_status("Ready for Analysis"), "ready")
        self.assertEqual(derive_pipeline_status("Extraction Failed"), "error")
        self.assertEqual(derive_pipeline_status("Online"), "idle")
        self.assertEqual(derive_pipeline_status(""), "idle")

    def test_derive_pipeline_status_label_idle_edr(self):
        self.assertEqual(derive_pipeline_status_label("Online", "idle"), "")
        self.assertEqual(
            derive_pipeline_status_label("Parsing Files", "processing"),
            "Parsing Files",
        )


class SystemSerializerTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="TestOrg", folder_path="TestOrg")

    def _serialize(self, system: System) -> dict:
        return SystemSerializer(system).data

    def test_edr_online_with_last_seen(self):
        fresh_sync = _fresh_edr_sync_iso()
        system = System.objects.create(
            organization=self.org,
            name="HOST01",
            os="Windows",
            system_info_source="edr_api",
            system_metadata={
                "edr_platform": "CrowdStrike",
                "edr_online_state": "online",
                "last_edr_sync": fresh_sync,
            },
        )
        data = self._serialize(system)
        self.assertEqual(data["agent_status"], "online")
        self.assertEqual(data["agent_status_label"], "Online")
        self.assertEqual(data["last_seen_at"], fresh_sync)

    def test_upload_only_no_agent(self):
        system = System.objects.create(
            organization=self.org,
            name="USB Upload",
            os="Windows",
            system_info_source="upload",
            system_metadata={},
        )
        data = self._serialize(system)
        self.assertEqual(data["agent_status"], "no_agent")
        self.assertEqual(data["agent_status_label"], "No agent")
        self.assertIsNone(data["last_seen_at"])

    def test_includes_read_only_folder_path(self):
        system = System.objects.create(
            organization=self.org,
            name="WS-01",
            os="Windows",
            folder_path="20260101120000-WS-01",
        )
        data = self._serialize(system)
        self.assertEqual(data["folder_path"], "20260101120000-WS-01")

    def test_pipeline_ready_does_not_affect_agent_status(self):
        system = System.objects.create(
            organization=self.org,
            name="HOST02",
            os="Windows",
            status="Ready for Analysis",
            system_info_source="edr_api",
            system_metadata={
                "edr_platform": "CrowdStrike",
                "edr_online_state": "online",
                "last_edr_sync": _fresh_edr_sync_iso(),
            },
        )
        data = self._serialize(system)
        self.assertEqual(data["agent_status"], "online")
        self.assertEqual(data["pipeline_status"], "ready")
        self.assertEqual(data["pipeline_status_label"], "Ready for Analysis")

    def test_edr_offline_with_evidence_status(self):
        system = System.objects.create(
            organization=self.org,
            name="HOST03",
            os="Windows",
            status="Ready for Analysis",
            system_info_source="edr_api",
            system_metadata={
                "edr_platform": "CrowdStrike",
                "edr_online_state": "offline",
                "last_edr_sync": _fresh_edr_sync_iso(),
            },
        )
        data = self._serialize(system)
        self.assertEqual(data["agent_status"], "offline")
        self.assertEqual(data["agent_status_label"], "Offline")
        self.assertEqual(data["pipeline_status"], "ready")

    def test_edr_unknown_when_state_missing(self):
        system = System.objects.create(
            organization=self.org,
            name="HOST04",
            os="Windows",
            system_info_source="edr_api",
            system_metadata={
                "edr_platform": "CrowdStrike",
                "last_edr_sync": _fresh_edr_sync_iso(),
            },
        )
        self.assertEqual(derive_agent_status(system), "unknown")
        data = self._serialize(system)
        self.assertEqual(data["agent_status"], "unknown")
        self.assertEqual(data["agent_status_label"], "Unknown")

    def test_edr_unknown_stale_when_last_sync_missing(self):
        system = System.objects.create(
            organization=self.org,
            name="HOST05-STALE",
            os="Windows",
            system_info_source="edr_api",
            system_metadata={"edr_platform": "CrowdStrike"},
        )
        data = self._serialize(system)
        self.assertEqual(data["agent_status"], "unknown")
        self.assertEqual(data["agent_status_label"], "Unknown (stale sync)")

    def test_ingest_progress_is_serialized(self):
        system = System.objects.create(
            organization=self.org,
            name="HOST-INGEST",
            os="Windows",
            ingest_progress={
                "phase": "unzipping",
                "bytes_done": 250,
                "bytes_total": 1000,
            },
        )
        data = self._serialize(system)
        self.assertEqual(
            data["ingest_progress"],
            {"phase": "unzipping", "bytes_done": 250, "bytes_total": 1000},
        )

    def test_empty_ingest_progress_defaults_phase_from_status(self):
        system = System.objects.create(
            organization=self.org,
            name="HOST-QUEUED",
            os="Windows",
            status="Extracting",
        )
        data = self._serialize(system)
        self.assertEqual(data["ingest_progress"]["phase"], "queued")
        self.assertEqual(data["ingest_progress"]["bytes_done"], 0)

    def test_processing_pipeline_status(self):
        system = System.objects.create(
            organization=self.org,
            name="HOST05",
            os="Windows",
            status="Scanning Files",
            system_info_source="edr_api",
            system_metadata={"edr_online_state": "online", "edr_system_id": "x" * 32},
        )
        data = self._serialize(system)
        self.assertEqual(data["pipeline_status"], "processing")
        self.assertEqual(data["pipeline_status_label"], "Scanning Files")

    def test_ingest_progress_includes_error_fields_only_when_present(self):
        ok_system = System.objects.create(
            organization=self.org,
            name="HOST06",
            os="Windows",
            status="Extracting",
            ingest_progress={"phase": "unzipping", "bytes_done": 100, "bytes_total": 200},
        )
        ok_data = self._serialize(ok_system)
        self.assertEqual(
            ok_data["ingest_progress"],
            {"phase": "unzipping", "bytes_done": 100, "bytes_total": 200},
        )

        failed_system = System.objects.create(
            organization=self.org,
            name="HOST07",
            os="Windows",
            status="Extraction Failed",
            ingest_progress={
                "phase": "failed",
                "bytes_done": 0,
                "bytes_total": 0,
                "error_code": "archive_uncompressed_too_large",
                "error_message": "ZIP archive expands to 10.85 GiB, exceeding the 10 GiB extraction limit.",
            },
        )
        failed_data = self._serialize(failed_system)
        self.assertEqual(
            failed_data["ingest_progress"],
            {
                "phase": "failed",
                "bytes_done": 0,
                "bytes_total": 0,
                "error_code": "archive_uncompressed_too_large",
                "error_message": "ZIP archive expands to 10.85 GiB, exceeding the 10 GiB extraction limit.",
            },
        )


class OrganizationSystemsApiTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="analyst", password="pass")
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)
        self.org = Organization.objects.create(name="ApiOrg", folder_path="ApiOrg")
        profile, _ = UserProfile.get_or_create_for_user(self.user)
        profile.organization = self.org
        profile.save(update_fields=["organization"])
        System.objects.create(
            organization=self.org,
            name="API-HOST",
            os="Windows",
            system_info_source="edr_api",
            system_metadata={
                "edr_online_state": "online",
                "last_edr_sync": _fresh_edr_sync_iso(),
            },
        )

    def test_get_systems_includes_agent_fields(self):
        res = self.client.get(f"/api/organizations/{self.org.id}/systems/")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(len(res.data), 1)
        row = res.data[0]
        self.assertIn("agent_status", row)
        self.assertIn("agent_status_label", row)
        self.assertIn("last_seen_at", row)
        self.assertEqual(row["agent_status"], "online")


class SystemDetailPatchTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="patch-user", password="pass")
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)
        self.org = Organization.objects.create(name="PatchOrg", folder_path="PatchOrg")
        profile, _ = UserProfile.get_or_create_for_user(self.user)
        profile.organization = self.org
        profile.save(update_fields=["organization"])
        self.system = System.objects.create(
            organization=self.org,
            name="PATCH-HOST",
            os="Windows",
            status="Pending",
            processing_progress=0,
            is_domain_controller=False,
        )

    def test_patch_cannot_override_pipeline_fields(self):
        res = self.client.patch(
            f"/api/systems/{self.system.id}/",
            {
                "status": "Ready for Analysis",
                "processing_progress": 100,
                "is_domain_controller": True,
            },
            format="json",
        )
        self.assertEqual(res.status_code, 200)
        self.system.refresh_from_db()
        self.assertEqual(self.system.status, "Pending")
        self.assertEqual(self.system.processing_progress, 0)
        self.assertFalse(self.system.is_domain_controller)
