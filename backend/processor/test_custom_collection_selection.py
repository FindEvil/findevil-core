"""CP-3: custom profiles and ad-hoc catalog selections through the EDR planner."""

from __future__ import annotations

from unittest.mock import patch

from django.test import TestCase
from rest_framework.test import APIClient

from processor.acquisition_profiles import clear_profile_cache, get_profile
from processor.edr_collection.planner import plan
from processor.edr_connectors.velociraptor.translate import SECOND_DRIVE_REASON
from processor.falcon_crypto import encrypt_secret
from processor.models import (
    AcquisitionArtifact,
    AcquisitionJob,
    CollectionAuditEvent,
    CollectionProfile,
    Organization,
    OrganizationFalconIntegration,
    OrganizationSentinelOneIntegration,
    OrganizationVelociraptorIntegration,
    System,
)
from processor.test_tenant_permissions import make_tenant


class CustomCollectionSelectionTests(TestCase):
    def setUp(self) -> None:
        clear_profile_cache()
        self.org = Organization.objects.create(name="Contoso Org", folder_path="contoso")
        self.other_org = Organization.objects.create(name="Fabrikam Org", folder_path="fabrikam")
        self.user = make_tenant("cp3_analyst", self.org)
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)
        self.system = System.objects.create(
            organization=self.org,
            name="WS-01",
            os="Windows",
            folder_path="WS-01",
            system_info_source="edr_api",
            system_metadata={
                "edr_platform": "CrowdStrike",
                "edr_system_id": "d" * 32,
                "edr_online_state": "online",
            },
        )
        OrganizationFalconIntegration.objects.create(
            organization=self.org,
            api_base_url="https://api.crowdstrike.com",
            client_id="client",
            client_secret_encrypted=encrypt_secret("secret"),
            capabilities_snapshot={
                "capabilities": [{"id": "rtr_acquire", "available": True}],
            },
        )
        OrganizationVelociraptorIntegration.objects.create(
            organization=self.org,
            server_address="vr.contoso.example",
            api_client_yaml_encrypted=encrypt_secret("name: test\n"),
        )
        OrganizationSentinelOneIntegration.objects.create(
            organization=self.org,
            console_url="https://usea1-contoso.sentinelone.net",
            api_token_encrypted=encrypt_secret("token"),
            site_id="1",
            capabilities_snapshot={
                "tier": "Control",
                "features": [{"id": "file_fetch", "available": True, "status": "available"}],
            },
        )
        self.custom = CollectionProfile.objects.create(
            organization=self.org,
            name="My quick",
            os=CollectionProfile.OS_WINDOWS,
            artifact_ids=["win_mft"],
        )

    def test_ad_hoc_plan_matches_builtin_for_same_catalog_id(self) -> None:
        builtin = get_profile("windows_quick")
        assert builtin is not None
        mft_builtin = [a for a in builtin.artifacts if a.label == "MFT"][0]
        from processor.collection_selection import resolve_collection_selection

        resolved = resolve_collection_selection(
            self.system,
            artifact_ids=["win_mft"],
        )
        falcon_builtin = plan(builtin, self.system, "falcon")
        falcon_ad_hoc = plan(resolved.profile, self.system, "falcon")
        self.assertEqual(
            [(s.label, s.remote_path, s.status) for s in falcon_ad_hoc.steps],
            [(s.label, s.remote_path, s.status) for s in falcon_builtin.steps if s.label == "MFT"],
        )
        self.assertEqual(resolved.profile.artifacts[0].remote_path, mft_builtin.remote_path)

    def test_sentinelone_skips_large_mft_on_ad_hoc_selection(self) -> None:
        from processor.collection_selection import resolve_collection_selection

        resolved = resolve_collection_selection(self.system, artifact_ids=["win_mft"])
        collection_plan = plan(
            resolved.profile, self.system, "sentinelone", sentinelone_tier="Control"
        )
        self.assertEqual(collection_plan.supported_count, 0)
        self.assertEqual(collection_plan.steps[0].status, "unsupported")
        self.assertTrue(collection_plan.notice)

    def test_velociraptor_second_drive_marked_unsupported_in_preview(self) -> None:
        res = self.client.post(
            f"/api/systems/{self.system.id}/collection-plan/",
            {
                "provider": "velociraptor",
                "artifact_ids": [],
                "custom_paths": [
                    {
                        "label": "SAM",
                        "remote_path": r"C:\Windows\System32\config\SAM",
                    },
                    {
                        "label": "Other drive",
                        "remote_path": r"D:\Other\file.dat",
                    },
                ],
            },
            format="json",
        )
        self.assertEqual(res.status_code, 200, res.content)
        steps = res.json()["steps"]
        self.assertEqual(steps[0]["status"], "ok")
        self.assertEqual(steps[1]["status"], "unsupported")
        self.assertIn(SECOND_DRIVE_REASON, steps[1].get("reason", ""))

    def test_other_org_custom_profile_rejected(self) -> None:
        foreign = CollectionProfile.objects.create(
            organization=self.other_org,
            name="Foreign",
            os=CollectionProfile.OS_WINDOWS,
            artifact_ids=["win_mft"],
        )
        res = self.client.post(
            f"/api/systems/{self.system.id}/acquisition-jobs/",
            {"profile_id": foreign.public_id, "provider": "falcon"},
            format="json",
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("organization", res.json()["error"].lower())

    def test_archived_custom_profile_rejected(self) -> None:
        self.custom.archived = True
        self.custom.save(update_fields=["archived"])
        res = self.client.post(
            f"/api/systems/{self.system.id}/acquisition-jobs/",
            {"profile_id": self.custom.public_id, "provider": "falcon"},
            format="json",
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("archived", res.json()["error"].lower())

    @patch("processor.views_acquire._queue_acquisition_job")
    def test_job_snapshot_keeps_profile_name_after_edit(self, mock_queue) -> None:
        mock_queue.return_value = "task-cp3"
        res = self.client.post(
            f"/api/systems/{self.system.id}/acquisition-jobs/",
            {"profile_id": self.custom.public_id, "provider": "falcon"},
            format="json",
        )
        self.assertIn(res.status_code, (200, 202))
        job = AcquisitionJob.objects.get(system=self.system, profile_id=self.custom.public_id)
        self.assertEqual(job.summary.get("profile_name"), "My quick")
        self.assertEqual(job.summary.get("selection_type"), "custom_profile")
        self.assertEqual(job.plan.get("profile_name"), "My quick")

        self.custom.name = "Renamed profile"
        self.custom.save(update_fields=["name"])
        job.refresh_from_db()
        self.assertEqual(job.summary.get("profile_name"), "My quick")
        self.assertEqual(job.plan.get("profile_name"), "My quick")

    @patch("processor.views_acquire._queue_acquisition_job")
    def test_legacy_remote_paths_use_planner_for_sentinelone(self, mock_queue) -> None:
        mock_queue.return_value = "task-legacy"
        System.objects.filter(id=self.system.id).update(
            system_metadata={
                "edr_platform": "SentinelOne",
                "edr_system_id": "s1-agent",
                "edr_online_state": "online",
            }
        )
        tiny = r"C:\Windows\System32\drivers\etc\hosts"
        res = self.client.post(
            f"/api/systems/{self.system.id}/acquisition-jobs/",
            {
                "provider": "sentinelone",
                "remote_paths": [{"label": "Hosts", "remote_path": tiny}],
            },
            format="json",
        )
        self.assertIn(res.status_code, (200, 202))
        job = AcquisitionJob.objects.get(provider="sentinelone", system=self.system)
        self.assertEqual(job.summary.get("selection_type"), "ad_hoc")
        self.assertEqual(job.plan["steps"][0]["status"], "ok")

    @patch("processor.views_acquire._queue_acquisition_job")
    def test_collection_start_audit_includes_selection_type(self, mock_queue) -> None:
        mock_queue.return_value = "task-audit-cp3"
        res = self.client.post(
            f"/api/systems/{self.system.id}/acquisition-jobs/",
            {"profile_id": self.custom.public_id, "provider": "falcon"},
            format="json",
        )
        self.assertIn(res.status_code, (200, 202))
        job = AcquisitionJob.objects.get(id=res.json()["id"])
        with patch(
            "processor.edr_collection.falcon_backend.execute_acquisition_job",
            return_value={"success": True, "status": "complete"},
        ):
            from processor.edr_collection.dispatch import dispatch_collection_job

            dispatch_collection_job(job.id)
        event = CollectionAuditEvent.objects.get(acquisition_job=job)
        details = event.details
        self.assertEqual(details.get("selection_type"), "custom_profile")
        self.assertEqual(details.get("profile_name"), "My quick")

    @patch("processor.views_acquire._queue_acquisition_job")
    def test_builtin_windows_quick_unchanged(self, mock_queue) -> None:
        mock_queue.return_value = "task-builtin"
        profile = get_profile("windows_quick")
        assert profile is not None
        expected_plan = plan(profile, self.system, "falcon")
        res = self.client.post(
            f"/api/systems/{self.system.id}/acquisition-jobs/",
            {"profile_id": "windows_quick", "provider": "falcon"},
            format="json",
        )
        self.assertIn(res.status_code, (200, 202))
        job = AcquisitionJob.objects.get(profile_id="windows_quick")
        self.assertEqual(job.summary.get("selection_type"), "builtin")
        self.assertEqual(
            job.plan.get("steps"),
            expected_plan.to_dict().get("steps"),
        )
        pending = AcquisitionArtifact.objects.filter(
            job=job, status=AcquisitionArtifact.STATUS_PENDING
        ).count()
        self.assertEqual(pending, expected_plan.supported_count)
