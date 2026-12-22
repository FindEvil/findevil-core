"""Tests for the EDR collection translation seam (ticket #642 / Spec v3 ticket A)."""

from __future__ import annotations

import socket
from unittest.mock import MagicMock, patch

from django.test import TestCase
from rest_framework.test import APIClient

from processor.acquisition_profiles import clear_profile_cache, get_profile, list_profiles
from processor.edr_collection.audit import sanitize_audit_value
from processor.edr_collection.dispatch import resolve_manual_provider
from processor.edr_collection.planner import plan
from processor.edr_collection.registry import get_collection_backend, list_provider_ids
from processor.falcon_crypto import encrypt_secret
from processor.models import (
    AcquisitionArtifact,
    AcquisitionJob,
    CollectionAuditEvent,
    Organization,
    OrganizationFalconIntegration,
    OrganizationSentinelOneIntegration,
    OrganizationVelociraptorIntegration,
    System,
)
from processor.test_tenant_permissions import make_tenant


class CollectionRegistryTests(TestCase):
    def test_registry_lists_four_providers(self):
        self.assertEqual(
            set(list_provider_ids()),
            {"falcon", "velociraptor", "sentinelone", "fortiedr"},
        )
        self.assertIsNone(get_collection_backend("unknown-edr"))


class PlannerPureTests(TestCase):
    def setUp(self):
        clear_profile_cache()

    def test_plan_is_pure_no_network_or_db_writes(self):
        profile = get_profile("windows_quick")
        assert profile is not None
        system = System(id=1, os="Windows")

        class _BlockedSocket(socket.socket):
            def connect(self, *args, **kwargs):
                raise AssertionError("plan() must not open network connections")

        with (
            patch("socket.socket", _BlockedSocket),
            patch(
                "processor.models.AcquisitionJob.objects.create",
                side_effect=AssertionError("plan() must not write to the database"),
            ),
        ):
            collection_plan = plan(profile, system, "falcon")

        self.assertEqual(collection_plan.supported_count, len(profile.artifacts))

    def test_falcon_plan_matches_shipped_profiles(self):
        system = System(id=1, os="Windows")
        for profile in list_profiles():
            collection_plan = plan(profile, system, "falcon")
            self.assertEqual(collection_plan.unsupported_count, 0)
            expected = [(item.label, item.remote_path) for item in profile.artifacts]
            actual = [(step.label, step.remote_path) for step in collection_plan.steps]
            self.assertEqual(actual, expected)


class CollectionCapabilityApiTests(TestCase):
    def setUp(self):
        clear_profile_cache()
        self.org = Organization.objects.create(name="Contoso Org", folder_path="contoso")
        self.other_org = Organization.objects.create(name="Fabrikam Org", folder_path="fabrikam")
        self.user = make_tenant("acq_analyst", self.org)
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
                "velociraptor": {"client_id": "C.contoso"},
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
            console_url="https://s1.contoso.example",
            api_token_encrypted=encrypt_secret("token"),
            site_id="1",
        )

    def test_capability_endpoint_returns_linked_providers(self):
        res = self.client.get(f"/api/systems/{self.system.id}/collection-capabilities/")
        self.assertEqual(res.status_code, 200)
        payload = res.json()
        providers = {row["provider"]: row for row in payload["providers"]}
        self.assertIn("falcon", providers)
        self.assertEqual(providers["falcon"]["state"], "supported")
        self.assertIn("velociraptor", providers)
        self.assertIn("windows_quick", {p["profile_id"] for p in providers["falcon"]["profiles"]})

    def test_capability_endpoint_cross_org_is_404(self):
        other = System.objects.create(
            organization=self.other_org,
            name="HOST-B",
            os="Windows",
            folder_path="HOST-B",
            system_metadata={"edr_system_id": "e" * 32, "edr_platform": "CrowdStrike"},
        )
        res = self.client.get(f"/api/systems/{other.id}/collection-capabilities/")
        self.assertEqual(res.status_code, 404)


class AcquisitionDispatchApiTests(TestCase):
    def setUp(self):
        clear_profile_cache()
        self.org = Organization.objects.create(name="Dispatch Org", folder_path="dispatch")
        self.user = make_tenant("dispatch_user", self.org)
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
                "edr_system_id": "f" * 32,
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

    @patch("processor.views_acquire._queue_acquisition_job")
    def test_sentinelone_without_file_fetch_returns_400_without_queue(self, mock_queue):
        System.objects.filter(id=self.system.id).update(
            system_metadata={
                "edr_platform": "SentinelOne",
                "edr_system_id": "s1-agent-id",
                "edr_online_state": "online",
            }
        )
        OrganizationSentinelOneIntegration.objects.create(
            organization=self.org,
            console_url="https://s1.contoso.example",
            api_token_encrypted=encrypt_secret("token"),
            site_id="1",
            capabilities_snapshot={
                "tier": "Control",
                "features": [
                    {
                        "id": "file_fetch",
                        "available": False,
                        "status": "role_lacks_permission",
                        "reason": "File Fetch is not enabled for this Service User.",
                    }
                ],
            },
        )
        res = self.client.post(
            f"/api/systems/{self.system.id}/acquisition-jobs/",
            {"profile_id": "windows_quick", "provider": "sentinelone"},
            format="json",
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("File Fetch", res.json()["error"])
        mock_queue.assert_not_called()

    @patch("processor.views_acquire._queue_acquisition_job")
    def test_sentinelone_start_queues_when_file_fetch_available(self, mock_queue):
        mock_queue.return_value = "task-s1"
        System.objects.filter(id=self.system.id).update(
            system_metadata={
                "edr_platform": "SentinelOne",
                "edr_system_id": "s1-agent-id",
                "edr_online_state": "online",
                "edr_windows_usernames": ["alice"],
            }
        )
        OrganizationSentinelOneIntegration.objects.create(
            organization=self.org,
            console_url="https://usea1-contoso.sentinelone.net",
            api_token_encrypted=encrypt_secret("token"),
            site_id="1",
            capabilities_snapshot={
                "tier": "Control",
                "features": [
                    {"id": "file_fetch", "available": True, "status": "available"},
                ],
            },
        )
        res = self.client.post(
            f"/api/systems/{self.system.id}/acquisition-jobs/",
            {"profile_id": "windows_quick", "provider": "sentinelone"},
            format="json",
        )
        self.assertIn(res.status_code, (200, 201, 202))
        mock_queue.assert_called_once()
        job = AcquisitionJob.objects.get(system_id=self.system.id, provider="sentinelone")
        self.assertIn("notice", job.plan)
        skipped = AcquisitionArtifact.objects.filter(
            job=job, status=AcquisitionArtifact.STATUS_SKIPPED
        ).count()
        self.assertGreater(skipped, 0)

    @patch("processor.views_acquire._queue_acquisition_job")
    def test_unknown_provider_returns_400(self, mock_queue):
        res = self.client.post(
            f"/api/systems/{self.system.id}/acquisition-jobs/",
            {"profile_id": "windows_quick", "provider": "made-up"},
            format="json",
        )
        self.assertEqual(res.status_code, 400)
        mock_queue.assert_not_called()

    def test_two_supported_providers_require_choice(self):
        system = System.objects.create(
            organization=self.org,
            name="WS-02",
            os="Windows",
            folder_path="WS-02",
            system_info_source="edr_api",
            system_metadata={
                "edr_platform": "CrowdStrike",
                "edr_system_id": "a" * 32,
                "edr_online_state": "online",
                "velociraptor": {"client_id": "C.fabrikam"},
            },
        )
        OrganizationVelociraptorIntegration.objects.create(
            organization=self.org,
            server_address="vr.example",
            api_client_yaml_encrypted=encrypt_secret("name: test\n"),
        )

        startable = MagicMock()
        startable.capability.return_value = MagicMock(
            state="supported",
            reason="",
        )
        with patch(
            "processor.edr_collection.dispatch.get_collection_backend",
            return_value=startable,
        ):
            provider_id, error = resolve_manual_provider(system, None)
        self.assertIsNone(provider_id)
        self.assertEqual(error, "Choose which EDR")

    @patch("processor.views_acquire._queue_acquisition_job")
    def test_falcon_start_writes_collection_audit(self, mock_queue):
        mock_queue.return_value = "task-audit"

        res = self.client.post(
            f"/api/systems/{self.system.id}/acquisition-jobs/",
            {"profile_id": "windows_quick"},
            format="json",
        )
        self.assertIn(res.status_code, (200, 202))
        job = AcquisitionJob.objects.get(system=self.system)
        with patch(
            "processor.edr_collection.falcon_backend.execute_acquisition_job",
            return_value={"success": True, "status": "complete"},
        ):
            from processor.edr_collection.dispatch import dispatch_collection_job

            dispatch_collection_job(job.id)
        event = CollectionAuditEvent.objects.get(acquisition_job=job)
        self.assertEqual(event.event_type, "collection_start")
        self.assertEqual(event.provider, "falcon")


class AuditSanitizerTests(TestCase):
    def test_sanitizer_drops_secret_keys_and_pem(self):
        dirty = {
            "api_key": "secret-value",
            "nested": {"client_secret": "x"},
            "note": "-----BEGIN PRIVATE KEY-----\nABC\n-----END PRIVATE KEY-----",
            "safe": "WS-01 profile",
        }
        clean = sanitize_audit_value(dirty)
        self.assertNotIn("api_key", clean)
        self.assertNotIn("client_secret", clean.get("nested", {}))
        self.assertIn("[redacted-pem]", clean["note"])
        self.assertEqual(clean["safe"], "WS-01 profile")
