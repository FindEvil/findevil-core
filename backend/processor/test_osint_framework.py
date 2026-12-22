"""Unified OSINT framework: egress, cache, tenant isolation, integrations API."""

from __future__ import annotations

from datetime import timedelta
from unittest.mock import patch

from django.test import TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from processor.integration_crypto import decrypt_secret, encrypt_secret
from processor.models import Organization, OrganizationOsintIntegration, OsintEnrichmentCache
from processor.osint.egress import egress_allowed_ioc, is_public_ip_address
from processor.osint.providers.mock import MOCK_LOOKUP_CALL_COUNT, reset_mock_lookup_call_count
from processor.osint.service import enrich_one
from processor.test_tenant_permissions import make_tenant


@override_settings(
    OSINT_REGISTER_MOCK_PROVIDER=True,
    OSINT_OFFLINE_MODE=False,
)
class OsintEgressTests(TestCase):
    def test_private_ips_blocked(self):
        self.assertFalse(is_public_ip_address("10.0.0.1"))
        self.assertFalse(is_public_ip_address("192.168.1.1"))
        self.assertFalse(is_public_ip_address("127.0.0.1"))
        self.assertFalse(is_public_ip_address("100.64.0.1"))
        allowed, norm = egress_allowed_ioc("ip", "10.0.0.5")
        self.assertFalse(allowed)
        self.assertEqual(norm, "10.0.0.5")

    def test_internal_domains_blocked(self):
        for dom in (
            "host.local",
            "dc.corp",
            "server.internal",
            "printer.lan",
            "gw.home.arpa",
            "intranet",
        ):
            allowed, _ = egress_allowed_ioc("domain", dom)
            self.assertFalse(allowed, dom)

    def test_public_ioc_allowed(self):
        self.assertTrue(is_public_ip_address("8.8.8.8"))
        allowed, _ = egress_allowed_ioc("ip", "8.8.8.8")
        self.assertTrue(allowed)
        allowed, _ = egress_allowed_ioc("domain", "example.com")
        self.assertTrue(allowed)
        allowed, _ = egress_allowed_ioc(
            "sha256",
            "a" * 64,
        )
        self.assertTrue(allowed)


@override_settings(
    OSINT_REGISTER_MOCK_PROVIDER=True,
    OSINT_OFFLINE_MODE=False,
)
class OsintEnrichmentServiceTests(TestCase):
    def setUp(self):
        reset_mock_lookup_call_count()
        self.org = Organization.objects.create(name="Org A", folder_path="org-a")
        self.other = Organization.objects.create(name="Org B", folder_path="org-b")

    def _configure_mock(self, org: Organization, *, enabled: bool = True) -> None:
        OrganizationOsintIntegration.objects.create(
            organization=org,
            provider_id="mock",
            api_key_encrypted=encrypt_secret("good-key"),
            enabled=enabled,
            connected_at=timezone.now(),
            verified_at=timezone.now(),
        )

    @patch("processor.osint.service._run_provider_lookup")
    def test_disabled_provider_no_outbound(self, mock_lookup):
        self._configure_mock(self.org, enabled=False)
        out = enrich_one(self.org, "mock", "ip", "8.8.8.8")
        self.assertEqual(out["status"], "disabled")
        mock_lookup.assert_not_called()

    @patch("processor.osint.service._run_provider_lookup")
    def test_not_configured_no_outbound(self, mock_lookup):
        out = enrich_one(self.org, "mock", "ip", "8.8.8.8")
        self.assertEqual(out["status"], "not_configured")
        mock_lookup.assert_not_called()

    @override_settings(OSINT_OFFLINE_MODE=True)
    @patch("processor.osint.service._run_provider_lookup")
    def test_offline_mode_blocks(self, mock_lookup):
        self._configure_mock(self.org)
        out = enrich_one(self.org, "mock", "ip", "8.8.8.8")
        self.assertEqual(out["status"], "offline")
        mock_lookup.assert_not_called()

    def test_blocked_private_no_outbound(self):
        self._configure_mock(self.org)
        reset_mock_lookup_call_count()
        out = enrich_one(self.org, "mock", "ip", "10.0.0.8")
        self.assertEqual(out["status"], "blocked_private")
        self.assertEqual(MOCK_LOOKUP_CALL_COUNT, 0)

    def test_cache_hit_skips_outbound(self):
        self._configure_mock(self.org)
        reset_mock_lookup_call_count()
        OsintEnrichmentCache.objects.create(
            organization=self.org,
            provider_id="mock",
            ioc_type="ip",
            normalized_value="8.8.8.8",
            raw_status="ok",
            tags=["cached"],
            summary="from cache",
            fetched_at=timezone.now(),
            expires_at=timezone.now() + timedelta(hours=1),
        )
        out = enrich_one(self.org, "mock", "ip", "8.8.8.8")
        self.assertEqual(out["status"], "ok")
        self.assertTrue(out.get("cached"))
        self.assertEqual(MOCK_LOOKUP_CALL_COUNT, 0)

    def test_negative_cache(self):
        self._configure_mock(self.org)
        OsintEnrichmentCache.objects.create(
            organization=self.org,
            provider_id="mock",
            ioc_type="ip",
            normalized_value="1.2.3.4",
            raw_status="not_found",
            fetched_at=timezone.now(),
            expires_at=timezone.now() + timedelta(minutes=5),
        )
        reset_mock_lookup_call_count()
        out = enrich_one(self.org, "mock", "ip", "1.2.3.4")
        self.assertEqual(out["status"], "not_found")
        self.assertEqual(MOCK_LOOKUP_CALL_COUNT, 0)

    def test_tenant_cache_isolation(self):
        self._configure_mock(self.org)
        self._configure_mock(self.other)
        OsintEnrichmentCache.objects.create(
            organization=self.org,
            provider_id="mock",
            ioc_type="ip",
            normalized_value="8.8.8.8",
            raw_status="ok",
            tags=["org-a"],
            summary="a",
            fetched_at=timezone.now(),
            expires_at=timezone.now() + timedelta(hours=1),
        )
        out = enrich_one(self.other, "mock", "ip", "8.8.8.8")
        self.assertNotEqual(out.get("result", {}).get("summary"), "a")

    def test_live_lookup_populates_cache(self):
        self._configure_mock(self.org)
        out1 = enrich_one(self.org, "mock", "ip", "8.8.8.8")
        self.assertEqual(out1["status"], "ok", out1)
        self.assertTrue(
            OsintEnrichmentCache.objects.filter(
                organization=self.org,
                provider_id="mock",
                ioc_type="ip",
                normalized_value="8.8.8.8",
            ).exists()
        )
        out2 = enrich_one(self.org, "mock", "ip", "8.8.8.8")
        self.assertTrue(out2.get("cached"))
        self.assertEqual(out2["status"], "ok")


@override_settings(OSINT_REGISTER_MOCK_PROVIDER=True)
class OsintIntegrationApiTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Org Contoso", folder_path="contoso")
        self.other = Organization.objects.create(name="Org Fabrikam", folder_path="fabrikam")
        self.user = make_tenant("osint_user", self.org)
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)

    def test_put_encrypts_and_masks(self):
        url = f"/api/organizations/{self.org.id}/integrations/osint/mock/"
        res = self.client.put(url, {"api_key": "secret-mock-key-12"}, format="json")
        self.assertEqual(res.status_code, 200, res.content)
        self.assertNotIn("secret-mock-key", str(res.data))
        self.assertIn("api_key_masked", res.data)
        row = OrganizationOsintIntegration.objects.get(organization=self.org, provider_id="mock")
        self.assertEqual(decrypt_secret(row.api_key_encrypted), "secret-mock-key-12")

    def test_org_isolation_credentials(self):
        OrganizationOsintIntegration.objects.create(
            organization=self.org,
            provider_id="mock",
            api_key_encrypted=encrypt_secret("org-a-key"),
        )
        other_user = make_tenant("other", self.other)
        other_client = APIClient()
        other_client.force_authenticate(user=other_user)
        res = other_client.get(f"/api/organizations/{self.org.id}/integrations/osint/mock/")
        self.assertIn(res.status_code, (403, 404))

    @patch("processor.osint.service._run_provider_lookup")
    def test_enrich_api_blocked_private(self, mock_lookup):
        OrganizationOsintIntegration.objects.create(
            organization=self.org,
            provider_id="mock",
            api_key_encrypted=encrypt_secret("k"),
            enabled=True,
        )
        url = f"/api/organizations/{self.org.id}/osint/enrich/"
        res = self.client.post(
            url,
            {"ioc_type": "ip", "value": "192.168.0.1", "provider_ids": ["mock"]},
            format="json",
        )
        self.assertEqual(res.status_code, 200)
        mock_lookup.assert_not_called()
        statuses = [p["status"] for p in res.data["providers"]]
        self.assertIn("blocked_private", statuses)
