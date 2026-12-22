"""GreyNoise OSINT connector: Community/Enterprise lookups, quota guard, caching."""

from __future__ import annotations

from datetime import timedelta
from unittest.mock import patch

from django.test import TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from processor.integration_crypto import encrypt_secret
from processor.models import Organization, OrganizationOsintIntegration, OsintEnrichmentCache
from processor.osint.greynoise_client import (
    TIER_COMMUNITY,
    TIER_ENTERPRISE,
    GreyNoiseClientError,
)
from processor.osint.http_client import OsintHttpResponse
from processor.osint.providers.base import ProviderCredentials
from processor.osint.providers.greynoise import GreyNoiseOsintProvider
from processor.osint.service import enrich_one
from processor.osint.types import IocSpec
from processor.test_tenant_permissions import make_tenant


def _gn_creds(*, tier: str = TIER_COMMUNITY) -> ProviderCredentials:
    return ProviderCredentials(
        api_key="test-gn-key",
        api_base_url="https://api.greynoise.io",
        metadata=(("tier", tier),),
    )


class GreyNoiseProviderUnitTests(TestCase):
    def test_community_lookup_normalizes_tags(self):
        provider = GreyNoiseOsintProvider()
        ioc = IocSpec(ioc_type="ip", value="1.2.3.4", normalized_value="1.2.3.4")
        with patch(
            "processor.osint.providers.greynoise.community_ip_lookup",
            return_value={
                "ip": "1.2.3.4",
                "noise": True,
                "riot": False,
                "classification": "benign",
                "name": "Contoso CDN",
                "link": "https://viz.greynoise.io/map/1.2.3.4",
                "last_seen": "2025-01-01",
            },
        ):
            outcome = provider.lookup(_gn_creds(), ioc)
        self.assertEqual(outcome.raw_status, "ok")
        assert outcome.result
        self.assertIn("gn_noise", outcome.result.tags)
        self.assertIn("gn_classification", outcome.result.tags)
        self.assertNotIn("gn_riot", outcome.result.tags)
        self.assertEqual(outcome.result.extra.get("link"), "https://viz.greynoise.io/map/1.2.3.4")

    def test_404_is_not_found_not_benign(self):
        provider = GreyNoiseOsintProvider()
        ioc = IocSpec(ioc_type="ip", value="1.2.3.4", normalized_value="1.2.3.4")
        with patch(
            "processor.osint.providers.greynoise.community_ip_lookup",
            return_value=None,
        ):
            outcome = provider.lookup(_gn_creds(), ioc)
        self.assertEqual(outcome.raw_status, "not_found")
        self.assertIsNone(outcome.result)

    def test_enterprise_bulk_fallback_on_forbidden(self):
        provider = GreyNoiseOsintProvider()
        iocs = [
            IocSpec(ioc_type="ip", value="1.2.3.4", normalized_value="1.2.3.4"),
        ]
        with (
            patch(
                "processor.osint.providers.greynoise.enterprise_ip_bulk_lookup",
                side_effect=GreyNoiseClientError("greynoise_enterprise_forbidden"),
            ),
            patch(
                "processor.osint.providers.greynoise.enterprise_ip_lookup",
                return_value=None,
            ),
        ):
            outcomes = provider.lookup_batch(_gn_creds(tier=TIER_ENTERPRISE), iocs)
        self.assertEqual(len(outcomes), 1)
        self.assertEqual(outcomes[0].raw_status, "not_found")


@override_settings(OSINT_OFFLINE_MODE=False)
class GreyNoiseServiceTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Org GN", folder_path="org-gn")
        OrganizationOsintIntegration.objects.create(
            organization=self.org,
            provider_id="greynoise",
            api_key_encrypted=encrypt_secret("gn-key"),
            enabled=True,
            auto_enrich=True,
            provider_settings={"tier": TIER_COMMUNITY},
            connected_at=timezone.now(),
            verified_at=timezone.now(),
        )

    def test_negative_cache_48h(self):
        provider = GreyNoiseOsintProvider()
        self.assertEqual(provider.negative_ttl_seconds, 172800)

    @patch("processor.osint.service._run_provider_lookup")
    def test_background_auto_enrich_blocked_community(self, mock_lookup):
        out = enrich_one(self.org, "greynoise", "ip", "8.8.8.8", background=True)
        self.assertEqual(out["status"], "disabled")
        self.assertIn("50 lookups", out.get("detail", ""))
        mock_lookup.assert_not_called()

    @patch("processor.osint.service._run_provider_lookup")
    def test_background_allowed_with_override(self, mock_lookup):
        OrganizationOsintIntegration.objects.filter(organization=self.org).update(
            provider_settings={
                "tier": TIER_COMMUNITY,
                "community_auto_enrich_override": True,
            }
        )
        mock_lookup.return_value = ("ok", None, None)
        enrich_one(self.org, "greynoise", "ip", "8.8.8.8", background=True)
        mock_lookup.assert_called_once()

    @patch("processor.osint.service._run_provider_lookup")
    def test_on_demand_not_blocked_community(self, mock_lookup):
        mock_lookup.return_value = ("not_found", None, None)
        out = enrich_one(self.org, "greynoise", "ip", "8.8.8.8", background=False)
        self.assertEqual(out["status"], "not_found")
        mock_lookup.assert_called_once()

    def test_blocked_private_no_lookup(self):
        with patch("processor.osint.service._run_provider_lookup") as mock_lookup:
            out = enrich_one(self.org, "greynoise", "ip", "10.0.0.4")
        self.assertEqual(out["status"], "blocked_private")
        mock_lookup.assert_not_called()

    def test_not_found_negative_cache_ttl(self):
        with patch(
            "processor.osint.service._run_provider_lookup",
            return_value=("not_found", None, None),
        ):
            enrich_one(self.org, "greynoise", "ip", "8.8.4.4")
        row = OsintEnrichmentCache.objects.get(
            organization=self.org,
            provider_id="greynoise",
            normalized_value="8.8.4.4",
        )
        self.assertEqual(row.raw_status, "not_found")
        delta = row.expires_at - row.fetched_at
        self.assertGreaterEqual(delta, timedelta(hours=47))

    @patch("processor.osint.service._run_provider_lookup")
    def test_rate_limit_sets_org_backoff(self, mock_lookup):
        mock_lookup.return_value = ("rate_limited", None, 90)
        out = enrich_one(self.org, "greynoise", "ip", "8.8.8.8")
        self.assertEqual(out["status"], "rate_limited")
        row = OrganizationOsintIntegration.objects.get(organization=self.org)
        self.assertIsNotNone(row.rate_limited_until)

    @override_settings(OSINT_OFFLINE_MODE=True)
    @patch("processor.osint.service._run_provider_lookup")
    def test_offline_mode(self, mock_lookup):
        out = enrich_one(self.org, "greynoise", "ip", "8.8.8.8")
        self.assertEqual(out["status"], "offline")
        mock_lookup.assert_not_called()


class GreyNoiseClientTests(TestCase):
    @patch("processor.osint.greynoise_client.osint_http_request")
    def test_detect_tier_enterprise(self, mock_http):
        mock_http.side_effect = [
            OsintHttpResponse(
                status=200, data={"ip": "8.8.8.8"}, body="{}", retry_after_seconds=None
            ),
        ]
        from processor.osint.greynoise_client import detect_api_tier

        self.assertEqual(detect_api_tier("k"), TIER_ENTERPRISE)

    @patch("processor.osint.greynoise_client.osint_http_request")
    def test_detect_tier_community(self, mock_http):
        mock_http.side_effect = [
            OsintHttpResponse(status=403, data={}, body="{}", retry_after_seconds=None),
            OsintHttpResponse(status=404, data={}, body="{}", retry_after_seconds=None),
        ]
        from processor.osint.greynoise_client import detect_api_tier

        self.assertEqual(detect_api_tier("k"), TIER_COMMUNITY)

    @patch("processor.osint.greynoise_client.osint_http_request")
    def test_verify_accepts_404(self, mock_http):
        mock_http.side_effect = [
            OsintHttpResponse(status=403, data={}, body="{}", retry_after_seconds=None),
            OsintHttpResponse(status=404, data={}, body="{}", retry_after_seconds=None),
        ]
        from processor.osint.greynoise_client import verify_api_key

        ok, detail = verify_api_key("k")
        self.assertTrue(ok)
        self.assertIn("Community", detail)


@override_settings(OSINT_OFFLINE_MODE=False)
class GreyNoiseIntegrationApiTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Org A", folder_path="gn-a")
        self.user = make_tenant("gn_user", self.org)
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)

    @patch("processor.views_osint.detect_api_tier", return_value=TIER_COMMUNITY)
    @patch("processor.osint.greynoise_client.verify_api_key", return_value=(True, "ok"))
    def test_put_registers_greynoise(self, _mock_verify, _mock_tier):
        url = f"/api/organizations/{self.org.id}/integrations/osint/greynoise/"
        res = self.client.put(url, {"api_key": "secret-gn"}, format="json")
        self.assertEqual(res.status_code, 200, res.content)
        row = OrganizationOsintIntegration.objects.get(
            organization=self.org, provider_id="greynoise"
        )
        self.assertEqual(row.provider_settings.get("tier"), TIER_COMMUNITY)

    def test_providers_list_includes_greynoise(self):
        res = self.client.get(f"/api/organizations/{self.org.id}/integrations/osint/providers/")
        self.assertEqual(res.status_code, 200)
        ids = [p["provider_id"] for p in res.data["providers"]]
        self.assertIn("greynoise", ids)
