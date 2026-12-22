"""IPinfo OSINT: local MMDB, REST layering, egress, attribution, tenant isolation."""

from __future__ import annotations

import tempfile
from pathlib import Path
from unittest import mock

from django.test import TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from processor.models import Organization, OsintEnrichmentCache
from processor.osint.http_client import OsintHttpResponse
from processor.osint.ipinfo.client import (
    BATCH_MAX,
    detect_rest_tier,
    lookup_batch,
    tags_from_payload,
)
from processor.osint.ipinfo.mmdb import (
    IPINFO_ATTRIBUTION,
    IPINFO_ATTRIBUTION_URL,
    install_mmdb_bytes,
    reset_mmdb_reader_cache,
)
from processor.osint.providers.base import ProviderCredentials
from processor.osint.providers.ipinfo import IpinfoOsintProvider
from processor.osint.service import enrich_one
from processor.osint.types import IocSpec
from processor.test_tenant_permissions import make_tenant

_LITE_RECORD = {
    "country": "United States",
    "country_code": "US",
    "continent": "North America",
    "continent_code": "NA",
    "asn": "AS15169",
    "as_name": "Google LLC",
    "as_domain": "google.com",
}


class IpinfoClientUnitTests(TestCase):
    def test_detect_rest_tier_from_shape(self):
        self.assertEqual(detect_rest_tier(_LITE_RECORD), "lite")
        self.assertEqual(
            detect_rest_tier({**_LITE_RECORD, "privacy": {"vpn": True}}),
            "core_or_higher",
        )

    def test_tags_include_privacy_flags(self):
        tags = tags_from_payload({**_LITE_RECORD, "privacy": {"vpn": True, "hosting": True}})
        self.assertIn("US", tags)
        self.assertIn("AS15169", tags)
        self.assertIn("is_vpn", tags)
        self.assertIn("is_hosting", tags)

    @override_settings(OSINT_OFFLINE_MODE=False)
    @mock.patch("processor.osint.ipinfo.client.osint_http_request_json")
    def test_batch_uses_post_without_token_in_url(self, mock_http):
        mock_http.return_value = OsintHttpResponse(
            status=200,
            data={"8.8.8.8": _LITE_RECORD},
            body="",
        )
        out = lookup_batch("secret-token", ["8.8.8.8"], use_lite_batch=True)
        self.assertIn("8.8.8.8", out)
        args, kwargs = mock_http.call_args
        self.assertEqual(kwargs["method"], "POST")
        self.assertIn("secret-token", kwargs["headers"]["Authorization"])
        self.assertNotIn("token=", kwargs["url"])

    def test_batch_max_guard(self):
        from processor.osint.ipinfo.client import IpinfoClientError

        ips = [f"1.0.0.{i}" for i in range(BATCH_MAX + 1)]
        with self.assertRaises(IpinfoClientError):
            lookup_batch("t", ips)


@override_settings(
    OSINT_OFFLINE_MODE=True,
    OSINT_IPINFO_LITE_MMDB_PATH="/tmp/unused.mmdb",
)
class IpinfoProviderOfflineMmdbTests(TestCase):
    def setUp(self):
        self.provider = IpinfoOsintProvider()
        self.ioc = IocSpec(ioc_type="ip", value="8.8.8.8", normalized_value="8.8.8.8")

    @mock.patch("processor.osint.providers.ipinfo.lookup_ip_auto_route")
    @mock.patch("processor.osint.providers.ipinfo.lookup_lite_mmdb")
    def test_local_lookup_no_http(self, mock_mmdb, mock_rest):
        mock_mmdb.return_value = dict(_LITE_RECORD)
        outcome = self.provider.lookup(ProviderCredentials(api_key="byo-token"), self.ioc)
        self.assertEqual(outcome.raw_status, "ok")
        mock_rest.assert_not_called()
        self.assertEqual(outcome.result.extra.get("attribution"), IPINFO_ATTRIBUTION)
        self.assertEqual(outcome.result.extra.get("attribution_url"), IPINFO_ATTRIBUTION_URL)

    @mock.patch("processor.osint.providers.ipinfo.lookup_lite_mmdb")
    def test_missing_mmdb_graceful(self, mock_mmdb):
        mock_mmdb.return_value = None
        outcome = self.provider.lookup(ProviderCredentials(api_key=""), self.ioc)
        self.assertEqual(outcome.raw_status, "not_found")


@override_settings(OSINT_OFFLINE_MODE=False)
class IpinfoProviderRestTests(TestCase):
    @mock.patch("processor.osint.providers.ipinfo.lookup_lite_mmdb", return_value=_LITE_RECORD)
    @mock.patch("processor.osint.providers.ipinfo.lookup_ip_auto_route")
    def test_rest_layer_merges(self, mock_rest, _mock_mmdb):
        mock_rest.return_value = {
            **_LITE_RECORD,
            "privacy": {"vpn": True},
        }
        provider = IpinfoOsintProvider()
        ioc = IocSpec(ioc_type="ip", value="8.8.8.8", normalized_value="8.8.8.8")
        outcome = provider.lookup(ProviderCredentials(api_key="token"), ioc)
        self.assertEqual(outcome.raw_status, "ok")
        self.assertIn("is_vpn", outcome.result.tags)
        self.assertIn("rest", outcome.result.extra.get("source_layers", []))

    @mock.patch("processor.osint.providers.ipinfo.lookup_batch")
    @mock.patch("processor.osint.providers.ipinfo.lookup_lite_mmdb", return_value=None)
    def test_batch_lookup(self, _mmdb, mock_batch):
        mock_batch.return_value = {"8.8.8.8": _LITE_RECORD, "1.1.1.1": _LITE_RECORD}
        provider = IpinfoOsintProvider()
        iocs = [
            IocSpec(ioc_type="ip", value="8.8.8.8", normalized_value="8.8.8.8"),
            IocSpec(ioc_type="ip", value="1.1.1.1", normalized_value="1.1.1.1"),
        ]
        outcomes = provider.lookup_batch(ProviderCredentials(api_key="token"), iocs)
        self.assertTrue(all(o.raw_status == "ok" for o in outcomes))

    @mock.patch("processor.osint.providers.ipinfo.lookup_ip_auto_route")
    @mock.patch("processor.osint.providers.ipinfo.lookup_lite_mmdb", return_value=_LITE_RECORD)
    def test_rate_limit_handling(self, _mmdb, mock_rest):
        from processor.osint.ipinfo.client import IpinfoClientError

        mock_rest.side_effect = IpinfoClientError(
            "limited",
            code="ipinfo_rate_limited",
            retry_after=120,
        )
        provider = IpinfoOsintProvider()
        ioc = IocSpec(ioc_type="ip", value="8.8.8.8", normalized_value="8.8.8.8")
        outcome = provider.lookup(ProviderCredentials(api_key="token"), ioc)
        self.assertEqual(outcome.raw_status, "ok")
        self.assertIn("mmdb", outcome.result.extra.get("source_layers", []))


@override_settings(OSINT_OFFLINE_MODE=True)
class IpinfoEnrichmentServiceTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Org IP", folder_path="org-ip")

    @mock.patch("processor.osint.service._run_provider_lookup")
    @mock.patch("processor.osint.integration_policy.mmdb_is_available", return_value=True)
    def test_offline_still_enriches_with_mmdb(self, _avail, mock_lookup):
        mock_lookup.return_value = ("ok", None, None)
        out = enrich_one(self.org, "ipinfo", "ip", "8.8.8.8")
        self.assertNotEqual(out["status"], "offline")
        mock_lookup.assert_called()

    @mock.patch("processor.osint.service._run_provider_lookup")
    @mock.patch("processor.osint.integration_policy.mmdb_is_available", return_value=True)
    def test_private_ip_blocked(self, _avail, mock_lookup):
        out = enrich_one(self.org, "ipinfo", "ip", "192.168.0.4")
        self.assertEqual(out["status"], "blocked_private")
        mock_lookup.assert_not_called()


class IpinfoMmdbInstallTests(TestCase):
    def test_install_round_trip(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "test.mmdb"
            with override_settings(OSINT_IPINFO_LITE_MMDB_PATH=str(path)):
                reset_mmdb_reader_cache()
                fake = b"fake-mmdb-bytes-for-test"
                install_mmdb_bytes(fake, source="upload", sha256_hex="")
                self.assertTrue(path.is_file())
                reset_mmdb_reader_cache()


class IpinfoIntegrationApiTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.org = Organization.objects.create(name="Org A", folder_path="a")
        self.user = make_tenant("ipinfo_user", self.org)
        self.client.force_authenticate(user=self.user)

    @mock.patch("processor.osint.integration_policy.mmdb_is_available", return_value=True)
    @mock.patch("processor.views_osint.mmdb_metadata_payload")
    def test_status_includes_attribution(self, mock_meta, _avail):
        mock_meta.return_value = {
            "available": True,
            "dataset_date": "2026-12-18",
            "attribution": {
                "text": IPINFO_ATTRIBUTION,
                "url": IPINFO_ATTRIBUTION_URL,
                "license": "CC BY-SA 4.0",
            },
        }
        res = self.client.get(f"/api/organizations/{self.org.id}/integrations/osint/ipinfo/")
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertTrue(body.get("configured"))
        self.assertEqual(body["attribution"]["text"], IPINFO_ATTRIBUTION)

    @mock.patch("processor.osint.integration_policy.mmdb_is_available", return_value=True)
    def test_tenant_isolation_cache_rows(self, _avail):
        other = Organization.objects.create(name="Org B", folder_path="b")
        OsintEnrichmentCache.objects.create(
            organization=self.org,
            provider_id="ipinfo",
            ioc_type="ip",
            normalized_value="8.8.8.8",
            raw_status="ok",
            tags=["US"],
            summary="org-a-only",
            fetched_at=timezone.now(),
            expires_at=timezone.now() + timezone.timedelta(days=1),
        )
        hit_b = OsintEnrichmentCache.objects.filter(
            organization=other,
            provider_id="ipinfo",
            normalized_value="8.8.8.8",
        ).first()
        self.assertIsNone(hit_b)
        hit_a = OsintEnrichmentCache.objects.filter(
            organization=self.org,
            provider_id="ipinfo",
            normalized_value="8.8.8.8",
        ).first()
        self.assertIsNotNone(hit_a)
        self.assertEqual(hit_a.summary, "org-a-only")
