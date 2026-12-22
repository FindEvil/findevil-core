"""Regression tests for #764: Organization/System N+1 SQL & list JSON bloat."""

from __future__ import annotations

from django.contrib.auth import get_user_model
from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext
from rest_framework.test import APIClient

from processor.models import (
    DiskImageFileListing,
    Organization,
    OrganizationFalconIntegration,
    OrganizationSentinelOneIntegration,
    OrganizationStorageBackend,
    System,
)


class OrganizationAndSystemQueryBudgetTests(TestCase):
    def setUp(self):
        user_model = get_user_model()
        self.user = user_model.objects.create_user(
            username="perf_staff",
            password="pw",
            is_staff=True,
        )
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)

    def _create_org_with_systems(self, idx: int, system_count: int) -> Organization:
        org = Organization.objects.create(
            name=f"Org {idx}",
            folder_path=f"org_{idx}",
        )
        if idx % 2 == 0:
            OrganizationFalconIntegration.objects.create(
                organization=org,
                client_id="client_id",
                client_secret_encrypted="enc_secret",
                api_base_url="https://api.crowdstrike.com",
            )
            OrganizationStorageBackend.objects.create(
                organization=org,
                provider=OrganizationStorageBackend.PROVIDER_AWS_S3,
                config={"bucket": f"bucket-{idx}"},
            )
        else:
            OrganizationSentinelOneIntegration.objects.create(
                organization=org,
                console_url=f"https://s1-{idx}.example.com",
                site_id=f"site-{idx}",
                api_token_encrypted="enc_token",
            )

        for s in range(system_count):
            sys_obj = System.objects.create(
                organization=org,
                name=f"HOST-{idx}-{s}",
                hostname=f"HOST-{idx}-{s}",
                folder_path=f"HOST-{idx}-{s}",
                os="Windows",
                status="Extracting" if s == 0 and idx == 0 else "Completed",
                system_info_source="edr_api" if s % 2 == 0 else "",
                system_metadata={
                    "edr_platform": "CrowdStrike Falcon",
                    "edr_online_state": "online",
                    "last_edr_sync": "2026-12-19T10:00:00Z",
                    "edr_network_interfaces": [{"name": "Ethernet", "ip": "10.0.0.1"}] * 10,
                    "large_blob": "x" * 2048,
                },
                network_interfaces=[{"description": "NIC", "ip_addresses": ["10.0.0.1"]}],
                network_profiles=[{"name": "Corp"}],
                vpn_config={"enabled": True},
                domain_info={"is_domain_joined": True, "domain": "contoso.local"},
                discovered_network_entities=[{"ip": "10.0.0.2"}],
            )
            if s % 2 == 0:
                DiskImageFileListing.objects.create(
                    organization=org,
                    system=sys_obj,
                    image_id=f"img-{idx}-{s}",
                    partition_index=0,
                    entry_number=1,
                    sequence=1,
                    full_path="/Windows/System32/cmd.exe",
                    name="cmd.exe",
                    type=DiskImageFileListing.TYPE_FILE,
                    size=1024,
                    is_deleted=False,
                    source=DiskImageFileListing.SOURCE_MFT,
                )
        return org

    def test_organization_list_query_budget_and_slim_payload(self):
        for idx in range(5):
            self._create_org_with_systems(idx, system_count=4)

        with CaptureQueriesContext(connection) as ctx:
            resp = self.client.get("/api/organizations/")

        self.assertEqual(resp.status_code, 200)
        self.assertLessEqual(
            len(ctx),
            6,
            f"Expected <= 6 SQL queries for GET /api/organizations/, got {len(ctx)}: "
            f"{[q['sql'] for q in ctx]}",
        )
        data = resp.json()
        self.assertEqual(len(data), 5)

        org0 = next(o for o in data if o["name"] == "Org 0")
        org1 = next(o for o in data if o["name"] == "Org 1")
        self.assertTrue(org0["falcon_configured"])
        self.assertFalse(org0["sentinelone_configured"])
        self.assertTrue(org0["storage_configured"])
        self.assertEqual(org0["storage_provider"], OrganizationStorageBackend.PROVIDER_AWS_S3)
        self.assertFalse(org1["falcon_configured"])
        self.assertTrue(org1["sentinelone_configured"])
        self.assertFalse(org1["storage_configured"])
        self.assertIsNone(org1["storage_provider"])

        # Org 0 had 1 Extracting system excluded, leaving 3 visible systems.
        self.assertEqual(len(org0["systems"]), 3)
        for sys_row in org0["systems"]:
            self.assertEqual(sys_row["organization_id"], org0["id"])
            for field in (
                "discovered_network_entities",
                "network_interfaces",
                "network_profiles",
                "vpn_config",
                "domain_info",
            ):
                self.assertNotIn(field, sys_row)
            meta = sys_row["system_metadata"]
            self.assertEqual(meta.get("edr_platform"), "CrowdStrike Falcon")
            self.assertEqual(meta.get("edr_online_state"), "online")
            self.assertEqual(meta.get("last_edr_sync"), "2026-12-19T10:00:00Z")
            self.assertNotIn("edr_network_interfaces", meta)
            self.assertNotIn("large_blob", meta)

        by_name = {s["name"]: s for s in org1["systems"]}
        self.assertTrue(by_name["HOST-1-0"]["has_file_listing"])
        self.assertFalse(by_name["HOST-1-1"]["has_file_listing"])

    def test_organization_detail_and_systems_list_query_budget(self):
        org = self._create_org_with_systems(2, system_count=10)

        with CaptureQueriesContext(connection) as detail_ctx:
            detail_resp = self.client.get(f"/api/organizations/{org.id}/")
        self.assertEqual(detail_resp.status_code, 200)
        self.assertLessEqual(
            len(detail_ctx),
            4,
            f"Expected <= 4 SQL queries for GET /api/organizations/<id>/, got {len(detail_ctx)}",
        )

        with CaptureQueriesContext(connection) as list_ctx:
            list_resp = self.client.get(f"/api/organizations/{org.id}/systems/")
        self.assertEqual(list_resp.status_code, 200)
        self.assertLessEqual(
            len(list_ctx),
            4,
            f"Expected <= 4 SQL queries for GET /api/organizations/<id>/systems/, got {len(list_ctx)}",
        )
        rows = list_resp.json()
        self.assertEqual(len(rows), 10)
        for row in rows:
            self.assertEqual(row["organization_id"], org.id)
            self.assertNotIn("network_interfaces", row)
            self.assertNotIn("domain_info", row)
            self.assertNotIn("discovered_network_entities", row)
            self.assertNotIn("large_blob", row["system_metadata"])

        # Single-system detail endpoint keeps full payload.
        first_sys = rows[0]
        single_resp = self.client.get(f"/api/systems/{first_sys['id']}/")
        self.assertEqual(single_resp.status_code, 200)
        single = single_resp.json()
        self.assertIn("network_interfaces", single)
        self.assertIn("domain_info", single)
        self.assertIn("discovered_network_entities", single)
        self.assertIn("edr_network_interfaces", single["system_metadata"])
        self.assertIn("large_blob", single["system_metadata"])
