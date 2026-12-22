"""Tests for Identities workbench KPI counts, facet filters, and sorting."""

from __future__ import annotations

from datetime import datetime, timezone

from django.contrib.auth import get_user_model
from django.test import TestCase
from rest_framework.test import APIClient

from processor.models import Organization, OrganizationIdentity


class IdentitiesWorkbenchApiTests(TestCase):
    def setUp(self):
        user_model = get_user_model()
        self.user = user_model.objects.create_user(
            username="id_wb_staff", password="pw", is_staff=True
        )
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)
        self.org = Organization.objects.create(name="WB Org", folder_path="wb_org")

        self.alice = OrganizationIdentity.objects.create(
            organization=self.org,
            display_name="CORP\\alice",
            sid="S-1-5-21-1-2-3-1001",
            account_type=OrganizationIdentity.ACCOUNT_TYPE_DOMAIN,
            is_machine_account=False,
            first_seen=datetime(2026, 8, 1, tzinfo=timezone.utc),
            last_seen=datetime(2026, 9, 10, tzinfo=timezone.utc),
            system_names=["WS-01", "WS-02", "DC-01"],
            artifact_sources=["evtx-v2", "registry_profilelist"],
            observed_privileges=[{"name": "SeDebugPrivilege"}],
        )
        self.bob = OrganizationIdentity.objects.create(
            organization=self.org,
            display_name="bob",
            sid="S-1-5-21-1-2-3-1002",
            account_type=OrganizationIdentity.ACCOUNT_TYPE_LOCAL,
            is_machine_account=False,
            first_seen=datetime(2026, 8, 5, tzinfo=timezone.utc),
            last_seen=datetime(2026, 9, 1, tzinfo=timezone.utc),
            system_names=["WS-01"],
            artifact_sources=["evtx-v2"],
            observed_privileges=[],
        )
        self.noise = OrganizationIdentity.objects.create(
            organization=self.org,
            display_name="0x8007043c",
            account_type=OrganizationIdentity.ACCOUNT_TYPE_UNKNOWN,
            is_machine_account=False,
            first_seen=None,
            last_seen=None,
            system_names=[],
            artifact_sources=["evtx-v2"],
            observed_privileges=[],
        )
        self.ws01 = OrganizationIdentity.objects.create(
            organization=self.org,
            display_name="WS-01$",
            account_type=OrganizationIdentity.ACCOUNT_TYPE_MACHINE,
            is_machine_account=True,
            first_seen=datetime(2026, 7, 1, tzinfo=timezone.utc),
            last_seen=datetime(2026, 9, 12, tzinfo=timezone.utc),
            system_names=["WS-01", "DC-01"],
            artifact_sources=["evtx-v2", "ual"],
            observed_privileges=[],
        )

    def test_kpi_counts_and_available_sources(self):
        resp = self.client.get(
            f"/api/organizations/{self.org.id}/identities/?filter=users_only&sort=-last_seen"
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["total_count"], 4)
        self.assertEqual(data["user_count"], 3)
        self.assertEqual(data["machine_count"], 1)
        self.assertEqual(data["domain_count"], 1)
        self.assertEqual(data["local_count"], 1)
        self.assertEqual(data["high_privilege_count"], 1)
        self.assertEqual(data["available_sources"], ["evtx-v2", "registry_profilelist", "ual"])
        # Non-null newest last_seen first, null last_seen last.
        self.assertEqual(
            [row["display_name"] for row in data["results"]],
            ["CORP\\alice", "bob", "0x8007043c"],
        )

    def test_facet_filters_high_privilege_account_type_and_source(self):
        hp = self.client.get(
            f"/api/organizations/{self.org.id}/identities/?filter=all&high_privilege=true"
        )
        self.assertEqual(hp.status_code, 200)
        self.assertEqual([r["display_name"] for r in hp.json()["results"]], ["CORP\\alice"])

        dom = self.client.get(
            f"/api/organizations/{self.org.id}/identities/?filter=users_only&account_type=domain"
        )
        self.assertEqual(dom.status_code, 200)
        self.assertEqual([r["display_name"] for r in dom.json()["results"]], ["CORP\\alice"])

        src = self.client.get(f"/api/organizations/{self.org.id}/identities/?filter=all&source=ual")
        self.assertEqual(src.status_code, 200)
        self.assertEqual([r["display_name"] for r in src.json()["results"]], ["WS-01$"])

    def test_sort_by_systems_count(self):
        desc = self.client.get(
            f"/api/organizations/{self.org.id}/identities/?filter=all&sort=-systems"
        )
        self.assertEqual(desc.status_code, 200)
        self.assertEqual(
            [r["display_name"] for r in desc.json()["results"]],
            ["CORP\\alice", "WS-01$", "bob", "0x8007043c"],
        )

        asc = self.client.get(
            f"/api/organizations/{self.org.id}/identities/?filter=all&sort=systems"
        )
        self.assertEqual(asc.status_code, 200)
        self.assertEqual(
            [r["display_name"] for r in asc.json()["results"]],
            ["0x8007043c", "bob", "WS-01$", "CORP\\alice"],
        )
