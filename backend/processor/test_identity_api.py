"""Identity API and SID-first merge unit tests."""

from __future__ import annotations

from django.test import TestCase
from rest_framework.test import APIClient

from processor.identity_artifacts import (
    EMPTY_REASON_GROUPS,
    is_valid_identity_sid,
    merge_identity_candidates,
    normalize_username_canonical,
)
from processor.models import Organization, OrganizationIdentity
from processor.test_tenant_permissions import make_tenant


class SidCanonicalizeTests(TestCase):
    def test_rejects_null_sid(self):
        self.assertFalse(is_valid_identity_sid("S-1-0-0"))
        self.assertFalse(is_valid_identity_sid(None))
        self.assertFalse(is_valid_identity_sid(""))
        self.assertTrue(is_valid_identity_sid("S-1-5-21-111-222-333-1001"))

    def test_normalize_domain_user(self):
        self.assertEqual(
            normalize_username_canonical(r"CONTOSO.LOCAL\Alice"),
            r"contoso\Alice",
        )


class SidMergeTests(TestCase):
    def test_exact_sid_merges_variants(self):
        rows = [
            {
                "sid": "S-1-5-21-1-2-3-1001",
                "display_name": r"contoso\alice",
                "username_variants": [r"CONTOSO\alice"],
                "first_seen": None,
                "last_seen": None,
                "system_names": ["WS-01"],
                "artifact_sources": ["evtx"],
                "profile_paths": [],
                "observed_groups": [],
                "observed_privileges": [],
                "rdp_destinations": [],
            },
            {
                "sid": "S-1-5-21-1-2-3-1001",
                "display_name": "alice",
                "username_variants": ["alice"],
                "first_seen": None,
                "last_seen": None,
                "system_names": ["WS-02"],
                "artifact_sources": ["registry_profilelist"],
                "profile_paths": [r"C:\Users\alice"],
                "observed_groups": [
                    {
                        "name": "Domain Admins",
                        "source": "logon",
                        "sid": None,
                        "first_seen": None,
                        "last_seen": None,
                    }
                ],
                "observed_privileges": [],
                "rdp_destinations": [],
            },
            {
                "sid": "S-1-0-0",
                "display_name": r"contoso\bob",
                "username_variants": [r"contoso\bob"],
                "first_seen": None,
                "last_seen": None,
                "system_names": ["WS-01"],
                "artifact_sources": ["evtx"],
                "profile_paths": [],
                "observed_groups": [],
                "observed_privileges": [],
                "rdp_destinations": [],
            },
        ]
        merged = merge_identity_candidates(rows)
        by_sid = {m["sid"]: m for m in merged if m.get("sid")}
        self.assertIn("S-1-5-21-1-2-3-1001", by_sid)
        alice = by_sid["S-1-5-21-1-2-3-1001"]
        self.assertEqual(alice["display_name"], r"contoso\alice")
        self.assertIn("alice", alice["username_variants"])
        self.assertIn(r"C:\Users\alice", alice["profile_paths"])
        self.assertEqual(len(alice["observed_groups"]), 1)
        # S-1-0-0 must not become an identity SID; bob survives as name-only
        self.assertTrue(
            any(m["display_name"] == r"contoso\bob" and not m.get("sid") for m in merged)
        )

    def test_short_name_not_merged_across_hosts(self):
        rows = [
            {
                "sid": None,
                "display_name": "bob",
                "username_variants": ["bob"],
                "first_seen": None,
                "last_seen": None,
                "system_names": ["HOST-A"],
                "artifact_sources": ["shellbags"],
                "profile_paths": [],
                "observed_groups": [],
                "observed_privileges": [],
                "rdp_destinations": [],
            },
            {
                "sid": None,
                "display_name": r"contoso\bob",
                "username_variants": [r"contoso\bob"],
                "first_seen": None,
                "last_seen": None,
                "system_names": ["HOST-B"],
                "artifact_sources": ["evtx"],
                "profile_paths": [],
                "observed_groups": [],
                "observed_privileges": [],
                "rdp_destinations": [],
            },
        ]
        merged = merge_identity_candidates(rows)
        names = {m["display_name"] for m in merged}
        self.assertIn("bob", names)
        self.assertIn(r"contoso\bob", names)

    def test_machine_domain_user_merges_into_sid_on_same_host(self):
        """EVTX MACHINE\\user (no SID) + registry DOMAIN\\user (with SID) on same host."""
        rows = [
            {
                "sid": "S-1-5-21-111-222-333-1010",
                "display_name": r"contoso\jsmith",
                "username_variants": [r"contoso\jsmith", "jsmith"],
                "first_seen": None,
                "last_seen": None,
                "system_names": ["WS-01"],
                "artifact_sources": ["registry_profilelist", "registry_sam"],
                "profile_paths": [r"C:\Users\jsmith"],
                "observed_groups": [{"name": "Administrators", "source": "sam"}],
                "observed_privileges": [],
                "rdp_destinations": [],
            },
            {
                "sid": None,
                "display_name": r"ws-01\jsmith",
                "username_variants": [r"ws-01\jsmith"],
                "first_seen": None,
                "last_seen": None,
                "system_names": ["WS-01"],
                "artifact_sources": ["evtx"],
                "profile_paths": [],
                "observed_groups": [],
                "observed_privileges": [],
                "rdp_destinations": [],
            },
        ]
        merged = merge_identity_candidates(rows)
        self.assertEqual(len(merged), 1)
        cand = merged[0]
        self.assertEqual(cand["sid"], "S-1-5-21-111-222-333-1010")
        self.assertEqual(cand["display_name"], r"contoso\jsmith")
        self.assertIn(r"ws-01\jsmith", cand["username_variants"])
        self.assertIn("evtx", cand["artifact_sources"])
        self.assertIn("registry_profilelist", cand["artifact_sources"])

    def test_well_known_local_not_soft_merged_into_sid(self):
        rows = [
            {
                "sid": "S-1-5-21-1-2-3-500",
                "display_name": r"contoso\Administrator",
                "username_variants": [r"contoso\Administrator"],
                "first_seen": None,
                "last_seen": None,
                "system_names": ["WS-01"],
                "artifact_sources": ["registry_sam"],
                "profile_paths": [],
                "observed_groups": [],
                "observed_privileges": [],
                "rdp_destinations": [],
            },
            {
                "sid": None,
                "display_name": r"ws-01\Administrator",
                "username_variants": [r"ws-01\Administrator"],
                "first_seen": None,
                "last_seen": None,
                "system_names": ["WS-01"],
                "artifact_sources": ["evtx"],
                "profile_paths": [],
                "observed_groups": [],
                "observed_privileges": [],
                "rdp_destinations": [],
            },
        ]
        merged = merge_identity_candidates(rows)
        self.assertEqual(len(merged), 2)


class IdentityApiTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Org ID", folder_path="Org_ID")
        self.user = make_tenant("id_user", self.org)
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)
        self.identity = OrganizationIdentity.objects.create(
            organization=self.org,
            display_name=r"contoso\alice",
            sid="S-1-5-21-111-222-333-1001",
            account_type="domain",
            username_variants=[r"contoso\alice", "alice"],
            system_names=["WS-01"],
            artifact_sources=["evtx"],
            observed_groups=[],
            observed_privileges=[
                {
                    "name": "SeDebugPrivilege",
                    "source": "4672",
                    "logon_id": "0x1",
                    "first_seen": None,
                    "last_seen": None,
                }
            ],
            rdp_destinations=[],
            is_machine_account=False,
        )
        OrganizationIdentity.objects.create(
            organization=self.org,
            display_name=r"contoso\bob",
            sid="S-1-5-21-111-222-333-1002",
            account_type="domain",
            username_variants=[r"contoso\bob"],
            system_names=["WS-01"],
            artifact_sources=["evtx"],
            observed_groups=[{"name": "Users", "source": "logon"}],
            observed_privileges=[],
            rdp_destinations=[],
            is_machine_account=False,
        )

    def test_list_search_q_matches_display_name(self):
        resp = self.client.get(f"/api/organizations/{self.org.id}/identities/?q=alice")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["count"], 1)
        self.assertEqual(data["results"][0]["display_name"], r"contoso\alice")

    def test_lookup_by_username(self):
        resp = self.client.get(
            f"/api/organizations/{self.org.id}/identities/lookup/",
            {"username": r"contoso\alice"},
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["count"], 1)
        self.assertEqual(data["results"][0]["id"], self.identity.id)

    def test_privilege_filter_on_list(self):
        resp = self.client.get(
            f"/api/organizations/{self.org.id}/identities/?privilege=SeDebugPrivilege"
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["count"], 1)
        self.assertEqual(data["results"][0]["display_name"], r"contoso\alice")
        self.assertTrue(data["results"][0]["high_privilege"])

    def test_legacy_users_alias_returns_200(self):
        resp = self.client.get(f"/api/organizations/{self.org.id}/users/")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertIn("results", data)
        self.assertGreaterEqual(data["count"], 1)
        row = data["results"][0]
        self.assertIn("display_name", row)
        self.assertEqual(row["username"], row["display_name"])

    def test_lookup_by_sid(self):
        resp = self.client.get(
            f"/api/organizations/{self.org.id}/identities/lookup/",
            {"sid": "S-1-5-21-111-222-333-1001"},
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["count"], 1)
        self.assertEqual(data["results"][0]["id"], self.identity.id)

    def test_lookup_requires_param(self):
        resp = self.client.get(f"/api/organizations/{self.org.id}/identities/lookup/")
        self.assertEqual(resp.status_code, 400)

    def test_empty_reason_on_groups(self):
        resp = self.client.get(
            f"/api/organizations/{self.org.id}/identities/{self.identity.id}/groups/"
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["count"], 0)
        self.assertEqual(data["empty_reason"], EMPTY_REASON_GROUPS)

    def test_case_identities_alias(self):
        resp = self.client.get(f"/api/cases/{self.org.id}/identities/")
        self.assertEqual(resp.status_code, 200)
