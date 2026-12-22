"""Tests for org-scoped custom collection profiles (CP-2)."""

from __future__ import annotations

from django.contrib.auth.models import User
from django.test import TestCase
from rest_framework.test import APIClient

from processor.edr_collection.audit import sanitize_audit_value
from processor.models import CollectionAuditEvent, CollectionProfile, Organization, UserProfile


def _tenant_user(username: str, org: Organization) -> User:
    user = User.objects.create_user(username=username, password="pass")
    profile, _ = UserProfile.get_or_create_for_user(user)
    profile.organization = org
    profile.save(update_fields=["organization"])
    return user


class CollectionProfilesApiTests(TestCase):
    def setUp(self) -> None:
        self.org = Organization.objects.create(name="Acme", folder_path="Acme")
        self.other_org = Organization.objects.create(name="Fabrikam", folder_path="Fabrikam")
        self.user = _tenant_user("analyst", self.org)
        self.other_user = _tenant_user("other", self.other_org)
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)
        self.base = f"/api/organizations/{self.org.id}/collection-profiles/"

    def _create_minimal(self, name: str = "Quick copy", **extra) -> dict:
        payload = {
            "name": name,
            "description": "Test profile",
            "os": "windows",
            "artifact_ids": ["win_mft"],
            **extra,
        }
        res = self.client.post(self.base, payload, format="json")
        self.assertEqual(res.status_code, 201, res.content)
        return res.json()

    def test_create_list_get_patch(self) -> None:
        created = self._create_minimal()
        profile_id = created["id"]
        self.assertEqual(created["public_id"], f"custom:{profile_id}")
        self.assertEqual(created["artifact_ids"], ["win_mft"])

        list_res = self.client.get(self.base)
        self.assertEqual(list_res.status_code, 200)
        ids = {row["id"] for row in list_res.json()["profiles"]}
        self.assertIn(profile_id, ids)

        detail_res = self.client.get(f"{self.base}{profile_id}/")
        self.assertEqual(detail_res.status_code, 200)
        self.assertGreater(detail_res.json()["artifact_count"], 0)

        patch_res = self.client.patch(
            f"{self.base}{profile_id}/",
            {
                "artifact_ids": ["win_mft", "win_amcache"],
                "custom_paths": [
                    {"label": "Hosts file", "remote_path": "Windows/System32/drivers/etc/hosts"}
                ],
            },
            format="json",
        )
        self.assertEqual(patch_res.status_code, 200)
        body = patch_res.json()
        self.assertEqual(body["artifact_ids"], ["win_mft", "win_amcache"])
        self.assertEqual(len(body["custom_paths"]), 1)

    def test_clone_from_builtin(self) -> None:
        res = self.client.post(
            f"{self.base}clone/",
            {"source": "builtin", "profile_id": "windows_quick", "name": "Cloned quick"},
            format="json",
        )
        self.assertEqual(res.status_code, 201, res.content)
        body = res.json()
        self.assertTrue(body["artifact_ids"])
        self.assertEqual(body["os"], "windows")
        self.assertIn("win_mft", body["artifact_ids"])

    def test_clone_from_custom(self) -> None:
        source = self._create_minimal(name="Source profile")
        res = self.client.post(
            f"{self.base}clone/",
            {"source": "custom", "id": source["id"], "name": "Second source"},
            format="json",
        )
        self.assertEqual(res.status_code, 201)
        self.assertEqual(res.json()["artifact_ids"], source["artifact_ids"])

    def test_archive_hides_from_default_list(self) -> None:
        created = self._create_minimal(name="To archive")
        res = self.client.post(f"{self.base}{created['id']}/archive/", {}, format="json")
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.json()["archived"])

        list_res = self.client.get(self.base)
        self.assertEqual(list_res.status_code, 200)
        self.assertFalse(any(row["id"] == created["id"] for row in list_res.json()["profiles"]))

        archived_res = self.client.get(f"{self.base}?include_archived=1")
        self.assertTrue(any(row["id"] == created["id"] for row in archived_res.json()["profiles"]))

    def test_case_insensitive_name_uniqueness(self) -> None:
        self._create_minimal(name="My Profile")
        dup = self.client.post(
            self.base,
            {
                "name": "my profile",
                "os": "windows",
                "artifact_ids": ["win_mft"],
            },
            format="json",
        )
        self.assertEqual(dup.status_code, 400)
        self.assertEqual(dup.json()["code"], "duplicate_name")

    def test_validation_errors(self) -> None:
        cases = [
            (
                {"name": "X", "os": "windows", "artifact_ids": ["not_real"]},
                "unknown_artifact",
            ),
            (
                {"name": "X", "os": "macos", "artifact_ids": ["win_mft"]},
                "artifact_os_mismatch",
            ),
            (
                {
                    "name": "X",
                    "os": "windows",
                    "custom_paths": [{"label": "bad", "remote_path": "../etc/passwd"}],
                },
                "invalid_custom_path",
            ),
            (
                {"name": "X", "os": "windows", "artifact_ids": [], "custom_paths": []},
                "empty_selection",
            ),
            (
                {"name": "X", "os": "windows", "artifact_ids": ["win_mft"], "extra": 1},
                "unknown_fields",
            ),
        ]
        for payload, code in cases:
            res = self.client.post(self.base, payload, format="json")
            self.assertEqual(res.status_code, 400, (payload, res.content))
            self.assertEqual(res.json()["code"], code, payload)

    def test_tenant_isolation(self) -> None:
        created = self._create_minimal()
        other_client = APIClient()
        other_client.force_authenticate(user=self.other_user)

        forbidden = other_client.get(f"/api/organizations/{self.org.id}/collection-profiles/")
        self.assertEqual(forbidden.status_code, 403)

        not_found = other_client.get(
            f"/api/organizations/{self.other_org.id}/collection-profiles/{created['id']}/"
        )
        self.assertEqual(not_found.status_code, 404)

    def test_audit_events_sanitized(self) -> None:
        self._create_minimal(name="Audited")
        event = CollectionAuditEvent.objects.filter(
            organization=self.org, event_type="collection_profile_create"
        ).latest("created_at")
        clean = sanitize_audit_value(event.details)
        self.assertIn("profile_id", clean)
        self.assertTrue(str(clean["profile_id"]).startswith("custom:"))


class AcquisitionProfilesMergeTests(TestCase):
    def setUp(self) -> None:
        self.org = Organization.objects.create(name="MergeOrg", folder_path="MergeOrg")
        self.user = _tenant_user("merge_user", self.org)
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)
        CollectionProfile.objects.create(
            organization=self.org,
            name="Org custom",
            os=CollectionProfile.OS_WINDOWS,
            artifact_ids=["win_mft"],
            created_by=self.user,
            updated_by=self.user,
        )

    def test_merges_builtin_and_custom_with_source(self) -> None:
        res = self.client.get("/api/acquisition-profiles/?os=windows")
        self.assertEqual(res.status_code, 200)
        profiles = res.json()["profiles"]
        builtin = next(p for p in profiles if p["id"] == "windows_quick")
        self.assertEqual(builtin["source"], "builtin")
        self.assertIn("artifacts", builtin)
        self.assertIn("artifact_count", builtin)

        custom = next(p for p in profiles if p["id"].startswith("custom:"))
        self.assertEqual(custom["source"], "custom")
        self.assertEqual(custom["name"], "Org custom")
        self.assertIn("artifacts", custom)

    def test_staff_without_org_gets_builtin_only(self) -> None:
        staff = User.objects.create_user(username="staff", password="pass", is_staff=True)
        client = APIClient()
        client.force_authenticate(user=staff)
        res = client.get("/api/acquisition-profiles/?os=windows")
        self.assertEqual(res.status_code, 200)
        profiles = res.json()["profiles"]
        self.assertTrue(all(p.get("source") == "builtin" for p in profiles))
        self.assertFalse(any(str(p["id"]).startswith("custom:") for p in profiles))
