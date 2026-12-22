"""API tests for disk-image file listing (#513): paging, filters, tenant isolation."""

from __future__ import annotations

from django.contrib.auth.models import User
from django.test import TestCase
from rest_framework.test import APIClient

from processor.models import DiskImageFileListing, Organization, System, UserProfile


def _row(
    *,
    org: Organization,
    system: System,
    image_id: str = "sys1-cf1",
    partition_index: int = 0,
    entry_number: int,
    sequence: int = 1,
    full_path: str,
    name: str,
    type: str = DiskImageFileListing.TYPE_FILE,
    size: int = 100,
    is_deleted: bool = False,
    source: str = DiskImageFileListing.SOURCE_MFT,
) -> DiskImageFileListing:
    return DiskImageFileListing.objects.create(
        organization=org,
        system=system,
        image_id=image_id,
        partition_index=partition_index,
        entry_number=entry_number,
        sequence=sequence,
        full_path=full_path,
        name=name,
        type=type,
        size=size,
        is_deleted=is_deleted,
        source=source,
    )


class DiskImageFileListingApiTests(TestCase):
    def setUp(self):
        self.org_a = Organization.objects.create(name="Contoso", folder_path="contoso")
        self.org_b = Organization.objects.create(name="Fabrikam", folder_path="fabrikam")
        self.system_a = System.objects.create(
            organization=self.org_a,
            name="WS-01",
            hostname="WS-01",
            os="Windows",
        )
        self.system_a2 = System.objects.create(
            organization=self.org_a,
            name="WS-02",
            hostname="WS-02",
            os="Windows",
        )
        self.system_b = System.objects.create(
            organization=self.org_b,
            name="HOST-A",
            hostname="HOST-A",
            os="Windows",
        )

        self.user_a = User.objects.create_user(username="alice", password="x")
        profile_a, _ = UserProfile.get_or_create_for_user(self.user_a)
        profile_a.organization = self.org_a
        profile_a.save(update_fields=["organization"])
        self.user_b = User.objects.create_user(username="bob", password="x")
        profile_b, _ = UserProfile.get_or_create_for_user(self.user_b)
        profile_b.organization = self.org_b
        profile_b.save(update_fields=["organization"])
        self.staff = User.objects.create_user(username="staff", password="x", is_staff=True)

        # Sample listing for Contoso WS-01 (synthetic paths only).
        _row(
            org=self.org_a,
            system=self.system_a,
            entry_number=5,
            full_path="/.",
            name=".",
            type=DiskImageFileListing.TYPE_FOLDER,
            size=0,
        )
        _row(
            org=self.org_a,
            system=self.system_a,
            entry_number=10,
            full_path="/Windows",
            name="Windows",
            type=DiskImageFileListing.TYPE_FOLDER,
            size=0,
        )
        _row(
            org=self.org_a,
            system=self.system_a,
            entry_number=20,
            full_path="/Windows/System32/cmd.exe",
            name="cmd.exe",
            size=300_000,
        )
        _row(
            org=self.org_a,
            system=self.system_a,
            entry_number=21,
            full_path="/Windows/System32/notepad.exe",
            name="notepad.exe",
            size=200_000,
        )
        _row(
            org=self.org_a,
            system=self.system_a,
            entry_number=30,
            full_path="/Users/alice/secret.tmp",
            name="secret.tmp",
            size=50,
            is_deleted=True,
        )
        _row(
            org=self.org_a,
            system=self.system_a,
            partition_index=1,
            entry_number=1,
            full_path="/$MFT",
            name="$MFT",
            size=1024,
        )
        # Same org, other system — must never appear for system_a queries.
        _row(
            org=self.org_a,
            system=self.system_a2,
            entry_number=99,
            full_path="/Other/only-on-ws02.txt",
            name="only-on-ws02.txt",
        )
        # Other org — must never appear for Contoso users.
        _row(
            org=self.org_b,
            system=self.system_b,
            entry_number=1,
            full_path="/Fabrikam/private.bin",
            name="private.bin",
        )

        self.client = APIClient()

    def _list(self, system_id: int, **params):
        return self.client.get(f"/api/systems/{system_id}/file-listing/", params)

    def test_paging_and_filters(self):
        self.client.force_authenticate(user=self.user_a)

        page1 = self._list(self.system_a.id, page=1, page_size=2)
        self.assertEqual(page1.status_code, 200)
        body = page1.json()
        self.assertEqual(body["count"], 6)
        self.assertTrue(body["has_file_listing"])
        self.assertEqual(len(body["results"]), 2)
        self.assertIsNotNone(body["next"])
        self.assertIsNone(body["previous"])

        page2 = self._list(self.system_a.id, page=2, page_size=2)
        self.assertEqual(page2.status_code, 200)
        self.assertEqual(len(page2.json()["results"]), 2)
        self.assertIsNotNone(page2.json()["previous"])

        by_partition = self._list(self.system_a.id, partition=1)
        self.assertEqual(by_partition.status_code, 200)
        self.assertEqual(by_partition.json()["count"], 1)
        self.assertEqual(by_partition.json()["results"][0]["name"], "$MFT")

        by_prefix = self._list(self.system_a.id, path_prefix="/Windows/System32")
        self.assertEqual(by_prefix.status_code, 200)
        names = {r["name"] for r in by_prefix.json()["results"]}
        self.assertEqual(names, {"cmd.exe", "notepad.exe"})

        by_name = self._list(self.system_a.id, name="cmd")
        self.assertEqual(by_name.status_code, 200)
        self.assertEqual(by_name.json()["count"], 1)
        self.assertEqual(by_name.json()["results"][0]["full_path"], "/Windows/System32/cmd.exe")

        deleted = self._list(self.system_a.id, deleted_only="true")
        self.assertEqual(deleted.status_code, 200)
        self.assertEqual(deleted.json()["count"], 1)
        self.assertTrue(deleted.json()["results"][0]["is_deleted"])
        self.assertEqual(deleted.json()["results"][0]["name"], "secret.tmp")

    def test_tenant_isolation_other_org_and_system(self):
        self.client.force_authenticate(user=self.user_a)

        res = self._list(self.system_a.id)
        self.assertEqual(res.status_code, 200)
        paths = {r["full_path"] for r in res.json()["results"]}
        self.assertNotIn("/Other/only-on-ws02.txt", paths)
        self.assertNotIn("/Fabrikam/private.bin", paths)
        for row in res.json()["results"]:
            self.assertEqual(row["organization_id"], self.org_a.id)
            self.assertEqual(row["system_id"], self.system_a.id)

        # Contoso user must not read Fabrikam system listing.
        denied = self._list(self.system_b.id)
        self.assertEqual(denied.status_code, 403)

        # Fabrikam user must not see Contoso rows even if they guess the system id.
        self.client.force_authenticate(user=self.user_b)
        cross = self._list(self.system_a.id)
        self.assertEqual(cross.status_code, 403)

    def test_empty_system_has_no_listing_flag(self):
        empty = System.objects.create(
            organization=self.org_a,
            name="HOST-EMPTY",
            hostname="HOST-EMPTY",
            os="Windows",
        )
        self.client.force_authenticate(user=self.user_a)
        res = self._list(empty.id)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["count"], 0)
        self.assertFalse(res.json()["has_file_listing"])

    def test_system_serializer_has_file_listing(self):
        self.client.force_authenticate(user=self.staff)
        res = self.client.get(f"/api/systems/{self.system_a.id}/")
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.json().get("has_file_listing"))

        empty = System.objects.create(
            organization=self.org_a,
            name="HOST-EMPTY-2",
            hostname="HOST-EMPTY-2",
            os="Windows",
        )
        res2 = self.client.get(f"/api/systems/{empty.id}/")
        self.assertEqual(res2.status_code, 200)
        self.assertFalse(res2.json().get("has_file_listing"))
