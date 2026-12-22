"""API tests for organization FileVault endpoints."""

from unittest.mock import patch

from django.contrib.auth.models import User
from django.test import TestCase
from django.utils import timezone
from rest_framework.test import APIClient

from processor.models import FileVaultFile, Organization, System, UserProfile


def make_tenant(username: str, org: Organization) -> User:
    user = User.objects.create_user(username=username, password="pass")
    profile, _ = UserProfile.get_or_create_for_user(user)
    profile.organization = org
    profile.save(update_fields=["organization"])
    return user


class FileVaultApiTests(TestCase):
    def setUp(self):
        self.org_a = Organization.objects.create(name="Org A", folder_path="Org_A")
        self.org_b = Organization.objects.create(name="Org B", folder_path="Org_B")
        self.user_a = make_tenant("tenant_a", self.org_a)
        self.system_a = System.objects.create(
            organization=self.org_a,
            name="System A",
            folder_path="System_A",
            hostname="HOST-A",
        )
        self.file_a = FileVaultFile.objects.create(
            system=self.system_a,
            filename="test.txt.dontrun",
            size=100,
            source="mft",
            hash_md5="d" * 32,
            hash_sha256="e" * 64,
            cloud_object_key="find-evil/Org_A/System_A/filevault/mft/1/test.txt.dontrun",
            storage_provider="platform",
            collected_at=timezone.now(),
            status=FileVaultFile.STATUS_AVAILABLE,
        )
        self.client = APIClient()

    def test_cross_org_filevault_settings_returns_403(self):
        self.client.force_authenticate(user=self.user_a)
        res = self.client.get(f"/api/organizations/{self.org_b.id}/filevault/")
        self.assertEqual(res.status_code, 403)

    def test_list_files_with_system_filter(self):
        self.client.force_authenticate(user=self.user_a)
        res = self.client.get(
            f"/api/organizations/{self.org_a.id}/filevault/files/",
            {"system_id": self.system_a.id},
        )
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(len(data["files"]), 1)
        self.assertEqual(data["files"][0]["host_name"], "HOST-A")
        self.assertEqual(data["files"][0]["system_name"], "HOST-A")
        self.assertEqual(data["files"][0]["hash_sha256"], "e" * 64)
        self.assertEqual(data["pagination"]["count"], 1)

    def test_list_files_search_and_pagination(self):
        FileVaultFile.objects.create(
            system=self.system_a,
            filename="other.bin.dontrun",
            size=50,
            source="4104",
            hash_md5="a" * 32,
            hash_sha256="b" * 64,
            collected_at=timezone.now(),
            status=FileVaultFile.STATUS_AVAILABLE,
        )
        self.client.force_authenticate(user=self.user_a)
        res = self.client.get(
            f"/api/organizations/{self.org_a.id}/filevault/files/",
            {"q": "test.txt", "page": 1, "page_size": 1},
        )
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["pagination"]["count"], 1)
        self.assertEqual(data["files"][0]["filename"], "test.txt")

        by_hash = self.client.get(
            f"/api/organizations/{self.org_a.id}/filevault/files/",
            {"q": "eeeeeeee"},
        )
        self.assertEqual(by_hash.status_code, 200)
        self.assertEqual(by_hash.json()["pagination"]["count"], 1)

    @patch("processor.views_filevault.filevault_scan_mft_task.delay")
    def test_enable_filevault_queues_scan(self, mock_delay):
        mock_delay.return_value.id = "task-123"
        self.client.force_authenticate(user=self.user_a)
        res = self.client.patch(
            f"/api/organizations/{self.org_a.id}/filevault/",
            {"filevault_enabled": True},
            format="json",
        )
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.json()["filevault_enabled"])
        mock_delay.assert_called_once_with(self.org_a.id)

    @patch("processor.views_filevault.iter_filevault_object")
    def test_download_headers(self, mock_iter):
        mock_iter.return_value = (iter([b"data"]), "test.txt.dontrun")
        self.client.force_authenticate(user=self.user_a)
        res = self.client.get(
            f"/api/organizations/{self.org_a.id}/filevault/files/{self.file_a.id}/download/"
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res["Content-Type"], "application/octet-stream")
        self.assertIn("attachment", res["Content-Disposition"])
        self.assertIn(".dontrun", res["Content-Disposition"])

    def test_file_detail_includes_metadata(self):
        self.file_a.metadata = {"mft_record": 42}
        self.file_a.save(update_fields=["metadata"])
        self.client.force_authenticate(user=self.user_a)
        res = self.client.get(
            f"/api/organizations/{self.org_a.id}/filevault/files/{self.file_a.id}/"
        )
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["filename"], "test.txt")
        self.assertEqual(data["metadata"]["mft_record"], 42)
        self.assertEqual(data["cloud_object_key"], self.file_a.cloud_object_key)

    def test_resident_presence_by_reference_number(self):
        self.file_a.metadata = {"reference_number": "121363-21", "index": "mft"}
        self.file_a.save(update_fields=["metadata"])
        self.client.force_authenticate(user=self.user_a)
        res = self.client.post(
            f"/api/organizations/{self.org_a.id}/filevault/resident-presence/",
            {
                "lookups": [
                    {"host": "HOST-A", "reference_number": "121363-21"},
                    {"host": "HOST-A", "reference_number": "999-1"},
                ]
            },
            format="json",
        )
        self.assertEqual(res.status_code, 200)
        presence = res.json()["presence"]
        self.assertIn("host-a::121363-21", presence)
        self.assertTrue(presence["host-a::121363-21"]["available"])
        self.assertEqual(presence["host-a::121363-21"]["file_id"], self.file_a.id)
        self.assertNotIn("host-a::999-1", presence)

    def test_resident_presence_cross_org_returns_403(self):
        self.client.force_authenticate(user=self.user_a)
        res = self.client.post(
            f"/api/organizations/{self.org_b.id}/filevault/resident-presence/",
            {"lookups": [{"host": "HOST-A", "reference_number": "1-1"}]},
            format="json",
        )
        self.assertEqual(res.status_code, 403)

    def test_file_detail_cross_org_returns_404(self):
        self.client.force_authenticate(user=self.user_a)
        res = self.client.get(
            f"/api/organizations/{self.org_b.id}/filevault/files/{self.file_a.id}/"
        )
        self.assertEqual(res.status_code, 403)

    @patch("processor.views_filevault.build_filevault_preview_payload")
    def test_file_preview_returns_hex(self, mock_preview):
        mock_preview.return_value = {
            "size": 100,
            "preview_available": True,
            "preview_bytes": 4,
            "preview_limit": 4096,
            "truncated": True,
            "hex": "68656c6c6f",
            "hex_lines": ["00000000  68 65 6c 6c 6f  ........  hello"],
            "text_preview": "hello",
            "is_mostly_text": True,
        }
        self.client.force_authenticate(user=self.user_a)
        res = self.client.get(
            f"/api/organizations/{self.org_a.id}/filevault/files/{self.file_a.id}/preview/",
            {"limit": 4096},
        )
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertTrue(data["preview_available"])
        self.assertEqual(data["hex_lines"][0], "00000000  68 65 6c 6c 6f  ........  hello")
        mock_preview.assert_called_once()

    @patch("processor.views_filevault.build_filevault_preview_payload")
    def test_file_preview_rejects_invalid_limit(self, mock_preview):
        self.client.force_authenticate(user=self.user_a)
        res = self.client.get(
            f"/api/organizations/{self.org_a.id}/filevault/files/{self.file_a.id}/preview/",
            {"limit": 999999},
        )
        self.assertEqual(res.status_code, 400)
        mock_preview.assert_not_called()

    @patch("processor.views_filevault.build_filevault_preview_payload")
    def test_file_preview_unavailable_for_large_file(self, mock_preview):
        mock_preview.return_value = {
            "size": 500000,
            "preview_available": False,
            "reason": "file_exceeds_preview_max_bytes",
            "max_preview_file_bytes": 262144,
            "preview_limit": 4096,
        }
        self.client.force_authenticate(user=self.user_a)
        self.file_a.size = 500000
        self.file_a.save(update_fields=["size"])
        res = self.client.get(
            f"/api/organizations/{self.org_a.id}/filevault/files/{self.file_a.id}/preview/"
        )
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertFalse(data["preview_available"])
        self.assertEqual(data["reason"], "file_exceeds_preview_max_bytes")

    def test_scan_returns_400_when_disabled(self):
        self.client.force_authenticate(user=self.user_a)
        res = self.client.post(f"/api/organizations/{self.org_a.id}/filevault/scan/")
        self.assertEqual(res.status_code, 400)

    def test_phase2_acquire_returns_501(self):
        self.client.force_authenticate(user=self.user_a)
        res = self.client.post(
            f"/api/systems/{self.system_a.id}/filevault/acquire/",
            {"remote_path": r"C:\evil.bat"},
            format="json",
        )
        self.assertEqual(res.status_code, 501)

    def test_recover_4104_returns_400_when_disabled(self):
        self.client.force_authenticate(user=self.user_a)
        res = self.client.post(
            f"/api/systems/{self.system_a.id}/filevault/recover-4104/",
            {},
            format="json",
        )
        self.assertEqual(res.status_code, 400)

    @patch("processor.views_filevault.filevault_recover_4104_task.delay")
    def test_recover_4104_queues_task_when_enabled(self, mock_delay):
        mock_delay.return_value.id = "fv4104-task"
        self.org_a.filevault_enabled = True
        self.org_a.save(update_fields=["filevault_enabled"])
        self.client.force_authenticate(user=self.user_a)
        res = self.client.post(
            f"/api/systems/{self.system_a.id}/filevault/recover-4104/",
            {"script_id": "sb-uid-1"},
            format="json",
        )
        self.assertEqual(res.status_code, 202)
        data = res.json()
        self.assertEqual(data["celery_task_id"], "fv4104-task")
        mock_delay.assert_called_once_with(
            self.system_a.id,
            script_id="sb-uid-1",
            time_range_start=None,
            time_range_end=None,
        )

    @patch("processor.views_filevault.filevault_recover_4104_task.delay")
    def test_recover_4104_returns_409_when_already_in_progress(self, mock_delay):
        from django.core.cache import cache

        from processor.views_filevault import _recover_4104_cache_key

        self.org_a.filevault_enabled = True
        self.org_a.save(update_fields=["filevault_enabled"])
        cache.set(_recover_4104_cache_key(self.system_a.id), "existing-task", timeout=60)
        self.client.force_authenticate(user=self.user_a)
        res = self.client.post(
            f"/api/systems/{self.system_a.id}/filevault/recover-4104/",
            {},
            format="json",
        )
        self.assertEqual(res.status_code, 409)
        mock_delay.assert_not_called()

    def test_recover_4104_cross_org_returns_403(self):
        self.client.force_authenticate(user=self.user_a)
        system_b = System.objects.create(
            organization=self.org_b,
            name="System B",
            folder_path="System_B",
        )
        res = self.client.post(
            f"/api/systems/{system_b.id}/filevault/recover-4104/",
            {},
            format="json",
        )
        self.assertEqual(res.status_code, 403)

    def test_summary_and_sort_on_list_files(self):
        system_2 = System.objects.create(
            organization=self.org_a,
            name="System B2",
            folder_path="System_B2",
            hostname="HOST-B",
        )
        FileVaultFile.objects.create(
            system=system_2,
            filename="alpha_script.ps1.dontrun",
            size=5000,
            source="4104",
            hash_md5="a" * 32,
            collected_at=timezone.now(),
            status=FileVaultFile.STATUS_AVAILABLE,
        )
        self.client.force_authenticate(user=self.user_a)

        # Filtering by source keeps org-wide summary and full hosts list intact.
        res = self.client.get(
            f"/api/organizations/{self.org_a.id}/filevault/files/",
            {"source": "4104", "system_id": system_2.id},
        )
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["pagination"]["count"], 1)
        self.assertEqual(data["summary"]["total_count"], 2)
        self.assertEqual(data["summary"]["by_source"]["mft"], 1)
        self.assertEqual(data["summary"]["by_source"]["4104"], 1)
        self.assertEqual(len(data["summary"]["hosts"]), 2)

        # Sorting by filename asc and size desc works.
        by_name = self.client.get(
            f"/api/organizations/{self.org_a.id}/filevault/files/",
            {"sort": "filename"},
        ).json()["files"]
        self.assertEqual([f["filename"] for f in by_name], ["alpha_script.ps1", "test.txt"])

        by_size = self.client.get(
            f"/api/organizations/{self.org_a.id}/filevault/files/",
            {"sort": "-size"},
        ).json()["files"]
        self.assertEqual([f["size"] for f in by_size], [5000, 100])

        by_host = self.client.get(
            f"/api/organizations/{self.org_a.id}/filevault/files/",
            {"sort": "-host"},
        ).json()["files"]
        self.assertEqual([f["host_name"] for f in by_host], ["HOST-B", "HOST-A"])

    def test_edr_acquired_filter_and_summary_count(self):
        FileVaultFile.objects.create(
            system=self.system_a,
            filename="suspect.exe.dontrun",
            size=2048,
            source="sentinelone",
            hash_md5="1" * 32,
            collected_at=timezone.now(),
            status=FileVaultFile.STATUS_AVAILABLE,
        )
        FileVaultFile.objects.create(
            system=self.system_a,
            filename="dropper.dll.dontrun",
            size=4096,
            source="edr",
            hash_md5="2" * 32,
            collected_at=timezone.now(),
            status=FileVaultFile.STATUS_AVAILABLE,
        )
        FileVaultFile.objects.create(
            system=self.system_a,
            filename="block.ps1.dontrun",
            size=512,
            source="4104",
            hash_md5="3" * 32,
            collected_at=timezone.now(),
            status=FileVaultFile.STATUS_AVAILABLE,
        )
        self.client.force_authenticate(user=self.user_a)
        res = self.client.get(
            f"/api/organizations/{self.org_a.id}/filevault/files/",
            {"source": "edr_acquired"},
        )
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["summary"]["total_count"], 4)
        self.assertEqual(data["summary"]["edr_count"], 2)
        self.assertEqual(data["pagination"]["count"], 2)
        self.assertEqual(
            {f["source"] for f in data["files"]},
            {"sentinelone", "edr"},
        )
