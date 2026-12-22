"""Tests for Falcon RTR file acquisition."""

from unittest.mock import MagicMock, patch

from django.contrib.auth.models import User
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from .edr_connectors.crowdstrike import CrowdStrikeConnector
from .falcon_acquire import (
    _download_filename,
    _validate_falcon_archive,
    acquire_file_from_device,
    build_acquire_filename,
    validate_remote_path,
)
from .falcon_crypto import encrypt_secret
from .models import Organization, OrganizationFalconIntegration, System, UserProfile


class FalconAcquireValidationTests(TestCase):
    def test_validate_remote_path_rejects_empty(self):
        self.assertEqual(validate_remote_path(""), "file_path is required.")
        self.assertEqual(validate_remote_path("   "), "file_path is required.")

    def test_validate_remote_path_rejects_traversal(self):
        self.assertIn("..", validate_remote_path("C:\\..\\Windows\\hosts") or "")

    def test_validate_falcon_archive_rejects_json(self):
        err = _validate_falcon_archive(b'{"errors":[{"message":"nope"}]}')
        self.assertIn("Falcon download error", err or "")

    def test_download_filename_from_entry(self):
        name = _download_filename(
            {"filename": "/Users/alice/.zsh_history"},
            "/ignored",
        )
        self.assertEqual(name, ".zsh_history")

    def test_build_acquire_filename_uses_timestamp_suffix(self):
        name = build_acquire_filename(r"C:\Windows\hosts")
        self.assertTrue(name.endswith(".7z"))
        self.assertTrue(name.startswith("hosts_"))


class FalconAcquireOrchestratorTests(TestCase):
    @override_settings(MEDIA_ROOT="/tmp/acquisitions_root")
    def test_acquire_file_happy_path(self):
        save_dir = "/tmp/acquisitions_root/org1/sys1/acquisitions"
        connector = CrowdStrikeConnector(
            "https://api.crowdstrike.com",
            {"client_id": "a", "client_secret": "b"},
        )
        connector.authenticated = True

        connector.init_rtr_session = MagicMock(return_value=("sess-1", None))
        connector.rtr_get_file = MagicMock(return_value=("req-1", None))
        connector.rtr_list_files_v2 = MagicMock(
            return_value=(
                [
                    {
                        "cloud_request_id": "req-1",
                        "complete": True,
                        "sha256": "abc123",
                        "id": "file-1",
                    }
                ],
                None,
            )
        )
        connector.rtr_download_file = MagicMock(
            return_value=(b"7z\xbc\xaf'\x1c" + b"fake-archive", None)
        )
        connector.rtr_delete_file_v2 = MagicMock()
        connector.rtr_delete_session = MagicMock()

        with (
            patch("processor.falcon_acquire.time.sleep"),
            patch(
                "processor.falcon_acquire._extract_falcon_archive",
                return_value=([".zsh_history"], None),
            ),
        ):
            result = acquire_file_from_device(
                connector,
                "a" * 32,
                r"/Users/alice/.zsh_history",
                save_dir,
            )

        self.assertTrue(result.success)
        self.assertEqual(result.sha256, "abc123")
        self.assertEqual(len(result.extracted_files), 1)
        connector.rtr_delete_file_v2.assert_called_once_with("sess-1", "file-1")
        connector.rtr_delete_session.assert_called_once_with("sess-1")

    @override_settings(MEDIA_ROOT="/tmp/acquisitions_root")
    def test_acquire_file_init_session_error(self):
        connector = CrowdStrikeConnector(
            "https://api.crowdstrike.com",
            {"client_id": "a", "client_secret": "b"},
        )
        connector.init_rtr_session = MagicMock(return_value=(None, "Host offline"))
        connector.rtr_delete_session = MagicMock()

        result = acquire_file_from_device(
            connector,
            "a" * 32,
            r"C:\Windows\hosts",
            "/tmp/acquisitions_root/acquisitions",
        )
        self.assertFalse(result.success)
        self.assertIn("offline", result.error.lower())


class CrowdStrikeRTRConnectorTests(TestCase):
    def test_init_rtr_session_parses_session_id(self):
        connector = CrowdStrikeConnector(
            "https://api.crowdstrike.com",
            {"client_id": "a", "client_secret": "b"},
        )
        connector.authenticated = True
        connector._rtr_json_request = MagicMock(
            return_value=({"resources": [{"session_id": "sess-xyz"}]}, None)
        )
        session_id, err = connector.init_rtr_session("a" * 32)
        self.assertIsNone(err)
        self.assertEqual(session_id, "sess-xyz")


@override_settings(MEDIA_ROOT="/tmp/fp_test_media")
class FalconAcquireAPITests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="analyst", password="pass")
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)
        self.org = Organization.objects.create(name="Test Org", folder_path="Test_Org")
        profile, _ = UserProfile.get_or_create_for_user(self.user)
        profile.organization = self.org
        profile.save(update_fields=["organization"])
        self.integration = OrganizationFalconIntegration.objects.create(
            organization=self.org,
            api_base_url="https://api.crowdstrike.com",
            client_id="client-id",
            client_secret_encrypted=encrypt_secret("secret"),
        )
        self.system = System.objects.create(
            organization=self.org,
            name="HOST01",
            folder_path="HOST01",
            system_info_source="edr_api",
            system_metadata={
                "edr_system_id": "a" * 32,
                "edr_online_state": "online",
                "edr_platform": "CrowdStrike",
            },
        )

    @patch("processor.views_acquire._queue_acquire_task")
    @patch("processor.views_acquire.ensure_acquisitions_dir")
    def test_post_acquire_returns_task_id(self, mock_ensure, mock_queue):
        mock_ensure.return_value = "/tmp/acquisitions"
        mock_queue.return_value = ("task-123", False, None)

        response = self.client.post(
            f"/api/systems/{self.system.id}/acquire/",
            {"file_path": r"C:\Windows\System32\drivers\etc\hosts"},
            format="json",
        )
        self.assertEqual(response.status_code, 202)
        self.assertEqual(response.json()["task_id"], "task-123")
        mock_queue.assert_called_once_with(
            self.system.id,
            r"C:\Windows\System32\drivers\etc\hosts",
            initiated_by_user_id=self.user.id,
        )

    def test_post_acquire_missing_integration(self):
        self.integration.delete()
        response = self.client.post(
            f"/api/systems/{self.system.id}/acquire/",
            {"file_path": r"C:\Windows\hosts"},
            format="json",
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("not configured", response.json()["error"].lower())

    def test_post_acquire_offline_host(self):
        meta = dict(self.system.system_metadata)
        meta["edr_online_state"] = "offline"
        self.system.system_metadata = meta
        self.system.save()

        response = self.client.post(
            f"/api/systems/{self.system.id}/acquire/",
            {"file_path": r"C:\Windows\hosts"},
            format="json",
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("not online", response.json()["error"].lower())

    def test_post_acquire_missing_device_id(self):
        self.system.system_metadata = {}
        self.system.save()

        response = self.client.post(
            f"/api/systems/{self.system.id}/acquire/",
            {"file_path": r"C:\Windows\hosts"},
            format="json",
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("device id", response.json()["error"].lower())

    @patch("processor.views_acquire.AsyncResult")
    def test_acquire_status_rejects_unbound_task_id(self, mock_async_result):
        response = self.client.get(f"/api/systems/{self.system.id}/acquire/foreign-task-id/")
        self.assertEqual(response.status_code, 404)
        mock_async_result.assert_not_called()

    @patch("processor.views_acquire.AsyncResult")
    def test_acquire_status_rejects_task_id_bound_to_other_system(self, mock_async_result):
        other_system = System.objects.create(
            organization=self.org,
            name="HOST02",
            folder_path="HOST02",
            system_info_source="edr_api",
            system_metadata={
                "edr_system_id": "b" * 32,
                "edr_online_state": "online",
                "edr_platform": "CrowdStrike",
            },
        )
        from processor.views_acquire import _bind_acquire_task_to_system

        _bind_acquire_task_to_system("victim-task", other_system.id)

        response = self.client.get(f"/api/systems/{self.system.id}/acquire/victim-task/")
        self.assertEqual(response.status_code, 404)
        mock_async_result.assert_not_called()

    @patch("processor.views_acquire.AsyncResult")
    def test_acquire_status_returns_payload_for_bound_task(self, mock_async_result):
        from processor.views_acquire import (
            _bind_acquire_task_to_system,
            _bind_acquire_task_to_user,
        )

        _bind_acquire_task_to_system("bound-task", self.system.id)
        _bind_acquire_task_to_user("bound-task", self.user.id)
        mock_async_result.return_value.state = "SUCCESS"
        mock_async_result.return_value.result = {
            "success": True,
            "message": "ok",
            "saved_path": "/tmp/acquisitions/hosts.7z",
            "saved_filename": "hosts.7z",
            "extracted_files": ["hosts"],
            "size_bytes": 123,
            "remote_path": r"C:\Windows\hosts",
            "cloud_uploaded": False,
            "cloud_object_key": None,
            "cloud_upload_error": None,
            "acquisition_id": None,
        }

        response = self.client.get(f"/api/systems/{self.system.id}/acquire/bound-task/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["saved_path"], "/tmp/acquisitions/hosts.7z")
        mock_async_result.assert_called_once_with("bound-task")

    @patch("processor.views_acquire.AsyncResult")
    def test_acquire_status_rejects_other_users_task(self, mock_async_result):
        victim = User.objects.create_user(username="victim", password="pass")
        victim_profile, _ = UserProfile.get_or_create_for_user(victim)
        victim_profile.organization = self.org
        victim_profile.save(update_fields=["organization"])

        attacker = User.objects.create_user(username="attacker", password="pass")
        attacker_profile, _ = UserProfile.get_or_create_for_user(attacker)
        attacker_profile.organization = self.org
        attacker_profile.save(update_fields=["organization"])

        from processor.views_acquire import (
            _bind_acquire_task_to_system,
            _bind_acquire_task_to_user,
        )

        _bind_acquire_task_to_system("victim-task", self.system.id)
        _bind_acquire_task_to_user("victim-task", victim.id)

        self.client.force_authenticate(user=attacker)
        response = self.client.get(f"/api/systems/{self.system.id}/acquire/victim-task/")
        self.assertEqual(response.status_code, 404)
        mock_async_result.assert_not_called()
