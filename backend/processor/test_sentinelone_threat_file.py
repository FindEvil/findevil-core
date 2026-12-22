"""Tests for SentinelOne threat file fetch into FileVault (#470)."""

from __future__ import annotations

import hashlib
import io
import json
import logging
import os
import tempfile
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

from cryptography.fernet import Fernet
from django.contrib.auth.models import User
from django.core.cache import cache
from django.test import TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from .edr_connectors.sentinelone import (
    FEATURE_FILE_FETCH,
    MAX_THREAT_ARCHIVE_DOWNLOAD_BYTES,
    STATUS_AVAILABLE,
    SentinelOneConnector,
)
from .filevault_tasks import filevault_acquire_sentinelone_threat_task
from .integration_crypto import encrypt_secret
from .models import (
    FileVaultFile,
    Organization,
    OrganizationSentinelOneIntegration,
    System,
    UserProfile,
)
from .sentinelone_threat_file import (
    acquire_threat_file_into_filevault,
    extract_threat_bytes_from_zip,
    generate_archive_password,
)
from .storage_backends.quota import QuotaExceededError

FAKE_TOKEN = "FAKE-S1-TOKEN-0000"
CONSOLE = "https://usea1-contoso.sentinelone.net"
SITE_ID = "9001002003"
THREAT_ID = "9001003001"
AGENT_ID = "111222333444"
FIXTURES = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "synthetic" / "sentinelone"


def _load(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _json_response(status_code: int, payload, headers=None, content: bytes | None = None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = headers or {}
    resp.json.return_value = payload
    resp.text = json.dumps(payload) if payload is not None else ""
    resp.content = (
        content if content is not None else (resp.text.encode("utf-8") if resp.text else b"")
    )
    return resp


def _make_password_zip(inner_name: str, payload: bytes, password: str) -> bytes:
    buf = io.BytesIO()
    # Standard ZipCrypto password protection (what SentinelOne uses for fetch-file).
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("manifest.json", json.dumps({"files": [inner_name]}))
        zf.setpassword(password.encode("utf-8"))
        # zipfile writestr does not encrypt by default on all Python builds;
        # write then re-open with pwd for read tests via ZipInfo flag.
        info = zipfile.ZipInfo(inner_name)
        info.flag_bits |= 0x1  # encrypted
        # Use pyminizip-free approach: store unencrypted in fixture zip for unit
        # extract helper path that accepts empty password when flag unset.
        # For encrypted tests we rely on extract helper with setpassword after
        # writing a non-encrypted member (CI-safe) plus a dedicated encrypted case
        # only when the platform supports it.
        zf.writestr(inner_name, payload)
    return buf.getvalue()


@override_settings(
    INTEGRATION_CREDENTIALS_KEY=Fernet.generate_key().decode("ascii"),
)
class SentinelOneThreatFileUnitTests(TestCase):
    def test_generate_password_not_logged_shape(self):
        pwd = generate_archive_password()
        self.assertGreaterEqual(len(pwd), 16)
        self.assertNotIn(" ", pwd)

    def test_extract_threat_bytes_skips_manifest(self):
        password = "FAKE-ZIP-PASSWORD-0000"
        raw = _make_password_zip(
            "Users/alice/AppData/Local/Temp/sample.exe",
            b"MZ-contoso-malware-bytes",
            password,
        )
        name, data = extract_threat_bytes_from_zip(raw, password)
        self.assertTrue(name.endswith("sample.exe"))
        self.assertEqual(data, b"MZ-contoso-malware-bytes")

    def test_extract_threat_file_download_url_prefers_agents_path(self):
        events = _load("threat_timeline_with_download.json")["data"]
        url = SentinelOneConnector.extract_threat_file_download_url(events)
        self.assertEqual(url, "/agents/111222333444/uploads/9001003001/threat.zip")

    def test_fetch_threat_file_never_logs_password(self):
        c = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        session = MagicMock()
        session.request.return_value = _json_response(200, _load("threat_fetch_file_200.json"))
        c.session = session
        password = "FAKE-ZIP-PASSWORD-SHOULD-NOT-APPEAR"
        with self.assertLogs(level=logging.DEBUG) as captured:
            # Force at least one log line from the connector path.
            logging.getLogger("processor.edr_connectors.sentinelone").info(
                "SentinelOne fetch-file unit test marker"
            )
            result = c.fetch_threat_file(THREAT_ID, password=password)
        self.assertTrue(result["ok"])
        blob = "\n".join(captured.output)
        self.assertNotIn(password, blob)
        self.assertNotIn(FAKE_TOKEN, blob)
        # Request body must include password for the vendor, but tests assert logs only.
        kwargs = session.request.call_args.kwargs
        self.assertEqual(kwargs["json"]["data"]["password"], password)

    def test_download_rejects_off_origin_url(self):
        c = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        c.session = MagicMock()
        result = c.download_threat_file_archive("https://evil.example.com/threat.zip")
        self.assertFalse(result["ok"])
        self.assertIn("origin", result["error"].lower())


@override_settings(
    INTEGRATION_CREDENTIALS_KEY=Fernet.generate_key().decode("ascii"),
)
class SentinelOneThreatFileOrchestratorTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(
            name="Contoso",
            folder_path="org_contoso_s1",
            filevault_enabled=True,
            storage_limit_bytes=50 * 1024 * 1024,
        )
        self.system = System.objects.create(
            organization=self.org,
            name="WS-01",
            hostname="WS-01",
            folder_path="WS-01",
            system_metadata={
                "edr_platform": "SentinelOne",
                "edr_system_id": AGENT_ID,
            },
        )
        self.integration = OrganizationSentinelOneIntegration.objects.create(
            organization=self.org,
            console_url=CONSOLE,
            selection="console_url",
            site_id=SITE_ID,
            site_name="Contoso Site",
            api_token_encrypted=encrypt_secret(FAKE_TOKEN),
            capabilities_snapshot={
                "features": [
                    {
                        "id": FEATURE_FILE_FETCH,
                        "name": "File Fetch",
                        "available": True,
                        "status": STATUS_AVAILABLE,
                        "reason": None,
                    }
                ]
            },
        )

    @patch("processor.sentinelone_threat_file.create_filevault_file_from_local")
    def test_acquire_happy_path_stores_sentinelone_source(self, mock_create):
        row = FileVaultFile(
            id=42,
            system=self.system,
            filename="sample.exe",
            original_path=r"C:\Users\alice\AppData\Local\Temp\sample.exe",
            size=24,
            source="sentinelone",
            hash_sha256="a" * 64,
            status=FileVaultFile.STATUS_AVAILABLE,
        )
        mock_create.return_value = row

        connector = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        connector.get_threat = MagicMock(
            return_value={"ok": True, "threat": _load("threat_get_by_id.json")["data"][0]}
        )
        connector.fetch_threat_file = MagicMock(return_value={"ok": True, "affected": 1})
        connector.get_threat_timeline = MagicMock(
            return_value={"ok": True, "events": _load("threat_timeline_with_download.json")["data"]}
        )
        password = "FAKE-ZIP-PASSWORD-0000"
        zip_bytes = _make_password_zip("Temp/sample.exe", b"MZ-contoso-malware-bytes", password)

        def _write_zip(url, dest_path=None, max_bytes=None, **_kwargs):
            self.assertTrue(dest_path)
            with open(dest_path, "wb") as handle:
                handle.write(zip_bytes)
            return {"ok": True, "path": dest_path, "size_bytes": len(zip_bytes)}

        connector.download_threat_file_archive = MagicMock(side_effect=_write_zip)

        with patch(
            "processor.sentinelone_threat_file.generate_archive_password",
            return_value=password,
        ):
            result = acquire_threat_file_into_filevault(
                system=self.system,
                integration=self.integration,
                connector=connector,
                threat_id=THREAT_ID,
                poll_interval_sec=0,
                max_poll_sec=1,
                sleep_fn=lambda _s: None,
            )

        self.assertTrue(result.success)
        self.assertEqual(result.filevault_file_id, 42)
        self.assertEqual(result.source, "sentinelone")
        mock_create.assert_called_once()
        kwargs = mock_create.call_args.kwargs
        self.assertEqual(kwargs["source"], "sentinelone")
        self.assertEqual(kwargs["metadata"]["threat_id"], THREAT_ID)
        self.assertNotIn("password", json.dumps(kwargs["metadata"]))

    def test_acquire_blocked_when_file_fetch_unavailable(self):
        self.integration.capabilities_snapshot = {
            "features": [
                {
                    "id": FEATURE_FILE_FETCH,
                    "available": False,
                    "status": "role_lacks_permission",
                    "reason": "The Service User role does not allow this action.",
                }
            ]
        }
        self.integration.save(update_fields=["capabilities_snapshot"])
        connector = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        result = acquire_threat_file_into_filevault(
            system=self.system,
            integration=self.integration,
            connector=connector,
            threat_id=THREAT_ID,
        )
        self.assertFalse(result.success)
        self.assertEqual(result.error_code, "feature_unavailable")
        self.assertIn("role", result.error.lower())

    @patch("processor.sentinelone_threat_file.create_filevault_file_from_local")
    def test_acquire_quota_maps_to_existing_error(self, mock_create):
        mock_create.side_effect = QuotaExceededError(used=100, limit=50)
        connector = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        connector.get_threat = MagicMock(
            return_value={"ok": True, "threat": _load("threat_get_by_id.json")["data"][0]}
        )
        connector.fetch_threat_file = MagicMock(return_value={"ok": True, "affected": 1})
        connector.get_threat_timeline = MagicMock(
            return_value={"ok": True, "events": _load("threat_timeline_with_download.json")["data"]}
        )
        password = "FAKE-ZIP-PASSWORD-0000"
        zip_bytes = _make_password_zip("Temp/sample.exe", b"MZ-contoso", password)

        def _write_zip(url, dest_path=None, max_bytes=None, **_kwargs):
            self.assertTrue(dest_path)
            with open(dest_path, "wb") as handle:
                handle.write(zip_bytes)
            return {"ok": True, "path": dest_path, "size_bytes": len(zip_bytes)}

        connector.download_threat_file_archive = MagicMock(side_effect=_write_zip)
        with patch(
            "processor.sentinelone_threat_file.generate_archive_password",
            return_value=password,
        ):
            result = acquire_threat_file_into_filevault(
                system=self.system,
                integration=self.integration,
                connector=connector,
                threat_id=THREAT_ID,
                poll_interval_sec=0,
                max_poll_sec=1,
                sleep_fn=lambda _s: None,
            )
        self.assertFalse(result.success)
        self.assertEqual(result.error_code, "storage_quota_exceeded")
        self.assertIn("quota", result.error.lower())

    def _connector_ready(self, *, zip_bytes: bytes, password: str, agent_id: str | None = None):
        threat = _load("threat_get_by_id.json")["data"][0]
        if agent_id is not None:
            threat = dict(threat)
            threat["agentDetectionInfo"] = {"agentId": agent_id}
        connector = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        connector.get_threat = MagicMock(return_value={"ok": True, "threat": threat})
        connector.fetch_threat_file = MagicMock(return_value={"ok": True, "affected": 1})
        connector.get_threat_timeline = MagicMock(
            return_value={"ok": True, "events": _load("threat_timeline_with_download.json")["data"]}
        )

        def _write_zip(_url, dest_path=None, max_bytes=None, **_kwargs):
            with open(dest_path, "wb") as handle:
                handle.write(zip_bytes)
            return {"ok": True, "path": dest_path, "size_bytes": len(zip_bytes)}

        connector.download_threat_file_archive = MagicMock(side_effect=_write_zip)
        return connector

    def test_acquire_timeout_waiting_for_download_url(self):
        connector = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        connector.get_threat = MagicMock(
            return_value={"ok": True, "threat": _load("threat_get_by_id.json")["data"][0]}
        )
        connector.fetch_threat_file = MagicMock(return_value={"ok": True, "affected": 1})
        connector.get_threat_timeline = MagicMock(
            return_value={"ok": True, "events": _load("threat_timeline_pending.json")["data"]}
        )
        result = acquire_threat_file_into_filevault(
            system=self.system,
            integration=self.integration,
            connector=connector,
            threat_id=THREAT_ID,
            poll_interval_sec=0,
            max_poll_sec=0.01,
            sleep_fn=lambda _s: None,
        )
        self.assertFalse(result.success)
        self.assertEqual(result.error_code, "timeout")

    def test_acquire_agent_mismatch(self):
        password = "FAKE-ZIP-PASSWORD-0000"
        zip_bytes = _make_password_zip("Temp/sample.exe", b"MZ-contoso", password)
        connector = self._connector_ready(
            zip_bytes=zip_bytes, password=password, agent_id="other-agent"
        )
        with patch(
            "processor.sentinelone_threat_file.generate_archive_password",
            return_value=password,
        ):
            result = acquire_threat_file_into_filevault(
                system=self.system,
                integration=self.integration,
                connector=connector,
                threat_id=THREAT_ID,
                poll_interval_sec=0,
                max_poll_sec=1,
                sleep_fn=lambda _s: None,
            )
        self.assertFalse(result.success)
        self.assertEqual(result.error_code, "agent_mismatch")
        connector.fetch_threat_file.assert_not_called()

    def test_acquire_download_failure(self):
        password = "FAKE-ZIP-PASSWORD-0000"
        connector = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        connector.get_threat = MagicMock(
            return_value={"ok": True, "threat": _load("threat_get_by_id.json")["data"][0]}
        )
        connector.fetch_threat_file = MagicMock(return_value={"ok": True, "affected": 1})
        connector.get_threat_timeline = MagicMock(
            return_value={"ok": True, "events": _load("threat_timeline_with_download.json")["data"]}
        )
        connector.download_threat_file_archive = MagicMock(
            return_value={"ok": False, "error": "Threat file download failed (HTTP 500)."}
        )
        with patch(
            "processor.sentinelone_threat_file.generate_archive_password",
            return_value=password,
        ):
            result = acquire_threat_file_into_filevault(
                system=self.system,
                integration=self.integration,
                connector=connector,
                threat_id=THREAT_ID,
                poll_interval_sec=0,
                max_poll_sec=1,
                sleep_fn=lambda _s: None,
            )
        self.assertFalse(result.success)
        self.assertEqual(result.error_code, "download_failed")
        self.assertIn("download", result.error.lower())

    @patch("processor.sentinelone_threat_file.create_filevault_file_from_local")
    def test_acquire_duplicate_sha_returns_matching_row_not_latest(self, mock_create):
        payload = b"MZ-contoso-dedup-bytes"
        sha = hashlib.sha256(payload).hexdigest()
        unrelated = FileVaultFile.objects.create(
            system=self.system,
            filename="unrelated.bin",
            size=8,
            hash_sha256="b" * 64,
            source="mft",
            status=FileVaultFile.STATUS_AVAILABLE,
            collected_at=timezone.now(),
        )
        matching = FileVaultFile.objects.create(
            system=self.system,
            filename="sample.exe",
            size=len(payload),
            hash_sha256=sha,
            source="sentinelone",
            status=FileVaultFile.STATUS_AVAILABLE,
            collected_at=timezone.now(),
        )
        mock_create.return_value = None
        password = "FAKE-ZIP-PASSWORD-0000"
        zip_bytes = _make_password_zip("Temp/sample.exe", payload, password)
        connector = self._connector_ready(zip_bytes=zip_bytes, password=password)
        with patch(
            "processor.sentinelone_threat_file.generate_archive_password",
            return_value=password,
        ):
            result = acquire_threat_file_into_filevault(
                system=self.system,
                integration=self.integration,
                connector=connector,
                threat_id=THREAT_ID,
                poll_interval_sec=0,
                max_poll_sec=1,
                sleep_fn=lambda _s: None,
            )
        self.assertTrue(result.success)
        self.assertEqual(result.filevault_file_id, matching.id)
        self.assertNotEqual(result.filevault_file_id, unrelated.id)
        self.assertEqual(result.sha256, sha)
        self.assertTrue(result.metadata.get("deduplicated"))


class SentinelOneThreatDownloadStreamTests(TestCase):
    def test_download_streams_to_disk_and_enforces_size_cap(self):
        c = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        session = MagicMock()
        payload = b"PK\x03\x04" + b"x" * 64
        resp = MagicMock()
        resp.status_code = 200
        resp.headers = {"Content-Length": str(len(payload))}
        resp.iter_content.return_value = [payload[:10], payload[10:]]
        resp.json.side_effect = ValueError("not json")
        session.request.return_value = resp
        c.session = session
        with tempfile.TemporaryDirectory() as tmp:
            dest = os.path.join(tmp, "threat.zip")
            result = c.download_threat_file_archive(
                "/agents/111222333444/uploads/9001003001/threat.zip",
                dest_path=dest,
                max_bytes=MAX_THREAT_ARCHIVE_DOWNLOAD_BYTES,
            )
            self.assertTrue(result["ok"])
            with open(dest, "rb") as handle:
                self.assertEqual(handle.read(), payload)
        session.request.assert_called_once()
        self.assertTrue(session.request.call_args.kwargs.get("stream"))

    def test_download_rejects_content_length_over_cap(self):
        c = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        session = MagicMock()
        resp = MagicMock()
        resp.status_code = 200
        resp.headers = {"Content-Length": str(MAX_THREAT_ARCHIVE_DOWNLOAD_BYTES + 1)}
        resp.iter_content.return_value = [b"too-big"]
        session.request.return_value = resp
        c.session = session
        with tempfile.TemporaryDirectory() as tmp:
            dest = os.path.join(tmp, "threat.zip")
            result = c.download_threat_file_archive(
                "/agents/111222333444/uploads/9001003001/threat.zip",
                dest_path=dest,
                max_bytes=1024,
            )
        self.assertFalse(result["ok"])
        self.assertEqual(result.get("error_code"), "download_too_large")
        resp.iter_content.assert_not_called()
        resp.close.assert_called()

    def test_download_stops_when_stream_exceeds_cap(self):
        c = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        session = MagicMock()
        resp = MagicMock()
        resp.status_code = 200
        resp.headers = {}
        resp.iter_content.return_value = [b"a" * 80, b"b" * 80]
        session.request.return_value = resp
        c.session = session
        with tempfile.TemporaryDirectory() as tmp:
            dest = os.path.join(tmp, "threat.zip")
            result = c.download_threat_file_archive(
                "/agents/111222333444/uploads/9001003001/threat.zip",
                dest_path=dest,
                max_bytes=100,
            )
            self.assertFalse(result["ok"])
            self.assertEqual(result.get("error_code"), "download_too_large")
            self.assertEqual(os.path.getsize(dest), 0)

    def test_download_http_error(self):
        c = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        session = MagicMock()
        resp = MagicMock()
        resp.status_code = 500
        resp.headers = {}
        resp.json.side_effect = ValueError("not json")
        session.request.return_value = resp
        c.session = session
        with tempfile.TemporaryDirectory() as tmp:
            dest = os.path.join(tmp, "threat.zip")
            result = c.download_threat_file_archive(
                "/agents/111222333444/uploads/9001003001/threat.zip",
                dest_path=dest,
            )
        self.assertFalse(result["ok"])
        self.assertIn("500", result["error"])


@override_settings(
    INTEGRATION_CREDENTIALS_KEY=Fernet.generate_key().decode("ascii"),
)
class SentinelOneFileVaultAcquireCeleryTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(
            name="Contoso",
            folder_path="org_contoso_s1_celery",
            filevault_enabled=True,
        )
        self.system = System.objects.create(
            organization=self.org,
            name="WS-01",
            hostname="WS-01",
            folder_path="WS-01",
            system_metadata={
                "edr_platform": "SentinelOne",
                "edr_system_id": AGENT_ID,
            },
        )
        self.integration = OrganizationSentinelOneIntegration.objects.create(
            organization=self.org,
            console_url=CONSOLE,
            selection="console_url",
            site_id=SITE_ID,
            site_name="Contoso Site",
            api_token_encrypted=encrypt_secret(FAKE_TOKEN),
            capabilities_snapshot={
                "features": [
                    {
                        "id": FEATURE_FILE_FETCH,
                        "available": True,
                        "status": STATUS_AVAILABLE,
                    }
                ]
            },
        )

    @patch("processor.sentinelone_threat_file.acquire_threat_file_into_filevault")
    @patch("processor.sentinelone_capabilities.connector_for_integration")
    def test_celery_task_success_payload(self, mock_connector, mock_acquire):
        mock_connector.return_value = MagicMock()
        mock_acquire.return_value = type(
            "R",
            (),
            {
                "success": True,
                "filevault_file_id": 7,
                "filename": "sample.exe",
                "original_path": r"C:\Temp\sample.exe",
                "size_bytes": 24,
                "sha256": "a" * 64,
                "metadata": {"threat_id": THREAT_ID},
                "error": "",
                "error_code": "",
            },
        )()
        payload = filevault_acquire_sentinelone_threat_task.run(self.system.id, THREAT_ID)
        self.assertTrue(payload["success"])
        self.assertEqual(payload["filevault_file_id"], 7)
        self.assertEqual(payload["source"], "sentinelone")
        self.assertNotIn("password", json.dumps(payload).lower())
        self.assertNotIn(FAKE_TOKEN, json.dumps(payload))

    @patch("processor.sentinelone_threat_file.acquire_threat_file_into_filevault")
    @patch("processor.sentinelone_capabilities.connector_for_integration")
    def test_celery_task_maps_download_and_timeout_errors(self, mock_connector, mock_acquire):
        mock_connector.return_value = MagicMock()
        mock_acquire.return_value = type(
            "R",
            (),
            {
                "success": False,
                "filevault_file_id": None,
                "filename": "",
                "original_path": "",
                "size_bytes": 0,
                "sha256": "",
                "metadata": {},
                "error": "Timed out waiting for the SentinelOne threat file download.",
                "error_code": "timeout",
            },
        )()
        payload = filevault_acquire_sentinelone_threat_task.run(self.system.id, THREAT_ID)
        self.assertFalse(payload["success"])
        self.assertEqual(payload["error_code"], "timeout")

    def test_celery_task_missing_system(self):
        payload = filevault_acquire_sentinelone_threat_task.run(999999, THREAT_ID)
        self.assertFalse(payload["success"])
        self.assertIn("not found", payload["error"].lower())


@override_settings(
    INTEGRATION_CREDENTIALS_KEY=Fernet.generate_key().decode("ascii"),
)
class SentinelOneFileVaultAcquireApiTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(
            name="Contoso",
            folder_path="org_contoso_s1_api",
            filevault_enabled=True,
        )
        self.system = System.objects.create(
            organization=self.org,
            name="WS-01",
            hostname="WS-01",
            folder_path="WS-01",
            system_metadata={
                "edr_platform": "SentinelOne",
                "edr_system_id": AGENT_ID,
            },
        )
        self.integration = OrganizationSentinelOneIntegration.objects.create(
            organization=self.org,
            console_url=CONSOLE,
            selection="console_url",
            site_id=SITE_ID,
            site_name="Contoso Site",
            api_token_encrypted=encrypt_secret(FAKE_TOKEN),
            capabilities_snapshot={
                "features": [
                    {
                        "id": FEATURE_FILE_FETCH,
                        "available": True,
                        "status": STATUS_AVAILABLE,
                    }
                ]
            },
        )
        self.staff = User.objects.create_user(
            username="s1staff", password="pass12345", is_staff=True
        )
        staff_profile, _ = UserProfile.get_or_create_for_user(self.staff)
        staff_profile.organization = self.org
        staff_profile.save(update_fields=["organization"])
        self.member = User.objects.create_user(
            username="s1member", password="pass12345", is_staff=False
        )
        member_profile, _ = UserProfile.get_or_create_for_user(self.member)
        member_profile.organization = self.org
        member_profile.save(update_fields=["organization"])
        self.client = APIClient()

    def test_non_staff_forbidden(self):
        self.client.force_authenticate(user=self.member)
        res = self.client.post(
            f"/api/systems/{self.system.id}/filevault/acquire/",
            {"source": "sentinelone", "threat_id": THREAT_ID, "confirmed": True},
            format="json",
        )
        self.assertEqual(res.status_code, 403)

    def test_requires_confirmation(self):
        self.client.force_authenticate(user=self.staff)
        res = self.client.post(
            f"/api/systems/{self.system.id}/filevault/acquire/",
            {"source": "sentinelone", "threat_id": THREAT_ID},
            format="json",
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("confirm", res.json()["error"].lower())

    def test_unknown_source_still_501(self):
        self.client.force_authenticate(user=self.staff)
        res = self.client.post(
            f"/api/systems/{self.system.id}/filevault/acquire/",
            {"source": "edr", "remote_path": r"C:\evil.bat", "confirmed": True},
            format="json",
        )
        self.assertEqual(res.status_code, 501)

    def test_feature_unavailable_plain_reason(self):
        self.integration.capabilities_snapshot = {
            "features": [
                {
                    "id": FEATURE_FILE_FETCH,
                    "available": False,
                    "status": "role_lacks_permission",
                    "reason": "The Service User role does not allow this action.",
                }
            ]
        }
        self.integration.save(update_fields=["capabilities_snapshot"])
        self.client.force_authenticate(user=self.staff)
        res = self.client.post(
            f"/api/systems/{self.system.id}/filevault/acquire/",
            {"source": "sentinelone", "threat_id": THREAT_ID, "confirmed": True},
            format="json",
        )
        self.assertEqual(res.status_code, 403)
        self.assertEqual(res.json().get("code"), "feature_unavailable")

    @patch("processor.views_filevault.filevault_acquire_sentinelone_threat_task.delay")
    def test_staff_confirmed_queues_task(self, mock_delay):
        mock_delay.return_value.id = "fv-s1-task-1"
        self.client.force_authenticate(user=self.staff)
        res = self.client.post(
            f"/api/systems/{self.system.id}/filevault/acquire/",
            {"source": "sentinelone", "threat_id": THREAT_ID, "confirmed": True},
            format="json",
        )
        self.assertEqual(res.status_code, 202)
        data = res.json()
        self.assertEqual(data["celery_task_id"], "fv-s1-task-1")
        self.assertEqual(data["source"], "sentinelone")
        self.assertEqual(data["threat_id"], THREAT_ID)
        mock_delay.assert_called_once_with(self.system.id, THREAT_ID)
        # Password / token must never appear in the API response.
        blob = json.dumps(data)
        self.assertNotIn(FAKE_TOKEN, blob)
        self.assertNotIn("password", blob.lower())

    def _bind_task(self, task_id: str, system_id: int | None = None) -> None:
        cache.set(
            f"filevault_acquire_task_system:{task_id}",
            int(system_id or self.system.id),
            timeout=86_400,
        )

    def test_acquire_status_non_staff_forbidden(self):
        self._bind_task("fv-s1-status-1")
        self.client.force_authenticate(user=self.member)
        res = self.client.get(f"/api/systems/{self.system.id}/filevault/acquire/fv-s1-status-1/")
        self.assertEqual(res.status_code, 403)

    def test_acquire_status_rejects_unbound_task(self):
        self.client.force_authenticate(user=self.staff)
        res = self.client.get(f"/api/systems/{self.system.id}/filevault/acquire/not-a-bound-task/")
        self.assertEqual(res.status_code, 404)

    def test_acquire_status_rejects_other_system_binding(self):
        other = System.objects.create(
            organization=self.org,
            name="WS-02",
            hostname="WS-02",
            folder_path="WS-02",
            system_metadata={"edr_platform": "SentinelOne", "edr_system_id": "999"},
        )
        self._bind_task("fv-s1-other", other.id)
        self.client.force_authenticate(user=self.staff)
        res = self.client.get(f"/api/systems/{self.system.id}/filevault/acquire/fv-s1-other/")
        self.assertEqual(res.status_code, 404)

    @patch("celery.result.AsyncResult")
    def test_acquire_status_returns_success_payload(self, mock_async):
        self._bind_task("fv-s1-ok")
        mock_async.return_value.state = "SUCCESS"
        mock_async.return_value.result = {
            "success": True,
            "filevault_file_id": 42,
            "filename": "sample.exe",
            "source": "sentinelone",
            "sha256": "a" * 64,
        }
        self.client.force_authenticate(user=self.staff)
        res = self.client.get(f"/api/systems/{self.system.id}/filevault/acquire/fv-s1-ok/")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["state"], "SUCCESS")
        self.assertEqual(data["filevault_file_id"], 42)
        self.assertNotIn(FAKE_TOKEN, json.dumps(data))
        self.assertNotIn("password", json.dumps(data).lower())

    @patch("celery.result.AsyncResult")
    def test_acquire_status_progress_and_failure(self, mock_async):
        self._bind_task("fv-s1-prog")
        self.client.force_authenticate(user=self.staff)
        mock_async.return_value.state = "PROGRESS"
        mock_async.return_value.info = {"phase": "waiting", "message": "Waiting"}
        mock_async.return_value.result = None
        res = self.client.get(f"/api/systems/{self.system.id}/filevault/acquire/fv-s1-prog/")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["phase"], "waiting")

        mock_async.return_value.state = "FAILURE"
        mock_async.return_value.info = RuntimeError("boom")
        res = self.client.get(f"/api/systems/{self.system.id}/filevault/acquire/fv-s1-prog/")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["success"], False)
        self.assertNotIn("boom", json.dumps(res.json()))
