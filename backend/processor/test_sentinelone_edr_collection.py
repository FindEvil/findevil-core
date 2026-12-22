"""SentinelOne Control-tier EDR collection (File Fetch backend)."""

from __future__ import annotations

import io
import json
import logging
import zipfile
from datetime import timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch

from cryptography.fernet import Fernet
from django.test import TestCase, override_settings
from django.utils import timezone

from processor.acquisition_profiles import clear_profile_cache, get_profile
from processor.edr_collection.planner import plan
from processor.edr_collection.registry import get_collection_backend
from processor.edr_collection.sentinelone_backend import SentinelOneCollectionBackend
from processor.edr_collection.sentinelone_planner import (
    batch_fetch_paths,
    plan_sentinelone_step,
    resolve_exact_paths,
    sentinelone_license_notice,
)
from processor.edr_connectors.sentinelone import FEATURE_FILE_FETCH, SentinelOneConnector
from processor.falcon_crypto import encrypt_secret
from processor.models import (
    Organization,
    OrganizationSentinelOneIntegration,
    System,
)
from processor.sentinelone_agent_users import windows_usernames_from_agent
from processor.sentinelone_endpoint_file_fetch import extract_fetch_members
from processor.sentinelone_sync import sync_sentinelone_hosts
from processor.sentinelone_threat_file import generate_archive_password

FAKE_TOKEN = "FAKE-S1-TOKEN-0000"
CONSOLE = "https://usea1-contoso.sentinelone.net"
SITE_ID = "9001002003"
AGENT_ID = "111222333444"
FIXTURES = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "synthetic" / "sentinelone"


def _load(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _json_response(status_code: int, payload, content: bytes | None = None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = {}
    resp.json.return_value = payload
    resp.text = json.dumps(payload) if payload is not None else ""
    resp.content = (
        content if content is not None else (resp.text.encode("utf-8") if resp.text else b"")
    )
    resp.iter_content = lambda chunk_size=65536: iter([content] if content else [])
    resp.close = MagicMock()
    return resp


def _file_fetch_capabilities() -> dict:
    return {
        "tier": "Control",
        "features": [
            {
                "id": FEATURE_FILE_FETCH,
                "available": True,
                "status": "available",
                "reason": "",
            },
            {
                "id": "remote_ops_forensics",
                "available": False,
                "status": "license_lacks_feature",
                "reason": "Scope does not have remote ops forensics feature",
            },
        ],
    }


@override_settings(INTEGRATION_CREDENTIALS_KEY=Fernet.generate_key().decode("ascii"))
class SentinelOnePlannerTests(TestCase):
    def setUp(self):
        clear_profile_cache()

    def test_license_notice_mentions_control_and_skips(self):
        text = sentinelone_license_notice("Control")
        self.assertIn("Control", text)
        self.assertIn("File Fetch", text)
        self.assertIn("MFT", text)

    def test_prefetch_wildcard_is_not_resolved_with_username_substitution(self):
        system = System(system_metadata={"edr_windows_usernames": ["alice"]})
        paths = resolve_exact_paths(system, r"C:\Windows\Prefetch\*.pf")
        self.assertEqual(paths, [])
        steps = plan_sentinelone_step(
            system,
            "Prefetch",
            r"C:\Windows\Prefetch\*.pf",
        )
        self.assertEqual(len(steps), 1)
        self.assertEqual(steps[0].status, "unsupported")
        self.assertIn("wildcards", (steps[0].reason or "").lower())

    def test_sam_and_amcache_are_collectible_upfront(self):
        system = System(system_metadata={"edr_windows_usernames": ["alice"]})
        sam = plan_sentinelone_step(system, "SAM", r"C:\Windows\System32\config\SAM")
        self.assertEqual(sam[0].status, "ok")
        amc = plan_sentinelone_step(
            system, "AmCache.hve", r"C:\Windows\AppCompat\Programs\Amcache.hve"
        )
        self.assertEqual(amc[0].status, "ok")

    def test_system_label_does_not_skip_unrelated_artifacts(self):
        system = System(system_metadata={"edr_windows_usernames": ["alice"]})
        step = plan_sentinelone_step(
            system,
            "Chrome Archived History",
            r"C:\Users\alice\AppData\Local\Google\Chrome\User Data\Default\Archived History",
        )
        self.assertEqual(step[0].status, "ok")

    def test_mft_marked_unsupported_in_plan(self):
        profile = get_profile("windows_quick")
        assert profile is not None
        system = System(id=1, os="Windows")
        collection_plan = plan(profile, system, "sentinelone", sentinelone_tier="Control")
        mft_steps = [s for s in collection_plan.steps if s.label == "MFT"]
        self.assertEqual(len(mft_steps), 1)
        self.assertEqual(mft_steps[0].status, "unsupported")
        self.assertTrue(collection_plan.notice)
        self.assertGreater(collection_plan.unsupported_count, 0)

    def test_batching_splits_eleven_paths(self):
        paths = [f"C:\\files\\item{i}.txt" for i in range(11)]
        batches = batch_fetch_paths(paths)
        self.assertEqual(len(batches), 2)
        self.assertEqual(len(batches[0]), 10)
        self.assertEqual(len(batches[1]), 1)


@override_settings(INTEGRATION_CREDENTIALS_KEY=Fernet.generate_key().decode("ascii"))
class SentinelOneConnectorFetchTests(TestCase):
    def test_submit_never_logs_password(self):
        connector = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        session = MagicMock()
        session.request.return_value = _json_response(200, _load("fetch_files_submit_200.json"))
        connector.session = session
        password = generate_archive_password()
        with self.assertLogs(level=logging.DEBUG) as captured:
            logging.getLogger("processor.edr_connectors.sentinelone").info(
                "fetch-files unit marker"
            )
            result = connector.submit_agent_fetch_files(
                AGENT_ID,
                [r"C:\Users\alice\NTUSER.DAT"],
                password=password,
            )
        self.assertTrue(result["ok"])
        blob = "\n".join(captured.output)
        self.assertNotIn(password, blob)
        kwargs = session.request.call_args.kwargs
        self.assertEqual(kwargs["json"]["data"]["password"], password)

    def test_download_origin_check_blocks_evil_host(self):
        connector = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        result = connector.download_endpoint_fetch_archive(
            "https://evil.example.com/fetch.zip",
            dest_path="/tmp/should-not-write.zip",
        )
        self.assertFalse(result["ok"])
        self.assertIn("origin", result["error"].lower())

    def test_poll_activities_returns_download_url(self):
        connector = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        session = MagicMock()
        session.request.return_value = _json_response(200, _load("activities_fetch_download.json"))
        connector.session = session
        from datetime import datetime, timezone

        polled = connector.poll_fetch_file_download_url(
            agent_id=AGENT_ID,
            command_batch_uuid="synthetic-batch-uuid-0001",
            created_at_gte=datetime(2026, 12, 1, tzinfo=timezone.utc),
        )
        self.assertTrue(polled["ok"])
        self.assertIn("/agents/", polled["download_url"])


@override_settings(INTEGRATION_CREDENTIALS_KEY=Fernet.generate_key().decode("ascii"))
class SentinelOneBackendCapabilityTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Contoso", folder_path="contoso")
        self.system = System.objects.create(
            organization=self.org,
            name="WS-01",
            hostname="WS-01",
            folder_path="WS-01",
            system_metadata={
                "edr_platform": "SentinelOne",
                "edr_system_id": AGENT_ID,
                "edr_online_state": "online",
            },
        )
        OrganizationSentinelOneIntegration.objects.create(
            organization=self.org,
            console_url=CONSOLE,
            api_token_encrypted=encrypt_secret(FAKE_TOKEN),
            site_id=SITE_ID,
            capabilities_snapshot=_file_fetch_capabilities(),
        )

    def test_capability_supported_when_file_fetch_available(self):
        backend = get_collection_backend("sentinelone")
        assert backend is not None
        cap = backend.capability(self.system)
        self.assertEqual(cap.state, "supported")

    def test_capability_blocked_without_file_fetch(self):
        OrganizationSentinelOneIntegration.objects.filter(organization=self.org).update(
            capabilities_snapshot={
                "tier": "Control",
                "features": [
                    {
                        "id": FEATURE_FILE_FETCH,
                        "available": False,
                        "status": "role_lacks_permission",
                        "reason": "Missing File Fetch permission",
                    }
                ],
            }
        )
        backend = SentinelOneCollectionBackend()
        cap = backend.capability(self.system)
        self.assertEqual(cap.state, "needs_permission")


@override_settings(INTEGRATION_CREDENTIALS_KEY=Fernet.generate_key().decode("ascii"))
class SentinelOneSyncToPlannerTests(TestCase):
    """Planner paths must use usernames written by inventory sync, not test-injected metadata."""

    def setUp(self):
        clear_profile_cache()
        self.org = Organization.objects.create(name="Contoso Sync", folder_path="contoso_sync")
        self.integration = OrganizationSentinelOneIntegration.objects.create(
            organization=self.org,
            selection="console_url",
            console_url=CONSOLE,
            site_id=SITE_ID,
            site_name="Contoso Site",
            api_token_encrypted=encrypt_secret(FAKE_TOKEN),
            token_expires_at=timezone.now() + timedelta(days=30),
            connected_at=timezone.now(),
        )

    @patch("processor.sentinelone_sync.SentinelOneConnector")
    def test_ntuser_resolves_after_sync_from_last_logged_in_user(self, mock_connector_cls):
        real = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        agent = _load("agents_page1.json")["data"][0]
        self.assertEqual(agent.get("lastLoggedInUserName"), "alice")
        instance = mock_connector_cls.return_value
        instance.agents_count.return_value = 1
        instance.list_all_agents.return_value = [agent]
        instance.agent_to_standard_info.side_effect = lambda row: real.agent_to_standard_info(row)

        stats = sync_sentinelone_hosts(self.org, self.integration)
        self.assertEqual(stats["created"], 1)

        system = System.objects.get(organization=self.org, hostname="WS-01")
        paths = resolve_exact_paths(system, r"C:\Users\*\NTUSER.DAT")
        self.assertEqual(paths, [r"C:\Users\alice\NTUSER.DAT"])

        steps = plan_sentinelone_step(system, "NTUSER.DAT (per-user)", r"C:\Users\*\NTUSER.DAT")
        self.assertEqual(len(steps), 1)
        self.assertEqual(steps[0].status, "ok")
        self.assertEqual(steps[0].remote_path, r"C:\Users\alice\NTUSER.DAT")


class SentinelOneAgentUserExtractionTests(TestCase):
    def test_last_logged_in_user_name_maps_to_primary(self):
        users, primary = windows_usernames_from_agent({"lastLoggedInUserName": "CONTOSO\\alice"})
        self.assertEqual(primary, "alice")
        self.assertEqual(users, ["alice"])


class ExtractFetchZipTests(TestCase):
    def test_extract_maps_remote_paths(self):
        remote = r"C:\Users\alice\NTUSER.DAT"
        payload = b"hive-bytes-contoso"
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr(r"C:\Users\alice\NTUSER.DAT", payload)
        path = Path(__file__).with_name("_synthetic_fetch.zip")
        path.write_bytes(buf.getvalue())
        try:
            extracted = extract_fetch_members(str(path), "", [remote])
        finally:
            path.unlink(missing_ok=True)
        self.assertEqual(extracted.get(remote), payload)
