"""Tests for SentinelOne activities → OCSF findings (AC 17 / #469)."""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from datetime import timezone as dt_timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

from cryptography.fernet import Fernet
from django.test import TestCase, override_settings
from django.utils import timezone

from .edr_connectors.sentinelone import (
    DEFAULT_ACTIVITIES_LOOKBACK_DAYS,
    SentinelOneConnector,
)
from .integration_crypto import encrypt_secret
from .models import Organization, OrganizationSentinelOneIntegration, System
from .parsers.sentinelone.ocsf import (
    build_sentinelone_activity_finding,
    compute_sentinelone_finding_doc_id,
)
from .sentinelone_activities import sync_sentinelone_activities
from .tenant_es import inject_case_name_filter
from .user_artifacts import get_case_name_for_es

FAKE_TOKEN = "FAKE-S1-TOKEN-0000"
CONSOLE = "https://usea1-contoso.sentinelone.net"
SITE_ID = "9001002003"
FIXTURES = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "synthetic" / "sentinelone"
_S1_TEST_KEY = Fernet.generate_key().decode()


def _load(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _json_response(status_code: int, payload, headers=None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = headers or {}
    resp.json.return_value = payload
    resp.text = json.dumps(payload) if payload is not None else ""
    return resp


class SentinelOneActivityOcsfMappingTests(TestCase):
    def test_activity_maps_to_detection_finding_without_vendor_prose(self):
        activity = _load("activities_page1.json")["data"][0]
        doc = build_sentinelone_activity_finding(
            activity,
            case_name="org_contoso_s1",
            system_name="WS-01",
            system_linked=True,
            activity_type_name="User Logged In",
        )
        self.assertEqual(doc["class_uid"], 2004)
        self.assertEqual(doc["category_uid"], 2)
        self.assertEqual(doc["activity_id"], 1)
        self.assertEqual(doc["type_uid"], 200401)
        self.assertEqual(doc["case_name"], "org_contoso_s1")
        self.assertEqual(doc["system_name"], "WS-01")
        self.assertEqual(doc["finding_info"]["uid"], "bbbbbbbb-cccc-dddd-eeee-111111111111")
        self.assertEqual(doc["finding_info"]["title"], "User Logged In")
        self.assertEqual(doc["metadata"]["product"]["name"], "SentinelOne")
        self.assertEqual(doc["unmapped"]["item_kind"], "activity")
        self.assertEqual(doc["unmapped"]["activity_type_id"], 23)
        self.assertEqual(doc["unmapped"]["activity_type_name"], "User Logged In")
        self.assertEqual(doc["unmapped"]["edr_agent_id"], "111222333444")
        self.assertTrue(doc["unmapped"]["system_linked"])
        # Vendor description text must not appear in the indexed document.
        blob = json.dumps(doc)
        self.assertNotIn("OMIT_FROM_INDEX", blob)
        self.assertNotIn("alice", blob.lower())
        self.assertNotIn("192.0.2.10", blob)

        sample = json.loads(
            (
                Path(__file__).resolve().parent
                / "parsers"
                / "sentinelone"
                / "samples"
                / "sample_activity_ocsf.json"
            ).read_text(encoding="utf-8")
        )
        self.assertEqual(doc["status_id"], sample["status_id"])
        self.assertEqual(doc["class_uid"], sample["class_uid"])
        self.assertEqual(doc["severity_id"], sample["severity_id"])
        self.assertEqual(doc["finding_info"]["uid"], sample["finding_info"]["uid"])
        self.assertEqual(doc["_id"], sample["_id"])
        self.assertEqual(
            doc["_id"],
            compute_sentinelone_finding_doc_id(
                "org_contoso_s1",
                "activity",
                "bbbbbbbb-cccc-dddd-eeee-111111111111",
            ),
        )

    def test_activity_type_name_fallback_and_threat_link(self):
        activity = _load("activities_page2.json")["data"][0]
        doc = build_sentinelone_activity_finding(
            activity,
            case_name="org_contoso_s1",
            system_name="",
            system_linked=False,
            activity_type_name="Threat Mitigated",
        )
        self.assertEqual(doc["finding_info"]["title"], "Threat Mitigated")
        self.assertEqual(doc["unmapped"]["threat_id"], "9001003001")
        self.assertFalse(doc["unmapped"]["system_linked"])


class SentinelOneActivityPagingTests(TestCase):
    def test_every_activities_request_carries_created_at_gte(self):
        c = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        session = MagicMock()
        gte = datetime(2025, 11, 1, 0, 0, 0, tzinfo=dt_timezone.utc)
        expected_gte = c.format_created_at_gte(gte)
        calls = []

        def side_effect(method, url, **kwargs):
            self.assertEqual(method.upper(), "GET")
            params = kwargs.get("params") or {}
            if "/activities/types" in url:
                return _json_response(200, _load("activities_types.json"))
            self.assertIn("/activities", url)
            self.assertNotIn("/activities/types", url)
            # AC 17: every Activities list request must carry createdAt__gte.
            self.assertIn("createdAt__gte", params)
            self.assertEqual(params["createdAt__gte"], expected_gte)
            self.assertEqual(str(params.get("siteIds")), SITE_ID)
            calls.append(dict(params))
            if params.get("cursor") == "SYNTHETIC-ACTIVITY-CURSOR-2":
                return _json_response(200, _load("activities_page2.json"))
            return _json_response(200, _load("activities_page1.json"))

        session.request.side_effect = side_effect
        c.session = session
        types = c.get_activity_types()
        self.assertEqual(types[23], "User Logged In")
        self.assertEqual(types[2001], "Threat Mitigated")

        activities = c.list_all_activities(created_at_gte=gte, limit=2)
        self.assertEqual(len(activities), 3)
        self.assertEqual(len(calls), 2)
        self.assertTrue(all("createdAt__gte" in call for call in calls))
        self.assertEqual(calls[0]["createdAt__gte"], expected_gte)
        self.assertEqual(calls[1]["createdAt__gte"], expected_gte)
        self.assertEqual(calls[1].get("cursor"), "SYNTHETIC-ACTIVITY-CURSOR-2")
        self.assertEqual(activities[0]["activityUuid"], "bbbbbbbb-cccc-dddd-eeee-111111111111")
        self.assertEqual(activities[2]["activityType"], 2001)

    def test_activities_require_created_at_gte(self):
        c = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        with self.assertRaises(ValueError):
            list(c.iter_activities(created_at_gte=None))  # type: ignore[arg-type]

    def test_read_only_get_only(self):
        c = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        session = MagicMock()
        methods = []

        def side_effect(method, url, **kwargs):
            methods.append(method.upper())
            params = kwargs.get("params") or {}
            if "/activities/types" in url:
                return _json_response(200, _load("activities_types.json"))
            self.assertIn("createdAt__gte", params)
            return _json_response(200, _load("activities_page1.json"))

        session.request.side_effect = side_effect
        c.session = session
        gte = datetime(2025, 11, 1, tzinfo=dt_timezone.utc)
        c.get_activity_types()
        c.list_all_activities(created_at_gte=gte, limit=10)
        self.assertTrue(all(m == "GET" for m in methods))


@override_settings(INTEGRATION_CREDENTIALS_KEY=_S1_TEST_KEY)
class SentinelOneActivitiesSyncTests(TestCase):
    def setUp(self):
        self.org_a = Organization.objects.create(
            name="Contoso", folder_path="org_contoso_s1_activities"
        )
        self.org_b = Organization.objects.create(
            name="Fabrikam", folder_path="org_fabrikam_s1_activities"
        )
        self.integration = OrganizationSentinelOneIntegration.objects.create(
            organization=self.org_a,
            selection="console_url",
            console_url=CONSOLE,
            site_id=SITE_ID,
            site_name="Contoso Site",
            api_token_encrypted=encrypt_secret(FAKE_TOKEN),
            token_expires_at=timezone.now() + timedelta(days=90),
            connected_at=timezone.now(),
        )
        System.objects.create(
            organization=self.org_a,
            name="WS-01",
            hostname="WS-01",
            os="Windows",
            system_metadata={
                "edr_platform": "SentinelOne",
                "edr_system_id": "111222333444",
            },
        )
        System.objects.create(
            organization=self.org_a,
            name="HOST-A",
            hostname="HOST-A",
            os="Windows",
            system_metadata={
                "edr_platform": "SentinelOne",
                "edr_system_id": "111222333445",
            },
        )

    def _wire_connector(self, mock_cls, *, gte_holder=None):
        instance = mock_cls.return_value
        page1 = _load("activities_page1.json")["data"]
        page2 = _load("activities_page2.json")["data"]
        types = {int(row["id"]): row["action"] for row in _load("activities_types.json")["data"]}

        def list_all_activities(*, created_at_gte, created_at_lte=None, limit=1000):
            self.assertIsNotNone(created_at_gte)
            if gte_holder is not None:
                gte_holder.append(created_at_gte)
            return list(page1) + list(page2)

        instance.get_activity_types.return_value = types
        instance.list_all_activities.side_effect = list_all_activities
        return instance

    @patch("processor.sentinelone_activities.bulk_upsert_findings")
    @patch("processor.sentinelone_activities.ensure_findings_index_and_alias")
    @patch("processor.sentinelone_activities.elasticsearch_client_from_settings")
    @patch("processor.sentinelone_activities.SentinelOneConnector")
    def test_sync_indexes_stable_ids_links_and_advances_hwm(
        self, mock_connector_cls, _es_factory, _ensure, mock_bulk
    ):
        gte_holder: list = []
        self._wire_connector(mock_connector_cls, gte_holder=gte_holder)
        captured = []

        def capture(es, docs):
            captured.append(docs)
            return len(docs), 0

        mock_bulk.side_effect = capture
        fixed_now = datetime(2025, 12, 13, 12, 0, 0, tzinfo=dt_timezone.utc)
        stats = sync_sentinelone_activities(self.org_a, self.integration, now=fixed_now)
        self.assertFalse(stats["skipped"])
        self.assertEqual(stats["activities"], 3)
        self.assertEqual(stats["indexed"], 3)
        self.assertEqual(stats["linked"], 2)
        self.assertEqual(stats["unlinked"], 1)
        # First run: default 30-day lookback (no HWM yet).
        self.assertEqual(len(gte_holder), 1)
        self.assertEqual(
            gte_holder[0], fixed_now - timedelta(days=DEFAULT_ACTIVITIES_LOOKBACK_DAYS)
        )

        docs = captured[0]
        case_name = get_case_name_for_es(self.org_a)
        self.assertTrue(all(d["case_name"] == case_name for d in docs))
        ids = [d["_id"] for d in docs]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(
            docs[0]["finding_info"]["title"],
            "User Logged In",
        )
        orphan = next(d for d in docs if d["unmapped"]["vendor_id"].endswith("333333333333"))
        self.assertFalse(orphan["unmapped"]["system_linked"])
        self.assertEqual(orphan["unmapped"]["threat_id"], "9001003001")

        self.integration.refresh_from_db()
        self.assertIsNotNone(self.integration.activities_high_water_mark)
        self.assertEqual(
            self.integration.activities_high_water_mark,
            datetime(2025, 12, 1, 10, 15, 0, tzinfo=dt_timezone.utc),
        )

        # Incremental run starts from stored HWM; re-sync keeps stable ids.
        mock_bulk.reset_mock()
        captured.clear()
        gte_holder.clear()
        mock_bulk.side_effect = capture
        second = sync_sentinelone_activities(self.org_a, self.integration, now=fixed_now)
        self.assertEqual(second["indexed"], 3)
        self.assertEqual({d["_id"] for d in captured[0]}, set(ids))
        self.assertEqual(len(gte_holder), 1)
        self.assertEqual(
            gte_holder[0],
            datetime(2025, 12, 1, 10, 15, 0, tzinfo=dt_timezone.utc),
        )

    @patch("processor.sentinelone_activities.bulk_upsert_findings")
    @patch("processor.sentinelone_activities.ensure_findings_index_and_alias")
    @patch("processor.sentinelone_activities.elasticsearch_client_from_settings")
    @patch("processor.sentinelone_activities.SentinelOneConnector")
    def test_partial_index_failure_keeps_hwm_and_retries_window(
        self, mock_connector_cls, _es_factory, _ensure, mock_bulk
    ):
        prior_hwm = datetime(2025, 11, 20, 8, 0, 0, tzinfo=dt_timezone.utc)
        self.integration.activities_high_water_mark = prior_hwm
        self.integration.save(update_fields=["activities_high_water_mark", "updated_at"])

        gte_holder: list = []
        self._wire_connector(mock_connector_cls, gte_holder=gte_holder)

        def partial_fail(es, docs):
            return len(docs) - 1, 1

        mock_bulk.side_effect = partial_fail
        stats = sync_sentinelone_activities(self.org_a, self.integration)
        self.assertEqual(stats["activities"], 3)
        self.assertEqual(stats["indexed"], 2)
        self.assertEqual(stats["errors"], 1)

        self.integration.refresh_from_db()
        self.assertEqual(self.integration.activities_high_water_mark, prior_hwm)
        self.assertEqual(len(gte_holder), 1)
        self.assertEqual(gte_holder[0], prior_hwm)

        mock_bulk.reset_mock()
        gte_holder.clear()

        def success(es, docs):
            return len(docs), 0

        mock_bulk.side_effect = success
        retry = sync_sentinelone_activities(self.org_a, self.integration)
        self.assertEqual(retry["indexed"], 3)
        self.assertEqual(retry["errors"], 0)
        # Same window: failed rows are re-pulled instead of skipped past t3.
        self.assertEqual(len(gte_holder), 1)
        self.assertEqual(gte_holder[0], prior_hwm)

        self.integration.refresh_from_db()
        self.assertEqual(
            self.integration.activities_high_water_mark,
            datetime(2025, 12, 1, 10, 15, 0, tzinfo=dt_timezone.utc),
        )

    @patch("processor.sentinelone_activities.bulk_upsert_findings")
    @patch("processor.sentinelone_activities.ensure_findings_index_and_alias")
    @patch("processor.sentinelone_activities.elasticsearch_client_from_settings")
    @patch("processor.sentinelone_activities.SentinelOneConnector")
    def test_tenant_case_name_scopes_other_org(
        self, mock_connector_cls, _es_factory, _ensure, mock_bulk
    ):
        self._wire_connector(mock_connector_cls)
        docs_holder = []

        def capture(es, docs):
            docs_holder.extend(docs)
            return len(docs), 0

        mock_bulk.side_effect = capture
        sync_sentinelone_activities(self.org_a, self.integration)
        case_a = get_case_name_for_es(self.org_a)
        case_b = get_case_name_for_es(self.org_b)
        self.assertNotEqual(case_a, case_b)
        self.assertTrue(all(d["case_name"] == case_a for d in docs_holder))
        scoped = inject_case_name_filter({"query": {"match_all": {}}}, [case_b])
        filters = scoped["query"]["bool"]["filter"]
        self.assertTrue(any(f.get("term", {}).get("case_name") == case_b for f in filters))
        self.assertEqual([d for d in docs_holder if d["case_name"] == case_b], [])
