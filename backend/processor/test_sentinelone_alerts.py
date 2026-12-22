"""Tests for SentinelOne threats/alerts → OCSF findings (AC 15–16 / #468)."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch

from cryptography.fernet import Fernet
from django.test import TestCase, override_settings
from django.utils import timezone

from .edr_connectors.sentinelone import FEATURE_ALERTS, SentinelOneConnector
from .integration_crypto import encrypt_secret
from .models import Organization, OrganizationSentinelOneIntegration, System
from .parsers.sentinelone.ocsf import (
    _status_id_from_text,
    build_sentinelone_alert_finding,
    build_sentinelone_threat_finding,
    compute_sentinelone_finding_doc_id,
)
from .sentinelone_alerts import sync_sentinelone_threats_and_alerts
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


class SentinelOneOcsfMappingTests(TestCase):
    def test_threat_maps_to_detection_finding_2004(self):
        threat = _load("threats_page1.json")["data"][0]
        doc = build_sentinelone_threat_finding(
            threat,
            case_name="org_contoso_s1",
            system_name="WS-01",
            system_linked=True,
        )
        self.assertEqual(doc["class_uid"], 2004)
        self.assertEqual(doc["category_uid"], 2)
        self.assertEqual(doc["activity_id"], 1)
        self.assertEqual(doc["type_uid"], 200401)
        self.assertEqual(doc["case_name"], "org_contoso_s1")
        self.assertEqual(doc["system_name"], "WS-01")
        self.assertEqual(doc["finding_info"]["uid"], "9001003001")
        self.assertEqual(doc["finding_info"]["title"], "Win.Malware.ContosoSample")
        self.assertEqual(doc["metadata"]["product"]["name"], "SentinelOne")
        self.assertEqual(doc["metadata"]["version"], "1.7.0")
        self.assertEqual(doc["severity_id"], 5)
        self.assertEqual(doc["status_id"], 2)
        self.assertEqual(doc["unmapped"]["incident_status"], "unresolved")
        self.assertEqual(doc["unmapped"]["mitigation_status"], "not_mitigated")
        self.assertTrue(doc["unmapped"]["system_linked"])
        self.assertEqual(doc["unmapped"]["edr_agent_id"], "111222333444")
        self.assertEqual(doc["unmapped"]["artifact_type"], "sentinelone")
        self.assertEqual(doc["file"]["path"], threat["threatInfo"]["filePath"])
        self.assertIn("sha1", doc["file"]["hashes"])
        # Required / recommended enums
        self.assertIn(doc["severity_id"], range(0, 6))
        self.assertIn(doc["status_id"], range(0, 5))

        sample = json.loads(
            (
                Path(__file__).resolve().parent
                / "parsers"
                / "sentinelone"
                / "samples"
                / "sample_threat_ocsf.json"
            ).read_text(encoding="utf-8")
        )
        self.assertEqual(doc["status_id"], sample["status_id"])
        self.assertEqual(doc["class_uid"], sample["class_uid"])
        self.assertEqual(doc["severity_id"], sample["severity_id"])
        self.assertEqual(doc["finding_info"]["uid"], sample["finding_info"]["uid"])

    def test_status_id_exact_tokens_not_substrings(self):
        cases = (
            ("resolved", 4),
            ("unresolved", 2),
            ("mitigated", 4),
            ("not_mitigated", 2),
            ("not mitigated", 2),
            ("in_progress", 2),
            ("in progress", 2),
            ("unknown", 0),
            ("undefined", 1),
            ("new", 1),
        )
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(_status_id_from_text(raw), expected)
        self.assertEqual(_status_id_from_text("unresolved", "not_mitigated", "undefined"), 2)
        self.assertEqual(_status_id_from_text("resolved", "mitigated"), 4)

        resolved_threat = _load("threats_page1.json")["data"][1]
        resolved_doc = build_sentinelone_threat_finding(
            resolved_threat,
            case_name="org_contoso_s1",
            system_name="HOST-A",
            system_linked=True,
        )
        self.assertEqual(resolved_doc["status_id"], 4)

        alert = _load("alerts_rest_200.json")["data"][0]
        alert_doc = build_sentinelone_alert_finding(
            alert, case_name="org_contoso_s1", system_name="HOST-A", system_linked=True
        )
        alert_sample = json.loads(
            (
                Path(__file__).resolve().parent
                / "parsers"
                / "sentinelone"
                / "samples"
                / "sample_alert_ocsf.json"
            ).read_text(encoding="utf-8")
        )
        self.assertEqual(alert_doc["status_id"], alert_sample["status_id"])
        self.assertEqual(alert_doc["status_id"], 1)

    def test_alert_maps_and_stable_ids(self):
        alert = _load("alerts_rest_200.json")["data"][0]
        a = build_sentinelone_alert_finding(
            alert, case_name="org_contoso_s1", system_name="HOST-A", system_linked=True
        )
        b = build_sentinelone_alert_finding(
            alert, case_name="org_contoso_s1", system_name="HOST-A", system_linked=True
        )
        self.assertEqual(a["_id"], b["_id"])
        self.assertEqual(
            a["_id"],
            compute_sentinelone_finding_doc_id("org_contoso_s1", "alert", "8001004001"),
        )
        other = build_sentinelone_alert_finding(
            alert, case_name="org_fabrikam_s1", system_name="HOST-A", system_linked=True
        )
        self.assertNotEqual(a["_id"], other["_id"])

    def test_xss_payload_stays_plain_text_in_title(self):
        threat = _load("threats_page1.json")["data"][0]
        threat = json.loads(json.dumps(threat))
        threat["threatInfo"]["threatName"] = "<img src=x onerror=alert(1)>Contoso"
        doc = build_sentinelone_threat_finding(
            threat, case_name="org_contoso_s1", system_name="WS-01", system_linked=True
        )
        # Mapper must not strip or interpret HTML; UI escapes on render.
        self.assertIn("<img", doc["finding_info"]["title"])
        self.assertNotIn("<script", json.dumps(doc).lower())


class SentinelOneThreatPagingTests(TestCase):
    def test_iter_threats_follows_cursor(self):
        c = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        session = MagicMock()

        def side_effect(method, url, **kwargs):
            self.assertEqual(method.upper(), "GET")
            self.assertIn("/threats", url)
            params = kwargs.get("params") or {}
            self.assertEqual(str(params.get("siteIds")), SITE_ID)
            if params.get("cursor") == "SYNTHETIC-THREAT-CURSOR-2":
                return _json_response(200, _load("threats_page2.json"))
            return _json_response(200, _load("threats_page1.json"))

        session.request.side_effect = side_effect
        c.session = session
        threats = c.list_all_threats(limit=2)
        self.assertEqual(len(threats), 3)
        self.assertEqual(threats[0]["id"], "9001003001")
        self.assertEqual(threats[2]["id"], "9001003003")

    def test_alerts_fallback_to_graphql_on_403(self):
        c = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        session = MagicMock()

        def side_effect(method, url, **kwargs):
            if "/cloud-detection/alerts" in url:
                return _json_response(403, _load("alerts_rest_403.json"))
            if "/unifiedalerts/graphql" in url:
                self.assertEqual(method.upper(), "POST")
                body = kwargs.get("json") or {}
                self.assertIn("query", body)
                self.assertNotIn("mutation", (body.get("query") or "").lower())
                return _json_response(200, _load("alerts_graphql_200.json"))
            return _json_response(500, {"errors": [{"detail": "unexpected"}]})

        session.request.side_effect = side_effect
        c.session = session
        alerts = c.list_all_alerts()
        self.assertEqual(len(alerts), 2)
        self.assertEqual(alerts[0]["id"], "8001004001")
        self.assertEqual(alerts[0].get("_source"), "unified_alerts")


@override_settings(INTEGRATION_CREDENTIALS_KEY=_S1_TEST_KEY)
class SentinelOneAlertsSyncTests(TestCase):
    def setUp(self):
        self.org_a = Organization.objects.create(
            name="Contoso", folder_path="org_contoso_s1_alerts"
        )
        self.org_b = Organization.objects.create(
            name="Fabrikam", folder_path="org_fabrikam_s1_alerts"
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
            capabilities_snapshot={
                "features": [
                    {
                        "id": FEATURE_ALERTS,
                        "label": "Alerts",
                        "status": "available",
                        "available": True,
                    }
                ]
            },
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

    def _connector_mock(self, mock_cls):
        real = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        page1 = _load("threats_page1.json")["data"]
        page2 = _load("threats_page2.json")["data"]
        instance = mock_cls.return_value
        instance.list_all_threats.return_value = list(page1) + list(page2)
        instance.list_all_alerts.return_value = list(_load("alerts_rest_200.json")["data"])
        instance.agent_to_standard_info = real.agent_to_standard_info
        return instance

    @patch("processor.sentinelone_alerts.bulk_upsert_findings")
    @patch("processor.sentinelone_alerts.ensure_findings_index_and_alias")
    @patch("processor.sentinelone_alerts.elasticsearch_client_from_settings")
    @patch("processor.sentinelone_alerts.SentinelOneConnector")
    def test_sync_indexes_with_stable_ids_and_system_links(
        self, mock_connector_cls, _es_factory, _ensure, mock_bulk
    ):
        self._connector_mock(mock_connector_cls)
        captured = []

        def capture(es, docs):
            captured.append(docs)
            return len(docs), 0

        mock_bulk.side_effect = capture
        stats = sync_sentinelone_threats_and_alerts(self.org_a, self.integration)
        self.assertFalse(stats["skipped"])
        self.assertEqual(stats["threats"], 3)
        self.assertEqual(stats["alerts"], 1)
        self.assertEqual(stats["indexed"], 4)
        self.assertEqual(stats["linked"], 3)  # two threats + one alert on known agents
        self.assertEqual(stats["unlinked"], 1)  # orphan threat

        docs = captured[0]
        case_name = get_case_name_for_es(self.org_a)
        self.assertTrue(all(d["case_name"] == case_name for d in docs))
        ids = [d["_id"] for d in docs]
        self.assertEqual(len(ids), len(set(ids)))

        orphan = next(d for d in docs if d["unmapped"]["vendor_id"] == "9001003003")
        self.assertFalse(orphan["unmapped"]["system_linked"])

        # Re-sync updates same ids (no duplicates).
        mock_bulk.reset_mock()
        captured.clear()
        mock_bulk.side_effect = capture
        second = sync_sentinelone_threats_and_alerts(self.org_a, self.integration)
        self.assertEqual(second["indexed"], 4)
        self.assertEqual({d["_id"] for d in captured[0]}, set(ids))

    @patch("processor.sentinelone_alerts.bulk_upsert_findings")
    @patch("processor.sentinelone_alerts.ensure_findings_index_and_alias")
    @patch("processor.sentinelone_alerts.elasticsearch_client_from_settings")
    @patch("processor.sentinelone_alerts.SentinelOneConnector")
    def test_tenant_case_name_scopes_other_org(
        self, mock_connector_cls, _es_factory, _ensure, mock_bulk
    ):
        self._connector_mock(mock_connector_cls)
        docs_holder = []

        def capture(es, docs):
            docs_holder.extend(docs)
            return len(docs), 0

        mock_bulk.side_effect = capture
        sync_sentinelone_threats_and_alerts(self.org_a, self.integration)
        case_a = get_case_name_for_es(self.org_a)
        case_b = get_case_name_for_es(self.org_b)
        self.assertNotEqual(case_a, case_b)
        self.assertTrue(all(d["case_name"] == case_a for d in docs_holder))

        # Another org's search injects its own case_name and cannot match A's docs.
        scoped = inject_case_name_filter({"query": {"match_all": {}}}, [case_b])
        filters = scoped["query"]["bool"]["filter"]
        self.assertTrue(any(f.get("term", {}).get("case_name") == case_b for f in filters))
        foreign = [d for d in docs_holder if d["case_name"] == case_b]
        self.assertEqual(foreign, [])

    @patch("processor.sentinelone_alerts.SentinelOneConnector")
    def test_skips_when_alerts_unavailable(self, mock_connector_cls):
        self.integration.capabilities_snapshot = {
            "features": [
                {
                    "id": FEATURE_ALERTS,
                    "label": "Alerts",
                    "status": "role_lacks_permission",
                    "available": False,
                    "reason": "The Service User role does not allow this feature.",
                }
            ]
        }
        self.integration.save(update_fields=["capabilities_snapshot"])
        stats = sync_sentinelone_threats_and_alerts(self.org_a, self.integration)
        self.assertTrue(stats["skipped"])
        mock_connector_cls.assert_not_called()

    def test_read_only_threat_paths_use_get(self):
        c = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        session = MagicMock()
        methods = []

        def side_effect(method, url, **kwargs):
            methods.append(method.upper())
            if "/threats" in url:
                return _json_response(200, _load("threats_page1.json"))
            if "/cloud-detection/alerts" in url:
                return _json_response(200, _load("alerts_rest_200.json"))
            return _json_response(404, {})

        session.request.side_effect = side_effect
        c.session = session
        c.list_all_threats(limit=10)
        c.list_all_alerts(limit=10)
        self.assertTrue(all(m == "GET" for m in methods))
