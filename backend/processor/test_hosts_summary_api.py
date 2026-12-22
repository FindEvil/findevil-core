"""Tests for GET /api/organizations/<id>/hosts-summary/ (#790)."""

from __future__ import annotations

from datetime import timedelta
from unittest.mock import MagicMock, patch

from django.contrib.auth.models import User
from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext
from django.utils import timezone
from rest_framework.test import APIClient

from processor.models import AcquisitionJob, Organization, ProcessedFile, RecordTag, System
from processor.test_tenant_permissions import make_tenant


class HostsSummaryApiTests(TestCase):
    def setUp(self):
        self.org_a = Organization.objects.create(name="Contoso", folder_path="Contoso")
        self.org_b = Organization.objects.create(name="Fabrikam", folder_path="Fabrikam")
        self.user_a = make_tenant("analyst_a", self.org_a)
        self.staff = User.objects.create_superuser("admin_hs", "admin@example.com", "pw")
        self.client = APIClient()

        self.ws01 = System.objects.create(
            organization=self.org_a,
            name="WS-01",
            hostname="WS-01.contoso.local",
            folder_path="20260115120000-WS-01",
            os="Windows",
        )
        self.dc01 = System.objects.create(
            organization=self.org_a,
            name="DC-01",
            hostname="DC-01.contoso.local",
            folder_path="DC-01",
            os="Windows",
        )

    def _auth(self, user: User):
        self.client.force_authenticate(user=user)

    @patch("processor.views_hosts_summary.elasticsearch_client_from_settings")
    def test_cross_org_forbidden(self, mock_es_factory):
        self._auth(self.user_a)
        resp = self.client.get(f"/api/organizations/{self.org_b.id}/hosts-summary/")
        self.assertEqual(resp.status_code, 403)
        mock_es_factory.assert_not_called()

    @patch("processor.views_hosts_summary.elasticsearch_client_from_settings")
    def test_missing_org_returns_404(self, mock_es_factory):
        self._auth(self.staff)
        resp = self.client.get("/api/organizations/999999/hosts-summary/")
        self.assertEqual(resp.status_code, 404)
        mock_es_factory.assert_not_called()

    @patch("processor.views_hosts_summary.elasticsearch_client_from_settings")
    def test_aggregates_parse_acquisitions_tags_and_es_findings(self, mock_es_factory):
        # ProcessedFile rows for WS-01.
        ProcessedFile.objects.create(
            system=self.ws01,
            file_name="$MFT",
            file_path="/tmp/mft",
            file_type="mft",
            status="COMPLETED",
            records_processed=1000,
            failed_records=2,
            parser_name="mft",
        )
        ProcessedFile.objects.create(
            system=self.ws01,
            file_name="Security.evtx",
            file_path="/tmp/sec.evtx",
            file_type="evtx",
            status="FAILED",
            records_processed=0,
            failed_records=15,
            parser_name="evtx",
        )
        ProcessedFile.objects.create(
            system=self.ws01,
            file_name="System.evtx",
            file_path="/tmp/sys.evtx",
            file_type="evtx",
            status="PARSING",
            records_processed=20,
            failed_records=0,
            parser_name="evtx",
        )

        # Older and newer AcquisitionJob for WS-01 (latest must win).
        older = AcquisitionJob.objects.create(
            organization=self.org_a,
            system=self.ws01,
            source=AcquisitionJob.SOURCE_OFFLINE,
            provider=AcquisitionJob.PROVIDER_OFFLINE,
            status=AcquisitionJob.STATUS_FAILED,
        )
        AcquisitionJob.objects.filter(id=older.id).update(
            created_at=timezone.now() - timedelta(days=2)
        )
        newer = AcquisitionJob.objects.create(
            organization=self.org_a,
            system=self.ws01,
            source=AcquisitionJob.SOURCE_OFFLINE,
            provider=AcquisitionJob.PROVIDER_OFFLINE,
            status=AcquisitionJob.STATUS_COMPLETE,
        )

        # RecordTags (including collection-prefix alias and ambiguous unknown host).
        RecordTag.objects.create(
            organization=self.org_a,
            es_index="evtx",
            es_doc_id="d1",
            tag=RecordTag.TAG_MALICIOUS,
            system_name="20260115120000-WS-01",
        )
        RecordTag.objects.create(
            organization=self.org_a,
            es_index="evtx",
            es_doc_id="d2",
            tag=RecordTag.TAG_SUSPICIOUS,
            system_name="ws-01",
        )
        RecordTag.objects.create(
            organization=self.org_a,
            es_index="evtx",
            es_doc_id="d3",
            tag=RecordTag.TAG_GOOD,
            system_name="WS-01",
        )

        # Ambiguous hosts sharing the same first DNS label must not absorb alias tags.
        dup_a = System.objects.create(
            organization=self.org_a,
            name="dup-a",
            hostname="WEB-01.alpha.local",
            os="Linux",
        )
        dup_b = System.objects.create(
            organization=self.org_a,
            name="dup-b",
            hostname="WEB-01.beta.local",
            os="Linux",
        )
        RecordTag.objects.create(
            organization=self.org_a,
            es_index="evtx",
            es_doc_id="d-ambig",
            tag=RecordTag.TAG_MALICIOUS,
            system_name="WEB-01",
        )

        # ES findings response merges WS-01 aliases and preserves max severity.
        es = MagicMock()
        mock_es_factory.return_value = es
        es.search.return_value = {
            "aggregations": {
                "by_system": {
                    "buckets": [
                        {
                            "key": "WS-01",
                            "doc_count": 3,
                            "high_plus": {"doc_count": 1},
                            "max_severity": {"value": 4},
                        },
                        {
                            "key": "20260115120000-WS-01",
                            "doc_count": 2,
                            "high_plus": {"doc_count": 2},
                            "max_severity": {"value": 5},
                        },
                        {
                            "key": "WEB-01",
                            "doc_count": 7,
                            "high_plus": {"doc_count": 7},
                            "max_severity": {"value": 6},
                        },
                    ]
                }
            }
        }

        self._auth(self.user_a)
        resp = self.client.get(f"/api/organizations/{self.org_a.id}/hosts-summary/")
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertEqual(body["organization_id"], self.org_a.id)
        self.assertTrue(body["es_available"])

        ws = body["hosts"][str(self.ws01.id)]
        self.assertEqual(ws["parse"]["files_total"], 3)
        self.assertEqual(ws["parse"]["files_completed"], 1)
        self.assertEqual(ws["parse"]["files_failed"], 1)
        self.assertEqual(ws["parse"]["files_parsing"], 1)
        self.assertEqual(ws["parse"]["files_pending"], 0)
        self.assertEqual(ws["parse"]["records_indexed"], 1020)
        self.assertEqual(ws["parse"]["records_failed"], 17)
        self.assertEqual(ws["latest_acquisition"]["id"], newer.id)
        self.assertEqual(ws["latest_acquisition"]["acquisition_display_id"], f"ACQ-{newer.id:06d}")
        self.assertEqual(ws["latest_acquisition"]["status"], "complete")
        self.assertEqual(ws["malicious_tags"], 1)
        self.assertEqual(ws["suspicious_tags"], 1)
        self.assertEqual(ws["findings_count"], 5)
        self.assertEqual(ws["high_plus_findings_count"], 3)
        self.assertEqual(ws["highest_severity_id"], 5)

        dc = body["hosts"][str(self.dc01.id)]
        self.assertEqual(dc["findings_count"], 0)
        self.assertIsNone(dc["latest_acquisition"])

        # Ambiguous alias buckets are safely ignored.
        self.assertEqual(body["hosts"][str(dup_a.id)]["malicious_tags"], 0)
        self.assertEqual(body["hosts"][str(dup_b.id)]["malicious_tags"], 0)
        self.assertEqual(body["hosts"][str(dup_a.id)]["findings_count"], 0)
        self.assertEqual(body["hosts"][str(dup_b.id)]["findings_count"], 0)

    @patch("processor.views_hosts_summary.elasticsearch_client_from_settings")
    def test_es_outage_degrades_gracefully(self, mock_es_factory):
        ProcessedFile.objects.create(
            system=self.ws01,
            file_name="$MFT",
            file_path="/tmp/mft",
            file_type="mft",
            status="COMPLETED",
            records_processed=50,
            failed_records=0,
            parser_name="mft",
        )
        es = MagicMock()
        es.search.side_effect = ConnectionError("ES down")
        mock_es_factory.return_value = es

        self._auth(self.user_a)
        resp = self.client.get(f"/api/organizations/{self.org_a.id}/hosts-summary/")
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertFalse(body["es_available"])
        self.assertEqual(body["hosts"][str(self.ws01.id)]["parse"]["files_completed"], 1)
        self.assertEqual(body["hosts"][str(self.ws01.id)]["findings_count"], 0)

    @patch("processor.views_hosts_summary.elasticsearch_client_from_settings")
    def test_constant_sql_query_budget(self, mock_es_factory):
        self._auth(self.user_a)
        # Baseline query count with 2 hosts.
        with CaptureQueriesContext(connection) as ctx_small:
            resp_small = self.client.get(f"/api/organizations/{self.org_a.id}/hosts-summary/")
        self.assertEqual(resp_small.status_code, 200)

        for idx in range(10):
            s = System.objects.create(
                organization=self.org_a,
                name=f"HOST-{idx:02d}",
                os="Windows",
            )
            ProcessedFile.objects.create(
                system=s,
                file_name="Security.evtx",
                file_path=f"/tmp/sec-{idx}.evtx",
                file_type="evtx",
                status="COMPLETED",
                records_processed=10,
                failed_records=0,
                parser_name="evtx",
            )
            AcquisitionJob.objects.create(
                organization=self.org_a,
                system=s,
                source=AcquisitionJob.SOURCE_OFFLINE,
                provider=AcquisitionJob.PROVIDER_OFFLINE,
                status=AcquisitionJob.STATUS_COMPLETE,
            )

        with CaptureQueriesContext(connection) as ctx_large:
            resp = self.client.get(f"/api/organizations/{self.org_a.id}/hosts-summary/")
        self.assertEqual(resp.status_code, 200)
        # 3 (check_org_access: UserProfile + CaseAssignment existence + policy)
        # + 5 (org, systems, processed_files, acquisitions, tags)
        self.assertLessEqual(len(ctx_large), 9, f"Expected <= 9 SQL queries, got {len(ctx_large)}")
        self.assertEqual(
            len(ctx_large), len(ctx_small), "Query count must stay constant as hosts grow"
        )
