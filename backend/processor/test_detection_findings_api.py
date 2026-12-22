"""Detection findings and org-scoped API authz tests (AC-020 through AC-022)."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from django.contrib.auth.models import User
from django.test import TestCase
from rest_framework.test import APIClient

from processor.models import DetectionGroup, Organization
from processor.test_tenant_permissions import make_tenant


class DetectionFindingsApiTests(TestCase):
    def setUp(self):
        self.org_a = Organization.objects.create(name="Org A", folder_path="Org_A")
        self.org_b = Organization.objects.create(name="Org B", folder_path="Org_B")
        self.user_a = make_tenant("user_a", self.org_a)
        self.client = APIClient()

    def _auth(self, user: User):
        self.client.force_authenticate(user=user)

    @patch("processor.views_detection.ensure_findings_index_and_alias")
    @patch("processor.views_detection.elasticsearch_client_from_settings")
    def test_forbidden_cross_org(self, mock_es_factory, mock_ensure):
        self._auth(self.user_a)
        resp = self.client.get(f"/api/organizations/{self.org_b.id}/detection-findings/")
        self.assertEqual(resp.status_code, 403)

    @patch("processor.views_detection.ensure_findings_index_and_alias")
    @patch("processor.views_detection.elasticsearch_client_from_settings")
    def test_pagination_respects_page_size(self, mock_es_factory, mock_ensure):
        es = MagicMock()
        mock_es_factory.return_value = es
        es.search.return_value = {
            "hits": {
                "total": {"value": 100},
                "hits": [
                    {
                        "_id": f"id{i}",
                        "_source": {
                            "case_name": "Org_A",
                            "type": "detection_finding",
                            "finding_info": {"title": "T"},
                            "unmapped": {"rule_level": "high"},
                            "metadata": {},
                            "device": {},
                        },
                    }
                    for i in range(25)
                ],
            }
        }
        self._auth(self.user_a)
        resp = self.client.get(
            f"/api/organizations/{self.org_a.id}/detection-findings/?page_size=25"
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertLessEqual(len(data["findings"]), 25)
        self.assertEqual(data["total"], 100)

    @patch("processor.views_detection.ensure_findings_index_and_alias")
    @patch("processor.views_detection.elasticsearch_client_from_settings")
    def test_finding_detail_includes_source(self, mock_es_factory, mock_ensure):
        es = MagicMock()
        mock_es_factory.return_value = es
        es.get.return_value = {
            "_source": {
                "case_name": "Org_A",
                "type": "detection_finding",
                "finding_info": {
                    "title": "T",
                    "desc": "detail",
                    "uid": "aaaa1111-bbbb-cccc-dddd-eeeeeeeeeeee",
                },
                "unmapped": {
                    "source_index": "evtx",
                    "source_doc_id": "doc123",
                    "record_id": "99",
                    "rule_id": "aaaa1111-bbbb-cccc-dddd-eeeeeeeeeeee",
                    "rule_level": "high",
                    "details": "Invoke-WMIExec payload",
                },
                "metadata": {"original_event_uid": "99"},
                "device": {},
            }
        }
        self._auth(self.user_a)
        resp = self.client.get(f"/api/organizations/{self.org_a.id}/detection-findings/abc123/")
        self.assertEqual(resp.status_code, 200)
        finding = resp.json()["finding"]
        source = finding["source"]
        self.assertEqual(source["index"], "evtx")
        self.assertEqual(source["doc_id"], "doc123")
        self.assertEqual(finding["rule_id"], "aaaa1111-bbbb-cccc-dddd-eeeeeeeeeeee")
        self.assertEqual(finding["details"], "Invoke-WMIExec payload")

    @patch("processor.views_detection.ensure_findings_index_and_alias")
    @patch("processor.views_detection.elasticsearch_client_from_settings")
    def test_finding_detail_embeds_catalog_rule(self, mock_es_factory, mock_ensure):
        from processor.parsers.detection.import_rules import import_sigma_rule_from_yaml

        rule_yaml = """
title: Catalog Rule
id: bbbb2222-bbbb-cccc-dddd-eeeeeeeeeeee
status: test
logsource:
  product: windows
  category: ps_script
detection:
  selection:
    ScriptBlockText|contains: 'Invoke-WMIExec'
  condition: selection
level: high
"""
        detection, _ = import_sigma_rule_from_yaml(rule_yaml, source_path="catalog.yml")
        es = MagicMock()
        mock_es_factory.return_value = es
        es.get.return_value = {
            "_source": {
                "case_name": "Org_A",
                "type": "detection_finding",
                "finding_info": {
                    "title": "Catalog Rule",
                    "uid": "bbbb2222-bbbb-cccc-dddd-eeeeeeeeeeee",
                },
                "unmapped": {
                    "rule_id": "bbbb2222-bbbb-cccc-dddd-eeeeeeeeeeee",
                    "source_index": "evtx",
                    "source_doc_id": "doc1",
                },
                "metadata": {},
                "device": {},
            }
        }
        self._auth(self.user_a)
        resp = self.client.get(f"/api/organizations/{self.org_a.id}/detection-findings/find1/")
        self.assertEqual(resp.status_code, 200)
        rule = resp.json()["finding"]["rule"]
        self.assertEqual(rule["id"], detection.id)
        self.assertIn("Invoke-WMIExec", rule["content"])

    @patch("processor.views_detection.ensure_findings_index_and_alias")
    @patch("processor.views_detection.elasticsearch_client_from_settings")
    def test_list_includes_rule_id(self, mock_es_factory, mock_ensure):
        es = MagicMock()
        mock_es_factory.return_value = es
        es.search.return_value = {
            "hits": {
                "total": {"value": 1},
                "hits": [
                    {
                        "_id": "id1",
                        "_source": {
                            "case_name": "Org_A",
                            "type": "detection_finding",
                            "finding_info": {"title": "T", "uid": "rule-xyz"},
                            "unmapped": {"rule_id": "rule-xyz", "rule_level": "high"},
                            "metadata": {},
                            "device": {},
                        },
                    }
                ],
            }
        }
        self._auth(self.user_a)
        resp = self.client.get(f"/api/organizations/{self.org_a.id}/detection-findings/")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["findings"][0]["rule_id"], "rule-xyz")

    def test_detection_group_create_and_list(self):
        self._auth(self.user_a)
        resp = self.client.post(
            f"/api/organizations/{self.org_a.id}/detection-groups/",
            {"name": "Hunt Pack", "description": "test"},
            format="json",
        )
        self.assertEqual(resp.status_code, 201)
        self.assertEqual(resp.json()["group"]["name"], "Hunt Pack")
        self.assertFalse(resp.json()["group"]["autorun_enabled"])

        list_resp = self.client.get(f"/api/organizations/{self.org_a.id}/detection-groups/")
        self.assertEqual(list_resp.status_code, 200)
        self.assertEqual(len(list_resp.json()["groups"]), 1)

    def test_legacy_detection_group_list_scoped_to_tenant(self):
        DetectionGroup.objects.create(
            name="Org A Group",
            description="",
            organization=self.org_a,
        )
        DetectionGroup.objects.create(
            name="Org B Group",
            description="",
            organization=self.org_b,
        )
        self._auth(self.user_a)
        resp = self.client.get("/api/detection-groups/")
        self.assertEqual(resp.status_code, 200)
        names = {group["name"] for group in resp.json()["groups"]}
        self.assertEqual(names, {"Org A Group"})

    def test_legacy_detection_group_detail_denies_cross_org(self):
        foreign_group = DetectionGroup.objects.create(
            name="Foreign",
            description="",
            organization=self.org_b,
        )
        self._auth(self.user_a)
        resp = self.client.get(f"/api/detection-groups/{foreign_group.id}/")
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json()["code"], "organization_forbidden")

    def test_legacy_detection_group_create_assigns_tenant_org(self):
        self._auth(self.user_a)
        resp = self.client.post(
            "/api/detection-groups/",
            {"name": "Tenant Group", "description": "scoped"},
            format="json",
        )
        self.assertEqual(resp.status_code, 200)
        group = DetectionGroup.objects.get(id=resp.json()["group"]["id"])
        self.assertEqual(group.organization_id, self.org_a.id)

    def test_findings_query_uses_bool_filter_for_scope_and_ranges(self):
        from django.test import RequestFactory

        from processor.views_detection import _build_findings_es_query

        rf = RequestFactory()
        req = rf.get(
            "/api/organizations/1/detection-findings/",
            {
                "system_name": "WS-01",
                "rule_id": "rule-123",
                "severity_id_min": "3",
                "since": "2026-01-01T00:00:00Z",
                "until": "2026-01-02T00:00:00Z",
            },
        )
        query, _sort = _build_findings_es_query("Org_A", req)
        bool_q = query["bool"]
        self.assertNotIn("must", bool_q)
        filters = bool_q["filter"]
        self.assertIn({"term": {"case_name": "Org_A"}}, filters)
        self.assertIn({"term": {"type": "detection_finding"}}, filters)
        self.assertIn({"term": {"system_name": "WS-01"}}, filters)
        self.assertIn({"term": {"unmapped.rule_id": "rule-123"}}, filters)
        self.assertIn({"range": {"severity_id": {"gte": 3}}}, filters)
        self.assertIn(
            {
                "range": {
                    "@timestamp": {
                        "gte": "2026-01-01T00:00:00Z",
                        "lte": "2026-01-02T00:00:00Z",
                    }
                }
            },
            filters,
        )
        self.assertIn(
            {"bool": {"must_not": [{"term": {"unmapped.finding_kind": "signal"}}]}},
            filters,
        )

    @patch("processor.views_detection.ensure_findings_index_and_alias")
    @patch("processor.views_detection.elasticsearch_client_from_settings")
    def test_list_exposes_finding_kind_standalone(self, mock_es_factory, mock_ensure):
        es = MagicMock()
        mock_es_factory.return_value = es
        es.search.return_value = {
            "hits": {
                "total": {"value": 1},
                "hits": [
                    {
                        "_id": "id1",
                        "_source": {
                            "case_name": "Org_A",
                            "type": "detection_finding",
                            "finding_info": {"title": "T"},
                            "unmapped": {"rule_level": "high"},
                            "metadata": {},
                            "device": {},
                        },
                    }
                ],
            }
        }
        self._auth(self.user_a)
        resp = self.client.get(f"/api/organizations/{self.org_a.id}/detection-findings/")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["findings"][0]["finding_kind"], "standalone")

    @patch("processor.parsers.detection.signals_es.fetch_signals_by_ids")
    @patch("processor.views_detection.ensure_findings_index_and_alias")
    @patch("processor.views_detection.elasticsearch_client_from_settings")
    def test_list_hydrates_contributing_signals_for_correlated(
        self, mock_es_factory, mock_ensure, mock_fetch
    ):
        es = MagicMock()
        mock_es_factory.return_value = es
        mock_fetch.return_value = {
            "sig-b": {
                "signal_id": "sig-b",
                "case_name": "Org_A",
                "system_name": "WS-01",
                "rule_id": "rule-2",
                "rule_title": "Ctx",
                "rule_level": "low",
                "severity_id": 2,
                "source_index": "prefetch",
                "source_doc_id": "pf1",
            }
        }
        es.search.return_value = {
            "hits": {
                "total": {"value": 1},
                "hits": [
                    {
                        "_id": "corr",
                        "_source": {
                            "case_name": "Org_A",
                            "type": "detection_finding",
                            "finding_info": {"title": "Correlated"},
                            "unmapped": {
                                "finding_kind": "correlated",
                                "signal_ids": ["sig-b"],
                            },
                            "metadata": {},
                            "device": {},
                        },
                    }
                ],
            }
        }
        self._auth(self.user_a)
        resp = self.client.get(f"/api/organizations/{self.org_a.id}/detection-findings/")
        self.assertEqual(resp.status_code, 200)
        finding = resp.json()["findings"][0]
        self.assertEqual(finding["finding_kind"], "correlated")
        self.assertEqual(finding["contributing_signals"][0]["id"], "sig-b")
        mock_fetch.assert_called_once()

    @patch("processor.parsers.detection.signals_es.fetch_signals_by_ids")
    @patch("processor.views_detection.ensure_findings_index_and_alias")
    @patch("processor.views_detection.elasticsearch_client_from_settings")
    def test_correlated_finding_detail_hydrates_contributing_signals(
        self, mock_es_factory, mock_ensure, mock_fetch
    ):
        es = MagicMock()
        mock_es_factory.return_value = es
        mock_fetch.return_value = {
            "sig-a": {
                "signal_id": "sig-a",
                "case_name": "Org_A",
                "system_name": "WS-01",
                "rule_id": "rule-1",
                "rule_title": "Signal rule",
                "rule_level": "high",
                "severity_id": 4,
                "source_index": "mft",
                "source_doc_id": "doc-a",
                "time": 1_700_000_000_000,
            }
        }
        es.get.return_value = {
            "_source": {
                "case_name": "Org_A",
                "type": "detection_finding",
                "finding_info": {"title": "Correlated"},
                "unmapped": {
                    "finding_kind": "correlated",
                    "signal_ids": ["sig-a"],
                    "rule_level": "high",
                },
                "metadata": {},
                "device": {},
            }
        }
        self._auth(self.user_a)
        resp = self.client.get(f"/api/organizations/{self.org_a.id}/detection-findings/corr-1/")
        self.assertEqual(resp.status_code, 200)
        finding = resp.json()["finding"]
        self.assertEqual(finding["finding_kind"], "correlated")
        self.assertEqual(len(finding["contributing_signals"]), 1)
        self.assertEqual(finding["contributing_signals"][0]["id"], "sig-a")
        self.assertEqual(finding["contributing_signals"][0]["source_index"], "mft")

    @patch("processor.views_detection.ensure_signals_index_and_alias")
    @patch("processor.views_detection.elasticsearch_client_from_settings")
    def test_signals_list_requires_system_name(self, mock_es_factory, mock_ensure):
        self._auth(self.user_a)
        resp = self.client.get(f"/api/organizations/{self.org_a.id}/detection-signals/")
        self.assertEqual(resp.status_code, 400)
        self.assertIn("system_name", resp.json()["error"])

    @patch("processor.views_detection.ensure_signals_index_and_alias")
    @patch("processor.views_detection.elasticsearch_client_from_settings")
    def test_signals_list_forbidden_cross_org(self, mock_es_factory, mock_ensure):
        self._auth(self.user_a)
        resp = self.client.get(
            f"/api/organizations/{self.org_b.id}/detection-signals/?system_name=WS-01"
        )
        self.assertEqual(resp.status_code, 403)

    @patch("processor.views_detection.ensure_signals_index_and_alias")
    @patch("processor.views_detection.elasticsearch_client_from_settings")
    def test_signals_query_scopes_org_and_host(self, mock_es_factory, mock_ensure):
        es = MagicMock()
        mock_es_factory.return_value = es
        es.search.return_value = {
            "hits": {
                "total": {"value": 0},
                "hits": [],
            }
        }
        self._auth(self.user_a)
        resp = self.client.get(
            f"/api/organizations/{self.org_a.id}/detection-signals/?system_name=WS-01&page_size=10"
        )
        self.assertEqual(resp.status_code, 200)
        body = es.search.call_args[1]["body"]
        filters = body["query"]["bool"]["filter"]
        self.assertIn({"term": {"case_name": "Org_A"}}, filters)
        self.assertIn({"term": {"system_name": "WS-01"}}, filters)
        self.assertIn({"term": {"organization": self.org_a.id}}, filters)
