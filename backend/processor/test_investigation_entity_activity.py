"""Spec 177 / #183: Pivot-key fan-out pivot_entity at execute_tool."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from django.test import TestCase, override_settings

from enterprise.investigation_assistant.tools.executors import ToolContext, execute_tool
from processor.models import Organization
from processor.test_tenant_permissions import make_tenant
from processor.user_artifacts import get_case_name_for_es


@override_settings(INVESTIGATION_AI_GLOBAL_ENABLED=True)
class GetEntityActivityTests(TestCase):
    def setUp(self):
        self.org_a = Organization.objects.create(
            name="Org Contoso",
            folder_path="contoso",
            investigation_ai_enabled=True,
        )
        self.org_b = Organization.objects.create(
            name="Org Fabrikam",
            folder_path="fabrikam",
            investigation_ai_enabled=True,
        )
        self.user_a = make_tenant("entity_alice", self.org_a)
        self.ctx_a = ToolContext(organization=self.org_a, actor_user_id=self.user_a.id)

    def test_host_without_time_window_is_rejected(self):
        result = execute_tool(
            "pivot_entity",
            {"entity_type": "host", "entity_id": "WS-01"},
            self.ctx_a,
        )
        self.assertEqual(result.status, "error")
        self.assertEqual(result.error_code, "validation_error")

    def test_unknown_entity_type_is_rejected(self):
        result = execute_tool(
            "pivot_entity",
            {
                "entity_type": "malware_family",
                "entity_id": "lockbit",
                "time_window": {"gte": "2026-01-01T00:00:00Z", "lte": "2026-01-02T00:00:00Z"},
            },
            self.ctx_a,
        )
        self.assertEqual(result.status, "error")
        self.assertEqual(result.error_code, "validation_error")

    @patch("enterprise.investigation_assistant.tools.executors._search_org")
    def test_file_hash_fans_out_amcache_prefetch_mft_usn_findings(self, mock_search):
        mock_search.return_value = MagicMock(
            status="ok",
            payload={"total": 2, "hits": [{"_id": "h1", "_index": "amcache", "hostname": "WS-01"}]},
            hit_count=1,
            error_code=None,
        )
        result = execute_tool(
            "pivot_entity",
            {
                "entity_type": "file_hash",
                "entity_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            },
            self.ctx_a,
        )
        self.assertEqual(result.status, "ok")
        indices_seen = set()
        for call in mock_search.call_args_list:
            args = call.args[0]
            indices_seen.update(args.get("indices") or [])
        self.assertGreaterEqual(indices_seen, {"amcache", "prefetch", "mft", "usnjrnl", "findings"})
        self.assertIn("counts", result.payload)
        self.assertIn("distinct", result.payload)
        self.assertIn("sample", result.payload)
        self.assertGreaterEqual(
            set(result.payload.get("indices_searched") or []),
            {"amcache", "prefetch", "mft", "usnjrnl", "findings"},
        )
        self.assertLessEqual(len(result.payload["sample"]), 25)

    @patch("enterprise.investigation_assistant.tools.executors._search_org")
    def test_user_and_sid_fan_out_identity_evtx_and_network(self, mock_search):
        mock_search.return_value = MagicMock(
            status="ok",
            payload={"total": 1, "hits": []},
            hit_count=0,
            error_code=None,
        )
        result = execute_tool(
            "pivot_entity",
            {
                "entity_type": "sid",
                "entity_id": "S-1-5-21-111-222-333-1001",
                "time_window": {"gte": "2026-01-01T00:00:00Z", "lte": "2026-01-02T00:00:00Z"},
            },
            self.ctx_a,
        )
        self.assertEqual(result.status, "ok")
        event_codes = []
        indices_seen = set()
        for call in mock_search.call_args_list:
            args = call.args[0]
            indices_seen.update(args.get("indices") or [])
            query = args.get("query") or {}
            dumped = str(query)
            if "4624" in dumped:
                event_codes.append("4624")
        self.assertIn("evtx", indices_seen)
        self.assertIn("network", indices_seen)
        self.assertIn("identity", indices_seen)

    @patch("enterprise.investigation_assistant.tools.executors.elasticsearch_client_from_settings")
    def test_org_a_cannot_see_org_b_search_records(self, mock_es_factory):
        captured: list[dict] = []

        def _search(**kwargs):
            captured.append(kwargs.get("body") or {})
            return {"hits": {"total": {"value": 0}, "hits": []}}

        es = MagicMock()
        es.search.side_effect = _search
        mock_es_factory.return_value = es

        execute_tool(
            "pivot_entity",
            {
                "entity_type": "host",
                "entity_id": "WS-01",
                "time_window": {"gte": "2026-01-01T00:00:00Z", "lte": "2026-01-02T00:00:00Z"},
            },
            self.ctx_a,
        )
        case_a = get_case_name_for_es(self.org_a)
        case_b = get_case_name_for_es(self.org_b)
        self.assertTrue(captured)
        blob = str(captured)
        self.assertIn(case_a, blob)
        self.assertNotIn(case_b, blob)

    @patch("enterprise.investigation_assistant.tools.executors._search_org")
    def test_hard_result_cap_on_sample(self, mock_search):
        hits = [{"_id": f"doc-{i}", "_index": "evtx", "hostname": "WS-01"} for i in range(80)]
        mock_search.return_value = MagicMock(
            status="ok",
            payload={"total": 80, "hits": hits},
            hit_count=80,
            error_code=None,
        )
        result = execute_tool(
            "pivot_entity",
            {
                "entity_type": "host",
                "entity_id": "WS-01",
                "time_window": {"gte": "2026-01-01T00:00:00Z", "lte": "2026-01-02T00:00:00Z"},
            },
            self.ctx_a,
        )
        self.assertEqual(result.status, "ok")
        self.assertLessEqual(len(result.payload["sample"]), 25)

    def test_describe_capability_documents_pivot_entity(self):
        result = execute_tool("describe_capability", {"topic": "tools"}, self.ctx_a)
        self.assertIn("pivot_entity", result.payload["tools"])
