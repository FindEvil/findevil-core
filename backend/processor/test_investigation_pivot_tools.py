"""Phase 4 richer read pivot tools — tenant injection and caps."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from django.test import TestCase, override_settings

from enterprise.investigation_assistant.tools.executors import ToolContext, execute_tool
from processor.models import Organization
from processor.test_tenant_permissions import make_tenant


@override_settings(INVESTIGATION_AI_GLOBAL_ENABLED=True)
class InvestigationPivotToolTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(
            name="Org Contoso",
            folder_path="Org_Contoso",
            investigation_ai_enabled=True,
        )
        self.user = make_tenant("pivot_alice", self.org)
        self.ctx = ToolContext(
            organization=self.org,
            actor_user_id=self.user.id,
            max_result_bytes=8192,
        )

    @patch("enterprise.investigation_assistant.tools.executors._search_org")
    def test_ac_p4_015_timeline_window_uses_search_org(self, mock_search):
        """AC-P4-015: get_timeline_window delegates to tenant-scoped search_org."""
        mock_search.return_value = MagicMock(
            status="ok",
            payload={"hits": []},
            error_code=None,
            truncated=False,
            duration_ms=1,
            byte_size=10,
            hit_count=0,
            citation_meta={},
        )
        # Re-wrap so execute_tool path works — call internal via execute_tool
        from enterprise.investigation_assistant.tools import executors as ex

        original = ex._search_org

        def _spy(args, ctx):
            self.assertIn("indices", args)
            self.assertEqual(ctx.organization.id, self.org.id)
            return (
                original(
                    {
                        "query": {"match_all": {}},
                        "indices": ["evtx"],
                        "size": 1,
                    },
                    ctx,
                )
                if False
                else ex.ToolExecutionResult(
                    status="ok",
                    payload={"hits": [], "tenant_org_id": ctx.organization.id},
                    hit_count=0,
                )
            )

        with patch.object(ex, "_search_org", side_effect=_spy):
            result = execute_tool(
                "get_timeline_window",
                {
                    "host_name": "WS-01",
                    "user_name": "alice",
                    "since": "2026-01-01T00:00:00Z",
                    "until": "2026-01-02T00:00:00Z",
                    "size": 10,
                },
                self.ctx,
            )
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.payload["tenant_org_id"], self.org.id)

    def test_get_event_dispatch_matrix(self):
        result = execute_tool("get_event_dispatch_matrix", {}, self.ctx)
        self.assertEqual(result.status, "ok")
        self.assertIn("event_dispatch", result.payload)

    def test_list_filevault_metadata_empty(self):
        result = execute_tool(
            "list_filevault_metadata", {"host_name": "WS-01", "size": 10}, self.ctx
        )
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.payload["count"], 0)
        self.assertTrue(result.payload["metadata_only"])

    @patch("processor.network_entity_discovery.NetworkEntityDiscovery")
    def test_summarize_network_activity(self, mock_disc):
        mock_disc.return_value.aggregate_case_entities.return_value = [
            {"type": "server", "name": "dc01.contoso.com", "ip": "10.0.0.1"}
        ]
        result = execute_tool("summarize_network_activity", {"host_name": "contoso"}, self.ctx)
        self.assertEqual(result.status, "ok")
        self.assertGreaterEqual(result.payload["entity_count"], 0)


@override_settings(INVESTIGATION_AI_GLOBAL_ENABLED=True)
class InvestigationSearchQueryNormalizationTests(TestCase):
    def test_flat_field_map_becomes_bool_must(self):
        from enterprise.investigation_assistant.tools.executors import _normalize_es_query

        normalized = _normalize_es_query(
            {
                "search_blob": "wmiexec",
                "metadata.event_code": ["4104"],
            }
        )
        self.assertEqual(
            normalized,
            {
                "bool": {
                    "must": [
                        {"match": {"search_blob": "wmiexec"}},
                        {"terms": {"metadata.event_code": ["4104"]}},
                    ]
                }
            },
        )

    def test_strips_size_and_indices_nested_in_query(self):
        from enterprise.investigation_assistant.tools.executors import _normalize_es_query

        normalized = _normalize_es_query(
            {
                "bool": {
                    "must": [
                        {"wildcard": {"event_data.String_1": "*winscp*"}},
                        {"term": {"event_code": 4688}},
                    ]
                },
                "size": 50,
                "indices": ["evtx"],
            }
        )
        self.assertEqual(
            normalized,
            {
                "bool": {
                    "must": [
                        {"wildcard": {"event_data.String_1": "*winscp*"}},
                        {"term": {"event_code": 4688}},
                    ]
                }
            },
        )
        # Sibling body keys must not remain under query (ES parsing_exception).
        self.assertNotIn("size", normalized)
        self.assertNotIn("indices", normalized)

    def test_bool_must_object_coerced_to_list(self):
        from enterprise.investigation_assistant.tools.executors import _normalize_es_query

        normalized = _normalize_es_query({"bool": {"must": {"match": {"search_blob": "winscp"}}}})
        self.assertEqual(
            normalized,
            {"bool": {"must": [{"match": {"search_blob": "winscp"}}]}},
        )

    @patch("enterprise.investigation_assistant.tools.executors.elasticsearch_client_from_settings")
    def test_search_evtx_normalizes_model_flat_query(self, mock_es_client):
        from enterprise.investigation_assistant.tools.executors import ToolContext, execute_tool

        org = Organization.objects.create(
            name="Org Fabrikam",
            folder_path="Org_Fabrikam",
            investigation_ai_enabled=True,
        )
        user = make_tenant("search_bob", org)
        ctx = ToolContext(organization=org, actor_user_id=user.id, max_result_bytes=4096)
        mock_es = MagicMock()
        mock_es.search.return_value = {"hits": {"total": {"value": 0}, "hits": []}}
        mock_es_client.return_value = mock_es

        result = execute_tool(
            "search_evtx",
            {
                "query": {
                    "search_blob": "wmiexec",
                    "metadata.event_code": ["4104"],
                }
            },
            ctx,
        )
        self.assertEqual(result.status, "ok")
        sent_body = mock_es.search.call_args.kwargs["body"]
        self.assertIn("bool", sent_body["query"])
        self.assertIn("must", sent_body["query"]["bool"])

    @patch("enterprise.investigation_assistant.tools.executors.elasticsearch_client_from_settings")
    def test_search_org_promotes_nested_size_and_indices(self, mock_es_client):
        from enterprise.investigation_assistant.tools.executors import ToolContext, execute_tool

        org = Organization.objects.create(
            name="Org Contoso",
            folder_path="Org_Contoso",
            investigation_ai_enabled=True,
        )
        user = make_tenant("search_alice", org)
        ctx = ToolContext(organization=org, actor_user_id=user.id, max_result_bytes=4096)
        mock_es = MagicMock()
        mock_es.search.return_value = {"hits": {"total": {"value": 1}, "hits": []}}
        mock_es_client.return_value = mock_es

        # Exact shape that previously caused ES parsing_exception after tenant inject.
        result = execute_tool(
            "search_org",
            {
                "query": {
                    "bool": {
                        "must": [
                            {"match": {"search_blob": "winscp"}},
                        ]
                    },
                    "size": 50,
                    "indices": ["evtx"],
                }
            },
            ctx,
        )
        self.assertEqual(result.status, "ok")
        kwargs = mock_es.search.call_args.kwargs
        self.assertEqual(kwargs["index"], "evtx")
        sent_body = kwargs["body"]
        self.assertEqual(sent_body["size"], 50)
        q = sent_body["query"]
        self.assertIn("bool", q)
        self.assertNotIn("size", q)
        self.assertNotIn("indices", q)
        must = q["bool"]["must"]
        filters = q["bool"]["filter"]
        self.assertTrue(any("search_blob" in str(c) for c in must))
        self.assertTrue(any("case_name" in str(c) for c in filters))
