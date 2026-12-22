"""HM-2a / #732: typed read tools and model visibility guardrails."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from django.test import TestCase, override_settings

from enterprise.investigation_assistant.policy import TOOL_RESULT_WRAPPER, wrap_tool_result
from enterprise.investigation_assistant.tools.executors import (
    ToolContext,
    execute_internal_tool,
    execute_tool,
)
from enterprise.investigation_assistant.tools.registry import (
    TYPED_READ_TOOL_NAMES,
    model_visible_tool_names,
)
from processor.models import Organization, System
from processor.test_tenant_permissions import make_tenant


@override_settings(INVESTIGATION_AI_GLOBAL_ENABLED=True)
class TypedReadToolTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(
            name="Org Contoso",
            folder_path="contoso",
            investigation_ai_enabled=True,
        )
        self.user = make_tenant("typed_reads_user", self.org)
        self.ctx = ToolContext(organization=self.org, actor_user_id=self.user.id)
        self.host = System.objects.create(
            organization=self.org,
            name="WS-01",
            hostname="WS-01",
            status="Ready",
            os="Windows",
            os_version="10.0.19045",
        )

    def test_registry_exports_seven_typed_reads(self):
        self.assertEqual(len(TYPED_READ_TOOL_NAMES), 7)

    def test_list_systems_filters_and_notice(self):
        result = execute_tool(
            "list_systems",
            {"hostname": "WS", "limit": 10},
            self.ctx,
        )
        self.assertEqual(result.status, "ok")
        payload = result.payload
        self.assertIn("total_hosts", payload)
        self.assertIn("absent_org_artifact_indices", payload)
        self.assertEqual(payload["systems"][0]["hostname"], "WS-01")

    @patch("enterprise.investigation_assistant.tools.executors._search_org")
    def test_query_network_returns_samples_and_absent_sources(self, mock_search):
        mock_search.return_value = MagicMock(
            status="ok",
            payload={
                "total": 1,
                "hits": [
                    {
                        "_index": "network",
                        "_id": "n1",
                        "search_blob": "tcp 10.0.0.1 -> 10.0.0.9 port 443 contoso.example",
                    }
                ],
            },
            truncated=False,
        )
        result = execute_tool(
            "query_network",
            {"host": "WS-01", "limit": 5},
            self.ctx,
        )
        self.assertEqual(result.status, "ok")
        self.assertIn("samples", result.payload)
        self.assertTrue(result.payload["samples"][0]["index"])
        self.assertTrue(result.payload["samples"][0]["doc_id"])
        self.assertIn("absent_network_sources", result.payload)

    @patch("enterprise.investigation_assistant.tools.executors._get_document")
    def test_inspect_record_curates_payload(self, mock_get):
        mock_get.return_value = MagicMock(
            status="ok",
            payload={
                "_index": "evtx",
                "_id": "e1",
                "_source": {
                    "case_name": "contoso",
                    "search_blob": "x" * 5000,
                    "process": {"cmd_line": "powershell"},
                    "noise": "drop-me",
                },
            },
            citation_meta={},
        )
        result = execute_tool(
            "inspect_record",
            {"index": "evtx", "doc_id": "e1"},
            self.ctx,
        )
        self.assertEqual(result.status, "ok")
        record = result.payload["record"]
        self.assertNotIn("noise", record)
        self.assertLess(len(record["search_blob"]), 2000)

    @patch("enterprise.investigation_assistant.tools.executors._search_org")
    def test_search_text_builds_dsl(self, mock_search):
        mock_search.return_value = MagicMock(
            status="ok",
            payload={"total": 0, "hits": []},
            truncated=False,
        )
        result = execute_tool(
            "search_text",
            {"query": "winscp", "host": "WS-01", "artifact_types": ["evtx"]},
            self.ctx,
        )
        self.assertEqual(result.status, "ok")
        query = mock_search.call_args.args[0]["query"]
        self.assertIn("simple_query_string", str(query))

    @patch("enterprise.investigation_assistant.tools.executors._get_timeline_window")
    def test_get_timeline_window_normalizes_host_param(self, mock_window):
        mock_window.return_value = MagicMock(status="ok", payload={"hits": []})
        execute_tool(
            "get_timeline_window",
            {"host": "WS-01", "since": "2026-01-01T00:00:00Z", "until": "2026-01-02T00:00:00Z"},
            self.ctx,
        )
        mock_window.assert_called_once()
        args = mock_window.call_args.args[0]
        self.assertEqual(args.get("host_name"), "WS-01")

    @patch("enterprise.investigation_assistant.tools.executors._pivot_entity")
    def test_pivot_entity_normalizes_hash_type(self, mock_pivot):
        mock_pivot.return_value = MagicMock(
            status="ok",
            payload={"indices_searched": ["evtx"], "sample": []},
        )
        execute_tool(
            "pivot_entity",
            {
                "entity_type": "hash",
                "entity_id": "a" * 64,
                "since": "2026-01-01T00:00:00Z",
                "until": "2026-01-02T00:00:00Z",
            },
            self.ctx,
        )
        mock_pivot.assert_called_once()
        args = mock_pivot.call_args.args[0]
        self.assertEqual(args["entity_type"], "hash")

    def test_wrap_tool_result_uses_untrusted_banner(self):
        wrapped = wrap_tool_result('{"samples":[]}')
        self.assertTrue(wrapped.startswith("UNTRUSTED_TOOL_RESULT"))
        self.assertIn(TOOL_RESULT_WRAPPER.split("{")[0].strip(), wrapped)

    def test_case_write_hidden_but_internal_execute_works(self):
        visible = model_visible_tool_names({"create_investigation_case", "search_org"})
        self.assertNotIn("create_investigation_case", visible)
        with patch(
            "enterprise.investigation_assistant.tools.executors._create_investigation_case"
        ) as mock_create:
            mock_create.return_value = MagicMock(status="ok", payload={"case_id": "case_mock"})
            internal = execute_internal_tool(
                "create_investigation_case",
                {"title": "T", "summary": "S"},
                ToolContext(organization=self.org, actor_user_id=self.user.id, cases_enabled=True),
            )
        self.assertEqual(internal.status, "ok")
        mock_create.assert_called_once()
