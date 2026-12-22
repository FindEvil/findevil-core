"""Investigation AI can search and describe every product forensic artifact index."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from django.test import TestCase, override_settings

from enterprise.investigation_assistant.tools.executors import ToolContext, execute_tool
from enterprise.investigation_assistant.tools.registry import (
    ALLOWED_INDICES,
    INDEX_ALIASES,
    PRODUCT_ARTIFACT_INDICES,
)
from processor.models import Organization
from processor.test_tenant_permissions import make_tenant
from processor.views import KNOWN_ARTIFACT_INDICES


@override_settings(INVESTIGATION_AI_GLOBAL_ENABLED=True)
class ArtifactSearchCoverageTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(
            name="Org Contoso",
            folder_path="contoso",
            investigation_ai_enabled=True,
        )
        self.user = make_tenant("artifact_alice", self.org)
        self.ctx = ToolContext(organization=self.org, actor_user_id=self.user.id)

    def test_allowlist_covers_every_known_artifact_index(self):
        missing = sorted(
            idx
            for idx in KNOWN_ARTIFACT_INDICES
            if idx not in ALLOWED_INDICES and idx not in INDEX_ALIASES
        )
        self.assertEqual(
            missing,
            [],
            f"Investigation AI cannot search product artifact indices: {missing}",
        )
        self.assertGreaterEqual(
            PRODUCT_ARTIFACT_INDICES,
            {
                "mft",
                "usnjrnl",
                "prefetch",
                "evtx",
                "lnk",
                "jumplist",
                "shellbags",
                "amcache",
                "registry",
                "logfile",
            },
        )

    def test_ual_alias_searches_useraccesslogging(self):
        with patch(
            "enterprise.investigation_assistant.tools.executors.elasticsearch_client_from_settings"
        ) as mock_es:
            client = MagicMock()
            client.search.return_value = {"hits": {"total": {"value": 0}, "hits": []}}
            mock_es.return_value = client
            result = execute_tool(
                "search_org",
                {"query": {"match": {"search_blob": "alice"}}, "indices": ["ual"], "size": 5},
                self.ctx,
            )
        self.assertEqual(result.status, "ok")
        self.assertEqual(client.search.call_args.kwargs["index"], "useraccesslogging")

    def test_each_product_artifact_index_is_accepted_by_search_org(self):
        with patch(
            "enterprise.investigation_assistant.tools.executors.elasticsearch_client_from_settings"
        ) as mock_es:
            client = MagicMock()
            client.search.return_value = {"hits": {"total": {"value": 0}, "hits": []}}
            mock_es.return_value = client
            for index in sorted(PRODUCT_ARTIFACT_INDICES):
                result = execute_tool(
                    "search_org",
                    {
                        "query": {"match": {"search_blob": "WS-01"}},
                        "indices": [index],
                        "size": 5,
                    },
                    self.ctx,
                )
                self.assertEqual(result.status, "ok", f"{index}: {result.error_code}")

    def test_describe_capability_artifact_hunt_covers_product_indices(self):
        result = execute_tool("describe_capability", {"topic": "artifact_hunt"}, self.ctx)
        self.assertEqual(result.status, "ok")
        artifacts = result.payload.get("artifacts") or {}
        self.assertGreaterEqual(set(artifacts), PRODUCT_ARTIFACT_INDICES)
        for index, row in artifacts.items():
            self.assertTrue(row.get("when"), index)
            self.assertTrue(row.get("query_hint"), index)

    def test_host_pivot_fans_out_across_file_and_log_artifacts(self):
        with patch("enterprise.investigation_assistant.tools.executors._search_org") as mock_search:
            mock_search.return_value = MagicMock(
                status="ok",
                payload={"total": 0, "hits": []},
                hit_count=0,
                error_code=None,
            )
            result = execute_tool(
                "pivot_entity",
                {
                    "entity_type": "host",
                    "entity_id": "WS-01",
                    "time_window": {
                        "gte": "2026-01-01T00:00:00Z",
                        "lte": "2026-01-02T00:00:00Z",
                    },
                },
                self.ctx,
            )
        self.assertEqual(result.status, "ok")
        indices_seen = set()
        for call in mock_search.call_args_list:
            args = call.args[0]
            indices_seen.update(args.get("indices") or [])
        self.assertGreaterEqual(
            indices_seen,
            {"evtx", "mft", "usnjrnl", "prefetch", "lnk", "amcache"},
        )
