"""Regression tests for Batch 3A (#768 ingest lock/refresh + #773 ES keyword/PIT bugs)."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext
from rest_framework.test import APIClient

from enterprise.investigation_assistant.incident_timeline_digest import search_malicious_suspicious
from processor.identity_artifacts import _search_after_sources, sync_organization_identities
from processor.models import Organization, OrganizationIdentity, ProcessedFile, System
from processor.parsers.base_parser import ParserResult
from processor.parsers.PowerShell.ConsoleHistory.console_history import (
    lookup_mft_last_modified_ms,
)
from processor.parsers.shellitems.lnk_files.lnk2es import LnkParser
from processor.parsers.usnjrnl.path_enrichment import lookup_mft_parent
from processor.tasks import _enqueue_org_identity_sync, process_parser_task


class IdentitySyncLockAndBulkTests(TestCase):
    def setUp(self):
        cache.clear()
        self.org = Organization.objects.create(name="Batch3A Org", folder_path="batch3a_org")
        user_model = get_user_model()
        self.user = user_model.objects.create_user(
            username="batch3a_staff", password="pw", is_staff=True
        )
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)

    def test_es_aggregation_runs_outside_atomic_block_and_writes_are_batched(self):
        for i in range(10):
            OrganizationIdentity.objects.create(
                organization=self.org,
                sid=f"S-1-5-21-9-9-9-{1000 + i}",
                display_name=f"existing{i}",
                artifact_sources=["registry_profilelist"],
                system_names=["WS-01"],
            )

        candidates = []
        for i in range(10):
            candidates.append(
                {
                    "sid": f"S-1-5-21-9-9-9-{1000 + i}",
                    "display_name": f"existing{i}",
                    "username_variants": [f"existing{i}"],
                    "first_seen": None,
                    "last_seen": None,
                    "system_names": ["WS-02"],
                    "artifact_sources": ["evtx"],
                    "profile_paths": [],
                    "observed_groups": [],
                    "observed_privileges": [],
                    "rdp_destinations": [],
                }
            )
        for i in range(20):
            candidates.append(
                {
                    "sid": f"S-1-5-21-9-9-9-{2000 + i}",
                    "display_name": f"newuser{i}",
                    "username_variants": [f"newuser{i}"],
                    "first_seen": None,
                    "last_seen": None,
                    "system_names": ["WS-01"],
                    "artifact_sources": ["evtx"],
                    "profile_paths": [],
                    "observed_groups": [],
                    "observed_privileges": [],
                    "rdp_destinations": [],
                }
            )

        call_order: list[str] = []

        def fake_aggregate(_es, _case_name):
            call_order.append("aggregate")
            return candidates, True

        orig_select_for_update = Organization.objects.select_for_update

        def spy_select_for_update(*args, **kwargs):
            call_order.append("select_for_update")
            return orig_select_for_update(*args, **kwargs)

        with (
            patch("processor.identity_artifacts.get_es_client", return_value=MagicMock()),
            patch(
                "processor.identity_artifacts.aggregate_identity_candidates",
                side_effect=fake_aggregate,
            ),
            patch.object(
                Organization.objects, "select_for_update", side_effect=spy_select_for_update
            ),
            CaptureQueriesContext(connection) as ctx,
        ):
            result = sync_organization_identities(self.org)

        self.assertEqual(call_order, ["aggregate", "select_for_update"])
        self.assertEqual(result["created"], 20)
        self.assertEqual(result["updated"], 10)
        self.assertEqual(result["synced_count"], 30)
        # Batched bulk_create + bulk_update keeps SQL queries tiny (not 30+ individual writes).
        self.assertLessEqual(len(ctx), 12)

    def test_enqueue_org_identity_sync_debounces_duplicate_requests(self):
        with patch("processor.tasks.sync_organization_identities_task.delay") as mock_delay:
            first = _enqueue_org_identity_sync(self.org.id)
            second = _enqueue_org_identity_sync(self.org.id)
        self.assertTrue(first)
        self.assertFalse(second)
        mock_delay.assert_called_once_with(self.org.id)

    def test_post_identities_sync_dispatches_celery_and_returns_202(self):
        fake_task = MagicMock(id="task-sync-123")
        with patch(
            "processor.tasks.sync_organization_identities_task.delay", return_value=fake_task
        ) as mock_delay:
            resp = self.client.post(f"/api/organizations/{self.org.id}/identities/sync/")
        self.assertEqual(resp.status_code, 202)
        mock_delay.assert_called_once_with(self.org.id)
        data = resp.json()
        self.assertEqual(data["status"], "queued")
        self.assertEqual(data["task_id"], "task-sync-123")

    def test_process_parser_task_skips_per_file_refresh_and_enqueues_once_on_completion(self):
        system = System.objects.create(
            organization=self.org,
            name="WS-01",
            folder_path="WS-01",
            os="Windows",
            status="Parsing Files",
        )
        pf1 = ProcessedFile.objects.create(
            system=system,
            file_name="a.evtx",
            file_path="/tmp/a.evtx",
            file_type="evtx",
            parser_name="evtx",
            status="PENDING",
            parse_generation=1,
        )
        pf2 = ProcessedFile.objects.create(
            system=system,
            file_name="b.evtx",
            file_path="/tmp/b.evtx",
            file_type="evtx",
            parser_name="evtx",
            status="PENDING",
            parse_generation=1,
        )

        class FakeEVTXParser:
            es = MagicMock()

            def parse(self, _input_file, _output_dir, progress=None):
                return ParserResult(
                    success=True, parsed_data={"total_records": 5, "failed_records": 0}
                )

        fake_module = MagicMock()
        fake_module.EVTXParser = FakeEVTXParser

        def _sync_noop(fn):
            def _inner(*_args, **_kwargs):
                return None

            return _inner

        orig_run = process_parser_task._orig_run
        with (
            patch("processor.parsers.es_index_settings.refresh_es_indices") as mock_refresh,
            patch("processor.identity_artifacts.sync_case_users_from_es") as mock_sync,
            patch("processor.tasks._enqueue_org_identity_sync") as mock_enqueue_sync,
            patch("processor.tasks.enrich_console_history_timestamps_task.delay"),
            patch("processor.tasks._enqueue_usn_path_enrichment"),
            patch.dict(
                orig_run.__globals__,
                {
                    "get_channel_layer": MagicMock(return_value=MagicMock()),
                    "async_to_sync": _sync_noop,
                },
            ),
            patch("processor.tasks.importlib.import_module", return_value=fake_module),
        ):
            # First file completes while pf2 is still PENDING -> no refresh, no sync, no enqueue.
            process_parser_task.run(
                pf1.file_path,
                "evtx",
                "",
                system.id,
                {"processed_file_id": pf1.id, "parse_generation": 1},
            )
            mock_refresh.assert_not_called()
            mock_sync.assert_not_called()
            mock_enqueue_sync.assert_not_called()

            # Second (last) file completes -> single host-completion refresh + debounced sync enqueue.
            r2 = process_parser_task.run(
                pf2.file_path,
                "evtx",
                "",
                system.id,
                {"processed_file_id": pf2.id, "parse_generation": 1},
            )
            pf1.refresh_from_db()
            pf2.refresh_from_db()
            self.assertEqual(
                (pf1.status, pf2.status),
                ("COMPLETED", "COMPLETED"),
                f"r2={r2} pf1_err={pf1.error_message} pf2_err={pf2.error_message}",
            )
            mock_refresh.assert_called_once()
            mock_sync.assert_not_called()
            mock_enqueue_sync.assert_called_once_with(self.org.id)


class EsKeywordAndPitRegressionTests(TestCase):
    def test_search_after_sources_uses_pit_and_shard_doc(self):
        es = MagicMock()
        es.open_point_in_time.return_value = {"id": "pit-a"}
        es.search.side_effect = [
            {
                "pit_id": "pit-a",
                "hits": {
                    "hits": [
                        {"_source": {"n": 1}, "sort": [100, 1]},
                        {"_source": {"n": 2}, "sort": [101, 2]},
                    ]
                },
            },
            {
                "pit_id": "pit-b",
                "hits": {"hits": [{"_source": {"n": 3}, "sort": [102, 3]}]},
            },
        ]
        docs = _search_after_sources(
            es,
            index="registry",
            query={"match_all": {}},
            source=True,
            page_size=2,
        )
        self.assertEqual(docs, [{"n": 1}, {"n": 2}, {"n": 3}])
        first_call = es.search.call_args_list[0]
        second_call = es.search.call_args_list[1]
        self.assertNotIn("index", first_call.kwargs)
        self.assertEqual(first_call.kwargs["body"]["pit"], {"id": "pit-a", "keep_alive": "2m"})
        self.assertEqual(
            first_call.kwargs["body"]["sort"], [{"@timestamp": "asc"}, {"_shard_doc": "asc"}]
        )
        self.assertNotIn("_id", str(first_call.kwargs["body"]["sort"]))
        self.assertEqual(second_call.kwargs["body"]["search_after"], [101, 2])
        es.close_point_in_time.assert_called_once_with(body={"id": "pit-b"})

    def test_search_after_sources_returns_empty_on_pit_404(self):
        class NotFound(Exception):
            status_code = 404

        es = MagicMock()
        es.open_point_in_time.side_effect = NotFound("index_not_found_exception")
        docs = _search_after_sources(
            es, index="missing", query={"match_all": {}}, source=True, page_size=10
        )
        self.assertEqual(docs, [])
        es.search.assert_not_called()

    def test_console_history_mft_lookup_uses_file_path_keyword(self):
        es = MagicMock()
        es.search.return_value = {"hits": {"hits": []}}
        lookup_mft_last_modified_ms(es, "contoso", "WS-01", "Users/alice/ConsoleHost_history.txt")
        self.assertEqual(es.search.call_count, 2)
        for call in es.search.call_args_list:
            body_str = str(call.kwargs["body"])
            self.assertIn("file.path.keyword", body_str)
            self.assertNotIn("'file.path':", body_str)

    def test_incident_timeline_digest_aggs_on_system_name(self):
        org = Organization.objects.create(name="Digest Org", folder_path="digest_org")
        es = MagicMock()
        es.search.return_value = {
            "hits": {"total": {"value": 0}, "hits": []},
            "aggregations": {"by_host": {"buckets": []}},
        }
        with (
            patch(
                "enterprise.investigation_assistant.incident_timeline_digest._digest_from_postgres_record_tags",
                return_value=None,
            ),
            patch(
                "enterprise.investigation_assistant.incident_timeline_digest.elasticsearch_client_from_settings",
                return_value=es,
            ),
        ):
            search_malicious_suspicious(org)
        body = es.search.call_args.kwargs["body"]
        self.assertEqual(body["aggs"]["by_host"]["terms"]["field"], "system_name")

    def test_path_enrichment_and_lnk2es_use_reference_number_keyword(self):
        es = MagicMock()
        es.search.return_value = {"hits": {"hits": []}}
        lookup_mft_parent(
            es,
            case_name="contoso",
            system_name="WS-01",
            parent_entry=10,
            parent_sequence=1,
        )
        pe_body = str(es.search.call_args.kwargs["body"])
        self.assertIn("unmapped.reference_number.keyword", pe_body)
        self.assertNotIn("'unmapped.reference_number':", pe_body)

        lnk_es = MagicMock()
        lnk_es.search.return_value = {"hits": {"hits": []}}
        parser = LnkParser()
        parser.es = lnk_es
        parser._lookup_mft_is_deleted(
            case_name="contoso", system_name="WS-01", reference_number="10-1"
        )
        parser._batch_lookup_mft_is_deleted(
            case_name="contoso", system_name="WS-01", reference_numbers=["10-1", "11-2"]
        )
        for call in lnk_es.search.call_args_list:
            body_str = str(call.kwargs["body"])
            self.assertIn("unmapped.reference_number.keyword", body_str)
            self.assertIn("unmapped.mft_reference.keyword", body_str)
            self.assertNotIn("'unmapped.reference_number':", body_str)
            self.assertNotIn("'unmapped.mft_reference':", body_str)
