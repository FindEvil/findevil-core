"""Unit tests for T5 Elasticsearch hardening: pooled client, readiness cache, N+1 fixes, bulk tags."""

from __future__ import annotations

import io
import json
import os
from unittest.mock import MagicMock, patch

from django.contrib.auth.models import User
from django.test import SimpleTestCase, TestCase
from rest_framework.test import APIClient

from processor.models import Organization, UserProfile
from processor.parsers.PowerShell.ConsoleHistory.console_history import (
    enrich_console_history_timestamps,
)
from processor.parsers.base_parser import (
    elasticsearch_client_from_settings,
    reset_elasticsearch_client_cache,
)
from processor.parsers.detection.autorun import _AUTORUN_EVTX_SOURCE_FIELDS, _execute_rule
from processor.parsers.detection.findings_es import ensure_findings_index_and_alias
from processor.parsers.es_readiness_cache import clear_es_readiness_cache
from processor.parsers.evtx.evtx import EVTXParser
from processor.parsers.mft.mft2es import MFTParser
from processor.parsers.shellitems.lnk_files.lnk2es import LnkParser
from processor.search_proxy import ensure_document_tags_mapping


class PooledEsClientTests(SimpleTestCase):
    def setUp(self) -> None:
        reset_elasticsearch_client_cache()

    def tearDown(self) -> None:
        reset_elasticsearch_client_cache()

    def test_client_pooled_per_pid_and_reset_after_fork(self):
        with patch("processor.elasticsearch_client.os.getpid", return_value=1001):
            c1 = elasticsearch_client_from_settings()
            c2 = elasticsearch_client_from_settings()
            self.assertIs(c1, c2)

        with patch("processor.elasticsearch_client.os.getpid", return_value=1002):
            c3 = elasticsearch_client_from_settings()
            self.assertIsNot(c1, c3)

        reset_elasticsearch_client_cache()
        with patch("processor.elasticsearch_client.os.getpid", return_value=1001):
            c4 = elasticsearch_client_from_settings()
            self.assertIsNot(c1, c4)


class ReadinessCacheTests(SimpleTestCase):
    def setUp(self) -> None:
        clear_es_readiness_cache()

    def tearDown(self) -> None:
        clear_es_readiness_cache()

    def test_findings_ensure_cached_per_client(self):
        es = MagicMock()
        es.indices.exists.return_value = True
        es.indices.exists_alias.return_value = True
        es.indices.get_alias.return_value = {"detection-findings-v1": {}}

        ensure_findings_index_and_alias(es)
        ensure_findings_index_and_alias(es)
        ensure_findings_index_and_alias(es)

        es.indices.exists.assert_called_once()
        es.indices.put_mapping.assert_called_once()

        clear_es_readiness_cache()
        ensure_findings_index_and_alias(es)
        self.assertEqual(es.indices.exists.call_count, 2)

    def test_mft_evtx_and_tags_mapping_cached_with_ttl_expiry(self):
        es = MagicMock()
        es.indices.exists.return_value = True
        es.indices.exists_alias.return_value = True
        es.indices.get_alias.return_value = {"evtx-v2": {}}
        es.indices.get_mapping.return_value = {
            "evtx-v2": {"mappings": {"properties": {"tags": {"type": "keyword"}}}}
        }

        mft = MFTParser()
        mft.es = es
        mft.create_index_if_not_exists("mft", mft.get_index_mapping())
        mft.create_index_if_not_exists("mft", mft.get_index_mapping())
        es.indices.put_mapping.assert_called_once()

        evtx = EVTXParser()
        evtx.es = es
        evtx.ensure_evtx_v2_index_and_alias()
        evtx.ensure_evtx_v2_index_and_alias()
        self.assertEqual(es.indices.get_alias.call_count, 1)

        ensure_document_tags_mapping(es, "evtx")
        ensure_document_tags_mapping(es, "evtx")
        es.indices.get_mapping.assert_called_once()

        # Disabled TTL forces fresh checks.
        with patch.dict(os.environ, {"FE_ES_READINESS_CACHE_TTL_SECONDS": "0"}, clear=False):
            ensure_document_tags_mapping(es, "evtx")
        self.assertEqual(es.indices.get_mapping.call_count, 2)


class NPlusOneEliminationTests(SimpleTestCase):
    def test_lnk_iter_actions_batches_mft_is_deleted_lookups(self):
        mock_es = MagicMock()
        mock_es.search.return_value = {
            "hits": {
                "hits": [
                    {"_source": {"reference_number": "10-1", "IsDeleted": True}},
                    {"_source": {"unmapped": {"reference_number": "20-1", "IsDeleted": False}}},
                ]
            }
        }
        parser = LnkParser()
        parser.es = mock_es
        lines = "\n".join(
            [
                json.dumps(
                    {
                        "time": 1735689600000,
                        "unmapped": {
                            "recovered_from_mft_resident": True,
                            "source_mft_reference": "10-1",
                        },
                    }
                ),
                json.dumps(
                    {
                        "time": 1735689601000,
                        "unmapped": {
                            "recovered_from_mft_resident": True,
                            "mft_reference": "20-1",
                        },
                    }
                ),
                json.dumps(
                    {
                        "time": 1735689602000,
                        "unmapped": {
                            "recovered_from_mft_resident": True,
                            "source_mft_reference": "10-1",
                        },
                    }
                ),
            ]
        )

        actions = list(parser.iter_actions(io.StringIO(lines), "contoso", "WS-01"))
        self.assertEqual(len(actions), 3)
        mock_es.search.assert_called_once()
        self.assertTrue(actions[0]["_source"]["unmapped"]["is_deleted"])
        self.assertFalse(actions[1]["_source"]["unmapped"]["is_deleted"])
        self.assertTrue(actions[2]["_source"]["unmapped"]["is_deleted"])

    def test_console_history_caches_mft_lookup_per_source_file(self):
        mock_es = MagicMock()
        mock_es.search.return_value = {
            "hits": {
                "hits": [
                    {
                        "_id": "c1",
                        "_source": {
                            "time": 0,
                            "unmapped": {
                                "source_file": "contoso/WS-01/Users/alice/ConsoleHost_history.txt"
                            },
                        },
                    },
                    {
                        "_id": "c2",
                        "_source": {
                            "time": 0,
                            "unmapped": {
                                "source_file": "contoso/WS-01/Users/alice/ConsoleHost_history.txt"
                            },
                        },
                    },
                ]
            }
        }
        with (
            patch(
                "processor.parsers.PowerShell.ConsoleHistory.console_history.lookup_mft_last_modified_ms",
                return_value=1735689600000,
            ) as mock_lookup,
            patch(
                "processor.parsers.PowerShell.ConsoleHistory.console_history.helpers.bulk",
                return_value=(2, 0),
            ),
        ):
            updated = enrich_console_history_timestamps(mock_es, "contoso", "WS-01")
        self.assertEqual(updated, 2)
        mock_lookup.assert_called_once()

    def test_autorun_execute_rule_requests_narrow_source_projection(self):
        engine = MagicMock()
        engine.supported.return_value = True
        detection = MagicMock(id=7, content="title: T\nlogsource:\n  product: windows\n")
        mock_es = MagicMock()
        mock_es.search.return_value = {"hits": {"total": {"value": 0}, "hits": []}}

        with (
            patch(
                "processor.parsers.detection.autorun.is_evtx_compatible_sigma_content",
                return_value=True,
            ),
            patch(
                "processor.parsers.detection.autorun._translate_cached",
                return_value={
                    "rule_id": "r1",
                    "level": "high",
                    "title": "T",
                    "es_query": {"match_all": {}},
                },
            ),
        ):
            findings, err = _execute_rule(
                engine,
                detection,
                mock_es,
                case_name="contoso",
                system_name="WS-01",
                max_hits=500,
            )

        self.assertIsNone(err)
        self.assertEqual(findings, [])
        body = mock_es.search.call_args.kwargs["body"]
        self.assertEqual(body["_source"], list(_AUTORUN_EVTX_SOURCE_FIELDS))
        self.assertNotIn("search_blob", body["_source"])


class SearchBulkUpdateApiTests(TestCase):
    def setUp(self) -> None:
        clear_es_readiness_cache()
        self.org = Organization.objects.create(name="Bulk Org", folder_path="Bulk_Org")
        self.tenant = User.objects.create_user(username="bulktenant", password="pass")
        profile, _ = UserProfile.get_or_create_for_user(self.tenant)
        profile.organization = self.org
        profile.save(update_fields=["organization"])
        self.staff = User.objects.create_user(username="bulkstaff", password="pass", is_staff=True)
        self.client = APIClient()

    @patch("processor.search_proxy.helpers.bulk", return_value=(2, []))
    @patch("processor.search_proxy.elasticsearch_client_from_settings")
    def test_tenant_bulk_tag_update_verifies_ownership_via_mget_and_refreshes_once(
        self, mock_factory, mock_bulk
    ):
        mock_es = MagicMock()
        mock_factory.return_value = mock_es
        mock_es.mget.return_value = {
            "docs": [
                {
                    "_index": "evtx",
                    "_id": "d1",
                    "found": True,
                    "_source": {"case_name": "Bulk_Org"},
                },
                {"_index": "mft", "_id": "d2", "found": True, "_source": {"case_name": "Bulk_Org"}},
            ]
        }
        mock_es.indices.get_mapping.return_value = {
            "evtx-v2": {"mappings": {"properties": {"tags": {"type": "keyword"}}}},
            "mft": {"mappings": {"properties": {"tags": {"type": "keyword"}}}},
        }

        self.client.force_authenticate(user=self.tenant)
        res = self.client.post(
            "/api/search/bulk-update",
            {
                "updates": [
                    {"index": "evtx", "id": "d1", "doc": {"tags": ["m"]}},
                    {"index": "mft", "id": "d2", "doc": {"tags": ["s"]}},
                ]
            },
            format="json",
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json(), {"updated": 2, "failed": 0})
        mock_es.mget.assert_called_once()
        mock_bulk.assert_called_once()
        mock_es.indices.refresh.assert_called_once_with(
            index="evtx,mft", ignore_unavailable=True, allow_no_indices=True
        )

    @patch("processor.search_proxy.helpers.bulk")
    @patch("processor.search_proxy.elasticsearch_client_from_settings")
    def test_tenant_bulk_update_denies_cross_org_or_forensic_fields(self, mock_factory, mock_bulk):
        mock_es = MagicMock()
        mock_factory.return_value = mock_es
        mock_es.mget.return_value = {
            "docs": [
                {
                    "_index": "evtx",
                    "_id": "d1",
                    "found": True,
                    "_source": {"case_name": "Bulk_Org"},
                },
                {
                    "_index": "evtx",
                    "_id": "d2",
                    "found": True,
                    "_source": {"case_name": "Foreign_Org"},
                },
            ]
        }

        self.client.force_authenticate(user=self.tenant)
        res = self.client.post(
            "/api/search/bulk-update",
            {
                "updates": [
                    {"index": "evtx", "id": "d1", "doc": {"tags": ["m"]}},
                    {"index": "evtx", "id": "d2", "doc": {"tags": ["m"]}},
                ]
            },
            format="json",
        )
        self.assertEqual(res.status_code, 403)
        mock_bulk.assert_not_called()

        res_forensic = self.client.post(
            "/api/search/bulk-update",
            {"updates": [{"index": "evtx", "id": "d1", "doc": {"message": "tampered"}}]},
            format="json",
        )
        self.assertEqual(res_forensic.status_code, 403)
        mock_bulk.assert_not_called()

    def test_bulk_update_rejects_oversized_batch(self):
        self.client.force_authenticate(user=self.staff)
        res = self.client.post(
            "/api/search/bulk-update",
            {
                "updates": [
                    {"index": "evtx", "id": f"id-{i}", "doc": {"tags": ["m"]}} for i in range(201)
                ]
            },
            format="json",
        )
        self.assertEqual(res.status_code, 400)
