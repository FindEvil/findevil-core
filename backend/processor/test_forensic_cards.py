"""HM-1b: forensic card formatters, neighbor batching, and ranking compaction."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from unittest.mock import MagicMock

from django.test import SimpleTestCase, TestCase, override_settings

from enterprise.investigation_assistant.forensic_cards import (
    NEIGHBOR_WINDOW,
    build_forensic_ranking_envelope,
    compact_hits_for_rank,
    fetch_neighbor_events_batched,
    format_evtx_card,
    format_forensic_card,
    format_mft_usnjrnl_card,
    format_prefetch_amcache_card,
    format_registry_card,
    neighbor_batch_bodies_for_tests,
)
from enterprise.investigation_assistant.triage_orchestrator import _compact_hits_for_rank
from processor.models import Organization
from processor.tenant_es import inject_case_name_filter


def _tool_hit(**fields) -> dict:
    return fields


def _summaries_with_hits(hits: list[dict]) -> list[dict]:
    return [
        {
            "name": "search_org",
            "status": "ok",
            "_result_for_model": {"hits": hits},
        }
    ]


class ForensicCardFormatterTests(SimpleTestCase):
    def test_evtx_card_fields_capped(self):
        src = {
            "@timestamp": "2026-07-26T00:00:00Z",
            "metadata": {"channel": "Security", "event_code": "7045"},
            "actor": {"user": {"name": "contoso\\alice", "uid": "S-1-5-21-111-222-333-1001"}},
            "process": {
                "name": "services.exe",
                "cmd_line": "C:\\Windows\\System32\\services.exe " + ("A" * 400),
                "parent_process": {"name": "wininit.exe"},
            },
            "win_service": {"name": "EvilSvc"},
            "dst_endpoint": {"ip": "10.0.0.5"},
            "device": {"hostname": "WS-01"},
        }
        card = format_evtx_card(src, host="WS-01")
        self.assertEqual(card["event_id"], "7045")
        self.assertEqual(card["channel"], "Security")
        self.assertEqual(card["user"], "contoso\\alice")
        self.assertEqual(card["process"], "services.exe")
        self.assertEqual(card["parent_process"], "wininit.exe")
        self.assertEqual(card["service_name"], "EvilSvc")
        self.assertEqual(card["target_ip"], "10.0.0.5")
        self.assertLessEqual(len(card["command_line"]), 280)

    def test_mft_card_reads_unmapped_flags(self):
        src = {
            "@timestamp": "2026-07-26T00:00:00Z",
            "file": {"path": r"C:\Temp\evil.exe", "size": 4096},
            "unmapped": {
                "is_ads": True,
                "is_deleted": False,
                "si_vs_fn_mismatch": True,
                "nearby_rename_count": 2,
            },
            "activity_name": "Update",
        }
        card = format_mft_usnjrnl_card(src, host="WS-01", family="mft")
        self.assertIn(r"C:\Temp\evil.exe", card["full_path"])
        self.assertEqual(card["is_ads"], "True")
        self.assertEqual(card["si_vs_fn_mismatch"], "True")
        self.assertEqual(card["nearby_rename_count"], "2")

    def test_usnjrnl_card_uses_reason(self):
        src = {
            "@timestamp": "2026-07-26T00:00:00Z",
            "file": {"path": "readme.txt"},
            "unmapped": {"reason": "FILE_CREATE"},
        }
        card = format_mft_usnjrnl_card(src, host="HOST-A", family="usnjrnl")
        self.assertEqual(card["usn_reason"], "FILE_CREATE")

    def test_registry_card(self):
        src = {
            "@timestamp": "2026-07-26T00:00:00Z",
            "key_path": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Loader",
            "value_name": "ContosoLoader",
            "data": r"C:\Users\Public\update.exe",
        }
        card = format_registry_card(src, host="WS-01")
        self.assertIn("Run\\Loader", card["key_path"])
        self.assertEqual(card["value_name"], "ContosoLoader")

    def test_prefetch_amcache_card(self):
        prefetch_src = {
            "@timestamp": "2026-07-26T00:00:00Z",
            "process": {"name": "NOTEPAD.EXE"},
            "file": {"path": r"C:\Windows\System32\notepad.exe"},
            "unmapped": {"run_count": "9"},
            "hashes": [{"algorithm": "SHA-256", "value": "abc" * 20}],
        }
        pf = format_prefetch_amcache_card(prefetch_src, host="WS-01", family="prefetch")
        self.assertEqual(pf["executable_name"], "NOTEPAD.EXE")
        self.assertEqual(pf["run_count"], "9")
        self.assertIn("abc", pf["sha256"])

        amc = format_prefetch_amcache_card(prefetch_src, host="WS-01", family="amcache")
        self.assertNotIn("run_count", amc)

    def test_format_forensic_card_routes_by_index(self):
        src = {"@timestamp": "2026-07-26T00:00:00Z", "metadata": {"event_code": "4624"}}
        self.assertIn("event_id", format_forensic_card(index="evtx-v2", source=src) or {})
        self.assertIsNone(format_forensic_card(index="memory", source=src))


class CompactHitsForRankTests(SimpleTestCase):
    def test_passes_timestamp_activity_and_cmd_line(self):
        hits = [
            _tool_hit(
                _id="doc-1",
                _index="evtx",
                hostname="WS-01",
                event_code="7045",
                search_blob="service install",
                **{
                    "@timestamp": "2026-07-26T12:00:00Z",
                    "activity_name": "Service Create",
                    "cmd_line": "C:\\Windows\\System32\\cmd.exe",
                },
            )
        ]
        compact = compact_hits_for_rank(_summaries_with_hits(hits))
        self.assertEqual(compact[0]["doc_id"], "doc-1")
        self.assertEqual(compact[0]["@timestamp"], "2026-07-26T12:00:00Z")
        self.assertEqual(compact[0]["activity_name"], "Service Create")
        self.assertEqual(compact[0]["cmd_line"], "C:\\Windows\\System32\\cmd.exe")

    def test_orchestrator_wrapper_delegates(self):
        hits = [
            _tool_hit(
                _id="doc-a",
                _index="mft",
                hostname="WS-01",
                event_code="",
                search_blob="x",
                **{"@timestamp": "2026-07-26T12:00:00Z", "activity_name": "Update"},
            )
        ]
        via_orchestrator = _compact_hits_for_rank(_summaries_with_hits(hits))
        self.assertEqual(via_orchestrator[0]["activity_name"], "Update")


class NeighborBatchingTests(SimpleTestCase):
    def test_neighbor_query_includes_case_name_and_is_bounded(self):
        since = datetime(2026, 7, 26, 12, 0, tzinfo=timezone.utc)
        until = since + NEIGHBOR_WINDOW
        bodies = neighbor_batch_bodies_for_tests(
            case_name="contoso",
            host="WS-01",
            since=since,
            until=until,
            indices=["mft", "evtx"],
        )
        self.assertEqual(len(bodies), 1)
        body = bodies[0]["body"]
        scoped = inject_case_name_filter(body, ["contoso"])
        query = scoped["query"]
        self.assertIn("bool", query)
        filters = query["bool"].get("filter") or []
        self.assertTrue(
            any(
                isinstance(f, dict) and f.get("term", {}).get("case_name") == "contoso"
                for f in filters
            )
        )
        self.assertNotEqual(query, {"match_all": {}})
        self.assertLessEqual(scoped.get("size", 0), 50)
        self.assertIn("must", query["bool"])

    def test_fetch_neighbors_uses_msearch_and_scopes_tenant(self):
        center = datetime(2026, 7, 26, 12, 0, tzinfo=timezone.utc)
        es = MagicMock()
        neighbor_hit = {
            "_index": "evtx",
            "_id": "neighbor-1",
            "_source": {
                "case_name": "contoso",
                "@timestamp": center.isoformat().replace("+00:00", "Z"),
                "metadata": {"event_code": "4624"},
                "device": {"hostname": "WS-01"},
            },
        }
        es.msearch.return_value = {
            "responses": [
                {
                    "hits": {
                        "hits": [neighbor_hit],
                    }
                }
            ]
        }
        candidates = [
            {
                "doc_id": "doc-main",
                "index": "evtx",
                "hostname": "WS-01",
                "@timestamp": center.isoformat().replace("+00:00", "Z"),
            }
        ]
        sources = {
            ("evtx", "doc-main"): {
                "case_name": "contoso",
                "@timestamp": center.isoformat().replace("+00:00", "Z"),
                "metadata": {"event_code": "7045"},
            }
        }
        neighbors, req_count = fetch_neighbor_events_batched(
            es=es,
            case_name="contoso",
            candidates=candidates,
            sources_by_ref=sources,
        )
        self.assertEqual(req_count, 1)
        es.msearch.assert_called_once()
        flat = es.msearch.call_args.kwargs.get("body") or es.msearch.call_args.args[0]
        self.assertGreaterEqual(len(flat), 2)
        self.assertIn("filter", flat[1]["query"]["bool"])
        self.assertEqual(len(neighbors.get("doc-main") or []), 1)


class ForensicEnvelopeTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(
            name="Org Contoso",
            folder_path="contoso",
            investigation_ai_enabled=True,
        )

    def test_envelope_reports_es_requests_on_hydration(self):
        es = MagicMock()
        es.mget.return_value = {
            "docs": [
                {
                    "found": True,
                    "_index": "evtx",
                    "_id": "doc-1",
                    "_source": {
                        "case_name": "contoso",
                        "@timestamp": "2026-07-26T12:00:00Z",
                        "metadata": {"event_code": "7045"},
                        "device": {"hostname": "WS-01"},
                    },
                }
            ]
        }
        es.msearch.return_value = {"responses": [{"hits": {"hits": []}}]}
        compact = [
            {
                "doc_id": "doc-1",
                "index": "evtx",
                "hostname": "WS-01",
                "event_code": "7045",
                "search_blob": "svc",
                "@timestamp": "2026-07-26T12:00:00Z",
            }
        ]
        envelope = build_forensic_ranking_envelope(
            organization=self.org,
            compact_hits=compact,
            es=es,
            skip_es=False,
        )
        self.assertEqual(envelope.es_request_count, 2)
        self.assertGreaterEqual(envelope.cards_built, 1)

    @override_settings(INVESTIGATION_AI_MOCK_TOOLS=True)
    def test_envelope_wraps_cards_as_untrusted(self):
        compact = [
            {
                "doc_id": "doc-1",
                "index": "evtx",
                "hostname": "WS-01",
                "event_code": "7045",
                "search_blob": "svc",
                "@timestamp": "2026-07-26T12:00:00Z",
                "activity_name": "Create",
            }
        ]
        envelope = build_forensic_ranking_envelope(
            organization=self.org,
            compact_hits=compact,
            skip_es=True,
        )
        self.assertIn("UNTRUSTED_TOOL_RESULT", envelope.wrapped_forensic_block)
        self.assertEqual(envelope.es_request_count, 0)
        inner = envelope.wrapped_forensic_block.split("inside):\n", 1)[1]
        data = json.loads(inner)
        self.assertIn("forensic_cards", data)
        self.assertEqual(data["forensic_cards"][0]["doc_id"], "doc-1")
