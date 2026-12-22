"""Unit tests for signals-v1 index, entity extraction, idempotent upsert, and retention."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from django.test import SimpleTestCase, TestCase, override_settings

from processor.parsers.detection.signal_emission import (
    build_detection_signal,
    emit_detection_signals,
    sigma_attack_tags_from_content,
)
from processor.parsers.detection.signal_entity_extraction import extract_signal_entities
from processor.parsers.detection.signals_es import (
    SIGNALS_INDEX_ALIAS,
    SIGNALS_INDEX_PHYSICAL,
    apply_signal_retention_for_host,
    bulk_upsert_signals,
    compute_signal_doc_id,
    ensure_signals_index_and_alias,
    finalize_signal_document,
    prune_signals_older_than,
    prune_signals_over_per_host_cap,
)
from processor.parsers.es_readiness_cache import clear_es_readiness_cache

SAMPLE_EVTX_SOURCE = {
    "time": 1717243200000,
    "actor": {
        "user": {"name": "alice", "domain": "contoso", "uid": "S-1-5-21-111-222-333-1001"},
        "process": {
            "name": "explorer.exe",
            "file": {"path": "C:\\Windows\\explorer.exe"},
        },
    },
    "process": {
        "name": "explorer.exe",
        "file": {"path": "C:\\Windows\\explorer.exe"},
    },
}

SAMPLE_MFT_SOURCE = {
    "time": 1609286400000,
    "file": {"name": "evil.exe", "path": "C:\\Users\\Public\\evil.exe"},
}


class SignalEntityExtractionTests(SimpleTestCase):
    def test_extracts_user_process_and_file_from_ocsf(self):
        entities = extract_signal_entities(SAMPLE_EVTX_SOURCE)
        self.assertEqual(entities["user_account"], "contoso\\alice")
        self.assertEqual(entities["process_name"], "explorer.exe")
        self.assertIn("explorer.exe", entities["process_path"])
        self.assertEqual(
            extract_signal_entities(SAMPLE_MFT_SOURCE)["file_path"],
            "C:\\Users\\Public\\evil.exe",
        )


class SignalDocumentTests(SimpleTestCase):
    def test_build_detection_signal_includes_entities_and_attack_tags(self):
        rule_yaml = (
            "title: T\nid: 11111111-2222-3333-4444-555555555555\n"
            "tags:\n  - signal_only\n  - attack.execution\n"
            "detection:\n  selection: {}\n  condition: selection\n"
        )
        translated = {
            "rule_id": "11111111-2222-3333-4444-555555555555",
            "title": "T",
            "level": "low",
        }
        signal = build_detection_signal(
            translated,
            {"_id": "doc-9", "_source": SAMPLE_MFT_SOURCE},
            case_name="contoso",
            system_name="WS-01",
            source_index="mft",
            organization_id=6,
            rule_content=rule_yaml,
        )
        self.assertEqual(signal["organization"], 6)
        self.assertEqual(signal["entities"]["file_path"], "C:\\Users\\Public\\evil.exe")
        self.assertEqual(signal["attack_tags"], ["attack.execution"])
        self.assertEqual(
            signal["signal_id"],
            compute_signal_doc_id("contoso", translated["rule_id"], "mft", "doc-9"),
        )

    def test_sigma_attack_tags_parser(self):
        tags = sigma_attack_tags_from_content("tags:\n  - attack.impact\n  - note\n")
        self.assertEqual(tags, ["attack.impact"])


class SignalsIndexTests(SimpleTestCase):
    def setUp(self) -> None:
        clear_es_readiness_cache()

    def tearDown(self) -> None:
        clear_es_readiness_cache()

    def test_ensure_signals_index_and_alias_idempotent(self):
        es = MagicMock()
        es.indices.exists.return_value = True
        es.indices.exists_alias.return_value = True
        es.indices.get_alias.return_value = {SIGNALS_INDEX_PHYSICAL: {}}

        ensure_signals_index_and_alias(es)
        ensure_signals_index_and_alias(es)
        es.indices.exists.assert_called_once()
        es.indices.update_aliases.assert_not_called()

        clear_es_readiness_cache()
        ensure_signals_index_and_alias(es)
        self.assertEqual(es.indices.exists.call_count, 2)

    @patch("processor.parsers.detection.signals_es.helpers.bulk")
    def test_bulk_upsert_uses_signal_id_as_document_id(self, mock_bulk):
        mock_bulk.return_value = (1, [])
        es = MagicMock()
        es.indices.exists.return_value = True
        es.indices.exists_alias.return_value = True
        es.indices.get_alias.return_value = {SIGNALS_INDEX_PHYSICAL: {}}

        doc = {
            "signal_id": "stable-id-1",
            "case_name": "contoso",
            "system_name": "WS-01",
            "time": 1700000000000,
            "rule_id": "r1",
        }
        ok, err = bulk_upsert_signals(es, [doc])
        self.assertEqual((ok, err), (1, 0))
        action = mock_bulk.call_args[0][1][0]
        self.assertEqual(action["_id"], "stable-id-1")
        self.assertEqual(action["_index"], SIGNALS_INDEX_ALIAS)
        self.assertIn("@timestamp", action["_source"])


class SignalRetentionTests(SimpleTestCase):
    def test_prune_signals_older_than_deletes_by_time(self):
        es = MagicMock()
        es.delete_by_query.return_value = {"deleted": 3}
        deleted = prune_signals_older_than(
            es, case_name="contoso", system_name="WS-01", max_age_days=7
        )
        self.assertEqual(deleted, 3)
        body = es.delete_by_query.call_args.kwargs["body"]
        self.assertEqual(es.delete_by_query.call_args.kwargs["index"], SIGNALS_INDEX_ALIAS)
        must = body["query"]["bool"]["must"]
        self.assertTrue(any("range" in clause for clause in must))

    def test_prune_signals_over_cap_deletes_oldest(self):
        es = MagicMock()
        es.count.return_value = {"count": 4}

        def search_side_effect(*_args, **_kwargs):
            return {
                "hits": {
                    "hits": [
                        {"_id": "old-1"},
                        {"_id": "old-2"},
                    ]
                }
            }

        es.search.side_effect = search_side_effect

        with patch("processor.parsers.detection.signals_es.helpers.bulk") as mock_bulk:
            mock_bulk.return_value = (2, [])
            deleted = prune_signals_over_per_host_cap(
                es, case_name="contoso", system_name="WS-01", per_host_max=2
            )
        self.assertEqual(deleted, 2)
        sort = es.search.call_args.kwargs["body"]["sort"]
        self.assertEqual(sort[0]["time"]["order"], "asc")

    @override_settings(SIGNAL_RETENTION_PER_HOST_MAX=100, SIGNAL_RETENTION_MAX_AGE_DAYS=10)
    def test_apply_signal_retention_runs_age_then_cap(self):
        es = MagicMock()
        with (
            patch(
                "processor.parsers.detection.signals_es.prune_signals_older_than", return_value=1
            ) as mock_age,
            patch(
                "processor.parsers.detection.signals_es.prune_signals_over_per_host_cap",
                return_value=2,
            ) as mock_cap,
        ):
            stats = apply_signal_retention_for_host(es, case_name="contoso", system_name="WS-01")
        self.assertEqual(stats, {"deleted_age": 1, "deleted_cap": 2})
        mock_age.assert_called_once()
        mock_cap.assert_called_once()


class SignalEmissionIntegrationTests(SimpleTestCase):
    @patch("processor.parsers.detection.signal_emission.apply_signal_retention_for_host")
    @patch("processor.parsers.detection.signal_emission.bulk_upsert_signals", return_value=(2, 0))
    def test_emit_detection_signals_applies_retention_per_host(self, _mock_bulk, mock_retention):
        es = MagicMock()
        emit_detection_signals(
            es,
            [
                {"signal_id": "a", "case_name": "contoso", "system_name": "WS-01"},
                {"signal_id": "b", "case_name": "contoso", "system_name": "WS-01"},
            ],
        )
        mock_retention.assert_called_once_with(es, case_name="contoso", system_name="WS-01")


class FetchSignalsByIdsTests(SimpleTestCase):
    def test_skips_documents_outside_case_name(self):
        from processor.parsers.detection.signals_es import fetch_signals_by_ids

        es = MagicMock()
        es.mget.return_value = {
            "docs": [
                {
                    "found": True,
                    "_id": "sig-other",
                    "_source": {
                        "signal_id": "sig-other",
                        "case_name": "Other_Org",
                        "rule_id": "r",
                    },
                },
                {
                    "found": True,
                    "_id": "sig-ok",
                    "_source": {
                        "signal_id": "sig-ok",
                        "case_name": "contoso",
                        "rule_id": "r",
                    },
                },
            ]
        }
        out = fetch_signals_by_ids(es, case_name="contoso", signal_ids=["sig-other", "sig-ok"])
        self.assertEqual(list(out.keys()), ["sig-ok"])


class FinalizeSignalDocumentTests(TestCase):
    def test_finalize_sets_timestamp_from_time(self):
        doc = finalize_signal_document({"time": 1704192686000})
        self.assertEqual(doc["time"], 1704192686000)
        self.assertTrue(doc["@timestamp"].startswith("2024"))


class SignalIdempotencyTests(SimpleTestCase):
    @patch("processor.parsers.detection.signals_es.helpers.bulk")
    def test_rerun_same_signal_id_overwrites(self, mock_bulk):
        mock_bulk.return_value = (1, [])
        es = MagicMock()
        es.indices.exists.return_value = True
        es.indices.exists_alias.return_value = True
        es.indices.get_alias.return_value = {SIGNALS_INDEX_PHYSICAL: {}}
        payload = {
            "signal_id": "same",
            "case_name": "contoso",
            "system_name": "WS-01",
            "time": 1,
            "rule_id": "r",
            "source_index": "mft",
            "source_doc_id": "d",
        }
        bulk_upsert_signals(es, [payload])
        bulk_upsert_signals(es, [payload])
        self.assertEqual(mock_bulk.call_count, 2)
        for call in mock_bulk.call_args_list:
            self.assertEqual(call[0][1][0]["_op_type"], "index")
            self.assertEqual(call[0][1][0]["_id"], "same")
