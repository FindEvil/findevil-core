"""Unit tests for MFTParser ocsf-bulk wiring (#339 T5 / #354 / #434).

No real fe-mft binary: stubbed Popen + checked-in synthetic stream sample
(contoso / WS-01 placeholders only). Covers capability probe, kill switch,
raw NDJSON ``client.bulk`` transport, helpers fallback, and string
``_source`` passthrough.
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import tempfile
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

from django.test import TestCase
from elasticsearch.exceptions import ConnectionError as EsConnectionError
from elasticsearch.helpers import expand_action
from elasticsearch.serializer import JSONSerializer

from processor.parsers.mft.mft2es import (
    _OCSF_BULK_PROBE_CACHE,
    MFT_BULK_TRANSPORT_HELPERS,
    MFT_BULK_TRANSPORT_RAW,
    MFT_INTERCHANGE_CSV,
    MFT_INTERCHANGE_OCSF_BULK,
    MFTParser,
    bulk_meta_line_for_index,
    clear_ocsf_bulk_probe_cache,
    fe_mft_supports_ocsf_bulk,
    mft_bulk_transport,
    select_mft_interchange,
    unquote_ocsf_bulk_id,
)

_SAMPLE = (
    Path(__file__).resolve().parent / "parsers" / "mft" / "samples" / "sample_mft_ocsf_bulk.ndjson"
)


def _load_sample_text() -> str:
    return _SAMPLE.read_text(encoding="utf-8")


class OcsfBulkProbeTests(TestCase):
    def setUp(self) -> None:
        clear_ocsf_bulk_probe_cache()

    def tearDown(self) -> None:
        clear_ocsf_bulk_probe_cache()

    def test_probe_true_when_help_lists_ocsf_bulk(self):
        with tempfile.NamedTemporaryFile(suffix="fe-mft", delete=False) as dump_bin:
            dump_path = Path(dump_bin.name)
            dump_bin.write(b"#!/bin/sh\n")
        try:
            help_text = "Usage: fe-mft [-o csv|json|jsonl|ocsf-bulk] [--case NAME] INPUT\n"
            fake = MagicMock()
            fake.stdout = help_text
            fake.stderr = ""
            with patch("processor.parsers.mft.mft2es.subprocess.run", return_value=fake) as run:
                self.assertTrue(fe_mft_supports_ocsf_bulk(dump_path))
                self.assertTrue(fe_mft_supports_ocsf_bulk(dump_path))
                # Cached on path + mtime — only one --help invocation.
                self.assertEqual(run.call_count, 1)
                self.assertEqual(run.call_args[0][0], [str(dump_path), "--help"])
        finally:
            dump_path.unlink(missing_ok=True)

    def test_probe_false_when_help_omits_mode(self):
        with tempfile.NamedTemporaryFile(suffix="fe-mft", delete=False) as dump_bin:
            dump_path = Path(dump_bin.name)
            dump_bin.write(b"#!/bin/sh\n")
        try:
            fake = MagicMock()
            fake.stdout = ""
            fake.stderr = "Usage: fe-mft [-o csv|json|jsonl] INPUT\n"
            with patch("processor.parsers.mft.mft2es.subprocess.run", return_value=fake):
                self.assertFalse(fe_mft_supports_ocsf_bulk(dump_path))
            # Definitive False is cached.
            self.assertEqual(len(_OCSF_BULK_PROBE_CACHE), 1)
            self.assertFalse(next(iter(_OCSF_BULK_PROBE_CACHE.values())))
        finally:
            dump_path.unlink(missing_ok=True)

    def test_probe_timeout_not_cached_retries_next_call(self):
        with tempfile.NamedTemporaryFile(suffix="fe-mft", delete=False) as dump_bin:
            dump_path = Path(dump_bin.name)
            dump_bin.write(b"#!/bin/sh\n")
        try:
            help_ok = MagicMock()
            help_ok.stdout = "Usage: fe-mft [-o csv|json|jsonl|ocsf-bulk] INPUT\n"
            help_ok.stderr = ""
            with patch(
                "processor.parsers.mft.mft2es.subprocess.run",
                side_effect=[subprocess.TimeoutExpired(cmd="fe-mft", timeout=1), help_ok],
            ) as run:
                self.assertFalse(fe_mft_supports_ocsf_bulk(dump_path))
                self.assertEqual(len(_OCSF_BULK_PROBE_CACHE), 0)
                self.assertTrue(fe_mft_supports_ocsf_bulk(dump_path))
                self.assertEqual(run.call_count, 2)
                self.assertTrue(next(iter(_OCSF_BULK_PROBE_CACHE.values())))
        finally:
            dump_path.unlink(missing_ok=True)

    def test_probe_mtime_change_reprobes(self):
        with tempfile.NamedTemporaryFile(suffix="fe-mft", delete=False) as dump_bin:
            dump_path = Path(dump_bin.name)
            dump_bin.write(b"#!/bin/sh\n")
        try:
            help_old = MagicMock()
            help_old.stdout = "Usage: fe-mft [-o csv|json|jsonl] INPUT\n"
            help_old.stderr = ""
            help_new = MagicMock()
            help_new.stdout = "Usage: fe-mft [-o csv|json|jsonl|ocsf-bulk] INPUT\n"
            help_new.stderr = ""
            with patch(
                "processor.parsers.mft.mft2es.subprocess.run",
                side_effect=[help_old, help_new],
            ) as run:
                self.assertFalse(fe_mft_supports_ocsf_bulk(dump_path))
                # Bump mtime so the cache key changes.
                time.sleep(0.02)
                dump_path.write_bytes(b"#!/bin/sh\n# rebuilt\n")
                os.utime(dump_path, None)
                self.assertTrue(fe_mft_supports_ocsf_bulk(dump_path))
                self.assertEqual(run.call_count, 2)
        finally:
            dump_path.unlink(missing_ok=True)

    def test_select_kill_switch_forces_csv(self):
        with tempfile.NamedTemporaryFile(suffix="fe-mft", delete=False) as dump_bin:
            dump_path = Path(dump_bin.name)
            dump_bin.write(b"x")
        try:
            env = {
                "FE_MFT_INTERCHANGE": "csv",
            }
            with (
                patch.dict(os.environ, env, clear=False),
                patch(
                    "processor.parsers.mft.mft2es.fe_mft_supports_ocsf_bulk",
                    return_value=True,
                ),
            ):
                self.assertEqual(select_mft_interchange(dump_path), MFT_INTERCHANGE_CSV)
        finally:
            dump_path.unlink(missing_ok=True)

    def test_select_stream_when_probe_passes(self):
        with tempfile.NamedTemporaryFile(suffix="fe-mft", delete=False) as dump_bin:
            dump_path = Path(dump_bin.name)
            dump_bin.write(b"x")
        try:
            with patch.dict(os.environ, {"FE_MFT_INTERCHANGE": ""}, clear=False):
                os.environ.pop("FE_MFT_INTERCHANGE", None)
                with patch(
                    "processor.parsers.mft.mft2es.fe_mft_supports_ocsf_bulk",
                    return_value=True,
                ):
                    self.assertEqual(select_mft_interchange(dump_path), MFT_INTERCHANGE_OCSF_BULK)
        finally:
            dump_path.unlink(missing_ok=True)

    def test_select_csv_with_warning_when_probe_fails(self):
        with tempfile.NamedTemporaryFile(suffix="fe-mft", delete=False) as dump_bin:
            dump_path = Path(dump_bin.name)
            dump_bin.write(b"x")
        try:
            os.environ.pop("FE_MFT_INTERCHANGE", None)
            with (
                patch(
                    "processor.parsers.mft.mft2es.fe_mft_supports_ocsf_bulk",
                    return_value=False,
                ),
                self.assertLogs("processor.parsers.mft.mft2es", level="WARNING") as logs,
            ):
                self.assertEqual(select_mft_interchange(dump_path), MFT_INTERCHANGE_CSV)
            self.assertTrue(any("ocsf-bulk" in msg for msg in logs.output))
        finally:
            dump_path.unlink(missing_ok=True)


class OcsfBulkIdAndMetaTests(TestCase):
    def test_unquote_fast_path_and_escape_fallback(self):
        self.assertEqual(
            unquote_ocsf_bulk_id('"contoso|WS-01|1-1|0|3|0|"'), "contoso|WS-01|1-1|0|3|0|"
        )
        self.assertEqual(unquote_ocsf_bulk_id('"a\\"b"'), 'a"b')

    def test_bulk_meta_line_matches_expand_action_serializer(self):
        serializer = JSONSerializer()
        doc_id = "contoso|WS-01|0-1|1609286400000|3|0|"
        source = '{"case_name":"contoso","system_name":"WS-01"}'
        action = {"_index": "mft", "_id": doc_id, "_source": source}
        meta, body = expand_action(action)
        expected = serializer.dumps(meta)
        self.assertEqual(bulk_meta_line_for_index("mft", doc_id), expected)
        self.assertEqual(serializer.dumps(body), source)

    def test_sample_ndjson_byte_parity_vs_helpers(self):
        sample = _load_sample_text()
        serializer = JSONSerializer()
        raw_lines: list[str] = []
        helper_lines: list[str] = []
        for raw in sample.splitlines():
            if not raw.strip():
                continue
            id_json, source = raw.split("\t", 1)
            doc_id = unquote_ocsf_bulk_id(id_json)
            raw_lines.extend([bulk_meta_line_for_index("mft", doc_id), source])
            meta, body = expand_action({"_index": "mft", "_id": doc_id, "_source": source})
            helper_lines.append(serializer.dumps(meta))
            helper_lines.append(serializer.dumps(body))
        self.assertEqual(raw_lines, helper_lines)

    def test_mft_bulk_transport_defaults_raw(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("FE_MFT_BULK_TRANSPORT", None)
            self.assertEqual(mft_bulk_transport(), MFT_BULK_TRANSPORT_RAW)
        with patch.dict(os.environ, {"FE_MFT_BULK_TRANSPORT": "helpers"}, clear=False):
            self.assertEqual(mft_bulk_transport(), MFT_BULK_TRANSPORT_HELPERS)


class OcsfBulkStreamIndexingTests(TestCase):
    def test_sample_stream_reaches_client_bulk_with_string_source(self):
        sample = _load_sample_text()
        self.assertIn("contoso", sample)
        self.assertIn("WS-01", sample)
        parser = MFTParser()
        bulk_bodies: list[list[str]] = []

        def fake_bulk(*, body, **_kwargs):
            bulk_bodies.append(list(body))
            items = []
            for i in range(0, len(body), 2):
                meta = json.loads(body[i])
                doc_id = meta["index"]["_id"]
                items.append({"index": {"_id": doc_id, "status": 201, "result": "created"}})
            return {"errors": False, "items": items}

        with (
            patch.dict(os.environ, {"FE_MFT_BULK_TRANSPORT": "raw"}, clear=False),
            patch.object(parser, "create_index_if_not_exists"),
            patch.object(parser, "create_aliases"),
            patch.object(parser, "es") as es,
        ):
            es.bulk.side_effect = lambda *a, **k: fake_bulk(**k)
            ok, stats = parser.process_ocsf_bulk_stream_to_elasticsearch(
                io.StringIO(sample), "contoso", "WS-01"
            )

        self.assertTrue(ok)
        self.assertEqual(stats["total_records"], 2)
        self.assertEqual(stats.get("mft_bulk_transport"), MFT_BULK_TRANSPORT_RAW)
        self.assertEqual(len(bulk_bodies), 1)
        body = bulk_bodies[0]
        self.assertEqual(len(body), 4)  # meta, source, meta, source
        for i in range(0, len(body), 2):
            meta = json.loads(body[i])
            self.assertEqual(meta["index"]["_index"], "mft")
            self.assertIsInstance(meta["index"]["_id"], str)
            source = body[i + 1]
            self.assertIsInstance(source, str)
            parsed = json.loads(source)
            self.assertEqual(parsed["case_name"], "contoso")
            self.assertEqual(parsed["system_name"], "WS-01")
            self.assertEqual(parsed["class_uid"], 1001)
            self.assertIn("search_blob", parsed)

    def test_helpers_transport_kill_switch_uses_streaming_bulk(self):
        sample = _load_sample_text()
        parser = MFTParser()
        seen_actions: list[dict] = []

        def fake_streaming_bulk(_es, actions, **_kwargs):
            for action in actions:
                seen_actions.append(action)
                yield True, {"index": {"_id": action.get("_id")}}

        with (
            patch.dict(os.environ, {"FE_MFT_BULK_TRANSPORT": "helpers"}, clear=False),
            patch.object(parser, "create_index_if_not_exists"),
            patch.object(parser, "create_aliases"),
            patch(
                "processor.parsers.mft.mft2es.helpers.streaming_bulk",
                fake_streaming_bulk,
            ),
        ):
            ok, stats = parser.process_ocsf_bulk_stream_to_elasticsearch(
                io.StringIO(sample), "contoso", "WS-01"
            )

        self.assertTrue(ok)
        self.assertEqual(stats["total_records"], 2)
        self.assertEqual(stats.get("mft_bulk_transport"), MFT_BULK_TRANSPORT_HELPERS)
        self.assertEqual(len(seen_actions), 2)
        self.assertTrue(all(isinstance(a["_source"], str) for a in seen_actions))

    def test_partial_bulk_failures_mark_result_unsuccessful(self):
        sample = _load_sample_text()
        parser = MFTParser()

        def flaky_bulk(*, body, **_kwargs):
            items = []
            for i in range(0, len(body), 2):
                meta = json.loads(body[i])
                doc_id = meta["index"]["_id"]
                if i == 0:
                    items.append(
                        {"index": {"_id": doc_id, "status": 400, "error": {"type": "mapper"}}}
                    )
                else:
                    items.append({"index": {"_id": doc_id, "status": 201, "result": "created"}})
            return {"errors": True, "items": items}

        with (
            patch.dict(os.environ, {"FE_MFT_BULK_TRANSPORT": "raw"}, clear=False),
            patch.object(parser, "create_index_if_not_exists"),
            patch.object(parser, "create_aliases"),
            patch.object(parser, "es") as es,
            self.assertLogs("processor.parsers.mft.mft2es", level="ERROR") as logs,
        ):
            es.bulk.side_effect = lambda *a, **k: flaky_bulk(**k)
            ok, stats = parser.process_ocsf_bulk_stream_to_elasticsearch(
                io.StringIO(sample), "contoso", "WS-01"
            )

        self.assertFalse(ok)
        self.assertEqual(stats["failed_records"], 1)
        self.assertEqual(stats["total_records"], 1)
        self.assertEqual(es.bulk.call_count, 1)
        self.assertIn("failed to index", stats.get("error", ""))
        self.assertTrue(any("Failed to index MFT document" in msg for msg in logs.output))

    def test_missing_bulk_items_count_as_failures(self):
        """errors=True with a short items[] must not count missing rows as success."""
        sample = _load_sample_text()
        parser = MFTParser()

        def short_items_bulk(*, body, **_kwargs):
            meta = json.loads(body[0])
            doc_id = meta["index"]["_id"]
            # One success item for a two-doc chunk — second id is missing.
            return {
                "errors": True,
                "items": [{"index": {"_id": doc_id, "status": 201, "result": "created"}}],
            }

        with (
            patch.dict(os.environ, {"FE_MFT_BULK_TRANSPORT": "raw"}, clear=False),
            patch.object(parser, "create_index_if_not_exists"),
            patch.object(parser, "create_aliases"),
            patch.object(parser, "es") as es,
            self.assertLogs("processor.parsers.mft.mft2es", level="ERROR") as logs,
        ):
            es.bulk.side_effect = lambda *a, **k: short_items_bulk(**k)
            ok, stats = parser.process_ocsf_bulk_stream_to_elasticsearch(
                io.StringIO(sample), "contoso", "WS-01"
            )

        self.assertFalse(ok)
        self.assertEqual(stats["total_records"], 1)
        self.assertEqual(stats["failed_records"], 1)
        self.assertTrue(any("missing bulk item for _id=" in msg for msg in logs.output))

    def test_item_429_retries_then_succeeds(self):
        sample = _load_sample_text()
        parser = MFTParser()
        calls: list[list[str]] = []

        def flaky_then_ok(*, body, **_kwargs):
            calls.append(list(body))
            if len(calls) == 1:
                items = []
                for i in range(0, len(body), 2):
                    doc_id = json.loads(body[i])["index"]["_id"]
                    if i == 0:
                        items.append(
                            {
                                "index": {
                                    "_id": doc_id,
                                    "status": 429,
                                    "error": {"type": "es_rejected_execution_exception"},
                                }
                            }
                        )
                    else:
                        items.append({"index": {"_id": doc_id, "status": 201, "result": "created"}})
                return {"errors": True, "items": items}
            # Retry payload should only include the previously-429 doc.
            self.assertEqual(len(body), 2)
            doc_id = json.loads(body[0])["index"]["_id"]
            return {
                "errors": False,
                "items": [{"index": {"_id": doc_id, "status": 201, "result": "created"}}],
            }

        with (
            patch.dict(os.environ, {"FE_MFT_BULK_TRANSPORT": "raw"}, clear=False),
            patch.object(parser, "create_index_if_not_exists"),
            patch.object(parser, "create_aliases"),
            patch.object(parser, "es") as es,
            patch("processor.parsers.mft.mft2es.time.sleep") as sleep,
        ):
            es.bulk.side_effect = lambda *a, **k: flaky_then_ok(**k)
            ok, stats = parser.process_ocsf_bulk_stream_to_elasticsearch(
                io.StringIO(sample), "contoso", "WS-01"
            )

        self.assertTrue(ok)
        self.assertEqual(stats["total_records"], 2)
        self.assertEqual(stats["failed_records"], 0)
        self.assertEqual(len(calls), 2)
        sleep.assert_called()

    def test_item_503_retries_then_succeeds(self):
        sample = _load_sample_text()
        parser = MFTParser()
        calls: list[list[str]] = []

        def flaky_then_ok(*, body, **_kwargs):
            calls.append(list(body))
            if len(calls) == 1:
                items = []
                for i in range(0, len(body), 2):
                    doc_id = json.loads(body[i])["index"]["_id"]
                    if i == 0:
                        items.append(
                            {
                                "index": {
                                    "_id": doc_id,
                                    "status": 503,
                                    "error": {"type": "unavailable_shards_exception"},
                                }
                            }
                        )
                    else:
                        items.append({"index": {"_id": doc_id, "status": 201, "result": "created"}})
                return {"errors": True, "items": items}
            # Retry payload should only include the previously-503 doc.
            self.assertEqual(len(body), 2)
            doc_id = json.loads(body[0])["index"]["_id"]
            return {
                "errors": False,
                "items": [{"index": {"_id": doc_id, "status": 201, "result": "created"}}],
            }

        with (
            patch.dict(os.environ, {"FE_MFT_BULK_TRANSPORT": "raw"}, clear=False),
            patch.object(parser, "create_index_if_not_exists"),
            patch.object(parser, "create_aliases"),
            patch.object(parser, "es") as es,
            patch("processor.parsers.mft.mft2es.time.sleep") as sleep,
        ):
            es.bulk.side_effect = lambda *a, **k: flaky_then_ok(**k)
            ok, stats = parser.process_ocsf_bulk_stream_to_elasticsearch(
                io.StringIO(sample), "contoso", "WS-01"
            )

        self.assertTrue(ok)
        self.assertEqual(stats["total_records"], 2)
        self.assertEqual(stats["failed_records"], 0)
        self.assertEqual(len(calls), 2)
        sleep.assert_called()

    def test_item_429_retry_exhaustion_counts_failure(self):
        sample = _load_sample_text()
        parser = MFTParser()

        def always_429(*, body, **_kwargs):
            items = []
            for i in range(0, len(body), 2):
                doc_id = json.loads(body[i])["index"]["_id"]
                items.append(
                    {
                        "index": {
                            "_id": doc_id,
                            "status": 429,
                            "error": {"type": "es_rejected_execution_exception"},
                        }
                    }
                )
            return {"errors": True, "items": items}

        with (
            patch.dict(os.environ, {"FE_MFT_BULK_TRANSPORT": "raw"}, clear=False),
            patch.object(parser, "create_index_if_not_exists"),
            patch.object(parser, "create_aliases"),
            patch.object(parser, "es") as es,
            patch("processor.parsers.mft.mft2es.time.sleep"),
            self.assertLogs("processor.parsers.mft.mft2es", level="ERROR") as logs,
        ):
            es.bulk.side_effect = lambda *a, **k: always_429(**k)
            ok, stats = parser.process_ocsf_bulk_stream_to_elasticsearch(
                io.StringIO(sample), "contoso", "WS-01"
            )

        self.assertFalse(ok)
        self.assertEqual(stats["total_records"], 0)
        self.assertEqual(stats["failed_records"], 2)
        # First attempt + 3 retries = 4 bulk calls for a two-doc always-429 chunk.
        self.assertEqual(es.bulk.call_count, 4)
        self.assertTrue(any("Failed to index MFT document" in msg for msg in logs.output))

    def test_connection_error_retries_then_succeeds(self):
        sample = _load_sample_text()
        parser = MFTParser()
        calls = {"n": 0}

        def conn_then_ok(*, body, **_kwargs):
            calls["n"] += 1
            if calls["n"] == 1:
                raise EsConnectionError("connection refused", {}, None)
            items = []
            for i in range(0, len(body), 2):
                doc_id = json.loads(body[i])["index"]["_id"]
                items.append({"index": {"_id": doc_id, "status": 201, "result": "created"}})
            return {"errors": False, "items": items}

        with (
            patch.dict(os.environ, {"FE_MFT_BULK_TRANSPORT": "raw"}, clear=False),
            patch.object(parser, "create_index_if_not_exists"),
            patch.object(parser, "create_aliases"),
            patch.object(parser, "es") as es,
            patch("processor.parsers.mft.mft2es.time.sleep") as sleep,
        ):
            es.bulk.side_effect = lambda *a, **k: conn_then_ok(**k)
            ok, stats = parser.process_ocsf_bulk_stream_to_elasticsearch(
                io.StringIO(sample), "contoso", "WS-01"
            )

        self.assertTrue(ok)
        self.assertEqual(stats["total_records"], 2)
        self.assertEqual(calls["n"], 2)
        sleep.assert_called()

    def test_helpers_partial_bulk_failures_still_work(self):
        sample = _load_sample_text()
        parser = MFTParser()

        def flaky_streaming_bulk(_es, actions, **_kwargs):
            for i, action in enumerate(actions):
                if i == 0:
                    yield False, {"index": {"_id": action.get("_id"), "error": "mapper"}}
                else:
                    yield True, {"index": {"_id": action.get("_id")}}

        with (
            patch.dict(os.environ, {"FE_MFT_BULK_TRANSPORT": "helpers"}, clear=False),
            patch.object(parser, "create_index_if_not_exists"),
            patch.object(parser, "create_aliases"),
            patch(
                "processor.parsers.mft.mft2es.helpers.streaming_bulk",
                flaky_streaming_bulk,
            ),
            self.assertLogs("processor.parsers.mft.mft2es", level="ERROR") as logs,
        ):
            ok, stats = parser.process_ocsf_bulk_stream_to_elasticsearch(
                io.StringIO(sample), "contoso", "WS-01"
            )

        self.assertFalse(ok)
        self.assertEqual(stats["failed_records"], 1)
        self.assertEqual(stats["total_records"], 1)
        self.assertTrue(any("Failed to index MFT document" in msg for msg in logs.output))

    @patch("processor.parsers.mft.mft2es.subprocess.Popen")
    @patch("processor.parsers.mft.mft2es.select_mft_interchange")
    @patch("processor.parsers.mft.mft2es._resolve_fe_mft_path")
    def test_parse_uses_ocsf_bulk_cmd_and_string_forward(
        self, mock_bin_path, mock_select, mock_popen
    ):
        with tempfile.NamedTemporaryFile(suffix="fe-mft", delete=False) as fe_bin:
            bin_path = Path(fe_bin.name)
            fe_bin.write(b"x")
        mock_bin_path.return_value = bin_path
        mock_select.return_value = MFT_INTERCHANGE_OCSF_BULK

        sample = _load_sample_text()
        mock_proc = MagicMock()
        mock_proc.stdout = io.StringIO(sample)
        mock_proc.returncode = 0
        mock_proc.poll.return_value = 0
        mock_proc.wait.return_value = 0
        mock_popen.return_value = mock_proc

        bulk_bodies: list[list[str]] = []

        def fake_bulk(*, body, **_kwargs):
            bulk_bodies.append(list(body))
            items = []
            for i in range(0, len(body), 2):
                meta = json.loads(body[i])
                items.append(
                    {
                        "index": {
                            "_id": meta["index"]["_id"],
                            "status": 201,
                            "result": "created",
                        }
                    }
                )
            return {"errors": False, "items": items}

        try:
            parser = MFTParser()
            with (
                patch.dict(os.environ, {"FE_MFT_BULK_TRANSPORT": "raw"}, clear=False),
                patch.object(parser, "create_index_if_not_exists"),
                patch.object(parser, "create_aliases"),
                patch.object(parser, "es") as es,
                patch(
                    "processor.parsers.mft.mft2es.extract_case_system_from_paths",
                    return_value=("contoso", "WS-01"),
                ),
            ):
                es.bulk.side_effect = lambda *a, **k: fake_bulk(**k)
                with tempfile.NamedTemporaryFile(suffix="MFT") as mft:
                    result = parser.parse(Path(mft.name), Path(tempfile.gettempdir()))

            self.assertTrue(result.success)
            cmd = mock_popen.call_args[0][0]
            self.assertIn("-o", cmd)
            self.assertIn(MFT_INTERCHANGE_OCSF_BULK, cmd)
            self.assertIn("--case", cmd)
            self.assertIn("contoso", cmd)
            self.assertIn("--system", cmd)
            self.assertIn("WS-01", cmd)
            self.assertIn("--search-blob-max-bytes", cmd)
            self.assertNotIn("--extract-resident-streams", cmd)
            self.assertGreaterEqual(len(bulk_bodies), 1)
            sources = [bulk_bodies[0][i] for i in range(1, len(bulk_bodies[0]), 2)]
            self.assertTrue(all(isinstance(s, str) for s in sources))
            self.assertEqual(
                (result.parsed_data or {}).get("mft_interchange"),
                MFT_INTERCHANGE_OCSF_BULK,
            )
            self.assertEqual(
                (result.parsed_data or {}).get("mft_bulk_transport"),
                MFT_BULK_TRANSPORT_RAW,
            )
        finally:
            bin_path.unlink(missing_ok=True)

    @patch("processor.parsers.mft.mft2es.subprocess.Popen")
    @patch("processor.parsers.mft.mft2es.MFTParser.process_csv_stream_to_elasticsearch")
    @patch("processor.parsers.mft.mft2es.select_mft_interchange")
    @patch("processor.parsers.mft.mft2es._resolve_fe_mft_path")
    def test_parse_kill_switch_uses_csv_path(
        self, mock_bin_path, mock_select, mock_csv_es, mock_popen
    ):
        with tempfile.NamedTemporaryFile(suffix="fe-mft", delete=False) as fe_bin:
            bin_path = Path(fe_bin.name)
            fe_bin.write(b"x")
        mock_bin_path.return_value = bin_path
        mock_select.return_value = MFT_INTERCHANGE_CSV
        mock_proc = MagicMock()
        mock_proc.stdout = io.StringIO("header\n")
        mock_proc.returncode = 0
        mock_proc.poll.return_value = 0
        mock_proc.wait.return_value = 0
        mock_popen.return_value = mock_proc
        mock_csv_es.return_value = (True, {"total_records": 0, "failed_records": 0})

        try:
            with tempfile.NamedTemporaryFile(suffix="MFT") as mft:
                parser = MFTParser()
                result = parser.parse(Path(mft.name), Path(tempfile.gettempdir()))

            cmd = mock_popen.call_args[0][0]
            self.assertIn(MFT_INTERCHANGE_CSV, cmd)
            self.assertNotIn(MFT_INTERCHANGE_OCSF_BULK, cmd)
            self.assertNotIn("--case", cmd)
            mock_csv_es.assert_called_once()
            self.assertTrue(result.success)
            self.assertEqual(
                (result.parsed_data or {}).get("mft_interchange"),
                MFT_INTERCHANGE_CSV,
            )
        finally:
            bin_path.unlink(missing_ok=True)


class BulkMetaIdEscapingTests(TestCase):
    def test_bulk_meta_line_escapes_all_ascii_control_chars_including_ole_ads(self):
        serializer = JSONSerializer()
        # Regression: OLE property ADS like "\x05SummaryInformation" previously hit
        # fast-path f-string interpolation and triggered ES 500 json_parse_exception.
        cases = [
            "contoso|WS-01|140293-3|1666284963920|1|1|\x05SummaryInformation",
        ] + [f"case|host|1-1|10|1|1|{chr(code)}stream" for code in range(0x00, 0x20)]
        for doc_id in cases:
            line = bulk_meta_line_for_index("mft", doc_id)
            self.assertFalse(any(ord(ch) < 0x20 for ch in line), msg=repr(doc_id))
            parsed = json.loads(line)
            self.assertEqual(parsed, {"index": {"_id": doc_id, "_index": "mft"}})
            meta, _src = expand_action({"_index": "mft", "_id": doc_id, "_source": {}})
            expected_meta = serializer.dumps(meta)
            self.assertEqual(line, expected_meta)


class ResolveMftBinaryTests(TestCase):
    def test_resolve_prefers_fe_mft_env_and_image_and_path(self):
        from processor.parsers.mft.mft2es import _resolve_fe_mft_path

        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp) / "bin"
            bin_dir.mkdir()
            fe_mft = bin_dir / "fe-mft"
            fe_mft.write_text("#!/bin/sh\n", encoding="utf-8")
            os.chmod(fe_mft, 0o755)
            override = bin_dir / "custom-fe-mft"
            override.write_text("#!/bin/sh\n", encoding="utf-8")

            with (
                patch.dict(os.environ, {"PATH": str(bin_dir)}, clear=False),
                patch("processor.parsers.mft.mft2es.Path.is_file", autospec=True) as mock_is_file,
            ):
                os.environ.pop("FE_MFT_PATH", None)
                mock_is_file.side_effect = lambda p: (
                    str(p) != "/usr/local/bin/fe-mft" and os.path.isfile(p)
                )
                self.assertEqual(_resolve_fe_mft_path(), fe_mft)

            with patch.dict(
                os.environ,
                {"FE_MFT_PATH": str(override)},
                clear=False,
            ):
                self.assertEqual(_resolve_fe_mft_path(), override)
