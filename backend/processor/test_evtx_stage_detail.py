"""Opt-in EVTX stage detail, amplifier, and mixed-channel corpus (#556)."""

from __future__ import annotations

import json
import os
import struct
import tempfile
from pathlib import Path
from unittest.mock import patch

from django.test import SimpleTestCase

from processor.parsers.base_parser import ParserResult
from processor.parsers.evtx.evtx import EVTXParser
from processor.parsers.evtx.stage_detail import (
    EvtxStageRecorder,
    evtx_stage_detail_enabled,
    install_evtx_stage_recorder,
    reset_evtx_stage_recorder,
)
from processor.testbed.evtx_amplifier import (
    EVTX_CHUNK_SIZE,
    EVTX_HEADER_SIZE,
    TARGET_48_MIB,
    TARGET_200_MIB,
    amplify_evtx_bytes,
    ensure_amplified_evtx,
    sha256_bytes,
)
from processor.testbed.evtx_corpus import (
    AMPLIFIED_EVTX,
    PUBLIC_EVTX_SAMPLES,
    materialize_mixed_channel_corpus,
    require_https_url,
)
from processor.testbed.evtx_stages import build_file_evtx_stages, build_summary_evtx_stages
from processor.testbed.inventory import CorpusItem
from processor.testbed.schema_validate import load_schema, validate_results
from processor.testbed.scorecard import render_scorecard
from processor.testbed.stats import build_summaries


def _raw_security_4624(*, record_id: int) -> dict:
    return {
        "Event": {
            "System": {
                "Channel": "Security",
                "Computer": "WS-01",
                "EventID": 4624,
                "EventRecordID": record_id,
                "Provider": {"#attributes": {"Name": "Microsoft-Windows-Security-Auditing"}},
                "TimeCreated": {"#attributes": {"SystemTime": "2024-11-08T16:36:12.899659Z"}},
            },
            "EventData": {
                "TargetUserName": "alice",
                "TargetDomainName": "CONTOSO",
                "LogonType": 3,
                "IpAddress": "192.0.2.10",
            },
        }
    }


def _jsonl(*raw_events: dict) -> str:
    return "\n".join(json.dumps(event) for event in raw_events) + "\n"


def _tiny_evtx(*, chunks: int = 1, extra: int = 0) -> bytes:
    header = bytearray(EVTX_HEADER_SIZE)
    header[:8] = b"ElfFile\x00"
    struct.pack_into("<H", header, 40, EVTX_HEADER_SIZE)
    body = bytearray()
    for index in range(chunks):
        chunk = bytearray(EVTX_CHUNK_SIZE)
        chunk[:8] = b"ElfChnk\x00"
        chunk[8] = index % 256
        body.extend(chunk)
    if extra:
        body.extend(b"\xab" * extra)
    return bytes(header) + bytes(body)


class _StepClock:
    def __init__(self) -> None:
        self.t = 0.0

    def __call__(self) -> float:
        self.t += 1.0
        return self.t


class EvtxStageDetailTests(SimpleTestCase):
    def test_flag_is_opt_in(self):
        with patch.dict(
            "os.environ",
            {"FE_EVTX_STAGES": "", "TESTBED_EVTX_STAGES": ""},
            clear=False,
        ):
            os.environ.pop("FE_EVTX_STAGES", None)
            os.environ.pop("TESTBED_EVTX_STAGES", None)
            self.assertFalse(evtx_stage_detail_enabled())
        with patch.dict("os.environ", {"FE_EVTX_STAGES": "0"}, clear=False):
            self.assertFalse(evtx_stage_detail_enabled())
        with patch.dict("os.environ", {"FE_EVTX_STAGES": "1"}, clear=False):
            self.assertTrue(evtx_stage_detail_enabled())
        with patch.dict(
            "os.environ",
            {"FE_EVTX_STAGES": "", "TESTBED_EVTX_STAGES": "1"},
            clear=False,
        ):
            os.environ.pop("FE_EVTX_STAGES", None)
            self.assertTrue(evtx_stage_detail_enabled())

    def _index(self, parser: EVTXParser, payload: str):
        seen: list[dict] = []

        def fake_streaming_bulk(_es, actions, **_kwargs):
            for action in actions:
                seen.append(action)
                yield True, {"index": {"_id": action.get("_id")}}

        def _fixed_timestamps(ocsf, _ingest_now):
            ocsf.setdefault("metadata", {})["ingest_time"] = "2024-01-02T03:04:05+00:00"
            ocsf["@timestamp"] = "2024-01-02T03:04:05+00:00"

        with (
            patch.object(parser, "ensure_evtx_v2_index_and_alias"),
            patch.object(parser, "create_aliases"),
            patch("processor.parsers.evtx.evtx.helpers.streaming_bulk", fake_streaming_bulk),
            patch("processor.parsers.evtx.evtx._apply_index_timestamps", _fixed_timestamps),
        ):
            ok, stats = parser.process_to_elasticsearch(payload, "contoso", "WS-01")
        return ok, stats, seen

    def test_unset_recorder_matches_timed_actions(self):
        payload = _jsonl(_raw_security_4624(record_id=1001), _raw_security_4624(record_id=1002))
        payload += "{not-json\n"
        off_ok, off_stats, off_actions = self._index(EVTXParser(), payload)

        clock = _StepClock()
        recorder = EvtxStageRecorder(clock=clock)
        token = install_evtx_stage_recorder(recorder)
        try:
            on_ok, on_stats, on_actions = self._index(EVTXParser(), payload)
        finally:
            reset_evtx_stage_recorder(token)

        self.assertTrue(off_ok)
        self.assertTrue(on_ok)
        self.assertEqual(off_stats["total_records"], 2)
        self.assertEqual(on_stats["total_records"], 2)
        self.assertEqual([row["_id"] for row in off_actions], [row["_id"] for row in on_actions])
        self.assertEqual(
            [row["_source"] for row in off_actions],
            [row["_source"] for row in on_actions],
        )
        # Two good records; the bad line is loads-only. Each measure() reads the
        # clock twice, and the stub advances 1s per read, so a stage duration is 1s.
        self.assertEqual(recorder.ms("loads"), 3000.0)
        self.assertEqual(recorder.ms("map"), 2000.0)
        self.assertEqual(recorder.ms("blob"), 2000.0)

    def test_runner_installs_detail_only_when_flag_set(self):
        from processor.file_type_detector import route_file
        from processor.testbed.runner import run_one

        captured: dict[str, bool] = {}

        def fake_invoke(parser, parser_name, input_file, system_folder):
            from processor.parsers.evtx.stage_detail import get_evtx_stage_recorder

            recorder = get_evtx_stage_recorder()
            captured["installed"] = recorder is not None
            if recorder is not None:
                with recorder.measure("loads"):
                    pass
                with recorder.measure("map"):
                    pass
                with recorder.measure("blob"):
                    pass
            return ParserResult(
                success=True,
                parsed_data={"total_records": 1, "failed_records": 0},
            )

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Security.evtx"
            path.write_bytes(b"ElfFile\x00" + b"\x00" * 64)
            decision = route_file(str(path))
            self.assertEqual(decision.chosen_parser, "evtx")
            item = CorpusItem(path=path, size_bytes=path.stat().st_size, decision=decision)
            work = Path(tmp) / "work"
            work.mkdir()
            salt = b"0123456789abcdef0123456789abcdef"
            with (
                patch("processor.testbed.runner._invoke_parse", side_effect=fake_invoke),
                patch.dict(
                    "os.environ",
                    {"TESTBED_SINK": "dry", "FE_EVTX_STAGES": "", "TESTBED_EVTX_STAGES": ""},
                    clear=False,
                ),
            ):
                off = run_one(item, salt=salt, work_root=work, timing_repeats=1, warmup=False)
            self.assertFalse(captured["installed"])
            self.assertIsNone(off["evtx_stages"])

            captured.clear()
            with (
                patch("processor.testbed.runner._invoke_parse", side_effect=fake_invoke),
                patch.dict(
                    "os.environ",
                    {"TESTBED_SINK": "dry", "FE_EVTX_STAGES": "1"},
                    clear=False,
                ),
            ):
                on = run_one(item, salt=salt, work_root=work, timing_repeats=1, warmup=False)
            self.assertTrue(captured["installed"])
            self.assertIsInstance(on["evtx_stages"], dict)
            self.assertGreaterEqual(on["evtx_stages"]["map_ms"], 0.0)
            self.assertIn("python_cpu_ms", on["evtx_stages"])
            self.assertEqual(validate_results(self._results_for(on)), [])

    def _results_for(self, file_row: dict) -> dict:
        from processor.testbed import SCHEMA_VERSION, SPEED_REGRESSION_THRESHOLD
        from processor.testbed.stats import build_clusters, build_speedups

        files = [file_row]
        summaries = build_summaries(files)
        return {
            "schema_version": SCHEMA_VERSION,
            "generated_at": "2026-12-13T00:00:00Z",
            "git_sha": "abc1234",
            "hash_algorithm": "hmac-sha256",
            "speed_regression_threshold": SPEED_REGRESSION_THRESHOLD,
            "machine_cores": 4,
            "core_counts": [1],
            "timing_repeats": 1,
            "warmup": False,
            "sink": "dry",
            "corpus_file_count": 1,
            "files": files,
            "summaries": summaries,
            "speedups": build_speedups(summaries),
            "clusters": build_clusters(files),
            "skipped": [],
            "diff": None,
        }

    def test_scorecard_columns_and_schema(self):
        detail = build_file_evtx_stages(
            wall_ms=1000.0,
            dump_ms=100.0,
            loads_ms=50.0,
            map_ms=700.0,
            blob_ms=30.0,
            bulk_ms=80.0,
            python_cpu_ms=820.0,
        )
        self.assertEqual(detail["map_pct"], 70.0)
        self.assertEqual(detail["python_cpu_pct"], 82.0)
        file_row = {
            "file_id": "a" * 64,
            "size_bytes": TARGET_48_MIB,
            "detected_type": "evtx",
            "parser": "evtx",
            "routing_method": "signature",
            "status": "COMPLETED",
            "wall_time_ms": 1000.0,
            "peak_rss_bytes": 1024,
            "records_out": 10,
            "failed_records": 0,
            "error_class": "",
            "failure_byte_offset": None,
            "structural_notes": [],
            "cores": 1,
            "parallel_mode": "multi",
            "timing_repeats": 3,
            "process_exit_code": None,
            "failure_detail": "",
            "sanitized_stderr_tail": "",
            "fe_skipped_empty": 0,
            "fe_bad_signature": 0,
            "fe_fixup_mismatches": 0,
            "legacy_stderr_error_count": 0,
            "stages": {
                "model": "stream_child",
                "wall_ms": 1000.0,
                "dump_ms": 100.0,
                "map_ms": 780.0,
                "bulk_ms": 80.0,
                "other_ms": 40.0,
                "child_cpu_ms": 90.0,
            },
            "evtx_stages": detail,
        }
        failed = dict(file_row)
        failed["file_id"] = "b" * 64
        failed["status"] = "FAILED"
        failed["error_class"] = "parse"
        summaries = build_summaries([file_row, failed])
        evtx_summary = summaries[0]["evtx_stages"]
        self.assertEqual(evtx_summary["files"], 1)
        self.assertEqual(evtx_summary["map_ms"], 700.0)
        self.assertIsNone(build_summary_evtx_stages([failed]))

        md = render_scorecard(self._results_for(file_row))
        self.assertIn("## EVTX stage detail (dump / loads / map / blob / bulk)", md)
        self.assertIn("Loads %", md)
        self.assertIn("Py CPU %", md)
        self.assertIn(str(TARGET_48_MIB), md)
        load_schema.cache_clear()
        errors = validate_results(self._results_for(file_row))
        self.assertEqual(errors, [])

        extra = self._results_for(file_row)
        extra["files"][0]["evtx_stages"]["hostname"] = "WS-01"
        self.assertTrue(validate_results(extra))


class EvtxAmplifierTests(SimpleTestCase):
    def test_tiles_under_target_and_is_deterministic(self):
        source = _tiny_evtx(chunks=2, extra=100)
        first = amplify_evtx_bytes(source, TARGET_48_MIB)
        second = amplify_evtx_bytes(source, TARGET_48_MIB)
        self.assertEqual(first, second)
        self.assertLessEqual(len(first), TARGET_48_MIB)
        self.assertGreater(len(first), TARGET_48_MIB - EVTX_CHUNK_SIZE)
        self.assertEqual((len(first) - EVTX_HEADER_SIZE) % EVTX_CHUNK_SIZE, 0)
        self.assertTrue(first.startswith(b"ElfFile\x00"))
        self.assertNotIn(b"\xab" * 100, first)

        larger = amplify_evtx_bytes(source, TARGET_200_MIB)
        self.assertLessEqual(len(larger), TARGET_200_MIB)
        self.assertGreater(len(larger), TARGET_200_MIB - EVTX_CHUNK_SIZE)
        self.assertEqual(
            sha256_bytes(larger), sha256_bytes(amplify_evtx_bytes(source, TARGET_200_MIB))
        )

    def test_target_not_above_source_returns_source(self):
        source = _tiny_evtx()
        self.assertEqual(amplify_evtx_bytes(source, len(source)), source)
        self.assertEqual(amplify_evtx_bytes(source, 10), source)

    def test_rejects_non_evtx(self):
        with self.assertRaises(ValueError):
            amplify_evtx_bytes(b"not-evtx", TARGET_48_MIB)

    def test_cache_reuses_bytes(self):
        source = _tiny_evtx()
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp)
            first = ensure_amplified_evtx(
                source=source, target_size=EVTX_HEADER_SIZE + EVTX_CHUNK_SIZE * 3, cache_dir=cache
            )
            second = ensure_amplified_evtx(
                source=source,
                target_size=EVTX_HEADER_SIZE + EVTX_CHUNK_SIZE * 3,
                cache_dir=cache,
            )
            self.assertEqual(first, second)
            self.assertEqual(
                first.read_bytes(),
                amplify_evtx_bytes(source, EVTX_HEADER_SIZE + EVTX_CHUNK_SIZE * 3),
            )


class EvtxCorpusRecipeTests(SimpleTestCase):
    def test_public_recipe_is_https_and_mixed_channel(self):
        channels = set()
        for sample in PUBLIC_EVTX_SAMPLES:
            require_https_url(sample["url"])
            channels.add(sample["channel"])
        self.assertIn("Security", channels)
        self.assertIn("System", channels)
        self.assertTrue(any("Sysmon" in channel for channel in channels))
        self.assertEqual(AMPLIFIED_EVTX[0][1], TARGET_48_MIB)
        self.assertEqual(AMPLIFIED_EVTX[1][1], TARGET_200_MIB)
        with self.assertRaises(ValueError):
            require_https_url("http://example.com/security.evtx")

    def test_materialize_writes_amplifiers_without_network(self):
        calls: list[str] = []

        def fetch(url: str) -> bytes:
            calls.append(url)
            return _tiny_evtx(chunks=1)

        samples = (
            {
                "filename": "security.evtx",
                "url": "https://example.com/security.evtx",
                "channel": "Security",
            },
            {
                "filename": "system.evtx",
                "url": "https://example.com/system.evtx",
                "channel": "System",
            },
            {
                "filename": "attack-sysmon.evtx",
                "url": "https://example.com/sysmon.evtx",
                "channel": "Microsoft-Windows-Sysmon/Operational",
            },
        )
        target = EVTX_HEADER_SIZE + EVTX_CHUNK_SIZE * 4
        amplified = (("security.evtx", target, "security-amplified.evtx"),)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = materialize_mixed_channel_corpus(
                root / "corpus",
                cache_dir=root / "blobs",
                fetch=fetch,
                samples=samples,
                amplified=amplified,
            )
            names = {path.name for path in paths}
            self.assertEqual(
                names,
                {"security.evtx", "system.evtx", "attack-sysmon.evtx", "security-amplified.evtx"},
            )
            amplified_path = root / "corpus" / "security-amplified.evtx"
            self.assertEqual(amplified_path.stat().st_size, target)
            self.assertEqual(len(calls), 3)
            materialize_mixed_channel_corpus(
                root / "corpus",
                cache_dir=root / "blobs",
                fetch=fetch,
                samples=samples,
                amplified=amplified,
            )
            self.assertEqual(len(calls), 3)
