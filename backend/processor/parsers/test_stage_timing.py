"""Unit tests for dump/map/bulk stage timing (#361 ticket 1/3 / #385)."""

from __future__ import annotations

import csv
import io
import json
import threading
from contextlib import nullcontext
from typing import Any, Iterator
from unittest.mock import patch

from django.test import SimpleTestCase

from processor.parsers.mft.mft import csv_to_ocsf_jsonl
from processor.parsers.mft.mft2es import MFTParser
from processor.parsers.stage_timing import (
    StageRecorder,
    get_recorder,
    recording,
    time_block,
    time_upstream,
)
from processor.parsers.stream_index import index_action_stream, iter_process_stdout, run_command
from processor.testbed.dry_es import DryElasticsearch, _dry_index_action_stream

# Distinct MACB timestamps → separate OCSF events (never merged).
_MACB_CSV_FIELDS = [
    "EntryId",
    "Sequence",
    "FullPath",
    "FileSize",
    "IsADirectory",
    "IsDeleted",
    "IsAds",
    "HasAlternateDataStreams",
    "AdsNames",
    "StandardInfoCreated",
    "StandardInfoLastModified",
    "StandardInfoLastAccess",
    "FileNameCreated",
    "FileNameLastModified",
    "FileNameLastAccess",
]

_MACB_ROW = {
    "EntryId": "42",
    "Sequence": "1",
    "FullPath": r"\Users\alice\Documents\note.txt",
    "FileSize": "128",
    "IsADirectory": "false",
    "IsDeleted": "false",
    "IsAds": "false",
    "HasAlternateDataStreams": "false",
    "AdsNames": "",
    "StandardInfoCreated": "2024-01-02T10:00:00Z",
    "StandardInfoLastModified": "2024-01-02T11:00:00Z",
    "StandardInfoLastAccess": "2024-01-02T12:00:00Z",
    "FileNameCreated": "2024-01-02T10:00:00Z",
    "FileNameLastModified": "2024-01-02T11:00:00Z",
    "FileNameLastAccess": "2024-01-02T12:00:00Z",
}


def _macb_csv_buffer() -> io.StringIO:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=_MACB_CSV_FIELDS)
    writer.writeheader()
    writer.writerow(_MACB_ROW)
    buf.seek(0)
    return buf


class FakeClock:
    """Deterministic clock: counts reads; optional auto-step or queued values."""

    def __init__(self, step: float = 0.0) -> None:
        self.now = 0.0
        self.step = step
        self.reads = 0
        self._pending: list[float] = []

    def __call__(self) -> float:
        self.reads += 1
        if self._pending:
            self.now = self._pending.pop(0)
            return self.now
        self.now += self.step
        return self.now

    def queue(self, *values: float) -> None:
        self._pending.extend(values)


class StageTimingRecorderTests(SimpleTestCase):
    def test_exclusive_attribution_nested_block_inside_upstream(self):
        """Nested time_block inside time_upstream does not double-count."""
        clock = FakeClock()
        # One successful dump next containing a nested map block, then StopIteration.
        # dump enter@0, map enter@1, map exit@4, dump exit@5,
        # dump enter@6 (StopIteration), dump exit@6
        # dump = (1-0)+(5-4)=2, map = 3
        clock.queue(0.0, 1.0, 4.0, 5.0, 6.0, 6.0)

        def child() -> Iterator[str]:
            with time_block("map"):
                pass
            yield "line"

        with recording(clock=clock) as rec:
            self.assertEqual(list(time_upstream(child(), "dump")), ["line"])

        self.assertAlmostEqual(rec.seconds("dump"), 2.0)
        self.assertAlmostEqual(rec.seconds("map"), 3.0)
        self.assertAlmostEqual(rec.seconds("bulk"), 0.0)

    def test_exclusive_attribution_streamed_path_dump_map_bulk(self):
        """Synthetic child: dump=N·a, map=N·b, bulk=chunks·c exactly."""
        n = 4
        a = 0.01
        b = 0.02
        c = 0.05
        chunk_size = 2
        chunks = (n + chunk_size - 1) // chunk_size
        clock = FakeClock()

        class CostlyDump:
            def __init__(self) -> None:
                self._i = 0

            def __iter__(self) -> "CostlyDump":
                return self

            def __next__(self) -> str:
                if self._i >= n:
                    raise StopIteration
                clock.now += a
                self._i += 1
                return f"line-{self._i}"

        def actions_from_dump() -> Iterator[dict]:
            for line in time_upstream(CostlyDump(), "dump"):
                clock.now += b
                yield {
                    "_index": "t",
                    "_source": {"line": line, "case_name": "contoso"},
                }

        def fake_streaming_bulk(_es, actions, **kwargs):
            size = kwargs.get("chunk_size", chunk_size)
            batch: list = []
            for action in actions:
                batch.append(action)
                if len(batch) >= size:
                    clock.now += c
                    for _item in batch:
                        yield True, {}
                    batch = []
            if batch:
                clock.now += c
                for _item in batch:
                    yield True, {}

        with recording(clock=clock) as rec:
            with patch(
                "processor.parsers.stream_index.helpers.streaming_bulk",
                fake_streaming_bulk,
            ):
                ok, fail = index_action_stream(object(), actions_from_dump(), chunk_size=chunk_size)

        self.assertEqual(ok, n)
        self.assertEqual(fail, 0)
        self.assertAlmostEqual(rec.seconds("dump"), n * a)
        self.assertAlmostEqual(rec.seconds("map"), n * b)
        self.assertAlmostEqual(rec.seconds("bulk"), chunks * c)

    def test_off_means_off_identity_and_zero_clock_reads(self):
        clock = FakeClock(step=0.001)
        # Install clock on a recorder that is NOT active — hooks must not touch it.
        src = iter([1, 2, 3])
        wrapped = time_upstream(src, "dump")
        self.assertIs(wrapped, src)

        with time_block("bulk"):
            pass
        self.assertEqual(clock.reads, 0)
        self.assertIsNone(get_recorder())

        # Even with a recorder available elsewhere, unset context is identity.
        orphan = StageRecorder(clock=clock)
        self.assertIsNone(get_recorder())
        sample = [1]
        self.assertIs(time_upstream(sample, "map"), sample)
        self.assertEqual(orphan.snapshot(), {"dump_ms": 0.0, "map_ms": 0.0, "bulk_ms": 0.0})
        self.assertEqual(clock.reads, 0)

    def test_streamed_path_at_most_four_clock_reads_per_record(self):
        """Marginal cost of the streamed path is ≤ 4 clock reads per record."""

        def run_for(n: int) -> int:
            clock = FakeClock(step=0.0)

            def dump_src() -> Iterator[str]:
                for i in range(n):
                    yield f"row-{i}"

            def fake_streaming_bulk(_es, actions, **_kwargs):
                for _action in actions:
                    yield True, {}

            with recording(clock=clock):
                with patch(
                    "processor.parsers.stream_index.helpers.streaming_bulk",
                    fake_streaming_bulk,
                ):
                    dump = time_upstream(dump_src(), "dump")

                    def actions() -> Iterator[dict]:
                        for line in dump:
                            yield {"_index": "t", "_source": {"v": line}}

                    index_action_stream(object(), actions(), chunk_size=500)
            return clock.reads

        n = 10
        # Chunked dump + map/bulk (not per-record enter/exit) keeps marginal
        # clock reads well under the old nested-upstream bound of 4 per record.
        slope = (run_for(2 * n) - run_for(n)) / n
        self.assertLessEqual(slope, 4.0 + 1e-9)
        self.assertLessEqual(slope, 1.0 + 1e-9)

    def test_dump_timing_is_chunked_not_per_record(self):
        clock = FakeClock(step=0.0)
        n = 64
        with recording(clock=clock) as rec:
            wrapped = time_upstream((f"row-{i}" for i in range(n)), "dump")
            self.assertEqual(sum(1 for _ in wrapped), n)
        # One refill covers all 64 rows (chunk 256) → 2 clock reads, plus 2 for
        # the empty EOF refill when the for-loop asks for one more item.
        # Still far below 2 * n per-record timing.
        self.assertEqual(clock.reads, 4)
        self.assertLessEqual(clock.reads, 8)
        self.assertGreater(rec.seconds("dump"), -1e-9)

    def test_thread_noop_records_nothing_and_does_not_raise(self):
        clock = FakeClock(step=0.01)
        errors: list[BaseException] = []
        other_reads = {"n": -1}

        def on_other_thread() -> None:
            try:
                self.assertIsNone(get_recorder())
                src = [1, 2]
                out = time_upstream(src, "dump")
                self.assertIs(out, src)
                with time_block("map"):
                    list(out)
                other_reads["n"] = clock.reads
            except BaseException as exc:  # noqa: BLE001 — surface on main thread
                errors.append(exc)

        with recording(clock=clock) as rec:
            reads_at_install = clock.reads
            t = threading.Thread(target=on_other_thread)
            t.start()
            t.join(timeout=5)
            self.assertFalse(t.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual(other_reads["n"], reads_at_install)
            self.assertEqual(rec.snapshot(), {"dump_ms": 0.0, "map_ms": 0.0, "bulk_ms": 0.0})

    def test_dry_index_action_stream_attaches_search_blob(self):
        sink = DryElasticsearch()
        actions = [
            {
                "_index": "usnjrnl",
                "_source": {"case_name": "contoso", "system_name": "WS-01"},
            },
            {
                "_index": "usnjrnl",
                "_source": {"case_name": "contoso", "file": {"name": "a.txt"}},
            },
        ]
        seen: list[dict] = []

        def capture(action: Any) -> bool:
            seen.append(action)
            return DryElasticsearch.ingest_action(sink, action)

        with patch.object(sink, "ingest_action", side_effect=capture):
            ok, fail = _dry_index_action_stream(sink, actions)

        self.assertEqual(ok, 2)
        self.assertEqual(fail, 0)
        for action in seen:
            self.assertIn("search_blob", action["_source"])
            self.assertTrue(action["_source"]["search_blob"])

    def test_run_command_and_iter_process_stdout_hooks_with_fake_child(self):
        import sys

        py = sys.executable
        # Real clock: hooks wrap subprocess wait / stdout reads.
        with recording() as rec:
            run_command([py, "-c", "pass"])
            lines = list(iter_process_stdout([py, "-c", "print('contoso'); print('WS-01')"]))
        self.assertEqual([ln.strip() for ln in lines], ["contoso", "WS-01"])
        self.assertGreater(rec.seconds("dump"), 0.0)
        self.assertEqual(rec.seconds("map"), 0.0)
        self.assertEqual(rec.seconds("bulk"), 0.0)

    def test_base_parser_process_to_elasticsearch_map_and_bulk_hooks(self):
        from processor.parsers.base_parser import BaseParser

        clock = FakeClock()

        class TinyParser(BaseParser):
            INDEX_NAME = "tiny"

            def get_index_mapping(self) -> dict:
                return {"mappings": {"properties": {}}}

            def prepare_actions(self, data, case_name, system_name):
                clock.now += 0.1
                return [
                    {
                        "_index": self.INDEX_NAME,
                        "_source": {
                            "case_name": case_name,
                            "system_name": system_name,
                        },
                    }
                ]

        parser = TinyParser(es_client=object())

        def fake_bulk(*_a, **_k):
            clock.now += 0.05
            return 1, 0

        with recording(clock=clock) as rec:
            with (
                patch.object(parser, "create_index_if_not_exists"),
                patch.object(parser, "create_aliases"),
                patch.object(parser, "bulk_index_documents", side_effect=fake_bulk),
            ):
                ok, stats = parser.process_to_elasticsearch("x", "contoso", "WS-01")

        self.assertTrue(ok)
        self.assertEqual(stats["total_records"], 1)
        self.assertAlmostEqual(rec.seconds("map"), 0.1)
        self.assertAlmostEqual(rec.seconds("bulk"), 0.05)
        self.assertEqual(rec.seconds("dump"), 0.0)

    def test_timed_upstream_preserves_file_like_for_csv_to_ocsf_jsonl(self):
        """Recorder-wrapped StringIO still satisfies hasattr(..., 'read') for MFT CSV."""
        with recording() as rec:
            wrapped = time_upstream(_macb_csv_buffer(), "dump")
            self.assertTrue(hasattr(wrapped, "read"))
            self.assertTrue(callable(wrapped.read))
            lines = list(csv_to_ocsf_jsonl(wrapped, drive_letter="C:"))
        self.assertGreaterEqual(len(lines), 2)  # MACB fan-out
        activities = {json.loads(line)["activity_id"] for line in lines}
        self.assertGreaterEqual(len(activities), 2)
        self.assertGreater(rec.seconds("dump"), 0.0)
        self.assertEqual(rec.seconds("map"), 0.0)

    def test_exclusive_attribution_mft_shaped_dump_map_bulk_nesting(self):
        """MFT/EVTX nesting: dump stdout → map actions → bulk chunking."""
        n_lines = 4
        a, b, c = 0.01, 0.02, 0.05
        chunk_size = 2
        chunks = (n_lines + chunk_size - 1) // chunk_size
        clock = FakeClock()

        class CostlyStdout:
            def __init__(self) -> None:
                self._i = 0

            def __iter__(self) -> "CostlyStdout":
                return self

            def __next__(self) -> str:
                if self._i >= n_lines:
                    raise StopIteration
                clock.now += a
                self._i += 1
                return f'{{"n": {self._i}}}\n'

        def map_actions(dump_lines: Any) -> Iterator[dict]:
            for line in dump_lines:
                clock.now += b
                yield {
                    "_index": "mft",
                    "_source": {"case_name": "contoso", "raw": line.strip()},
                }

        def fake_streaming_bulk(_es, actions, **_kwargs):
            # Ignore production chunk_size so this test controls chunk count.
            batch: list = []
            for action in actions:
                batch.append(action)
                if len(batch) >= chunk_size:
                    clock.now += c
                    for _item in batch:
                        yield True, {}
                    batch = []
            if batch:
                clock.now += c
                for _item in batch:
                    yield True, {}

        parser = MFTParser()
        parser.es = object()
        with recording(clock=clock) as rec:
            with (
                patch.object(parser, "create_index_if_not_exists"),
                patch.object(parser, "create_aliases"),
                patch(
                    "processor.parsers.mft.mft2es.helpers.streaming_bulk",
                    fake_streaming_bulk,
                ),
            ):
                dump = time_upstream(CostlyStdout(), "dump")
                ok, stats = parser._index_action_stream(map_actions(dump), "contoso", "WS-01")

        self.assertTrue(ok)
        self.assertEqual(stats["total_records"], n_lines)
        self.assertAlmostEqual(rec.seconds("dump"), n_lines * a)
        self.assertAlmostEqual(rec.seconds("map"), n_lines * b)
        self.assertAlmostEqual(rec.seconds("bulk"), chunks * c)

    def test_timing_on_vs_off_mft_csv_source_identity_macb_fanout(self):
        """Emitted _source docs are identical with timing on vs off; MACB stays split."""
        parser = MFTParser()
        parser.es = object()

        def collect(with_timing: bool) -> list[dict]:
            seen: list[dict] = []

            def fake_streaming_bulk(_es, actions, **_kwargs):
                for action in actions:
                    seen.append(action["_source"])
                    yield True, {}

            ctx = recording() if with_timing else nullcontext()
            with (
                ctx,
                patch.object(parser, "create_index_if_not_exists"),
                patch.object(parser, "create_aliases"),
                patch(
                    "processor.parsers.mft.mft2es.helpers.streaming_bulk",
                    fake_streaming_bulk,
                ),
            ):
                dump = time_upstream(_macb_csv_buffer(), "dump")
                ok, stats = parser.process_csv_stream_to_elasticsearch(
                    dump, "contoso", "WS-01", drive_letter="C:"
                )
            self.assertTrue(ok)
            self.assertEqual(stats["total_records"], len(seen))
            return seen

        off_docs = collect(with_timing=False)
        on_docs = collect(with_timing=True)

        self.assertGreaterEqual(len(off_docs), 2)
        self.assertEqual(len(on_docs), len(off_docs))
        self.assertEqual(on_docs, off_docs)
        activity_ids = {doc["activity_id"] for doc in on_docs}
        self.assertGreaterEqual(len(activity_ids), 2)

    def test_mft_csv_transform_macb_credits_map_not_dump(self):
        """Ryan hint check: OCSF+MACB after CSV line read is map, not dump.

        Production path nests ``time_upstream(stdout, dump)`` under
        ``_ChunkMapActions`` map refills. Exclusive attribution credits pipe
        waits to dump and transform/explode work after each read to map.
        """
        from processor.parsers.mft import mft as mft_mod

        clock = FakeClock()
        dump_a = 0.01
        map_b = 0.05

        class CostlyCsvBuffer(io.StringIO):
            def readline(self, size: int = -1) -> str:  # noqa: A003
                line = io.StringIO.readline(self, size)
                if line:
                    clock.now += dump_a
                return line

        raw = CostlyCsvBuffer()
        writer = csv.DictWriter(raw, fieldnames=_MACB_CSV_FIELDS)
        writer.writeheader()
        writer.writerow(_MACB_ROW)
        raw.seek(0)

        real_row_to_ocsf = mft_mod._row_to_ocsf_events

        def costly_row_to_ocsf(*args: Any, **kwargs: Any):
            clock.now += map_b
            return real_row_to_ocsf(*args, **kwargs)

        parser = MFTParser()
        parser.es = object()

        def fake_streaming_bulk(_es, actions, **_kwargs):
            for action in actions:
                yield True, {}

        with recording(clock=clock) as rec:
            with (
                patch.object(parser, "create_index_if_not_exists"),
                patch.object(parser, "create_aliases"),
                patch.object(mft_mod, "_row_to_ocsf_events", costly_row_to_ocsf),
                patch(
                    "processor.parsers.mft.mft2es.helpers.streaming_bulk",
                    fake_streaming_bulk,
                ),
            ):
                dump = time_upstream(raw, "dump", chunk_size=1)
                self.assertTrue(hasattr(dump, "read"))
                ok, stats = parser.process_csv_stream_to_elasticsearch(
                    dump, "contoso", "WS-01", drive_letter="C:"
                )

        self.assertTrue(ok)
        self.assertGreaterEqual(stats["total_records"], 2)  # MACB fan-out
        # Header + data row each cost dump_a while dump is innermost.
        self.assertAlmostEqual(rec.seconds("dump"), 2 * dump_a)
        # Transform/MACB cost after the timed read must land in map.
        self.assertAlmostEqual(rec.seconds("map"), map_b)
        self.assertGreater(rec.seconds("map"), rec.seconds("dump"))


class StageRecorderApiTests(SimpleTestCase):
    def test_snapshot_rounds_to_three_places(self):
        rec = StageRecorder(clock=FakeClock(step=0.0))
        rec._seconds["dump"] = 0.0012345
        self.assertEqual(rec.dump_ms, 1.234)
