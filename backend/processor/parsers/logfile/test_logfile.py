"""Unit tests for NTFS $LogFile OCSF mapping (synthetic fixtures only)."""

from __future__ import annotations

import json
import re
import struct
import tempfile
from pathlib import Path
from unittest.mock import patch

from django.test import SimpleTestCase

from processor.parsers.logfile.logfile import (
    FILETIME_UNIX_EPOCH_MS,
    LogicalLogRecord,
    flags_to_type_id,
    format_parent_reference,
    format_reference_number,
    parse_logfile,
    records_from_logical,
    redo_operation_to_activity_id,
    should_emit,
    split_packed_frn,
)
from processor.parsers.logfile.logfile2es import LogFileParser

SPEC_SCHEMA = (
    Path(__file__).resolve().parent.parents[3]
    / "spec"
    / "spec-schema-windows-logfile-record.schema.json"
)
SAMPLE_PATH = Path(__file__).resolve().parent / "samples" / "sample_logfile_ocsf.json"


def unix_ms_to_filetime(ms: int) -> int:
    return (ms + FILETIME_UNIX_EPOCH_MS) * 10_000


def pack_frn(entry: int, seq: int) -> int:
    return ((seq & 0xFFFF) << 48) | (entry & 0xFFFFFFFFFFFF)


def build_file_name(
    parent_packed: int,
    name: str,
    *,
    created_ms: int = 1673996325097,
    modified_ms: int = 1673996325097,
    accessed_ms: int = 1673996325097,
    mft_modified_ms: int = 1673996325097,
    real_size: int = 52446219,
    flags: int = 0x20,
    name_type: int = 1,
) -> bytes:
    encoded = name.encode("utf-16-le")
    header = struct.pack(
        "<Q4QQQIIBB",
        parent_packed,
        unix_ms_to_filetime(created_ms),
        unix_ms_to_filetime(modified_ms),
        unix_ms_to_filetime(mft_modified_ms),
        unix_ms_to_filetime(accessed_ms),
        real_size,
        real_size,
        flags,
        0,
        len(name),
        name_type,
    )
    return header + encoded


def build_index_entry(child_packed: int, file_name: bytes) -> bytes:
    stream_len = len(file_name)
    entry_len = 16 + stream_len
    header = struct.pack("<QHHHH", child_packed, entry_len, stream_len, 0, 0)
    return header + file_name


class LogFileHelpersTest(SimpleTestCase):
    def test_activity_mapping_table(self):
        self.assertEqual(redo_operation_to_activity_id("AddIndexEntryRoot"), 1)
        self.assertEqual(redo_operation_to_activity_id("InitializeFileRecordSegment"), 1)
        self.assertEqual(redo_operation_to_activity_id("UpdateFileNameAllocation"), 3)
        self.assertEqual(redo_operation_to_activity_id("UpdateResidentValue"), 3)
        self.assertEqual(redo_operation_to_activity_id("DeleteIndexEntryAllocation"), 4)
        self.assertEqual(redo_operation_to_activity_id("DeallocateFileRecordSegment"), 4)
        self.assertEqual(redo_operation_to_activity_id("SomethingUnknown"), 99)

    def test_reference_number_formatting(self):
        self.assertEqual(format_reference_number(114608, 26), "114608-26")
        self.assertEqual(format_parent_reference(97684), "97684")
        self.assertEqual(format_parent_reference(97684, 3), "97684-3")

    def test_parent_frs_low_48_normalization(self):
        packed = pack_frn(97684, 26)
        entry, seq = split_packed_frn(packed)
        self.assertEqual(entry, 97684)
        self.assertEqual(seq, 26)
        self.assertEqual(entry, packed & 0xFFFFFFFFFFFF)

    def test_allow_list_drops_noise_ops(self):
        self.assertFalse(should_emit("ForgetTransaction", []))
        self.assertFalse(should_emit("SetBitsInNonresidentBitMap", []))
        self.assertFalse(should_emit("UpdateResidentValue", []))
        self.assertTrue(should_emit("DeleteIndexEntryAllocation", []))

    def test_flags_to_type_id_uses_child_directory_bit(self):
        self.assertEqual(flags_to_type_id(0x10), 2)
        self.assertEqual(flags_to_type_id(0x20), 1)
        self.assertEqual(flags_to_type_id(None), 0)
        self.assertEqual(flags_to_type_id(None, frs_is_directory=True), 2)


class LogFileOcsfEmitTest(SimpleTestCase):
    def test_delete_index_op_emits_i30_directory_payload(self):
        file_name = build_file_name(pack_frn(97684, 0), "example.exe", flags=0x20)
        blob = build_index_entry(pack_frn(114608, 26), file_name)
        logical = LogicalLogRecord(
            lsn=102309322447,
            redo_operation="DeleteIndexEntryAllocation",
            undo_operation="AddIndexEntryAllocation",
            undo_data=blob,
        )
        docs = records_from_logical(logical)
        self.assertEqual(len(docs), 1)
        doc = docs[0]
        self.assertEqual(doc["activity_id"], 4)
        self.assertEqual(doc["type_uid"], 100104)
        self.assertEqual(doc["file"]["name"], "example.exe")
        self.assertEqual(doc["file"]["type_id"], 1)
        self.assertEqual(doc["unmapped"]["pMftEntryNumber"], 97684)
        self.assertEqual(doc["unmapped"]["target_attribute"], "$I30")
        self.assertEqual(doc["unmapped"]["reference_number"], "114608-26")
        self.assertEqual(doc["unmapped"]["source"], "logfile")
        self.assertEqual(doc["metadata"]["product"]["name"], "FindEvil LogFile Parser")

    def test_i30_subdirectory_sets_type_id_directory(self):
        file_name = build_file_name(pack_frn(5, 1), "bar", flags=0x10, name_type=1)
        blob = build_index_entry(pack_frn(200, 2), file_name)
        logical = LogicalLogRecord(
            lsn=1,
            redo_operation="AddIndexEntryRoot",
            redo_data=blob,
        )
        doc = records_from_logical(logical)[0]
        self.assertEqual(doc["file"]["type_id"], 2)
        self.assertEqual(doc["file"]["name"], "bar")
        self.assertEqual(doc["unmapped"]["target_attribute"], "$I30")
        self.assertEqual(doc["unmapped"]["pMftEntryNumber"], 5)

    def test_forget_transaction_produces_no_documents(self):
        logical = LogicalLogRecord(lsn=9, redo_operation="ForgetTransaction")
        self.assertEqual(records_from_logical(logical), [])

    def test_update_resident_value_without_name_dropped(self):
        logical = LogicalLogRecord(
            lsn=10,
            redo_operation="UpdateResidentValue",
            redo_data=b"\x00" * 64,
        )
        self.assertEqual(records_from_logical(logical), [])

    def test_sample_matches_json_schema(self):
        import jsonschema

        schema = json.loads(SPEC_SCHEMA.read_text(encoding="utf-8"))
        sample = json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))
        jsonschema.validate(instance=sample, schema=schema)

    def test_validate_script_no_api_exits_zero(self):
        import subprocess
        import sys

        script = Path(__file__).resolve().parent / "validate_logfile_ocsf.py"
        result = subprocess.run(
            [sys.executable, str(script), "--no-api"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)

    def test_emitted_delete_doc_matches_json_schema(self):
        import jsonschema

        schema = json.loads(SPEC_SCHEMA.read_text(encoding="utf-8"))
        file_name = build_file_name(pack_frn(97684, 0), "example.exe")
        blob = build_index_entry(pack_frn(114608, 26), file_name)
        logical = LogicalLogRecord(
            lsn=102309322447,
            redo_operation="DeleteIndexEntryAllocation",
            undo_data=blob,
        )
        doc = records_from_logical(logical)[0]
        jsonschema.validate(instance=doc, schema=schema)


class LogFileUploaderTest(SimpleTestCase):
    def test_prepare_actions_copies_reference_number(self):
        sample = json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))
        core = {
            k: v
            for k, v in sample.items()
            if k not in {"@timestamp", "type", "case_name", "system_name", "reference_number"}
        }
        jsonl = json.dumps(core)
        actions = LogFileParser().prepare_actions(jsonl, "demo_case", "WS-01")
        self.assertEqual(len(actions), 1)
        source = actions[0]["_source"]
        self.assertEqual(source["type"], "logfile")
        self.assertEqual(actions[0]["_index"], "logfile")
        self.assertEqual(source["unmapped"]["reference_number"], "114608-26")
        self.assertEqual(source["reference_number"], "114608-26")
        self.assertTrue(source["@timestamp"])

    def test_prepare_actions_omits_timestamp_when_time_missing(self):
        doc = {
            "class_uid": 1001,
            "type_uid": 100199,
            "activity_id": 99,
            "category_uid": 1,
            "severity_id": 1,
            "file": {"type_id": 0},
            "device": {"name": "unknown", "type_id": 0},
            "unmapped": {"lsn": 1, "redo_operation": "WriteEndOfIndexBuffer", "source": "logfile"},
            "metadata": {
                "version": "1.7.0",
                "product": {"name": "FindEvil LogFile Parser", "version": "1.0"},
            },
        }
        actions = LogFileParser().prepare_actions(json.dumps(doc), "demo_case", "WS-01")
        self.assertNotIn("@timestamp", actions[0]["_source"])

    @patch("processor.parsers.stream_index.helpers.streaming_bulk")
    def test_process_to_elasticsearch_reports_failed_records(self, mock_bulk):
        def _fake_stream(_es, actions, **_kwargs):
            count = 0
            for _action in actions:
                count += 1
                if count == 3:
                    yield False, {"index": {"error": "mapping"}}
                else:
                    yield True, {}

        mock_bulk.side_effect = _fake_stream
        parser = LogFileParser()
        parser.es = object()
        with patch.object(parser, "get_index_mapping", return_value={"mappings": {}}):
            with patch.object(parser, "create_index_if_not_exists"):
                with patch.object(parser, "create_aliases"):
                    sample = json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))
                    core = {
                        k: v
                        for k, v in sample.items()
                        if k
                        not in {
                            "@timestamp",
                            "type",
                            "case_name",
                            "system_name",
                            "reference_number",
                        }
                    }
                    jsonl = "\n".join(json.dumps(core) for _ in range(3))
                    success, stats = parser.process_to_elasticsearch(
                        jsonl,
                        "demo_case",
                        "WS-01",
                        from_string=True,
                    )
        self.assertTrue(success)
        self.assertEqual(stats["total_records"], 2)
        self.assertEqual(stats["failed_records"], 1)


class LogFileParseWithoutMftTest(SimpleTestCase):
    def test_parse_logfile_does_not_require_mft(self):
        class FakeParser:
            def __init__(self, file_object):
                self.file_object = file_object

            def parse_ntfs_records(self):
                return []

        with tempfile.NamedTemporaryFile(suffix=".bin") as handle:
            handle.write(b"RSTR" + b"\x00" * 64)
            handle.flush()
            mft_path = Path(handle.name).parent / "$MFT"
            with patch(
                "processor.parsers.logfile.logfile._require_dfir_ntfs",
                return_value=(FakeParser, type("NTFSLogRecord", (), {}), lambda _code: "Noop"),
            ):
                docs = parse_logfile(handle.name, mft_path=str(mft_path))
        self.assertEqual(docs, [])
        self.assertFalse(mft_path.exists())


class LogFilePlaceholderHygieneTest(SimpleTestCase):
    """AC-006: fixtures and samples must not contain live client identifiers."""

    _LIVE_PATTERNS = (
        re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
        re.compile(r"S-1-5-21-\d{6,}-\d{6,}-\d{6,}-\d+"),
        re.compile(r"\b[A-Za-z0-9._-]+\\[A-Za-z0-9._-]+\b"),
    )

    def test_samples_and_parser_dir_are_placeholder_only(self):
        sample_files = list(Path(__file__).resolve().parent.glob("samples/*"))
        self.assertTrue(sample_files)
        blob = "\n".join(path.read_text(encoding="utf-8") for path in sample_files)
        sample = json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))
        self.assertEqual(sample["file"]["name"], "example.exe")
        self.assertEqual(sample["system_name"], "WS-01")
        self.assertEqual(sample["case_name"], "demo_case")
        for pattern in self._LIVE_PATTERNS:
            matches = pattern.findall(blob)
            self.assertEqual(matches, [], f"Unexpected live-looking identifier: {matches}")
