"""Unit tests for MFT action-stream parity harness (#350). No Rust required."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from unittest import mock

from django.test import SimpleTestCase

from processor.parsers.search_blob import (
    SEARCH_BLOB_MAX_BYTES,
    attach_search_blob,
    build_search_blob,
)
from processor.testbed.mft_action_parity import (
    CASE_NAME,
    SYSTEM_NAME,
    ActionStream,
    actions_from_csv_text,
    actions_from_ocsf_bulk_text,
    compare_action_streams,
    deep_equal_typed,
    parity_required,
)
from processor.testbed.mft_fixtures.builder import (
    FLOAT_MS_FILETIME,
    PRE_1970_FILETIME,
    action_parity_fixture_specs,
    build_action_parity_fixtures,
    build_mft,
)


class DeepEqualTypedTests(SimpleTestCase):
    def test_identical_dicts(self):
        self.assertIsNone(deep_equal_typed({"a": 1, "b": True}, {"a": 1, "b": True}))

    def test_type_mismatch_bool_vs_int(self):
        err = deep_equal_typed({"x": True}, {"x": 1})
        self.assertIsNotNone(err)
        self.assertIn("bool", err or "")

    def test_key_mismatch(self):
        err = deep_equal_typed({"a": 1}, {"a": 1, "b": 2})
        self.assertIsNotNone(err)
        self.assertIn("key mismatch", err or "")


class CompareActionStreamsTests(SimpleTestCase):
    def _action(self, doc_id: str, source: dict) -> dict:
        src = dict(source)
        attach_search_blob(src)
        return {"_index": "mft", "_id": doc_id, "_source": src}

    def test_csv_vs_csv_identical_passes(self):
        src = {
            "class_uid": 1001,
            "time": 1_700_000_000_000,
            "@timestamp": "2023-11-14T22:13:20+00:00",
            "case_name": CASE_NAME,
            "system_name": SYSTEM_NAME,
            "unmapped": {"IsDeleted": "false", "has_ads": False},
        }
        left = ActionStream(exit_code=0, actions=[self._action("id-1", src)])
        right = ActionStream(exit_code=0, actions=[self._action("id-1", dict(src))])
        result = compare_action_streams(left, right, label="synth", threads=1)
        self.assertTrue(result.ok)

    def test_ordered_id_mismatch(self):
        src = {"class_uid": 1001, "time": 1, "@timestamp": "t", "unmapped": {}}
        left = ActionStream(
            exit_code=0,
            actions=[self._action("a", src), self._action("b", src)],
        )
        right = ActionStream(
            exit_code=0,
            actions=[self._action("b", src), self._action("a", src)],
        )
        result = compare_action_streams(left, right)
        self.assertFalse(result.ok)
        self.assertTrue(any(m.kind == "id_order" for m in result.mismatches))

    def test_time_zero_timestamp_normalized(self):
        left_src = {
            "class_uid": 1001,
            "time": 0,
            "@timestamp": "2026-01-01T00:00:00.111111+00:00",
            "unmapped": {"IsDeleted": "false"},
        }
        right_src = {
            "class_uid": 1001,
            "time": 0,
            "@timestamp": "2026-01-01T00:00:00.999999+00:00",
            "unmapped": {"IsDeleted": "false"},
        }
        left = ActionStream(exit_code=0, actions=[self._action("z", left_src)])
        right = ActionStream(exit_code=0, actions=[self._action("z", right_src)])
        result = compare_action_streams(left, right)
        self.assertTrue(result.ok, msg=result.mismatches)

    def test_time_zero_non_timestamp_blob_divergence_fails(self):
        """Emitted search_blob still compared after waiving only @timestamp."""
        left_src = {
            "class_uid": 1001,
            "time": 0,
            "@timestamp": "2026-01-01T00:00:00.111111+00:00",
            "unmapped": {"IsDeleted": "false"},
        }
        right_src = {
            "class_uid": 1001,
            "time": 0,
            "@timestamp": "2026-01-01T00:00:00.999999+00:00",
            "unmapped": {"IsDeleted": "false"},
        }
        left = ActionStream(exit_code=0, actions=[self._action("z", left_src)])
        right = ActionStream(exit_code=0, actions=[self._action("z", right_src)])
        # Typed sources match after @timestamp normalize; corrupt only the
        # emitted blob so a CSV-vs-stream blob bug would still fail.
        right.actions[0]["_source"]["search_blob"] = (
            right.actions[0]["_source"]["search_blob"] + "CORRUPT"
        )
        result = compare_action_streams(left, right)
        self.assertFalse(result.ok)
        self.assertTrue(any(m.kind == "search_blob" for m in result.mismatches))

    def test_nonzero_time_timestamp_divergence_fails(self):
        src_left = {
            "class_uid": 1001,
            "time": 1_700_000_000_000,
            "@timestamp": "2023-11-14T22:13:20+00:00",
            "unmapped": {"IsDeleted": "false"},
        }
        src_right = {
            "class_uid": 1001,
            "time": 1_700_000_000_000,
            "@timestamp": "2023-11-14T22:13:21+00:00",
            "unmapped": {"IsDeleted": "false"},
        }
        left = ActionStream(exit_code=0, actions=[self._action("id", src_left)])
        right = ActionStream(exit_code=0, actions=[self._action("id", src_right)])
        result = compare_action_streams(left, right)
        self.assertFalse(result.ok)
        kinds = {m.kind for m in result.mismatches}
        self.assertTrue(kinds & {"source", "search_blob"}, msg=result.mismatches)

    def test_search_blob_byte_mismatch_detected(self):
        src = {"class_uid": 1001, "time": 1, "@timestamp": "t", "unmapped": {}}
        a = self._action("id", src)
        b = self._action("id", src)
        b["_source"]["search_blob"] = a["_source"]["search_blob"] + "x"
        result = compare_action_streams(
            ActionStream(0, [a]),
            ActionStream(0, [b]),
        )
        self.assertFalse(result.ok)
        self.assertTrue(any(m.kind == "search_blob" for m in result.mismatches))

    def test_same_outcome_nonzero_exit(self):
        left = ActionStream(exit_code=2, actions=[])
        right = ActionStream(exit_code=2, actions=[])
        result = compare_action_streams(left, right, label="fuzz/empty")
        self.assertTrue(result.ok)

    def test_exit_code_mismatch(self):
        result = compare_action_streams(ActionStream(0, []), ActionStream(1, []))
        self.assertFalse(result.ok)
        self.assertEqual(result.mismatches[0].kind, "exit_code")


class SearchBlobCutTests(SimpleTestCase):
    def test_mid_multibyte_cut_is_stable(self):
        # Build a doc whose JSON exceeds 8 KiB with a multi-byte char near the cut.
        pad = "中" * ((SEARCH_BLOB_MAX_BYTES // 3) + 50)
        doc = {
            "class_uid": 1001,
            "time": 1,
            "@timestamp": "t",
            "file": {"path": pad, "name": "末端.txt"},
            "unmapped": {"IsDeleted": "false", "note": "\x1c-control"},
            "case_name": CASE_NAME,
            "system_name": SYSTEM_NAME,
        }
        blob_a = build_search_blob(doc)
        blob_b = build_search_blob(dict(doc))
        self.assertEqual(blob_a, blob_b)
        self.assertLessEqual(len(blob_a.encode("utf-8")), SEARCH_BLOB_MAX_BYTES)
        # Truncation happened.
        full = __import__("json").dumps(
            {k: v for k, v in doc.items() if k != "search_blob"},
            ensure_ascii=False,
            separators=(",", ":"),
            default=str,
        )
        self.assertGreater(len(full.encode("utf-8")), SEARCH_BLOB_MAX_BYTES)


class ActionParityFixtureTests(SimpleTestCase):
    def test_required_fixture_names(self):
        names = set(action_parity_fixture_specs())
        required = {
            "ads_motw_contoso",
            "special_char_names",
            "deleted_record",
            "unknown_parent",
            "equal_si_fn_timestamps",
            "pre_1970_timestamps",
            "float_ms_edge",
            "empty_path_root",
            "drive_prefix",
            "search_blob_oversized",
        }
        self.assertTrue(required.issubset(names), msg=f"missing {required - names}")

    def test_build_writes_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            written = build_action_parity_fixtures(Path(tmp))
            self.assertGreaterEqual(len(written), 10)
            for path in written.values():
                self.assertTrue(path.is_file())
                self.assertGreater(path.stat().st_size, 0)

    def test_float_ms_and_pre1970_constants(self):
        self.assertGreater(FLOAT_MS_FILETIME, 0)
        self.assertLess(PRE_1970_FILETIME, 116_444_736_000_000_000)
        image = build_mft(action_parity_fixture_specs()["float_ms_edge"])
        self.assertGreater(len(image), 1024)


class ActionsFromOcsfBulkTextTests(SimpleTestCase):
    def test_parses_id_tab_source_lines(self):
        source = {
            "class_uid": 1001,
            "type": "mft",
            "case_name": CASE_NAME,
            "system_name": SYSTEM_NAME,
            "search_blob": "{}",
        }
        doc_id = f"{CASE_NAME}|{SYSTEM_NAME}|100-1|1|1|0|"
        import json

        line = json.dumps(doc_id) + "\t" + json.dumps(source, separators=(",", ":"))
        actions = actions_from_ocsf_bulk_text(line + "\n")
        self.assertEqual(len(actions), 1)
        self.assertEqual(actions[0]["_id"], doc_id)
        self.assertEqual(actions[0]["_index"], "mft")
        self.assertEqual(actions[0]["_source"]["case_name"], CASE_NAME)
        self.assertEqual(actions[0]["_source"]["search_blob"], "{}")

    def test_rejects_missing_tab(self):
        with self.assertRaises(ValueError):
            actions_from_ocsf_bulk_text('"id-only"\n')


class ActionsFromCsvTextTests(SimpleTestCase):
    def test_minimal_csv_produces_actions_with_search_blob(self):
        import csv
        import io

        fields = [
            "EntryId",
            "Sequence",
            "FullPath",
            "FileSize",
            "IsADirectory",
            "IsDeleted",
            "IsAds",
            "StreamName",
            "StreamResident",
            "ZoneId",
            "HostUrl",
            "ReferrerUrl",
            "HasAlternateDataStreams",
            "AdsNames",
            "StandardInfoCreated",
            "StandardInfoLastModified",
            "StandardInfoLastAccess",
            "FileNameCreated",
            "FileNameLastModified",
            "FileNameLastAccess",
        ]
        ts = "2024-01-02T10:00:00Z"
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=fields)
        writer.writeheader()
        writer.writerow(
            {
                "EntryId": "100",
                "Sequence": "1",
                "FullPath": "C:/Users/alice/a.txt",
                "FileSize": "10",
                "IsADirectory": "false",
                "IsDeleted": "false",
                "IsAds": "false",
                "StreamName": "",
                "StreamResident": "",
                "ZoneId": "",
                "HostUrl": "",
                "ReferrerUrl": "",
                "HasAlternateDataStreams": "false",
                "AdsNames": "",
                "StandardInfoCreated": ts,
                "StandardInfoLastModified": ts,
                "StandardInfoLastAccess": ts,
                "FileNameCreated": ts,
                "FileNameLastModified": ts,
                "FileNameLastAccess": ts,
            }
        )
        actions = actions_from_csv_text(buf.getvalue(), drive_letter="C:/")
        self.assertGreater(len(actions), 0)
        self.assertTrue(all(a.get("_id") for a in actions))
        self.assertTrue(all(a["_source"].get("search_blob") for a in actions))
        self.assertTrue(all(a["_source"].get("case_name") == CASE_NAME for a in actions))
        self.assertTrue(all(a["_source"].get("system_name") == SYSTEM_NAME for a in actions))


class BinaryMissingTests(SimpleTestCase):
    def test_parity_required_false_by_default(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("MFT_PARITY_REQUIRED", None)
            self.assertFalse(parity_required())

    def test_require_dump_fails_when_required(self):
        from processor.testbed import mft_action_parity as mod

        with mock.patch.dict(os.environ, {"MFT_PARITY_REQUIRED": "1"}):
            with mock.patch.object(mod, "resolve_fe_mft", return_value=None):
                with self.assertRaises(FileNotFoundError) as ctx:
                    mod.require_fe_mft()
                self.assertIn("MFT_PARITY_REQUIRED", str(ctx.exception))

    def test_main_fails_when_required_and_binary_missing(self):
        from processor.testbed import mft_action_parity as mod

        with mock.patch.dict(os.environ, {"MFT_PARITY_REQUIRED": "1"}):
            with mock.patch.object(mod, "resolve_fe_mft", return_value=None):
                code = mod.main(["--suite"])
        self.assertEqual(code, 1)

    def test_main_skips_without_required_when_binary_missing(self):
        from processor.testbed import mft_action_parity as mod

        with mock.patch.dict(os.environ, {"MFT_PARITY_REQUIRED": "0"}):
            with mock.patch.object(mod, "resolve_fe_mft", return_value=None):
                code = mod.main(["--suite"])
        self.assertEqual(code, 0)

    def test_missing_fuzz_corpus_fails_when_required(self):
        from processor.testbed import mft_action_parity as mod

        missing = Path("/tmp/fe-no-such-fe-mft-fuzz-corpus")
        with mock.patch.dict(os.environ, {"MFT_PARITY_REQUIRED": "1"}):
            with mock.patch.object(mod, "fuzz_corpus_dir", return_value=missing):
                with self.assertRaises(FileNotFoundError) as ctx:
                    mod.iter_fuzz_corpus()
                self.assertIn("MFT_PARITY_REQUIRED", str(ctx.exception))
