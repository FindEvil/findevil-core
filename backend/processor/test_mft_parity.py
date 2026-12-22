"""Unit tests for content-free MFT parity (#347). Synthetic CSV + public sample."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from django.test import SimpleTestCase

from processor.parsers.mft.mft2es import parse_fe_mft_summary
from processor.testbed.mft_parity import (
    CATEGORY_ADS,
    CATEGORY_DELETED_FILE,
    CATEGORY_EXTENSION,
    CsvKey,
    assert_content_free,
    build_csv_key,
    build_ocsf_key,
    categorize_csv_row,
    compare_fe_threads,
    compare_sides,
    index_csv_dump,
    load_side_from_csv_text,
    parse_fe_summary,
    render_human_summary,
)
from processor.testbed.mft_parity import main as parity_main

# Distinctive fixture strings that must never appear in default output.
SECRET_PATH = r"\Users\contoso\SECRET_LEAK_PATH\evil.exe"
SECRET_STREAM = "SecretStreamNameXYZ"
SECRET_TS = "2099-01-02T03:04:05.678901Z"
SECRET_NAME = "SECRET_LEAK_FILENAME.dat"

REPO_ROOT = Path(__file__).resolve().parents[2]
PUBLIC_MFT_ZIP = (
    REPO_ROOT / "frontend" / "findevilanalyzer" / "e2e" / "fixtures" / "public-evtx-mft.zip"
)
_FE_DUMP_CANDIDATES = (
    REPO_ROOT / "experiments" / "rust-parsers" / "target" / "release" / "fe-mft",
    Path("/usr/local/bin/fe-mft"),
)


def _first_fe_dump() -> Path | None:
    for path in _FE_DUMP_CANDIDATES:
        if path.is_file():
            return path
    return None


def _csv_header() -> str:
    return (
        "Signature,EntryId,Sequence,BaseEntryId,BaseEntrySequence,HardLinkCount,Flags,"
        "UsedEntrySize,TotalEntrySize,FileSize,IsADirectory,IsDeleted,"
        "HasAlternateDataStreams,AdsNames,IsAds,StreamName,StreamResident,"
        "ZoneId,HostUrl,ReferrerUrl,StandardInfoFlags,"
        "StandardInfoLastModified,StandardInfoLastAccess,StandardInfoCreated,"
        "FileNameFlags,FileNameLastModified,FileNameLastAccess,FileNameCreated,FullPath"
    )


def _parent_row(
    *,
    entry: int = 42,
    sequence: int = 1,
    deleted: bool = False,
    directory: bool = False,
    base_entry: int = 0,
    path: str = SECRET_PATH,
    created: str = SECRET_TS,
    modified: str = "2099-01-02T03:04:06.000000Z",
) -> str:
    return (
        f"FILE,{entry},{sequence},{base_entry},0,1,ALLOCATED,1024,1024,100,"
        f"{str(directory).lower()},{str(deleted).lower()},false,,false,,,,"
        f",,FILE_ATTRIBUTE_ARCHIVE,{modified},{created},{created},"
        f"FILE_ATTRIBUTE_ARCHIVE,{modified},{created},{created},{path}"
    )


def _ads_row(
    *,
    entry: int = 42,
    sequence: int = 1,
    stream: str = SECRET_STREAM,
    path: str = SECRET_PATH + ":" + SECRET_STREAM,
    created: str = SECRET_TS,
) -> str:
    return (
        f"FILE,{entry},{sequence},0,0,1,ALLOCATED,1024,1024,10,"
        f"false,false,false,,true,{stream},true,,,,"
        f"FILE_ATTRIBUTE_ARCHIVE,{created},{created},{created},"
        f"FILE_ATTRIBUTE_ARCHIVE,{created},{created},{created},{path}"
    )


class MftParityKeyTests(SimpleTestCase):
    def test_build_csv_key_parent_and_ads(self):
        parent = build_csv_key(5, 2, is_ads=False, ads_ordinal=0)
        ads0 = build_csv_key(5, 2, is_ads=True, ads_ordinal=0)
        ads1 = build_csv_key(5, 2, is_ads=True, ads_ordinal=1)
        self.assertEqual(parent.row_kind, "parent")
        self.assertEqual(parent.ads_ordinal, 0)
        self.assertEqual(ads0.as_tuple(), (5, 2, "ads", 0))
        self.assertNotEqual(ads0, ads1)

    def test_build_ocsf_key_sorts_timestamp_fields(self):
        csv_key = CsvKey(1, 1, "parent", 0)
        key = build_ocsf_key(
            csv_key,
            activity_id=3,
            timestamp_fields=["FileNameLastModified", "StandardInfoLastModified"],
        )
        self.assertEqual(
            key.timestamp_fields,
            ("FileNameLastModified", "StandardInfoLastModified"),
        )
        # Same fields, different order → same key
        key2 = build_ocsf_key(
            csv_key,
            activity_id=3,
            timestamp_fields=["StandardInfoLastModified", "FileNameLastModified"],
        )
        self.assertEqual(key, key2)

    def test_categorize_rows(self):
        deleted = {
            "Signature": "FILE",
            "IsAds": "false",
            "IsDeleted": "true",
            "IsADirectory": "false",
            "BaseEntryId": "0",
            "Flags": "ALLOCATED",
            "FullPath": SECRET_PATH,
        }
        self.assertEqual(categorize_csv_row(deleted), CATEGORY_DELETED_FILE)
        ads = {**deleted, "IsAds": "true", "IsDeleted": "false"}
        self.assertEqual(categorize_csv_row(ads), CATEGORY_ADS)
        ext = {
            "Signature": "FILE",
            "IsAds": "false",
            "IsDeleted": "false",
            "IsADirectory": "false",
            "BaseEntryId": "7",
            "Flags": "IS_EXTENSION",
            "FullPath": SECRET_PATH,
        }
        self.assertEqual(categorize_csv_row(ext), CATEGORY_EXTENSION)


class MftParityIndexTests(SimpleTestCase):
    def test_index_assigns_ads_ordinals_and_ocsf_keys(self):
        csv_text = "\n".join(
            [
                _csv_header(),
                _parent_row(entry=10, sequence=1),
                _ads_row(entry=10, sequence=1, stream="Zone.Identifier"),
                _ads_row(entry=10, sequence=1, stream=SECRET_STREAM),
            ]
        )
        csv_keys, ocsf_keys, events_by_csv = index_csv_dump(csv_text)
        self.assertEqual(len(csv_keys), 3)
        parent = build_csv_key(10, 1, is_ads=False, ads_ordinal=0)
        ads0 = build_csv_key(10, 1, is_ads=True, ads_ordinal=0)
        ads1 = build_csv_key(10, 1, is_ads=True, ads_ordinal=1)
        self.assertIn(parent, csv_keys)
        self.assertIn(ads0, csv_keys)
        self.assertIn(ads1, csv_keys)
        self.assertEqual(csv_keys[ads0], CATEGORY_ADS)
        self.assertGreaterEqual(events_by_csv[parent], 1)
        self.assertTrue(ocsf_keys)


class MftParityDiffOutputTests(SimpleTestCase):
    def test_only_in_right_category_counts(self):
        left_csv = "\n".join([_csv_header(), _parent_row(entry=1, sequence=1)])
        right_csv = "\n".join(
            [
                _csv_header(),
                _parent_row(entry=1, sequence=1),
                _parent_row(entry=2, sequence=1, deleted=True, path=SECRET_PATH),
            ]
        )
        left = load_side_from_csv_text(left_csv, is_fe=True)
        right = load_side_from_csv_text(right_csv, is_fe=True)
        report = compare_sides(left, right, left_label="threads_1", right_label="threads_4")
        only_right = report["csv_layer"]["only_in_threads_4"]
        self.assertEqual(only_right.get(CATEGORY_DELETED_FILE), 1)
        self.assertEqual(report["csv_layer"]["totals"]["threads_1"], 1)
        self.assertEqual(report["csv_layer"]["totals"]["threads_4"], 2)
        # OCSF layer reported separately
        self.assertIn("totals", report["ocsf_layer"])
        self.assertIn("only_in_threads_1", report["ocsf_layer"])

    def test_default_output_has_no_fixture_strings(self):
        t1_csv = "\n".join(
            [
                _csv_header(),
                _parent_row(entry=7, sequence=3, path=SECRET_PATH),
                _ads_row(entry=7, sequence=3),
            ]
        )
        t4_csv = "\n".join(
            [
                _csv_header(),
                _parent_row(entry=7, sequence=3, path=SECRET_PATH),
                _parent_row(
                    entry=9,
                    sequence=1,
                    deleted=True,
                    path=f"/media/contoso/{SECRET_NAME}",
                ),
            ]
        )
        t1 = load_side_from_csv_text(
            t1_csv,
            stderr="fe-mft-summary records=1 skipped_empty=2 bad_signature=0 fixup_mismatches=1\n",
            is_fe=True,
        )
        t4 = load_side_from_csv_text(
            t4_csv,
            stderr=f"error reading {SECRET_PATH}\n",
            is_fe=True,
        )
        report = compare_sides(t1, t4, left_label="threads_1", right_label="threads_4", examples=0)
        blob = json.dumps(report, indent=2) + "\n" + render_human_summary(report)
        forbidden = [
            SECRET_PATH,
            SECRET_STREAM,
            SECRET_TS,
            SECRET_NAME,
            "evil.exe",
            "contoso",
            r"\Users",
        ]
        assert_content_free(blob, forbidden)
        # Skips surfaced as counts only
        self.assertEqual(report["skips"]["threads_1"]["fe_skipped_empty"], 2)
        self.assertEqual(report["skips"]["threads_1"]["fe_fixup_mismatches"], 1)
        self.assertGreaterEqual(report["skips"]["threads_4"]["stderr_buckets"].get("error", 0), 1)

    def test_examples_opt_in_includes_entry_numbers_only(self):
        left = load_side_from_csv_text("\n".join([_csv_header(), _parent_row(entry=11)]))
        right = load_side_from_csv_text(
            "\n".join(
                [
                    _csv_header(),
                    _parent_row(entry=11),
                    _parent_row(entry=99, deleted=True),
                ]
            )
        )
        report = compare_sides(
            left, right, left_label="threads_1", right_label="threads_4", examples=2
        )
        examples = report["csv_layer"]["examples"]
        self.assertIn("public samples only", examples["note"])
        self.assertIn(99, examples["only_in_threads_4"][CATEGORY_DELETED_FILE])
        # Still no path leak
        assert_content_free(json.dumps(report), [SECRET_PATH, SECRET_STREAM])


class FeSummaryParseTests(SimpleTestCase):
    def test_parse_fe_summary_line(self):
        stderr = (
            "noise\nfe-mft-summary records=10 skipped_empty=3 bad_signature=1 fixup_mismatches=2\n"
        )
        self.assertEqual(
            parse_fe_summary(stderr),
            {
                "records": 10,
                "skipped_empty": 3,
                "bad_signature": 1,
                "fixup_mismatches": 2,
            },
        )
        from_mft2es = parse_fe_mft_summary(stderr)
        self.assertEqual(from_mft2es["fe_skipped_empty"], 3)
        self.assertEqual(from_mft2es["fe_bad_signature"], 1)
        self.assertEqual(from_mft2es["fe_fixup_mismatches"], 2)


class MftParityCliSmokeTests(SimpleTestCase):
    def test_cli_rejects_missing_file(self):
        buf = io.StringIO()
        code = parity_main(["/no/such/mft/file"], stdout=buf)
        self.assertEqual(code, 1)

    def test_cli_success_emits_csv_and_ocsf_layers(self):
        """One-command success path must report both layers (#347 AC)."""
        csv_text = "\n".join(
            [
                _csv_header(),
                _parent_row(entry=3, sequence=1, path=SECRET_PATH),
                _ads_row(entry=3, sequence=1),
            ]
        )
        t1_side = load_side_from_csv_text(
            csv_text,
            stderr=(
                "fe-mft-summary records=1 skipped_empty=0 bad_signature=0 fixup_mismatches=0\n"
            ),
            is_fe=True,
        )
        t4_side = load_side_from_csv_text(
            csv_text,
            stderr=(
                "fe-mft-summary records=1 skipped_empty=0 bad_signature=0 fixup_mismatches=0\n"
            ),
            is_fe=True,
        )

        with tempfile.NamedTemporaryFile(suffix=".mft", delete=False) as handle:
            mft_path = handle.name
            handle.write(b"FILE")

        try:
            with patch(
                "processor.testbed.mft_parity.dump_side",
                side_effect=[t1_side, t4_side],
            ):
                buf = io.StringIO()
                code = parity_main([mft_path, "--json-only"], stdout=buf)
            self.assertEqual(code, 0)
            report = json.loads(buf.getvalue())
            self.assertEqual(report.get("mode"), "fe_threads_1_vs_4")
            self.assertIn("csv_layer", report)
            self.assertIn("ocsf_layer", report)
            self.assertIn("totals", report["csv_layer"])
            self.assertIn("totals", report["ocsf_layer"])
            self.assertGreaterEqual(report["csv_layer"]["totals"]["threads_1"], 1)
            self.assertGreaterEqual(report["ocsf_layer"]["totals"]["threads_1"], 1)
            # Human summary path also names both layers.
            summary = render_human_summary(report)
            self.assertIn("csv_layer:", summary)
            self.assertIn("ocsf_layer:", summary)
            assert_content_free(
                buf.getvalue() + "\n" + summary,
                [SECRET_PATH, SECRET_STREAM, SECRET_TS, SECRET_NAME, "evil.exe"],
            )
        finally:
            try:
                os.unlink(mft_path)
            except OSError:
                pass


class MftParityPublicSampleTests(SimpleTestCase):
    def test_fe_threads_identical_on_public_sample(self):
        """FE --threads 1 vs 4 must report zero diffs on the public sample (#347 AC)."""
        if not PUBLIC_MFT_ZIP.is_file():
            self.skipTest("public-evtx-mft.zip missing")
        dump = _first_fe_dump()
        if dump is None:
            self.skipTest("fe-mft binary not built")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            with zipfile.ZipFile(PUBLIC_MFT_ZIP) as zf:
                zf.extract("WS-PARSER/$MFT", path=tmp_path)
            mft_path = tmp_path / "WS-PARSER" / "$MFT"
            self.assertTrue(mft_path.is_file())

            with patch.dict(
                os.environ,
                {
                    "FE_MFT_PATH": str(dump),
                    "TESTBED_FE_MFT_PATH": str(dump),
                },
                clear=False,
            ):
                report = compare_fe_threads(mft_path)

        self.assertEqual(report.get("mode"), "fe_threads_1_vs_4")
        self.assertTrue(
            report.get("identical"),
            msg=(
                "FE threads 1 vs 4 must be identical on the public sample; "
                f"csv={report.get('csv_layer')!r} ocsf={report.get('ocsf_layer')!r}"
            ),
        )
        csv_layer = report["csv_layer"]
        ocsf_layer = report["ocsf_layer"]
        self.assertFalse(csv_layer.get("only_in_threads_1"))
        self.assertFalse(csv_layer.get("only_in_threads_4"))
        self.assertFalse(ocsf_layer.get("only_in_threads_1"))
        self.assertFalse(ocsf_layer.get("only_in_threads_4"))
        self.assertFalse(ocsf_layer.get("same_key_different_event_count"))
        self.assertGreater(csv_layer["totals"]["threads_1"], 0)
        self.assertEqual(
            csv_layer["totals"]["threads_1"],
            csv_layer["totals"]["threads_4"],
        )
        # Content-free: no path/filename leak from the public fixture tree.
        blob = json.dumps(report) + "\n" + render_human_summary(report)
        assert_content_free(
            blob,
            ["WS-PARSER", "SECRET_LEAK", SECRET_PATH, SECRET_STREAM],
        )


if __name__ == "__main__":
    unittest.main()
