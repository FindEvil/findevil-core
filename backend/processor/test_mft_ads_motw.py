"""ADS / Zone.Identifier MotW mapping from fe-mft CSV → OCSF (mft.py)."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

from django.test import SimpleTestCase

from processor.parsers.mft.mft import _row_to_ocsf_events, csv_to_ocsf_jsonl
from processor.parsers.mft.mft2es import MFTParser

PARENT_TS = {
    "StandardInfoCreated": "2024-01-02T10:00:00Z",
    "StandardInfoLastModified": "2024-01-02T10:51:26Z",
    "StandardInfoLastAccess": "2024-01-02T10:51:26Z",
    "FileNameCreated": "2024-01-02T10:00:00Z",
    "FileNameLastModified": "2024-01-02T10:51:26Z",
    "FileNameLastAccess": "2024-01-02T10:51:26Z",
}


class MftAdsMotwOcsfTests(SimpleTestCase):
    def test_parent_fanout_and_has_ads(self):
        row = {
            "EntryId": "100",
            "Sequence": "1",
            "FullPath": r"C:\Users\alice\Downloads\drop.zip",
            "FileSize": "4096",
            "IsADirectory": "false",
            "IsDeleted": "false",
            "IsAds": "false",
            "HasAlternateDataStreams": "true",
            "AdsNames": "Zone.Identifier;SmartScreen",
            **PARENT_TS,
        }
        events = _row_to_ocsf_events(row)
        self.assertGreaterEqual(len(events), 2)  # fan-out across timestamps
        for ev in events:
            um = ev["unmapped"]
            self.assertTrue(um["has_ads"])
            self.assertEqual(um["ads_names"], ["Zone.Identifier", "SmartScreen"])
            self.assertNotIn("is_ads", um)
            self.assertEqual(um["reference_number"], "100-1")

    def test_ads_zone_identifier_single_event_with_motw(self):
        row = {
            "EntryId": "100",
            "Sequence": "1",
            "FullPath": r"C:\Users\alice\Downloads\drop.zip:Zone.Identifier",
            "FileSize": "128",
            "IsADirectory": "false",
            "IsDeleted": "false",
            "IsAds": "true",
            "StreamName": "Zone.Identifier",
            "StreamResident": "true",
            "ZoneId": "3",
            "HostUrl": "https://files.contoso.com/drop.zip",
            "ReferrerUrl": "https://mail.contoso.com/",
            "HasAlternateDataStreams": "false",
            "AdsNames": "",
            **PARENT_TS,
        }
        events = _row_to_ocsf_events(row)
        self.assertEqual(len(events), 1)
        ev = events[0]
        um = ev["unmapped"]
        self.assertTrue(um["is_ads"])
        self.assertEqual(um["stream_name"], "Zone.Identifier")
        self.assertTrue(um["stream_resident"])
        self.assertEqual(um["parent_path"], r"C:\Users\alice\Downloads\drop.zip")
        self.assertEqual(um["zone_id"], "3")
        self.assertEqual(um["host_url"], "https://files.contoso.com/drop.zip")
        self.assertEqual(um["referrer_url"], "https://mail.contoso.com/")
        self.assertEqual(um["reference_number"], "100-1")
        self.assertEqual(ev["file"]["name"], "drop.zip:Zone.Identifier")
        self.assertEqual(um["event_types"], ["StandardInfoCreated"])
        self.assertEqual(ev["activity_id"], 1)

    def test_ads_non_resident_empty_motw(self):
        row = {
            "EntryId": "200",
            "Sequence": "2",
            "FullPath": r"C:\Temp\payload.bin:SmartScreen",
            "FileSize": "4096",
            "IsAds": "true",
            "StreamName": "SmartScreen",
            "StreamResident": "false",
            "ZoneId": "",
            "HostUrl": "",
            "ReferrerUrl": "",
            "IsDeleted": "false",
            **PARENT_TS,
        }
        events = _row_to_ocsf_events(row)
        self.assertEqual(len(events), 1)
        um = events[0]["unmapped"]
        self.assertTrue(um["is_ads"])
        self.assertFalse(um["stream_resident"])
        self.assertNotIn("zone_id", um)
        self.assertNotIn("host_url", um)

    def test_csv_jsonl_includes_host_url_in_serialized_doc(self):
        fieldnames = [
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
            *PARENT_TS.keys(),
        ]
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=fieldnames)
        w.writeheader()
        w.writerow(
            {
                "EntryId": "100",
                "Sequence": "1",
                "FullPath": r"\Users\alice\Downloads\drop.zip:Zone.Identifier",
                "FileSize": "64",
                "IsADirectory": "false",
                "IsDeleted": "false",
                "IsAds": "true",
                "StreamName": "Zone.Identifier",
                "StreamResident": "true",
                "ZoneId": "3",
                "HostUrl": "https://files.contoso.com/drop.zip",
                "ReferrerUrl": "https://mail.contoso.com/",
                "HasAlternateDataStreams": "false",
                "AdsNames": "",
                **PARENT_TS,
            }
        )
        buf.seek(0)
        lines = list(csv_to_ocsf_jsonl(buf, drive_letter="C:"))
        self.assertEqual(len(lines), 1)
        doc = json.loads(lines[0])
        self.assertEqual(doc["unmapped"]["host_url"], "https://files.contoso.com/drop.zip")
        # search_blob is attached at ES index time from the full doc; ensure URL is present.
        blob_source = json.dumps(doc)
        self.assertIn("https://files.contoso.com/drop.zip", blob_source)

    def test_index_mapping_declares_ads_motw_keywords(self):
        """Term chips on stream_name / host_url need keyword (not analyzed text)."""
        props = MFTParser().get_index_mapping()["mappings"]["properties"]["unmapped"]["properties"]
        self.assertEqual(props["is_ads"], {"type": "boolean"})
        self.assertEqual(props["has_ads"], {"type": "boolean"})
        self.assertEqual(props["stream_name"], {"type": "keyword"})
        self.assertEqual(props["zone_id"], {"type": "keyword"})
        self.assertEqual(props["host_url"]["type"], "keyword")
        self.assertEqual(props["host_url"]["ignore_above"], 2048)
        self.assertEqual(props["referrer_url"]["ignore_above"], 2048)

    def test_validate_sample_ads_json_shape(self):
        sample = (
            Path(__file__).resolve().parent
            / "parsers"
            / "mft"
            / "samples"
            / "sample_mft_ads_motw_ocsf.json"
        )
        data = json.loads(sample.read_text(encoding="utf-8"))
        self.assertTrue(data["unmapped"]["is_ads"])
        self.assertEqual(data["unmapped"]["host_url"], "https://files.contoso.com/drop.zip")
