"""Amcache decoder unit tests — fake in-memory hive only (no real .hve binaries)."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from django.test import SimpleTestCase

from processor.parsers.amcache.decoder import (
    SHA1_PARTIAL_FILE_SIZE,
    AmcacheCounters,
    decode_amcache,
    iter_amcache,
    normalize_file_id,
    parse_link_date_string,
    parse_posix_seconds,
)
from processor.parsers.amcache.hive import FakeHive, YarpHiveAdapter

SAMPLES = Path(__file__).resolve().parent / "samples"
PACKAGE = Path(__file__).resolve().parent

FORBIDDEN_NAMES = ("first_run", "executed", "first_seen")


def _utc(y: int, m: int, d: int, hh: int = 0, mm: int = 0, ss: int = 0) -> datetime:
    return datetime(y, m, d, hh, mm, ss, tzinfo=timezone.utc)


def _json_blob(obj: object) -> str:
    return json.dumps(obj, ensure_ascii=False)


class NormalizeFileIdTests(SimpleTestCase):
    def test_strip_0000_when_exactly_40_hex_remain(self):
        counters = AmcacheCounters()
        sha1, raw = normalize_file_id(
            "000075c5a97f521f760e32a4a9639a653eed862e9c61", counters
        )
        self.assertEqual(sha1, "75c5a97f521f760e32a4a9639a653eed862e9c61")
        self.assertEqual(raw, "000075c5a97f521f760e32a4a9639a653eed862e9c61")
        self.assertEqual(counters.amcache_bad_file_id, 0)

    def test_bare_40_hex_kept(self):
        counters = AmcacheCounters()
        value = "82274eef0911a948f91425f5e5b0e730517fe75e"
        sha1, raw = normalize_file_id(value, counters)
        self.assertEqual(sha1, value)
        self.assertEqual(raw, value)
        self.assertEqual(counters.amcache_bad_file_id, 0)

    def test_empty_file_id_keeps_raw_and_increments_bad_counter(self):
        counters = AmcacheCounters()
        sha1, raw = normalize_file_id("", counters)
        self.assertIsNone(sha1)
        self.assertEqual(raw, "")
        self.assertEqual(counters.amcache_bad_file_id, 1)

    def test_whitespace_file_id_keeps_raw_and_increments_bad_counter(self):
        counters = AmcacheCounters()
        sha1, raw = normalize_file_id("   ", counters)
        self.assertIsNone(sha1)
        self.assertEqual(raw, "   ")
        self.assertEqual(counters.amcache_bad_file_id, 1)

    def test_missing_file_id_is_not_a_bad_file_id(self):
        counters = AmcacheCounters()
        sha1, raw = normalize_file_id(None, counters)
        self.assertIsNone(sha1)
        self.assertIsNone(raw)
        self.assertEqual(counters.amcache_bad_file_id, 0)

    def test_trailing_nul_stripped_for_yarp_reg_sz(self):
        counters = AmcacheCounters()
        sha1, raw = normalize_file_id(
            "000075c5a97f521f760e32a4a9639a653eed862e9c61\x00", counters
        )
        self.assertEqual(sha1, "75c5a97f521f760e32a4a9639a653eed862e9c61")
        self.assertEqual(raw, "000075c5a97f521f760e32a4a9639a653eed862e9c61")
        self.assertEqual(counters.amcache_bad_file_id, 0)

    def test_odd_length_increments_bad_counter(self):
        counters = AmcacheCounters()
        sha1, raw = normalize_file_id("abc", counters)
        self.assertIsNone(sha1)
        self.assertEqual(raw, "abc")
        self.assertEqual(counters.amcache_bad_file_id, 1)

    def test_non_hex_increments_bad_counter(self):
        counters = AmcacheCounters()
        sha1, raw = normalize_file_id("0000" + ("g" * 40), counters)
        self.assertIsNone(sha1)
        self.assertEqual(raw, "0000" + ("g" * 40))
        self.assertEqual(counters.amcache_bad_file_id, 1)


class FakeHiveSha1Tests(SimpleTestCase):
    def test_inventory_file_sha1_edges_and_partial_flag(self):
        hive = FakeHive()
        hive.ensure_key(
            r"Root\InventoryApplicationFile\good.exe|hash",
            last_write=_utc(2021, 1, 1),
            values={
                "Name": "good.exe",
                "LowerCaseLongPath": r"c:\tools\good.exe",
                "FileId": "000075c5a97f521f760e32a4a9639a653eed862e9c61",
                "Size": 100,
                "Publisher": "Contoso",
                "ProductVersion": "1.0",
                "LinkDate": "01/10/1997 22:26:24",
            },
        )
        hive.ensure_key(
            r"Root\InventoryApplicationFile\big.exe|hash",
            last_write=_utc(2021, 1, 2),
            values={
                "Name": "big.exe",
                "LowerCaseLongPath": r"c:\tools\big.exe",
                "FileId": "82274eef0911a948f91425f5e5b0e730517fe75e",
                "Size": SHA1_PARTIAL_FILE_SIZE + 1,
            },
        )
        hive.ensure_key(
            r"Root\InventoryApplicationFile\bad.exe|hash",
            last_write=_utc(2021, 1, 3),
            values={
                "Name": "bad.exe",
                "LowerCaseLongPath": r"c:\tools\bad.exe",
                "FileId": "not-a-hash",
            },
        )

        docs, counters = decode_amcache(hive, case_name="contoso", system_name="WS-01")
        files = [d for d in docs if d["unmapped"]["entry_kind"] == "inventory_application_file"]
        self.assertEqual(len(files), 3)
        self.assertEqual(counters.amcache_files, 3)
        self.assertEqual(counters.amcache_bad_file_id, 1)

        by_name = {d["file"]["name"]: d for d in files}
        good = by_name["good.exe"]
        self.assertEqual(
            good["file"]["hashes"][0]["value"],
            "75c5a97f521f760e32a4a9639a653eed862e9c61",
        )
        self.assertEqual(
            good["unmapped"]["file_id_raw"],
            "000075c5a97f521f760e32a4a9639a653eed862e9c61",
        )
        self.assertEqual(good["unmapped"]["link_date"], "1997-01-10T22:26:24Z")
        self.assertNotEqual(good["time"], None)
        # link_date must never be used as time
        link_ms = int(
            datetime(1997, 1, 10, 22, 26, 24, tzinfo=timezone.utc).timestamp() * 1000
        )
        self.assertNotEqual(good["time"], link_ms)

        big = by_name["big.exe"]
        self.assertTrue(big["unmapped"].get("sha1_partial_file"))
        self.assertEqual(
            big["file"]["hashes"][0]["value"],
            "82274eef0911a948f91425f5e5b0e730517fe75e",
        )

        bad = by_name["bad.exe"]
        self.assertNotIn("hashes", bad["file"])
        self.assertEqual(bad["unmapped"]["file_id_raw"], "not-a-hash")

    def test_empty_file_id_on_hive_keeps_raw_and_counts(self):
        hive = FakeHive()
        hive.ensure_key(
            r"Root\InventoryApplicationFile\empty.exe|hash",
            last_write=_utc(2021, 1, 4),
            values={
                "Name": "empty.exe",
                "LowerCaseLongPath": r"c:\tools\empty.exe",
                "FileId": "",
            },
        )
        docs, counters = decode_amcache(hive)
        self.assertEqual(counters.amcache_files, 1)
        self.assertEqual(counters.amcache_bad_file_id, 1)
        self.assertNotIn("hashes", docs[0]["file"])
        self.assertEqual(docs[0]["unmapped"]["file_id_raw"], "")


class ProgramIdResolutionTests(SimpleTestCase):
    def test_program_id_hit_and_miss(self):
        hive = FakeHive()
        program_id = "0000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        hive.ensure_key(
            rf"Root\InventoryApplication\{program_id}",
            last_write=_utc(2021, 2, 1),
            values={
                "Name": "Contoso Tools",
                "Publisher": "Contoso Ltd",
                "Version": "3.2",
                "ProgramId": program_id,
                "UserSid": "S-1-5-21-111-222-333-1001",
            },
        )
        hive.ensure_key(
            r"Root\InventoryApplicationFile\hit.exe|h",
            last_write=_utc(2021, 2, 2),
            values={
                "Name": "hit.exe",
                "LowerCaseLongPath": r"c:\program files\contoso\hit.exe",
                "ProgramId": program_id,
                "FileId": "0000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            },
        )
        hive.ensure_key(
            r"Root\InventoryApplicationFile\miss.exe|h",
            last_write=_utc(2021, 2, 3),
            values={
                "Name": "miss.exe",
                "LowerCaseLongPath": r"c:\temp\miss.exe",
                "ProgramId": "0000ffffffffffffffffffffffffffffffffffffffff",
                "FileId": "0000bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            },
        )

        docs, counters = decode_amcache(hive, system_name="WS-01")
        self.assertEqual(counters.amcache_programs, 1)
        self.assertEqual(counters.amcache_files, 2)

        programs = [d for d in docs if d["class_uid"] == 5020]
        self.assertEqual(programs[0]["package"]["name"], "Contoso Tools")
        self.assertEqual(programs[0]["unmapped"]["user_sid"], "S-1-5-21-111-222-333-1001")

        files = {d["file"]["name"]: d for d in docs if d["class_uid"] == 5007}
        self.assertEqual(files["hit.exe"]["unmapped"]["program_name"], "Contoso Tools")
        self.assertEqual(
            files["hit.exe"]["unmapped"]["program_publisher"], "Contoso Ltd"
        )
        self.assertNotIn("program_name", files["miss.exe"]["unmapped"])


class MissingValuesTests(SimpleTestCase):
    def test_missing_values_still_emit_doc(self):
        hive = FakeHive()
        hive.ensure_key(
            r"Root\InventoryApplicationFile\sparse|x",
            last_write=_utc(2020, 5, 5),
            values={},
        )
        docs, counters = decode_amcache(hive)
        self.assertEqual(counters.amcache_files, 1)
        self.assertEqual(len(docs), 1)
        self.assertEqual(docs[0]["class_uid"], 5007)
        self.assertEqual(docs[0]["file"]["type_id"], 1)
        self.assertNotIn("hashes", docs[0]["file"])


class LegacyFormatTests(SimpleTestCase):
    def test_legacy_f_epoch_and_neutral_time_fields(self):
        hive = FakeHive()
        # 1997-01-10 22:26:24 UTC
        link_epoch = 852935184
        filetime_mod = 132513696000000000  # arbitrary FILETIME-ish
        hive.ensure_key(
            r"Root\Programs\ProgA",
            last_write=_utc(2015, 3, 1),
            values={
                "0": "FileInsight - File analysis tool",
                "1": "2.1",
                "2": "McAfee Inc.",
            },
        )
        hive.ensure_key(
            r"Root\File\volume1\1000000000001",
            last_write=_utc(2015, 3, 2, 12, 0, 0),
            values={
                "15": r"c:\users\alice\downloads\idafree50.tmp",
                "101": "000082274eef0911a948f91425f5e5b0e730517fe75e",
                "100": "ProgA",
                "0": "IDA",
                "1": "Hex-Rays",
                "5": "5.0",
                "6": 1234,
                "c": "tmp",
                "f": link_epoch,
                "11": filetime_mod,
                "12": filetime_mod,
                "17": filetime_mod,
            },
        )

        docs, counters = decode_amcache(hive, system_name="WS-01")
        self.assertEqual(counters.amcache_programs, 1)
        self.assertEqual(counters.amcache_files, 1)

        program = next(d for d in docs if d["unmapped"]["entry_kind"] == "legacy_program")
        self.assertEqual(program["package"]["vendor_name"], "McAfee Inc.")
        self.assertEqual(program["unmapped"]["format"], "legacy")

        file_doc = next(d for d in docs if d["unmapped"]["entry_kind"] == "legacy_file")
        self.assertEqual(
            file_doc["file"]["hashes"][0]["value"],
            "82274eef0911a948f91425f5e5b0e730517fe75e",
        )
        self.assertEqual(file_doc["unmapped"]["link_date"], "1997-01-10T22:26:24Z")
        self.assertEqual(file_doc["unmapped"]["program_name"], "FileInsight - File analysis tool")
        self.assertIn("legacy_time_11", file_doc["unmapped"])
        self.assertIn("legacy_time_12", file_doc["unmapped"])
        self.assertIn("legacy_time_17", file_doc["unmapped"])
        expected_time = int(_utc(2015, 3, 2, 12, 0, 0).timestamp() * 1000)
        self.assertEqual(file_doc["time"], expected_time)
        # install/link never become time
        self.assertNotEqual(
            file_doc["time"],
            int(datetime(1997, 1, 10, 22, 26, 24, tzinfo=timezone.utc).timestamp() * 1000),
        )


class MixedFormatTests(SimpleTestCase):
    def test_both_formats_in_one_hive(self):
        hive = FakeHive()
        hive.ensure_key(
            r"Root\InventoryApplication\InvProg",
            last_write=_utc(2022, 1, 1),
            values={"Name": "Inv Prog", "Publisher": "Contoso", "ProgramId": "InvProg"},
        )
        hive.ensure_key(
            r"Root\InventoryApplicationFile\inv.exe|x",
            last_write=_utc(2022, 1, 2),
            values={
                "Name": "inv.exe",
                "LowerCaseLongPath": r"c:\inv.exe",
                "FileId": "0000cccccccccccccccccccccccccccccccccccccccc",
                "ProgramId": "InvProg",
            },
        )
        hive.ensure_key(
            r"Root\Programs\LegProg",
            last_write=_utc(2014, 1, 1),
            values={"0": "Legacy Prog", "2": "Fabrikam"},
        )
        hive.ensure_key(
            r"Root\File\vol\abc0000def",
            last_write=_utc(2014, 1, 2),
            values={
                "15": r"c:\legacy.exe",
                "101": "0000dddddddddddddddddddddddddddddddddddddddd",
                "100": "LegProg",
            },
        )

        docs, counters = decode_amcache(hive)
        self.assertEqual(counters.amcache_files, 2)
        self.assertEqual(counters.amcache_programs, 2)
        formats = {d["unmapped"]["format"] for d in docs}
        self.assertEqual(formats, {"inventory", "legacy"})


class EmptyRootTests(SimpleTestCase):
    def test_empty_root_yields_nothing(self):
        hive = FakeHive()
        docs, counters = decode_amcache(hive)
        self.assertEqual(docs, [])
        self.assertEqual(counters.as_dict(), AmcacheCounters().as_dict())

    def test_missing_root_key(self):
        class EmptyAccess:
            def open_key(self, path: str):
                return None

            def list_subkeys(self, key):
                return []

            def read_values(self, key):
                return {}

            def key_last_write(self, key):
                return None

            def key_path(self, key):
                return ""

        docs, counters = decode_amcache(EmptyAccess())
        self.assertEqual(docs, [])
        self.assertEqual(counters.amcache_files, 0)


class SemanticsGuardTests(SimpleTestCase):
    def test_no_forbidden_field_names(self):
        hive = FakeHive()
        hive.ensure_key(
            r"Root\InventoryApplicationFile\x|y",
            last_write=_utc(2021, 1, 1),
            values={
                "Name": "x.exe",
                "LowerCaseLongPath": r"c:\x.exe",
                "FileId": "0000eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                "LinkDate": "04/07/2014 15:18:49",
                "InstallDate": "04/08/2014 10:00:00",
            },
        )
        hive.ensure_key(
            r"Root\File\v\1",
            last_write=_utc(2014, 1, 1),
            values={"15": r"c:\y.exe", "f": 1396883929, "11": 130000000000000000},
        )
        docs, _ = decode_amcache(hive)
        blob = _json_blob(docs)
        for banned in FORBIDDEN_NAMES:
            self.assertNotIn(f'"{banned}"', blob)
            self.assertNotIn(f"'{banned}'", blob)
        for doc in docs:
            if "link_date" in doc.get("unmapped", {}):
                self.assertNotEqual(doc.get("time"), None)
                # Ensure time is key last-write path, not link/install
                self.assertIn("key_last_write", doc["unmapped"])


class LinkDateParseTests(SimpleTestCase):
    def test_parse_link_date_string(self):
        iso, raw = parse_link_date_string("01/10/1997 22:26:24")
        self.assertEqual(iso, "1997-01-10T22:26:24Z")
        self.assertEqual(raw, "01/10/1997 22:26:24")

    def test_parse_posix_seconds(self):
        self.assertEqual(parse_posix_seconds(852935184), "1997-01-10T22:26:24Z")


class DocOrderAndDeviceTests(SimpleTestCase):
    def test_a5_key_order_and_device(self):
        hive = FakeHive()
        hive.ensure_key(
            r"Root\InventoryApplicationFile\ordered|x",
            last_write=_utc(2021, 6, 1, 8, 30, 0),
            values={
                "Name": "ordered.exe",
                "LowerCaseLongPath": r"c:\windows\system32\ordered.exe",
                "FileId": "0000ffffffffffffffffffffffffffffffffffffffff",
                "Size": 10,
            },
        )
        docs, _ = decode_amcache(hive, case_name="contoso", system_name="WS-01")
        doc = docs[0]
        keys = list(doc.keys())
        self.assertLess(keys.index("class_uid"), keys.index("file"))
        self.assertLess(keys.index("file"), keys.index("device"))
        self.assertLess(keys.index("device"), keys.index("time"))
        self.assertLess(keys.index("time"), keys.index("unmapped"))
        self.assertEqual(doc["device"]["name"], "WS-01")
        self.assertEqual(doc["device"]["hostname"], "WS-01")
        self.assertEqual(doc["type"], "amcache")
        self.assertEqual(doc["case_name"], "contoso")


class YarpAdapterSmokeTests(SimpleTestCase):
    def test_adapter_delegates_to_find_key(self):
        class FakeYarpKey:
            def __init__(self):
                self._subs = []

            def name(self):
                return "child"

            def subkeys(self):
                return []

            def values(self):
                return []

            def last_written_timestamp(self):
                return _utc(2020, 1, 1)

            def path(self):
                return r"Root\InventoryApplicationFile"

        class FakeYarpHive:
            def find_key(self, path: str):
                if path.endswith("InventoryApplicationFile"):
                    return FakeYarpKey()
                return None

        adapter = YarpHiveAdapter(FakeYarpHive())
        key = adapter.open_key(r"Root\InventoryApplicationFile")
        self.assertIsNotNone(key)
        self.assertEqual(adapter.key_path(key), r"Root\InventoryApplicationFile")
        self.assertEqual(list(adapter.list_subkeys(key)), [])
        self.assertEqual(adapter.read_values(key), {})


class LazyIterTests(SimpleTestCase):
    def test_iter_amcache_yields_before_full_materialization(self):
        hive = FakeHive()
        hive.ensure_key(
            r"Root\InventoryApplicationFile\one.exe|a",
            last_write=_utc(2021, 1, 1),
            values={"Name": "one.exe", "LowerCaseLongPath": r"c:\one.exe"},
        )
        hive.ensure_key(
            r"Root\InventoryApplicationFile\two.exe|b",
            last_write=_utc(2021, 1, 2),
            values={"Name": "two.exe", "LowerCaseLongPath": r"c:\two.exe"},
        )
        counters = AmcacheCounters()
        it = iter_amcache(hive, counters=counters)
        first = next(it)
        self.assertEqual(first["file"]["name"], "one.exe")
        self.assertEqual(counters.amcache_files, 1)
        rest = list(it)
        self.assertEqual(len(rest), 1)
        self.assertEqual(counters.amcache_files, 2)


class SampleAndValidatorTests(SimpleTestCase):
    def test_samples_use_placeholders_only(self):
        for path in SAMPLES.glob("*.json"):
            text = path.read_text(encoding="utf-8")
            self.assertIn("WS-01", text)
            self.assertIn("contoso", text.lower())
            for banned in FORBIDDEN_NAMES:
                self.assertNotIn(banned, text)

    def test_validate_amcache_ocsf_no_api(self):
        script = PACKAGE / "validate_amcache_ocsf.py"
        result = subprocess.run(
            [sys.executable, str(script), "--no-api"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            result.returncode,
            0,
            msg=f"stdout={result.stdout}\nstderr={result.stderr}",
        )
