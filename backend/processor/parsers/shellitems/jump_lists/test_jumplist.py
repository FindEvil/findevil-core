"""Unit tests for Jump List parsers (synthetic fixtures only)."""

from __future__ import annotations

import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from django.test import SimpleTestCase

from processor.parsers.document_id import hashed_document_id
from processor.parsers.shellitems.jump_lists.app_ids import lookup_app_name
from processor.parsers.shellitems.jump_lists.jumplist import (
    CATEGORY_CUSTOM,
    CATEGORY_KNOWN,
    CATEGORY_TASKS,
    JumpListParseError,
    build_automatic_destinations_bytes,
    build_custom_destinations_bytes,
    build_destlist_entry_bytes,
    build_destlist_stream,
    build_ole_cfb,
    ensure_lnk_terminal,
    entry_stream_name,
    extract_app_id,
    measure_lnk_blob,
    parse_automatic_destinations_bytes,
    parse_custom_destinations_bytes,
    parse_custom_destinations_file,
    parse_destlist_entry,
    parse_destlist_stream,
    stable_entry_number_from_stream_name,
)
from processor.parsers.shellitems.jump_lists.jumplist2es import (
    JumpListParser,
    build_command,
)
from processor.parsers.shellitems.lnk_files.lnk import filetime_to_unix_ms
from processor.parsers.shellitems.lnk_files.test_lnk import build_minimal_lnk
from processor.parsers.stream_index import run_command

GOLDEN_LNK = (
    Path(__file__).resolve().parents[3] / "testdata" / "routing_golden" / "lnk_shelllink.bin"
)

# Public AppIDs from Eric Zimmerman JumpList AppIDs.txt (MIT, pinned snapshot).
KNOWN_APP_ID = "1b4dd67f29cb1962"
KNOWN_APP_NAME = "Windows Explorer Pinned and Recent."
# Upstream stores Chrome without a leading zero; filenames use 16 hex digits.
SHORT_CHROME_APP_ID = "6da48f37c95d6e1"
PADDED_CHROME_APP_ID = "06da48f37c95d6e1"
CHROME_APP_NAME = "Google Chrome"
UNKNOWN_APP_ID = "ffffffffffffffff"


class AppIdHelperTest(SimpleTestCase):
    def test_extract_app_id_from_custom_name(self) -> None:
        path = (
            r"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Recent\\"
            r"CustomDestinations\1b4dd67f29bb3140.customDestinations-ms"
        )
        self.assertEqual(extract_app_id(path), "1b4dd67f29bb3140")

    def test_extract_app_id_missing(self) -> None:
        self.assertIsNone(extract_app_id(r"C:\temp\not_a_jumplist.bin"))


class AppIdTableTest(SimpleTestCase):
    def test_known_app_id_maps_to_name(self) -> None:
        self.assertEqual(lookup_app_name(KNOWN_APP_ID), KNOWN_APP_NAME)
        self.assertEqual(lookup_app_name(KNOWN_APP_ID.upper()), KNOWN_APP_NAME)

    def test_short_app_id_matches_zero_padded_filename_id(self) -> None:
        self.assertEqual(lookup_app_name(SHORT_CHROME_APP_ID), CHROME_APP_NAME)
        self.assertEqual(lookup_app_name(PADDED_CHROME_APP_ID), CHROME_APP_NAME)
        self.assertEqual(lookup_app_name(PADDED_CHROME_APP_ID.upper()), CHROME_APP_NAME)

    def test_unknown_app_id_returns_none(self) -> None:
        self.assertIsNone(lookup_app_name(UNKNOWN_APP_ID))
        self.assertIsNone(lookup_app_name(None))
        self.assertIsNone(lookup_app_name(""))

    def test_custom_destinations_fills_app_name_for_known_id(self) -> None:
        rich = build_minimal_lnk(
            local_path=r"C:\Users\alice\Documents\budget.xlsx",
            relative_path=r"..\Documents\budget.xlsx",
            working_dir=r"C:\Users\alice\Documents",
        )
        payload = build_custom_destinations_bytes(
            [
                {
                    "type": CATEGORY_CUSTOM,
                    "name": "Recent projects",
                    "lnk_blobs": [rich],
                }
            ]
        )
        source = (
            r"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Recent\\"
            rf"CustomDestinations\{KNOWN_APP_ID}.customDestinations-ms"
        )
        records = parse_custom_destinations_bytes(payload, source_path=source)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["unmapped"]["app_id"], KNOWN_APP_ID)
        self.assertEqual(records[0]["unmapped"]["app_name"], KNOWN_APP_NAME)

    def test_automatic_destinations_fills_app_name_for_known_id(self) -> None:
        lnk = build_minimal_lnk(local_path=r"C:\Users\alice\Documents\budget.xlsx")
        entries = [
            build_destlist_entry_bytes(
                version=3,
                entry_number=1,
                path=r"C:\Users\alice\Documents\budget.xlsx",
                hostname="WS-01",
                last_access_filetime=_DESTLIST_FT,
                access_count=2,
                pinned=False,
            )
        ]
        destlist = build_destlist_stream(entries, version=3, pinned_count=0)
        payload = build_automatic_destinations_bytes(destlist=destlist, lnk_streams={"1": lnk})
        source = (
            r"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Recent\\"
            rf"AutomaticDestinations\{KNOWN_APP_ID}.automaticDestinations-ms"
        )
        records = parse_automatic_destinations_bytes(payload, source_path=source)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["unmapped"]["app_id"], KNOWN_APP_ID)
        self.assertEqual(records[0]["unmapped"]["app_name"], KNOWN_APP_NAME)

    def test_unknown_app_id_keeps_id_and_null_name_on_custom(self) -> None:
        rich = build_minimal_lnk()
        payload = build_custom_destinations_bytes(
            [
                {
                    "type": CATEGORY_CUSTOM,
                    "name": "Docs",
                    "lnk_blobs": [rich],
                }
            ]
        )
        source = (
            r"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Recent\\"
            rf"CustomDestinations\{UNKNOWN_APP_ID}.customDestinations-ms"
        )
        records = parse_custom_destinations_bytes(payload, source_path=source)
        self.assertEqual(records[0]["unmapped"]["app_id"], UNKNOWN_APP_ID)
        self.assertIsNone(records[0]["unmapped"]["app_name"])

    def test_unknown_app_id_keeps_id_and_null_name_on_automatic(self) -> None:
        lnk = build_minimal_lnk(local_path=r"C:\Users\alice\Documents\budget.xlsx")
        entries = [
            build_destlist_entry_bytes(
                version=3,
                entry_number=1,
                path=r"C:\Users\alice\Documents\budget.xlsx",
                hostname="WS-01",
                last_access_filetime=_DESTLIST_FT,
                access_count=1,
                pinned=False,
            )
        ]
        destlist = build_destlist_stream(entries, version=3, pinned_count=0)
        payload = build_automatic_destinations_bytes(destlist=destlist, lnk_streams={"1": lnk})
        source = (
            r"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Recent\\"
            rf"AutomaticDestinations\{UNKNOWN_APP_ID}.automaticDestinations-ms"
        )
        records = parse_automatic_destinations_bytes(payload, source_path=source)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["unmapped"]["app_id"], UNKNOWN_APP_ID)
        self.assertIsNone(records[0]["unmapped"]["app_name"])

    def test_padded_short_app_id_fills_name_on_automatic(self) -> None:
        lnk = build_minimal_lnk(local_path=r"C:\Users\alice\Documents\budget.xlsx")
        entries = [
            build_destlist_entry_bytes(
                version=3,
                entry_number=1,
                path=r"C:\Users\alice\Documents\budget.xlsx",
                hostname="WS-01",
                last_access_filetime=_DESTLIST_FT,
                access_count=1,
                pinned=False,
            )
        ]
        destlist = build_destlist_stream(entries, version=3, pinned_count=0)
        payload = build_automatic_destinations_bytes(destlist=destlist, lnk_streams={"1": lnk})
        source = (
            r"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Recent\\"
            rf"AutomaticDestinations\{PADDED_CHROME_APP_ID}.automaticDestinations-ms"
        )
        records = parse_automatic_destinations_bytes(payload, source_path=source)
        self.assertEqual(records[0]["unmapped"]["app_id"], PADDED_CHROME_APP_ID)
        self.assertEqual(records[0]["unmapped"]["app_name"], CHROME_APP_NAME)


class MeasureLnkBlobTest(SimpleTestCase):
    def test_measure_matches_minimal_lnk(self) -> None:
        blob = build_minimal_lnk()
        self.assertEqual(measure_lnk_blob(blob, 0), len(blob))

    def test_golden_header_plus_terminal(self) -> None:
        raw = GOLDEN_LNK.read_bytes()
        with_term = ensure_lnk_terminal(raw)
        self.assertEqual(measure_lnk_blob(with_term, 0), len(with_term))


class CustomDestinationsParserTest(SimpleTestCase):
    def _source_path(self, tmp: str) -> str:
        return str(
            Path(tmp)
            / "Users"
            / "alice"
            / "AppData"
            / "Roaming"
            / "Microsoft"
            / "Windows"
            / "Recent"
            / "CustomDestinations"
            / "1b4dd67f29bb3140.customDestinations-ms"
        )

    def test_synthetic_from_golden_emits_one_record_per_lnk_with_category(self) -> None:
        golden = ensure_lnk_terminal(GOLDEN_LNK.read_bytes())
        rich = build_minimal_lnk(
            local_path=r"C:\Users\alice\Documents\budget.xlsx",
            relative_path=r"..\Documents\budget.xlsx",
            working_dir=r"C:\Users\alice\Documents",
        )
        payload = build_custom_destinations_bytes(
            [
                {
                    "type": CATEGORY_CUSTOM,
                    "name": "Recent projects",
                    "lnk_blobs": [golden, rich],
                },
                {"type": CATEGORY_KNOWN, "known_id": 2},
                {
                    "type": CATEGORY_TASKS,
                    "lnk_blobs": [build_minimal_lnk(arguments="--new-window")],
                },
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = self._source_path(tmp)
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            Path(path).write_bytes(payload)
            records = parse_custom_destinations_file(path)

        self.assertEqual(len(records), 3)
        self.assertEqual(records[0]["unmapped"]["category"], "Recent projects")
        self.assertEqual(records[0]["unmapped"]["category_type"], CATEGORY_CUSTOM)
        self.assertEqual(records[0]["unmapped"]["jumplist_type"], "custom")
        self.assertEqual(records[0]["unmapped"]["app_id"], "1b4dd67f29bb3140")
        self.assertIsNone(records[0]["unmapped"]["app_name"])
        self.assertIsNone(records[0]["unmapped"]["access_count"])
        self.assertIsNone(records[0]["unmapped"]["pinned"])
        self.assertEqual(records[0]["unmapped"]["entry_number"], 0)
        self.assertEqual(records[1]["unmapped"]["entry_number"], 1)
        self.assertEqual(records[1]["file"]["name"], "budget.xlsx")
        self.assertEqual(records[2]["unmapped"]["category"], "Tasks")
        self.assertTrue(records[2]["unmapped"]["pinned"])
        self.assertEqual(records[0]["actor"]["user"]["name"], "alice")
        self.assertEqual(records[0]["class_uid"], 1001)
        self.assertEqual(records[0]["activity_id"], 14)

    def test_truncated_file_warns_and_does_not_crash(self) -> None:
        rich = build_minimal_lnk()
        full = build_custom_destinations_bytes(
            [
                {
                    "type": CATEGORY_CUSTOM,
                    "name": "Docs",
                    "lnk_blobs": [rich],
                }
            ]
        )
        # Truncate mid-category (after header + type + partial name).
        truncated = full[:20]
        records = parse_custom_destinations_bytes(
            truncated,
            source_path=(
                r"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Recent\\"
                r"CustomDestinations\aaaaaaaaaaaaaaaa.customDestinations-ms"
            ),
        )
        self.assertEqual(records, [])

        # Truncate after a complete first LNK but before footer — still returns
        # the recovered record without raising.
        header_and_one = build_custom_destinations_bytes(
            [
                {
                    "type": CATEGORY_CUSTOM,
                    "name": "Docs",
                    "lnk_blobs": [rich, rich],
                }
            ]
        )
        # Cut before the second shell-object CLSID finishes.
        cut = len(header_and_one) - 40
        partial = header_and_one[:cut]
        recovered = parse_custom_destinations_bytes(
            partial,
            source_path=(
                r"C:\Users\bob\AppData\Roaming\Microsoft\Windows\Recent\\"
                r"CustomDestinations\bbbbbbbbbbbbbbbb.customDestinations-ms"
            ),
        )
        self.assertGreaterEqual(len(recovered), 1)
        self.assertEqual(recovered[0]["unmapped"]["category"], "Docs")

    def test_too_small_raises(self) -> None:
        with self.assertRaises(JumpListParseError):
            parse_custom_destinations_bytes(b"\x00\x01\x02")

    def test_document_ids_are_deterministic(self) -> None:
        blob = build_minimal_lnk()
        payload = build_custom_destinations_bytes(
            [
                {
                    "type": CATEGORY_CUSTOM,
                    "name": "Pinned",
                    "lnk_blobs": [blob],
                }
            ]
        )
        source = (
            r"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Recent\\"
            r"CustomDestinations\cccccccccccccccc.customDestinations-ms"
        )
        records = parse_custom_destinations_bytes(payload, source_path=source)
        self.assertEqual(len(records), 1)
        parser = JumpListParser()
        id1 = parser.jumplist_document_id("Acme", "WS-01", records[0])
        id2 = parser.jumplist_document_id("Acme", "WS-01", records[0])
        self.assertEqual(id1, id2)
        unmapped = records[0]["unmapped"]
        expected = hashed_document_id(
            "Acme",
            "WS-01",
            unmapped.get("source_path") or "",
            unmapped.get("jumplist_type") or "",
            unmapped.get("entry_number"),
            unmapped.get("content_sha256") or "",
            (records[0].get("file") or {}).get("path") or "",
        )
        self.assertEqual(id1, expected)

    def test_prepare_actions_sets_host_and_type(self) -> None:
        blob = build_minimal_lnk()
        payload = build_custom_destinations_bytes(
            [
                {
                    "type": CATEGORY_CUSTOM,
                    "name": "Recent projects",
                    "lnk_blobs": [blob],
                }
            ]
        )
        source = (
            r"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Recent\\"
            r"CustomDestinations\dddddddddddddddd.customDestinations-ms"
        )
        records = parse_custom_destinations_bytes(payload, source_path=source)
        line = json.dumps(records[0])
        parser = JumpListParser()
        actions = parser.prepare_actions(line, "Acme", "WS-01")
        self.assertEqual(len(actions), 1)
        src = actions[0]["_source"]
        self.assertEqual(src["type"], "jumplist")
        self.assertEqual(src["system_name"], "WS-01")
        self.assertEqual(src["case_name"], "Acme")
        self.assertIn("_id", actions[0])

    def test_footer_bytes_present(self) -> None:
        payload = build_custom_destinations_bytes([{"type": CATEGORY_KNOWN, "known_id": 1}])
        self.assertTrue(payload.endswith(struct.pack("<I", 0xBABFFBAB)))


# DestList last-access FILETIME used across automatic destinations tests.
_DESTLIST_FT = 133_512_345_678_901_234
_DESTLIST_PATH = r"C:\Users\alice\Documents\budget.xlsx"
_DESTLIST_HOST = "WS-01"


class DestListDecoderTest(SimpleTestCase):
    def test_v1_entry_decoder(self) -> None:
        entry_bytes = build_destlist_entry_bytes(
            version=1,
            entry_number=1,
            path=_DESTLIST_PATH,
            hostname=_DESTLIST_HOST,
            last_access_filetime=_DESTLIST_FT,
            access_count=7,
            pinned=False,
        )
        entry, next_off = parse_destlist_entry(entry_bytes, 0, 1)
        self.assertEqual(next_off, len(entry_bytes))
        self.assertEqual(entry["entry_number"], 1)
        self.assertEqual(entry["path"], _DESTLIST_PATH)
        self.assertEqual(entry["hostname"], _DESTLIST_HOST)
        self.assertEqual(entry["access_count"], 7)
        self.assertFalse(entry["pinned"])
        self.assertEqual(entry["last_access_ms"], filetime_to_unix_ms(_DESTLIST_FT))
        self.assertEqual(entry["stream_name"], "1")

    def test_v2_v3_v4_entry_decoder(self) -> None:
        # libyal: v2+ share the extended DestList entry layout.
        for version in (2, 3, 4):
            with self.subTest(version=version):
                entry_bytes = build_destlist_entry_bytes(
                    version=version,
                    entry_number=10,
                    path=_DESTLIST_PATH,
                    hostname=_DESTLIST_HOST,
                    last_access_filetime=_DESTLIST_FT,
                    access_count=4,
                    pinned=True,
                )
                entry, next_off = parse_destlist_entry(entry_bytes, 0, version)
                self.assertEqual(next_off, len(entry_bytes))
                self.assertEqual(entry["entry_number"], 10)
                self.assertEqual(entry["stream_name"], "a")
                self.assertEqual(entry["access_count"], 4)
                self.assertTrue(entry["pinned"])
                self.assertEqual(entry["path"], _DESTLIST_PATH)

    def test_unknown_version_warns_without_entries(self) -> None:
        warnings: list[str] = []
        header = bytearray(32)
        struct.pack_into("<I", header, 0, 99)
        struct.pack_into("<I", header, 4, 1)
        parsed_header, entries = parse_destlist_stream(bytes(header), warnings=warnings)
        self.assertEqual(parsed_header["version"], 99)
        self.assertEqual(entries, [])
        self.assertTrue(any("unknown_destlist_version_99" in w for w in warnings))


class AutomaticDestinationsParserTest(SimpleTestCase):
    def _source_path(self, tmp: str) -> str:
        return str(
            Path(tmp)
            / "Users"
            / "alice"
            / "AppData"
            / "Roaming"
            / "Microsoft"
            / "Windows"
            / "Recent"
            / "AutomaticDestinations"
            / "1b4dd67f29bb3140.automaticDestinations-ms"
        )

    def _build_fixture(
        self,
        *,
        version: int = 3,
        with_orphan_destlist: bool = False,
        with_orphan_lnk: bool = False,
    ) -> bytes:
        lnk = build_minimal_lnk(
            local_path=_DESTLIST_PATH,
            relative_path=r"..\Documents\budget.xlsx",
            working_dir=r"C:\Users\alice\Documents",
        )
        entries = [
            build_destlist_entry_bytes(
                version=version,
                entry_number=1,
                path=_DESTLIST_PATH,
                hostname=_DESTLIST_HOST,
                last_access_filetime=_DESTLIST_FT,
                access_count=5,
                pinned=True,
            )
        ]
        streams = {"1": lnk}
        if with_orphan_destlist:
            entries.append(
                build_destlist_entry_bytes(
                    version=version,
                    entry_number=2,
                    path=r"C:\Users\alice\Documents\missing.docx",
                    hostname=_DESTLIST_HOST,
                    last_access_filetime=_DESTLIST_FT,
                    access_count=1,
                    pinned=False,
                )
            )
        if with_orphan_lnk:
            streams["3"] = build_minimal_lnk(local_path=r"C:\Users\alice\Documents\orphan.txt")
        destlist = build_destlist_stream(entries, version=version, pinned_count=1)
        return build_automatic_destinations_bytes(destlist=destlist, lnk_streams=streams)

    def test_fixture_one_record_per_destlist_entry(self) -> None:
        expected_time = filetime_to_unix_ms(_DESTLIST_FT)
        payload = self._build_fixture(version=3)
        with tempfile.TemporaryDirectory() as tmp:
            path = self._source_path(tmp)
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            Path(path).write_bytes(payload)
            records = parse_automatic_destinations_bytes(payload, source_path=path)

        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record["unmapped"]["jumplist_type"], "automatic")
        self.assertEqual(record["unmapped"]["app_id"], "1b4dd67f29bb3140")
        self.assertIsNone(record["unmapped"]["app_name"])
        self.assertEqual(record["unmapped"]["entry_number"], 1)
        self.assertEqual(record["unmapped"]["access_count"], 5)
        self.assertTrue(record["unmapped"]["pinned"])
        self.assertEqual(record["unmapped"]["destlist_hostname"], _DESTLIST_HOST)
        self.assertEqual(record["unmapped"]["destlist_path"], _DESTLIST_PATH)
        self.assertEqual(record["file"]["name"], "budget.xlsx")
        self.assertEqual(
            record["file"]["path"],
            _DESTLIST_PATH.replace("\\", "/"),
        )
        self.assertEqual(record["time"], expected_time)
        self.assertEqual(record["unmapped"]["timestamp_source"], "destlist_last_access")
        self.assertEqual(record["actor"]["user"]["name"], "alice")
        self.assertEqual(entry_stream_name(1), "1")

    def test_v1_fixture(self) -> None:
        payload = self._build_fixture(version=1)
        records = parse_automatic_destinations_bytes(
            payload,
            source_path=(
                r"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Recent\\"
                r"AutomaticDestinations\aaaaaaaaaaaaaaaa.automaticDestinations-ms"
            ),
        )
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["unmapped"]["access_count"], 5)
        self.assertTrue(records[0]["unmapped"]["pinned"])
        self.assertEqual(records[0]["unmapped"]["destlist_path"], _DESTLIST_PATH)
        self.assertEqual(
            records[0]["file"]["path"],
            _DESTLIST_PATH.replace("\\", "/"),
        )

    def test_v2_fixture(self) -> None:
        payload = self._build_fixture(version=2)
        records = parse_automatic_destinations_bytes(
            payload,
            source_path=(
                r"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Recent\\"
                r"AutomaticDestinations\dddddddddddddddd.automaticDestinations-ms"
            ),
        )
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["unmapped"]["access_count"], 5)
        self.assertTrue(records[0]["unmapped"]["pinned"])
        self.assertEqual(records[0]["unmapped"]["destlist_path"], _DESTLIST_PATH)
        self.assertEqual(
            records[0]["file"]["path"],
            _DESTLIST_PATH.replace("\\", "/"),
        )

    def test_orphans_emit_with_warning(self) -> None:
        payload = self._build_fixture(version=3, with_orphan_destlist=True, with_orphan_lnk=True)
        records = parse_automatic_destinations_bytes(
            payload,
            source_path=(
                r"C:\Users\bob\AppData\Roaming\Microsoft\Windows\Recent\\"
                r"AutomaticDestinations\bbbbbbbbbbbbbbbb.automaticDestinations-ms"
            ),
        )
        self.assertEqual(len(records), 3)
        warnings = []
        for record in records:
            warnings.extend(record["unmapped"].get("parse_warnings") or [])
        self.assertTrue(any("orphan_destlist_entry_2" in w for w in warnings))
        self.assertTrue(any("orphan_lnk_stream_3" in w for w in warnings))
        orphan_dest = next(r for r in records if r["unmapped"]["entry_number"] == 2)
        self.assertIn("missing.docx", orphan_dest["unmapped"].get("destlist_path", ""))

    def test_document_ids_deterministic_across_reparses(self) -> None:
        payload = self._build_fixture(version=3)
        source = (
            r"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Recent\\"
            r"AutomaticDestinations\cccccccccccccccc.automaticDestinations-ms"
        )
        first = parse_automatic_destinations_bytes(payload, source_path=source)
        second = parse_automatic_destinations_bytes(payload, source_path=source)
        self.assertEqual(len(first), 1)
        parser = JumpListParser()
        id1 = parser.jumplist_document_id("Acme", "WS-01", first[0])
        id2 = parser.jumplist_document_id("Acme", "WS-01", second[0])
        self.assertEqual(id1, id2)
        expected = hashed_document_id(
            "Acme",
            "WS-01",
            first[0]["unmapped"].get("source_path") or "",
            first[0]["unmapped"].get("jumplist_type") or "",
            first[0]["unmapped"].get("entry_number"),
            first[0]["unmapped"].get("content_sha256") or "",
            (first[0].get("file") or {}).get("path") or "",
        )
        self.assertEqual(id1, expected)

    def test_not_ole_raises(self) -> None:
        with self.assertRaises(JumpListParseError):
            parse_automatic_destinations_bytes(b"not-an-ole-file")

    def test_stable_entry_number_not_python_hash(self) -> None:
        a = stable_entry_number_from_stream_name("NotHexStream")
        b = stable_entry_number_from_stream_name("NotHexStream")
        self.assertEqual(a, b)
        self.assertNotEqual(a, abs(hash("NotHexStream")) % (10**9))

    def test_oversized_ole_stream_is_skipped_with_warning(self) -> None:
        # Patch a small cap above DestList size so only the huge sibling is skipped.
        destlist = build_destlist_stream(
            [
                build_destlist_entry_bytes(
                    version=3,
                    entry_number=1,
                    path=_DESTLIST_PATH,
                    hostname=_DESTLIST_HOST,
                    last_access_filetime=_DESTLIST_FT,
                    access_count=1,
                    pinned=False,
                )
            ],
            version=3,
        )
        cap = len(destlist) + 32
        huge = b"LNK" + (b"\x00" * (cap + 64))
        payload = build_ole_cfb({"DestList": destlist, "huge": huge})
        with patch(
            "processor.parsers.shellitems.jump_lists.jumplist.MAX_OLE_STREAM_BYTES",
            cap,
        ):
            records = parse_automatic_destinations_bytes(
                payload,
                source_path=(
                    r"C:\Users\alice\AppData\Roaming\Microsoft\Windows\Recent\\"
                    r"AutomaticDestinations\eeeeeeeeeeeeeeee.automaticDestinations-ms"
                ),
            )
        self.assertEqual(len(records), 1)
        warnings: list[str] = []
        for record in records:
            warnings.extend(record["unmapped"].get("parse_warnings") or [])
        self.assertTrue(any("ole_stream_skipped_oversized_huge" in w for w in warnings))
        self.assertTrue(any("orphan_destlist_entry_1" in w for w in warnings))


class JumpListModuleLaunchTest(SimpleTestCase):
    """Regression: launch jumplist as ``python -m`` so relative imports work.

    Spec #489 / ticket #491. Synthetic Jump List bytes only (no binary samples
    in-repo; CI stays offline).
    """

    def _write_custom(self, directory: Path) -> Path:
        lnk = build_minimal_lnk(
            local_path=r"C:\Users\alice\Documents\budget.xlsx",
            relative_path=r"..\Documents\budget.xlsx",
            working_dir=r"C:\Users\alice\Documents",
        )
        payload = build_custom_destinations_bytes(
            [
                {
                    "type": CATEGORY_CUSTOM,
                    "name": "Recent projects",
                    "lnk_blobs": [lnk],
                }
            ]
        )
        path = (
            directory
            / "Users"
            / "alice"
            / "AppData"
            / "Roaming"
            / "Microsoft"
            / "Windows"
            / "Recent"
            / "CustomDestinations"
            / f"{KNOWN_APP_ID}.customDestinations-ms"
        )
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
        return path

    def _write_automatic(self, directory: Path) -> Path:
        lnk = build_minimal_lnk(
            local_path=_DESTLIST_PATH,
            relative_path=r"..\Documents\budget.xlsx",
            working_dir=r"C:\Users\alice\Documents",
        )
        destlist = build_destlist_stream(
            [
                build_destlist_entry_bytes(
                    version=3,
                    entry_number=1,
                    path=_DESTLIST_PATH,
                    hostname=_DESTLIST_HOST,
                    last_access_filetime=_DESTLIST_FT,
                    access_count=5,
                    pinned=True,
                )
            ],
            version=3,
            pinned_count=1,
        )
        payload = build_automatic_destinations_bytes(destlist=destlist, lnk_streams={"1": lnk})
        path = (
            directory
            / "Users"
            / "alice"
            / "AppData"
            / "Roaming"
            / "Microsoft"
            / "Windows"
            / "Recent"
            / "AutomaticDestinations"
            / f"{KNOWN_APP_ID}.automaticDestinations-ms"
        )
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
        return path

    def _run_child(self, input_path: Path, out_path: Path) -> list[dict]:
        cmd, root = build_command(input_path, out_path)
        completed = subprocess.run(cmd, cwd=root, capture_output=True, text=True)
        self.assertEqual(
            completed.returncode,
            0,
            msg=f"stderr={completed.stderr!r} stdout={completed.stdout!r}",
        )
        lines = [ln for ln in out_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertGreaterEqual(len(lines), 1)
        return [json.loads(ln) for ln in lines]

    def test_a_real_child_custom_and_automatic(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            custom_out = base / "custom.jsonl"
            auto_out = base / "auto.jsonl"
            custom_records = self._run_child(self._write_custom(base), custom_out)
            auto_records = self._run_child(self._write_automatic(base), auto_out)
        self.assertEqual(custom_records[0]["unmapped"]["jumplist_type"], "custom")
        self.assertEqual(auto_records[0]["unmapped"]["jumplist_type"], "automatic")

    def test_b_parse_from_other_cwd_with_real_child(self) -> None:
        def fake_es(self, data, case_name, system_name, from_string=False):
            del self, case_name, system_name, from_string
            n = sum(1 for ln in data if ln.strip())
            return True, {"total_records": n, "failed_records": 0}

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            work = base / "other_cwd"
            work.mkdir()
            custom_path = self._write_custom(base)
            auto_path = self._write_automatic(base)
            output_dir = base / "out"
            output_dir.mkdir()

            previous = Path.cwd()
            self.addCleanup(os.chdir, previous)
            os.chdir(work)

            with patch.object(JumpListParser, "process_to_elasticsearch", fake_es):
                parser = JumpListParser()
                custom_result = parser.parse(custom_path, output_dir)
                auto_result = parser.parse(auto_path, output_dir)

        self.assertTrue(custom_result.success)
        self.assertGreater(custom_result.parsed_data["total_records"], 0)
        self.assertTrue(auto_result.success)
        self.assertGreater(auto_result.parsed_data["total_records"], 0)

    def test_c_launch_shape_is_module_with_backend_cwd(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            input_path = self._write_custom(base)
            output_dir = base / "out"
            output_dir.mkdir()

            with (
                patch(
                    "processor.parsers.shellitems.jump_lists.jumplist2es.run_command"
                ) as mock_run,
                patch.object(
                    JumpListParser,
                    "process_to_elasticsearch",
                    return_value=(True, {"total_records": 0, "failed_records": 0}),
                ),
            ):
                JumpListParser().parse(input_path, output_dir)

            mock_run.assert_called_once()
            args, kwargs = mock_run.call_args
            cmd = args[0]
            cwd = kwargs.get("cwd")
            self.assertEqual(
                cmd[1:3],
                ["-m", "processor.parsers.shellitems.jump_lists.jumplist"],
            )
            self.assertIsNotNone(cwd)
            cwd_path = Path(cwd)
            self.assertTrue((cwd_path / "processor" / "__init__.py").exists())

    def test_d_run_command_cwd_reaches_child(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp)
            probe = [
                sys.executable,
                "-c",
                ("import os, sys; sys.exit(0 if os.getcwd() == sys.argv[1] else 1)"),
                str(marker.resolve()),
            ]
            run_command(probe, cwd=marker)
            with self.assertRaises(subprocess.CalledProcessError):
                run_command(probe, cwd=Path(tmp).parent)
