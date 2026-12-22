"""Unit tests for Windows LNK parser (synthetic fixtures only)."""

from __future__ import annotations

import json
import struct
import tempfile
from pathlib import Path

from django.test import SimpleTestCase

from datetime import datetime, timezone

from processor.parsers.shellitems.lnk_files.lnk import (
    LnkParseError,
    choose_timestamp,
    decode_link_flags,
    extract_shell_item_times,
    extract_source_mft_from_path,
    first_shell_item_timestamp_ms,
    format_mft_reference,
    parse_lnk_bytes,
    select_primary_mft,
    shell_item_datetime_to_ms,
)

SHELL_LINK_CLSID = bytes.fromhex("0114020000000000C000000000000046")


def _unix_ms_to_filetime(ms: int) -> int:
    return int(ms * 10_000) + 11644473600 * 10_000_000


def build_minimal_lnk(
    *,
    local_path: str = r"C:\Users\alice\Documents\budget.xlsx",
    relative_path: str = r"..\Documents\budget.xlsx",
    working_dir: str = r"C:\Users\alice\Documents",
    arguments: str | None = None,
    access_ms: int = 1704192686000,
    write_ms: int = 1704192000000,
    create_ms: int = 1704100000000,
    unicode: bool = True,
    include_link_info: bool = True,
    include_idlist: bool = False,
    idlist_bytes: bytes | None = None,
) -> bytes:
    """Construct a minimal MS-SHLLINK blob for tests."""
    flags = 0
    if include_idlist or idlist_bytes is not None:
        flags |= 0x00000001
    if include_link_info:
        flags |= 0x00000002
    if relative_path:
        flags |= 0x00000008
    if working_dir:
        flags |= 0x00000010
    if arguments:
        flags |= 0x00000020
    if unicode:
        flags |= 0x00000080

    header = struct.pack("<I", 0x4C)
    header += SHELL_LINK_CLSID
    header += struct.pack(
        "<IIQQQIIIHHII",
        flags,
        0x20,
        _unix_ms_to_filetime(create_ms),
        _unix_ms_to_filetime(access_ms),
        _unix_ms_to_filetime(write_ms),
        1234,
        0,
        1,
        0,
        0,
        0,
        0,
    )
    body = bytearray(header)

    if flags & 0x1:
        if idlist_bytes is None:
            body += struct.pack("<H", 2)
            body += b"\x00\x00"
        else:
            body += struct.pack("<H", len(idlist_bytes))
            body += idlist_bytes

    if include_link_info:
        path_bytes = local_path.encode("cp1252") + b"\x00"
        vol_label = b"OS\x00"
        vol = struct.pack("<IIII", 16 + len(vol_label), 3, 0x1234ABCD, 16) + vol_label
        hs = 0x1C
        vid_off = hs
        lbp_off = vid_off + len(vol)
        cps_off = lbp_off + len(path_bytes)
        core = struct.pack(
            "<IIIIIII",
            0,
            hs,
            0x1,
            vid_off,
            lbp_off,
            0,
            cps_off,
        )
        core = core + vol + path_bytes + b"\x00"
        core = struct.pack("<I", len(core)) + core[4:]
        body += core

    def append_string(text: str) -> None:
        if unicode:
            encoded = text.encode("utf-16-le")
            body.extend(struct.pack("<H", len(text)))
            body.extend(encoded)
        else:
            encoded = text.encode("cp1252")
            body.extend(struct.pack("<H", len(encoded)))
            body.extend(encoded)

    if relative_path:
        append_string(relative_path)
    if working_dir:
        append_string(working_dir)
    if arguments:
        append_string(arguments)

    body += struct.pack("<I", 0)
    return bytes(body)


class LnkParserHelpersTest(SimpleTestCase):
    def test_format_mft_reference(self):
        self.assertEqual(format_mft_reference(12345, 2), "12345-2")

    def test_extract_source_mft_from_filevault_name(self):
        path = r"C:\evidence\Users\alice\Desktop\budget.lnk__55667-1__deadbeef_0_.dontrun"
        got = extract_source_mft_from_path(path)
        self.assertEqual(
            got,
            {
                "source_mft_entry": 55667,
                "source_mft_sequence": 1,
                "source_mft_reference": "55667-1",
            },
        )

    def test_extract_source_mft_omits_when_absent(self):
        self.assertIsNone(
            extract_source_mft_from_path(r"C:\Users\alice\Desktop\budget.lnk")
        )

    def test_select_primary_mft_prefers_leaf(self):
        segments = [
            {
                "index": 0,
                "shell_type": "Directory",
                "mft_entry": 100,
                "mft_sequence": 1,
                "mft_reference": "100-1",
            },
            {
                "index": 1,
                "shell_type": "File",
                "mft_entry": 12345,
                "mft_sequence": 2,
                "mft_reference": "12345-2",
            },
        ]
        self.assertEqual(select_primary_mft(segments)["mft_reference"], "12345-2")

    def test_select_primary_mft_ancestor_when_leaf_missing(self):
        segments = [
            {
                "index": 0,
                "shell_type": "Directory",
                "mft_entry": 100,
                "mft_sequence": 1,
                "mft_reference": "100-1",
            },
            {"index": 1, "shell_type": "File", "name": "x"},
        ]
        self.assertEqual(select_primary_mft(segments)["mft_reference"], "100-1")

    def test_select_primary_mft_none(self):
        self.assertIsNone(
            select_primary_mft([{"index": 0, "shell_type": "File", "name": "x"}])
        )

    def test_choose_timestamp_precedence(self):
        t, src = choose_timestamp(10, 20, 30, 40, 50)
        self.assertEqual((t, src), (10, "header_access"))
        t, src = choose_timestamp(None, 20, 30, 40, 50)
        self.assertEqual((t, src), (20, "header_write"))
        t, src = choose_timestamp(None, None, None, 40, 50)
        self.assertEqual((t, src), (40, "shell_item"))

    def test_decode_link_flags(self):
        flags = decode_link_flags(0x00000081)
        self.assertTrue(flags["has_id_list"])
        self.assertTrue(flags["is_unicode"])

    def test_shell_item_datetime_omits_min(self):
        self.assertIsNone(shell_item_datetime_to_ms(datetime.min))
        self.assertIsNone(shell_item_datetime_to_ms(None))

    def test_extract_shell_item_times_from_item(self):
        class _FakeItem:
            def cr_date(self):
                return datetime(2024, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

            def m_date(self):
                return datetime(2024, 1, 2, 12, 0, 0, tzinfo=timezone.utc)

            def a_date(self):
                return datetime.min

        times = extract_shell_item_times(_FakeItem())
        self.assertIn("created_time", times)
        self.assertIn("modified_time", times)
        self.assertNotIn("accessed_time", times)

    def test_first_shell_item_timestamp_prefers_leaf_access(self):
        segments = [
            {"index": 0, "created_time": 100},
            {"index": 1, "accessed_time": 300, "modified_time": 200},
        ]
        self.assertEqual(first_shell_item_timestamp_ms(segments), 300)

    def test_wrong_header_signature_fails(self):
        with self.assertRaises(LnkParseError):
            parse_lnk_bytes(b"\x00" * 80, source_path="x.lnk")


class LnkParseIntegrationTest(SimpleTestCase):
    def test_parse_minimal_lnk_linkinfo_and_strings(self):
        data = build_minimal_lnk(arguments="/s contoso", unicode=True)
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "budget.lnk"
            src.write_bytes(data)
            rec = parse_lnk_bytes(data, source_path=str(src))

        self.assertEqual(rec["class_uid"], 1001)
        self.assertEqual(rec["activity_id"], 14)
        self.assertEqual(rec["type_uid"], 100114)
        self.assertEqual(rec["file"]["name"], "budget.xlsx")
        self.assertEqual(rec["file"]["size"], 1234)
        self.assertIn(
            "Users/alice/Documents/budget.xlsx",
            rec["file"]["path"].replace("\\", "/"),
        )
        self.assertEqual(rec["unmapped"]["arguments"], "/s contoso")
        self.assertTrue(rec["unmapped"]["working_directory"].endswith("Documents"))
        self.assertNotIn("mft_reference", rec["unmapped"])
        self.assertEqual(rec["unmapped"]["timestamp_source"], "header_access")
        self.assertEqual(rec["unmapped"]["shell_item_segments"], [])
        self.assertIn("no_id_list", rec["unmapped"].get("parse_warnings", []))

    def test_parse_source_mft_from_path_token(self):
        data = build_minimal_lnk()
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "budget.lnk__55667-1__aabbccdd_0_.dontrun"
            src.write_bytes(data)
            rec = parse_lnk_bytes(data, source_path=str(src))
        self.assertEqual(rec["unmapped"]["source_mft_reference"], "55667-1")
        self.assertEqual(rec["unmapped"]["source_mft_entry"], 55667)

    def test_unicode_arguments_roundtrip(self):
        args = "café — contoso"
        data = build_minimal_lnk(arguments=args, unicode=True)
        rec = parse_lnk_bytes(data, source_path="t.lnk")
        self.assertEqual(rec["unmapped"]["arguments"], args)

    def test_network_style_path_via_local_unc(self):
        data = build_minimal_lnk(
            local_path=r"\\fileserver.contoso.com\share\shareddoc.docx",
            relative_path="",
            working_dir="",
        )
        rec = parse_lnk_bytes(data, source_path="n.lnk")
        path = rec["file"]["path"].replace("\\", "/")
        self.assertTrue(
            "fileserver.contoso.com" in path or "shareddoc" in path
        )
        self.assertNotIn("mft_reference", rec["unmapped"])

    def test_sample_json_has_required_shape(self):
        sample = Path(__file__).parent / "samples" / "sample_lnk_ocsf.json"
        data = json.loads(sample.read_text(encoding="utf-8"))
        self.assertEqual(data["type"], "lnk")
        self.assertEqual(data["unmapped"]["mft_reference"], "12345-2")
        self.assertEqual(data["class_uid"], 1001)
        self.assertIsInstance(data["unmapped"]["shell_item_segments"], list)
