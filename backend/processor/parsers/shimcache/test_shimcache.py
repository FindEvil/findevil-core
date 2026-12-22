"""
Unit tests for the AppCompatCache decoder.

Fixture bytes are built here from the published layout tables — this builder
does **not** import or call the decoder, so tests are not circular.
Synthetic paths only (contoso / WS-01 style placeholders).
"""

from __future__ import annotations

import struct
from datetime import datetime, timezone
from typing import Any, Optional

from django.test import SimpleTestCase

from processor.parsers.shimcache import decode_appcompat_cache

# ---------------------------------------------------------------------------
# Spec-built fixture builder (independent of the decoder)
# Layouts from Mandiant 2012 + libyal winreg-kb Application compatibility cache.
# Constants duplicated on purpose so fixtures do not depend on decoder symbols.
# ---------------------------------------------------------------------------

_WIN7_SIGNATURE = 0xBADC0FEE
_XP_SIGNATURE = 0xDEADBEEF
_VISTA_2003_SIGNATURE = 0xBADC0FFE
_WIN7_HEADER_SIZE = 128
_WIN8_HEADER_SIZE = 128
_WIN10_HEADER_SIZE_V1 = 48
_WIN10_HEADER_SIZE_V2 = 52
_INSERT_FLAG_EXECUTED = 0x00000002

_WINDOWS_EPOCH_UTC = datetime(1601, 1, 1, tzinfo=timezone.utc)


def _datetime_to_filetime(dt: Optional[datetime]) -> int:
    if dt is None:
        return 0
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    delta = dt - _WINDOWS_EPOCH_UTC
    return int(delta.total_seconds() * 10_000_000)


FT_SAMPLE = _datetime_to_filetime(datetime(2020, 1, 15, 12, 0, 0, tzinfo=timezone.utc))
FT_OLDER = _datetime_to_filetime(datetime(2019, 6, 1, 8, 30, 0, tzinfo=timezone.utc))

PATH_NOTEPAD = r"\??\C:\Windows\System32\notepad.exe"
PATH_CMD = r"\??\C:\Windows\System32\cmd.exe"
PATH_CONTOSO = r"\??\C:\Users\alice\AppData\Local\Contoso\helper.exe"


def _utf16(path: str) -> bytes:
    return path.encode("utf-16-le")


def build_win7_cache(
    entries: list[dict[str, Any]],
    *,
    arch: str = "x64",
) -> bytes:
    """
    Build a Win7 / 2008 R2 AppCompatCache value from documented field layouts.

    Each entry dict: path (str), last_modified_ft (int), executed (bool).
    """
    assert arch in ("x86", "x64")
    entry_size = 48 if arch == "x64" else 32
    count = len(entries)

    header = bytearray(_WIN7_HEADER_SIZE)
    struct.pack_into("<I", header, 0, _WIN7_SIGNATURE)
    struct.pack_into("<I", header, 4, count)
    struct.pack_into("<I", header, 8, 120)

    # Strings follow the entry array (no per-entry data blobs in these fixtures).
    strings = bytearray()
    path_meta: list[tuple[int, int, int]] = []  # offset, path_size, max_path
    string_base = _WIN7_HEADER_SIZE + entry_size * count
    for entry in entries:
        raw = _utf16(entry["path"])
        path_size = len(raw)
        max_path = path_size + 2  # documented: with end-of-string character
        path_meta.append((string_base + len(strings), path_size, max_path))
        strings.extend(raw)

    entry_blobs = bytearray()
    for entry, (path_offset, path_size, max_path) in zip(entries, path_meta, strict=True):
        ft = int(entry.get("last_modified_ft", 0))
        insert = _INSERT_FLAG_EXECUTED if entry.get("executed") else 0
        if arch == "x64":
            entry_blobs += struct.pack("<HH", path_size, max_path)
            entry_blobs += struct.pack("<I", 0)  # padding
            entry_blobs += struct.pack("<Q", path_offset)
            entry_blobs += struct.pack("<Q", ft)
            entry_blobs += struct.pack("<I", insert)
            entry_blobs += struct.pack("<I", 0)  # shim flags
            entry_blobs += struct.pack("<Q", 0)  # data size
            entry_blobs += struct.pack("<Q", 0)  # data offset
        else:
            entry_blobs += struct.pack("<HH", path_size, max_path)
            entry_blobs += struct.pack("<I", path_offset)
            entry_blobs += struct.pack("<Q", ft)
            entry_blobs += struct.pack("<I", insert)
            entry_blobs += struct.pack("<I", 0)
            entry_blobs += struct.pack("<I", 0)  # data size
            entry_blobs += struct.pack("<I", 0)  # data offset

    return bytes(header) + bytes(entry_blobs) + bytes(strings)


def build_win8_cache(
    entries: list[dict[str, Any]],
    *,
    variant: str = "win80",
) -> bytes:
    """
    Build a Win8.0 (``00ts``) or Win8.1 (``10ts``) AppCompatCache value.

    variant: ``win80`` | ``win81``
    """
    assert variant in ("win80", "win81")
    magic = b"00ts" if variant == "win80" else b"10ts"

    header = bytearray(_WIN8_HEADER_SIZE)
    struct.pack_into("<I", header, 0, _WIN8_HEADER_SIZE)

    body = bytearray()
    for entry in entries:
        path_raw = _utf16(entry["path"])
        ft = int(entry.get("last_modified_ft", 0))
        insert = _INSERT_FLAG_EXECUTED if entry.get("executed") else 0
        data_payload = b""  # optional trailing data

        # entry_data after the 12-byte prefix:
        # path_size(2) + path + insert(4) + shim(4) [+ u16 if 8.1] + ft(8) + data_size(4) + data
        entry_data = bytearray()
        entry_data += struct.pack("<H", len(path_raw))
        entry_data += path_raw
        entry_data += struct.pack("<I", insert)
        entry_data += struct.pack("<I", 0)  # shim flags
        if variant == "win81":
            entry_data += struct.pack("<H", 0)  # unknown u16
        entry_data += struct.pack("<Q", ft)
        entry_data += struct.pack("<I", len(data_payload))
        entry_data += data_payload

        body += magic
        body += struct.pack("<I", 0)  # unknown
        body += struct.pack("<I", len(entry_data))
        body += entry_data

    return bytes(header) + bytes(body)


def build_win10_cache(
    entries: list[dict[str, Any]],
    *,
    header_size: int = _WIN10_HEADER_SIZE_V1,
) -> bytes:
    """Build a Win10/11 AppCompatCache value (header size 48 or 52)."""
    assert header_size in (_WIN10_HEADER_SIZE_V1, _WIN10_HEADER_SIZE_V2)

    header = bytearray(header_size)
    struct.pack_into("<I", header, 0, header_size)
    count_offset = 36 if header_size == _WIN10_HEADER_SIZE_V1 else 40
    struct.pack_into("<I", header, count_offset, len(entries))

    body = bytearray()
    for entry in entries:
        path_raw = _utf16(entry["path"])
        ft = int(entry.get("last_modified_ft", 0))
        data_payload = b""

        entry_data = bytearray()
        entry_data += struct.pack("<H", len(path_raw))
        entry_data += path_raw
        entry_data += struct.pack("<Q", ft)
        entry_data += struct.pack("<I", len(data_payload))
        entry_data += data_payload

        body += b"10ts"
        body += struct.pack("<I", 0)
        body += struct.pack("<I", len(entry_data))
        body += entry_data

    return bytes(header) + bytes(body)


def build_max_path(prefix: str = r"\??\C:\Contoso\long\\") -> str:
    """Build a path whose UTF-16 size approaches classic MAX_PATH (260 WCHARs)."""
    # Leave room for prefix; pad with 'a' to 260 UTF-16 code units.
    target_chars = 260
    fill = "a" * max(0, target_chars - len(prefix))
    return prefix + fill


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class FixtureBuilderIndependenceTests(SimpleTestCase):
    """Guard: builders pack from layout tables and share no decoder encode path."""

    def test_builder_functions_are_local(self) -> None:
        import processor.parsers.shimcache.decoder as dec
        import processor.parsers.shimcache.test_shimcache as fixtures

        for name in (
            "build_win7_cache",
            "build_win8_cache",
            "build_win10_cache",
        ):
            self.assertTrue(hasattr(fixtures, name))
            self.assertFalse(hasattr(dec, name))

    def test_builders_and_decoder_do_not_import_each_other(self) -> None:
        import ast
        from pathlib import Path

        pkg = Path(__file__).resolve().parent
        decoder_src = (pkg / "decoder.py").read_text(encoding="utf-8")
        test_src = (pkg / "test_shimcache.py").read_text(encoding="utf-8")
        decoder_tree = ast.parse(decoder_src)
        test_tree = ast.parse(test_src)

        def imported_modules(tree: ast.AST) -> set[str]:
            names: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        names.add(alias.name)
                elif isinstance(node, ast.ImportFrom):
                    names.add(node.module or "")
            return names

        decoder_imports = imported_modules(decoder_tree)
        self.assertFalse(
            any("test_shimcache" in name or name.endswith(".shimcache") for name in decoder_imports)
        )

        decoder_funcs = {
            node.name for node in decoder_tree.body if isinstance(node, ast.FunctionDef)
        }
        for name in ("build_win7_cache", "build_win8_cache", "build_win10_cache"):
            self.assertNotIn(name, decoder_funcs)

        # Tests may import the public decode entry point only — not decoder
        # constants, layout helpers, or private scoring functions.
        for node in ast.walk(test_tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                if "shimcache" in node.module:
                    imported = {alias.name for alias in node.names}
                    self.assertTrue(
                        imported <= {"decode_appcompat_cache"},
                        msg=f"test imports decoder internals: {imported}",
                    )

        builder_names = {"build_win7_cache", "build_win8_cache", "build_win10_cache"}
        for node in test_tree.body:
            if isinstance(node, ast.FunctionDef) and node.name in builder_names:
                for inner in ast.walk(node):
                    if isinstance(inner, ast.Name) and inner.id.startswith("decode_"):
                        self.fail(f"{node.name} must not call {inner.id}")
                    if isinstance(inner, ast.Attribute) and inner.attr.startswith("decode_"):
                        self.fail(f"{node.name} must not call {inner.attr}")


class Win7LayoutTests(SimpleTestCase):
    def test_win7_x64_order_paths_timestamps_executed(self) -> None:
        raw = build_win7_cache(
            [
                {
                    "path": PATH_NOTEPAD,
                    "last_modified_ft": FT_SAMPLE,
                    "executed": True,
                },
                {
                    "path": PATH_CMD,
                    "last_modified_ft": FT_OLDER,
                    "executed": False,
                },
            ],
            arch="x64",
        )
        result = decode_appcompat_cache(raw)
        self.assertEqual(result.layout, "win7_x64")
        self.assertEqual(result.counters.entries_decoded, 2)
        self.assertEqual(result.counters.unsupported_layout, 0)
        self.assertEqual(result.counters.truncated_or_corrupt, 0)
        self.assertEqual(len(result.entries), 2)

        e0, e1 = result.entries
        self.assertEqual(e0.position, 0)
        self.assertEqual(e0.path, PATH_NOTEPAD)
        self.assertEqual(e0.executed, True)
        self.assertEqual(
            e0.last_modified,
            datetime(2020, 1, 15, 12, 0, 0, tzinfo=timezone.utc),
        )
        self.assertEqual(e0.layout, "win7_x64")

        self.assertEqual(e1.position, 1)
        self.assertEqual(e1.path, PATH_CMD)
        self.assertEqual(e1.executed, False)
        self.assertEqual(
            e1.last_modified,
            datetime(2019, 6, 1, 8, 30, 0, tzinfo=timezone.utc),
        )

    def test_win7_x86_layout(self) -> None:
        raw = build_win7_cache(
            [
                {
                    "path": PATH_CONTOSO,
                    "last_modified_ft": FT_SAMPLE,
                    "executed": True,
                }
            ],
            arch="x86",
        )
        result = decode_appcompat_cache(raw)
        self.assertEqual(result.layout, "win7_x86")
        self.assertEqual(len(result.entries), 1)
        self.assertEqual(result.entries[0].path, PATH_CONTOSO)
        self.assertTrue(result.entries[0].executed)

    def test_win7_empty_cache(self) -> None:
        raw = build_win7_cache([], arch="x64")
        result = decode_appcompat_cache(raw)
        self.assertIn(result.layout, {"win7", "win7_x64", "win7_x86"})
        self.assertEqual(result.entries, [])
        self.assertEqual(result.counters.entries_decoded, 0)
        self.assertEqual(result.counters.truncated_or_corrupt, 0)

    def test_win7_zero_filetime_is_null(self) -> None:
        raw = build_win7_cache(
            [{"path": PATH_NOTEPAD, "last_modified_ft": 0, "executed": False}],
            arch="x64",
        )
        result = decode_appcompat_cache(raw)
        self.assertIsNone(result.entries[0].last_modified)

    def test_win7_max_length_path(self) -> None:
        long_path = build_max_path()
        self.assertEqual(len(long_path), 260)
        raw = build_win7_cache(
            [{"path": long_path, "last_modified_ft": FT_SAMPLE, "executed": False}],
            arch="x64",
        )
        result = decode_appcompat_cache(raw)
        self.assertEqual(result.entries[0].path, long_path)

    def test_win7_x86_not_mislabeled_when_filetime_looks_like_path_offset(self) -> None:
        """Crafted x86 FILETIME must not make the sniff pick win7_x64."""
        raw = bytearray(
            build_win7_cache(
                [
                    {
                        "path": PATH_NOTEPAD,
                        "last_modified_ft": FT_SAMPLE,
                        "executed": True,
                    },
                    {
                        "path": PATH_CMD,
                        "last_modified_ft": FT_OLDER,
                        "executed": False,
                    },
                ],
                arch="x86",
            )
        )
        # x86 FILETIME sits at entry+8 — the same slot an x64 QWORD path offset
        # would occupy. Copy the real first-entry path offset into that FILETIME
        # so a bounds-only x64 sniff would accept it.
        real_path_offset = struct.unpack_from("<I", raw, _WIN7_HEADER_SIZE + 4)[0]
        struct.pack_into("<Q", raw, _WIN7_HEADER_SIZE + 8, real_path_offset)
        result = decode_appcompat_cache(bytes(raw))
        self.assertEqual(result.layout, "win7_x86")
        self.assertEqual(len(result.entries), 2)
        self.assertEqual(result.entries[0].path, PATH_NOTEPAD)
        self.assertTrue(result.entries[0].executed)
        self.assertEqual(result.entries[0].layout, "win7_x86")
        self.assertEqual(result.entries[1].path, PATH_CMD)
        self.assertFalse(result.entries[1].executed)


class Win8LayoutTests(SimpleTestCase):
    def test_win80_entries(self) -> None:
        raw = build_win8_cache(
            [
                {
                    "path": PATH_NOTEPAD,
                    "last_modified_ft": FT_SAMPLE,
                    "executed": True,
                },
                {
                    "path": PATH_CMD,
                    "last_modified_ft": 0,
                    "executed": False,
                },
            ],
            variant="win80",
        )
        result = decode_appcompat_cache(raw)
        self.assertEqual(result.layout, "win80")
        self.assertEqual(len(result.entries), 2)
        self.assertEqual(result.entries[0].path, PATH_NOTEPAD)
        self.assertTrue(result.entries[0].executed)
        self.assertIsNone(result.entries[1].last_modified)
        self.assertFalse(result.entries[1].executed)

    def test_win81_entries(self) -> None:
        raw = build_win8_cache(
            [
                {
                    "path": PATH_CONTOSO,
                    "last_modified_ft": FT_OLDER,
                    "executed": True,
                }
            ],
            variant="win81",
        )
        result = decode_appcompat_cache(raw)
        self.assertEqual(result.layout, "win81")
        self.assertEqual(result.entries[0].path, PATH_CONTOSO)
        self.assertTrue(result.entries[0].executed)
        self.assertEqual(
            result.entries[0].last_modified,
            datetime(2019, 6, 1, 8, 30, 0, tzinfo=timezone.utc),
        )

    def test_win8_empty_cache(self) -> None:
        raw = build_win8_cache([], variant="win80")
        result = decode_appcompat_cache(raw)
        self.assertEqual(result.layout, "win8")
        self.assertEqual(result.entries, [])


class Win10LayoutTests(SimpleTestCase):
    def test_win10_header_48(self) -> None:
        raw = build_win10_cache(
            [
                {"path": PATH_NOTEPAD, "last_modified_ft": FT_SAMPLE},
                {"path": PATH_CMD, "last_modified_ft": FT_OLDER},
            ],
            header_size=_WIN10_HEADER_SIZE_V1,
        )
        result = decode_appcompat_cache(raw)
        self.assertEqual(result.layout, "win10")
        self.assertEqual(len(result.entries), 2)
        self.assertIsNone(result.entries[0].executed)
        self.assertIsNone(result.entries[1].executed)
        self.assertEqual(result.entries[0].position, 0)
        self.assertEqual(result.entries[1].position, 1)
        self.assertEqual(result.entries[0].path, PATH_NOTEPAD)

    def test_win10_header_52(self) -> None:
        raw = build_win10_cache(
            [{"path": PATH_CONTOSO, "last_modified_ft": FT_SAMPLE}],
            header_size=_WIN10_HEADER_SIZE_V2,
        )
        result = decode_appcompat_cache(raw)
        self.assertEqual(result.layout, "win10")
        self.assertEqual(len(result.entries), 1)
        self.assertIsNone(result.entries[0].executed)

    def test_win10_empty_cache(self) -> None:
        raw = build_win10_cache([], header_size=_WIN10_HEADER_SIZE_V1)
        result = decode_appcompat_cache(raw)
        self.assertEqual(result.layout, "win10")
        self.assertEqual(result.entries, [])

    def test_win10_zero_filetime_and_max_path(self) -> None:
        long_path = build_max_path(r"\??\C:\WS-01\payload\\")
        raw = build_win10_cache(
            [
                {"path": long_path, "last_modified_ft": 0},
            ],
            header_size=_WIN10_HEADER_SIZE_V2,
        )
        result = decode_appcompat_cache(raw)
        self.assertEqual(result.entries[0].path, long_path)
        self.assertIsNone(result.entries[0].last_modified)
        self.assertIsNone(result.entries[0].executed)

    def test_win10_never_labels_last_modified_as_execution(self) -> None:
        """Field is last_modified; executed stays null — no run-time wording in API."""
        raw = build_win10_cache(
            [{"path": PATH_NOTEPAD, "last_modified_ft": FT_SAMPLE}],
            header_size=_WIN10_HEADER_SIZE_V1,
        )
        result = decode_appcompat_cache(raw)
        entry = result.entries[0]
        self.assertTrue(hasattr(entry, "last_modified"))
        self.assertFalse(hasattr(entry, "execution_time"))
        self.assertFalse(hasattr(entry, "run_time"))
        self.assertIsNone(entry.executed)


class CorruptAndUnsupportedTests(SimpleTestCase):
    def test_unknown_header_increments_unsupported(self) -> None:
        raw = b"\x00\x01\x02\x03" + b"\x00" * 20
        result = decode_appcompat_cache(raw)
        self.assertEqual(result.counters.unsupported_layout, 1)
        self.assertEqual(result.entries, [])
        self.assertIsNone(result.layout)

    def test_xp_signature_is_unsupported(self) -> None:
        raw = struct.pack("<I", _XP_SIGNATURE) + b"\x00" * 16
        result = decode_appcompat_cache(raw)
        self.assertEqual(result.counters.unsupported_layout, 1)

    def test_vista_signature_is_unsupported(self) -> None:
        raw = struct.pack("<I", _VISTA_2003_SIGNATURE) + struct.pack("<I", 0)
        result = decode_appcompat_cache(raw)
        self.assertEqual(result.counters.unsupported_layout, 1)

    def test_zero_length_value(self) -> None:
        result = decode_appcompat_cache(b"")
        self.assertEqual(result.counters.truncated_or_corrupt, 1)
        self.assertEqual(result.entries, [])
        self.assertEqual(result.counters.unsupported_layout, 0)

    def test_none_value(self) -> None:
        result = decode_appcompat_cache(None)
        self.assertEqual(result.counters.truncated_or_corrupt, 1)

    def test_truncated_win7_keeps_good_entries(self) -> None:
        # Short path so the trailing string blob is < one x64 entry (48 bytes).
        # Header claims 2 entries; after the first complete record there are not
        # enough bytes left for a second — decoder keeps the good entry.
        short_path = r"\??\C:\a.exe"
        complete = build_win7_cache(
            [
                {
                    "path": short_path,
                    "last_modified_ft": FT_SAMPLE,
                    "executed": True,
                },
            ],
            arch="x64",
        )
        self.assertLess(len(short_path.encode("utf-16-le")), 48)
        truncated = bytearray(complete)
        struct.pack_into("<I", truncated, 4, 2)  # claim a second entry
        result = decode_appcompat_cache(bytes(truncated))
        self.assertEqual(len(result.entries), 1)
        self.assertEqual(result.entries[0].path, short_path)
        self.assertEqual(result.counters.entries_decoded, 1)
        self.assertEqual(result.counters.truncated_or_corrupt, 1)

    def test_truncated_win10_keeps_good_entries(self) -> None:
        full = build_win10_cache(
            [
                {"path": PATH_NOTEPAD, "last_modified_ft": FT_SAMPLE},
                {"path": PATH_CMD, "last_modified_ft": FT_OLDER},
            ],
            header_size=_WIN10_HEADER_SIZE_V1,
        )
        # Keep header + first complete entry only; claim count=2 in header already.
        # Find end of first entry: header 48 + 12 + entry_data_size.
        entry_data_size = struct.unpack_from("<I", full, 48 + 8)[0]
        first_end = 48 + 12 + entry_data_size
        truncated = full[:first_end]
        result = decode_appcompat_cache(truncated)
        self.assertEqual(len(result.entries), 1)
        self.assertEqual(result.entries[0].path, PATH_NOTEPAD)
        self.assertEqual(result.counters.truncated_or_corrupt, 1)

    def _assert_win8_mid_entry_truncate_keeps_first(self, variant: str) -> None:
        full = build_win8_cache(
            [
                {
                    "path": PATH_NOTEPAD,
                    "last_modified_ft": FT_SAMPLE,
                    "executed": True,
                },
                {
                    "path": PATH_CMD,
                    "last_modified_ft": FT_OLDER,
                    "executed": False,
                },
            ],
            variant=variant,
        )
        first_data_size = struct.unpack_from("<I", full, _WIN8_HEADER_SIZE + 8)[0]
        first_end = _WIN8_HEADER_SIZE + 12 + first_data_size
        truncated = full[: first_end + 10]
        result = decode_appcompat_cache(truncated)
        self.assertEqual(result.layout, variant)
        self.assertEqual(len(result.entries), 1)
        self.assertEqual(result.entries[0].path, PATH_NOTEPAD)
        self.assertTrue(result.entries[0].executed)
        self.assertEqual(result.counters.entries_decoded, 1)
        self.assertEqual(result.counters.truncated_or_corrupt, 1)

    def test_truncated_win80_keeps_good_entries(self) -> None:
        self._assert_win8_mid_entry_truncate_keeps_first("win80")

    def test_truncated_win81_keeps_good_entries(self) -> None:
        self._assert_win8_mid_entry_truncate_keeps_first("win81")

    def test_decoder_never_raises_on_garbage(self) -> None:
        samples = [
            b"",
            b"\x00",
            b"bad!",
            struct.pack("<I", _WIN7_SIGNATURE),  # header too short
            struct.pack("<I", _WIN8_HEADER_SIZE) + b"\x00" * 10,
            struct.pack("<I", _WIN10_HEADER_SIZE_V1) + b"\xff" * 40,
        ]
        for sample in samples:
            result = decode_appcompat_cache(sample)
            self.assertIsNotNone(result.counters)


class ReadmeSemanticsTests(SimpleTestCase):
    def test_readme_states_win10_presence_not_execution(self) -> None:
        from pathlib import Path

        readme = (Path(__file__).resolve().parent / "README.md").read_text(encoding="utf-8")
        self.assertIn("presence means the file existed", readme)
        self.assertIn("not that it ran", readme)
        self.assertIn("not a run time", readme)
        self.assertIn("Order is the useful signal", readme)
        self.assertIn("clean-room", readme.lower())
        self.assertIn("Mandiant", readme)
        self.assertIn("winreg-kb", readme)
        # Must not call last_modified an execution/run time.
        lowered = readme.lower()
        self.assertNotIn("last_modified is the execution", lowered)
        self.assertNotIn("last_modified is a run", lowered)
