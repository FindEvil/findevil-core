"""NTFS-spec synthetic $MFT builder (clean-room, #348).

Record layout follows the published FILE record segment header and attribute
headers (type / length / non-resident flag / name / value). Update-sequence
(fix-up) arrays cover two 512-byte sectors per 1024-byte record.

Placeholder names only (``contoso``, ``alice.txt``, ``HOST-A``, …). No client
data. Not derived from ``fe-mft --generate``.
"""

from __future__ import annotations

import json
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional, Sequence

RECORD_SIZE = 1024
RECORD_SIZE_4K = 4096
SECTOR_SIZE = 512
ATTR_END = 0xFFFFFFFF

# Synthetic FILETIME around 2021-01-01 (100-ns ticks since 1601-01-01 UTC).
BASE_FILETIME = 132_537_600_000_000_000

# $FILE_NAME namespaces (NTFS).
NS_POSIX = 0
NS_WIN32 = 1
NS_DOS = 2
NS_WIN32_DOS = 3

# Record flags.
FLAG_IN_USE = 0x0001
FLAG_DIRECTORY = 0x0002


def _align8(n: int) -> int:
    return (n + 7) & ~7


def _put_u16(buf: bytearray, off: int, value: int) -> None:
    struct.pack_into("<H", buf, off, value & 0xFFFF)


def _put_u32(buf: bytearray, off: int, value: int) -> None:
    struct.pack_into("<I", buf, off, value & 0xFFFFFFFF)


def _put_u64(buf: bytearray, off: int, value: int) -> None:
    struct.pack_into("<Q", buf, off, value & 0xFFFFFFFFFFFFFFFF)


def _file_ref(entry: int, sequence: int = 1) -> int:
    """48-bit entry + 16-bit sequence packed as NTFS file reference."""
    return (int(entry) & 0x0000_FFFF_FFFF_FFFF) | ((int(sequence) & 0xFFFF) << 48)


@dataclass
class FileNameSpec:
    name: str
    parent: int = 5
    parent_sequence: int = 1
    namespace: int = NS_WIN32
    times: int = BASE_FILETIME
    flags: int = 0x20  # FILE_ATTRIBUTE_ARCHIVE


@dataclass
class DataStreamSpec:
    name: str = ""
    resident: bool = True
    payload: bytes = b""
    nonresident_size: int = 0


@dataclass
class AttrListEntry:
    attr_type: int
    target_entry: int
    target_sequence: int = 1
    name: str = ""
    start_vcn: int = 0


@dataclass
class RecordSpec:
    """One MFT slot. Empty ``signature`` with ``all_zero=True`` yields a zero slot."""

    index: int
    signature: bytes = b"FILE"
    sequence: int = 1
    flags: int = FLAG_IN_USE
    base_entry: int = 0
    base_sequence: int = 0
    hard_link_count: Optional[int] = None
    standard_times: int = BASE_FILETIME
    file_names: list[FileNameSpec] = field(default_factory=list)
    attr_list: list[AttrListEntry] = field(default_factory=list)
    data_streams: list[DataStreamSpec] = field(default_factory=list)
    include_standard_info: bool = True
    break_fixup: bool = False
    all_zero: bool = False
    skip_end_marker: bool = False


def _utf16_bytes(text: str) -> bytes:
    return text.encode("utf-16-le")


def _stamp_fixups(
    rec: bytearray,
    *,
    break_fixup: bool = False,
    record_size: int = RECORD_SIZE,
) -> None:
    """Apply USA / fix-up for a FILE record (one USA word per 512-byte sector)."""
    usa_off = 0x30
    usn = 0x002A
    n_sectors = record_size // SECTOR_SIZE
    _put_u16(rec, 0x04, usa_off)
    _put_u16(rec, 0x06, n_sectors + 1)
    _put_u16(rec, usa_off, usn)
    for sector in range(n_sectors):
        end = (sector + 1) * SECTOR_SIZE
        original = bytes(rec[end - 2 : end])
        rec[usa_off + 2 + sector * 2] = original[0]
        rec[usa_off + 3 + sector * 2] = original[1]
        if break_fixup and sector == 0:
            # Leave a mismatched USN at the sector end so restore fails.
            rec[end - 2] = (usn ^ 0xFF) & 0xFF
            rec[end - 1] = ((usn >> 8) ^ 0xFF) & 0xFF
        else:
            _put_u16(rec, end - 2, usn)


def _write_standard_info(rec: bytearray, at: int, ticks: int) -> int:
    total = _align8(24 + 72)
    if at + total > len(rec):
        return at
    _put_u32(rec, at, 0x10)
    _put_u32(rec, at + 4, total)
    _put_u32(rec, at + 16, 72)  # resident value length
    _put_u16(rec, at + 20, 24)  # value offset
    for i in range(4):
        _put_u64(rec, at + 24 + i * 8, ticks)
    _put_u32(rec, at + 24 + 32, 0x20)  # file attributes
    return at + total


def _write_file_name(rec: bytearray, at: int, spec: FileNameSpec) -> int:
    name_bytes = _utf16_bytes(spec.name)
    name_chars = len(name_bytes) // 2
    data_len = 66 + len(name_bytes)
    total = _align8(24 + data_len)
    if at + total > len(rec):
        return at
    _put_u32(rec, at, 0x30)
    _put_u32(rec, at + 4, total)
    _put_u32(rec, at + 16, data_len)
    _put_u16(rec, at + 20, 24)
    value = at + 24
    # Parent is an NTFS file reference: 48-bit entry + 16-bit sequence.
    _put_u64(rec, value, _file_ref(spec.parent, spec.parent_sequence))
    for i in range(4):
        _put_u64(rec, value + 8 + i * 8, spec.times)
    _put_u64(rec, value + 40, 0)  # allocated size
    _put_u64(rec, value + 48, 0)  # real size
    _put_u32(rec, value + 56, spec.flags)
    _put_u32(rec, value + 60, 0)  # reparse
    rec[value + 64] = name_chars & 0xFF
    rec[value + 65] = spec.namespace & 0xFF
    rec[value + 66 : value + 66 + len(name_bytes)] = name_bytes
    return at + total


def _write_attr_list(rec: bytearray, at: int, entries: Sequence[AttrListEntry]) -> int:
    chunks: list[bytes] = []
    for entry in entries:
        name_bytes = _utf16_bytes(entry.name)
        name_chars = len(name_bytes) // 2
        # Attribute list entry: type(4) len(2) name_len(1) name_off(1) start_vcn(8)
        # + base_ref(8) + attr_id(2) + name
        body_len = 26 + len(name_bytes)
        entry_len = _align8(body_len)
        blob = bytearray(entry_len)
        _put_u32(blob, 0, entry.attr_type)
        _put_u16(blob, 4, entry_len)
        blob[6] = name_chars & 0xFF
        blob[7] = 26  # name offset when present; unused when name_chars==0
        _put_u64(blob, 8, entry.start_vcn)
        _put_u64(blob, 16, _file_ref(entry.target_entry, entry.target_sequence))
        _put_u16(blob, 24, 0)  # attribute id
        if name_bytes:
            blob[26 : 26 + len(name_bytes)] = name_bytes
        chunks.append(bytes(blob))
    data = b"".join(chunks)
    total = _align8(24 + len(data))
    if at + total > len(rec):
        return at
    _put_u32(rec, at, 0x20)
    _put_u32(rec, at + 4, total)
    _put_u32(rec, at + 16, len(data))
    _put_u16(rec, at + 20, 24)
    rec[at + 24 : at + 24 + len(data)] = data
    return at + total


def _write_data_stream(rec: bytearray, at: int, stream: DataStreamSpec) -> int:
    name_bytes = _utf16_bytes(stream.name)
    name_chars = len(name_bytes) // 2
    if stream.resident:
        header = 24
        name_off = header
        value_off = _align8(header + len(name_bytes))
        payload = stream.payload
        total = _align8(value_off + len(payload))
        if at + total > len(rec):
            return at
        _put_u32(rec, at, 0x80)
        _put_u32(rec, at + 4, total)
        rec[at + 8] = 0  # resident
        rec[at + 9] = name_chars & 0xFF
        _put_u16(rec, at + 10, name_off)
        _put_u32(rec, at + 16, len(payload))
        _put_u16(rec, at + 20, value_off)
        if name_bytes:
            rec[at + name_off : at + name_off + len(name_bytes)] = name_bytes
        rec[at + value_off : at + value_off + len(payload)] = payload
        return at + total

    # Non-resident unnamed/named $DATA with a tiny runlist.
    name_off = 16 + 48 if name_chars else 0
    # Common header 16 + non-resident header 48 + optional name + runlist.
    runlist = bytes([0x11, 0x08, 0x64, 0x00])  # 8 clusters at LCN 0x64
    name_region = _align8(len(name_bytes)) if name_chars else 0
    run_off_from_attr = 16 + 48 + name_region
    total = _align8(run_off_from_attr + len(runlist))
    if at + total > len(rec):
        return at
    size = int(stream.nonresident_size)
    _put_u32(rec, at, 0x80)
    _put_u32(rec, at + 4, total)
    rec[at + 8] = 1  # non-resident
    rec[at + 9] = name_chars & 0xFF
    if name_chars:
        _put_u16(rec, at + 10, 16 + 48)  # name starts after non-res header
    _put_u64(rec, at + 16, 0)  # lowest VCN
    _put_u64(rec, at + 24, max(0, (size // 4096)))  # highest VCN (approx)
    _put_u16(rec, at + 32, run_off_from_attr)  # mapping pairs offset
    _put_u64(rec, at + 40, size)  # allocated
    _put_u64(rec, at + 48, size)  # real
    _put_u64(rec, at + 56, size)  # initialized
    if name_bytes:
        off = at + 16 + 48
        rec[off : off + len(name_bytes)] = name_bytes
    rec[at + run_off_from_attr : at + run_off_from_attr + len(runlist)] = runlist
    return at + total


def build_record(spec: RecordSpec, *, record_size: int = RECORD_SIZE) -> bytes:
    """Serialize one MFT record from ``spec`` (default 1024-byte; also 4096)."""
    if record_size < 512 or record_size % SECTOR_SIZE != 0 or record_size & (record_size - 1):
        raise ValueError(f"record_size must be a power-of-two multiple of 512, got {record_size}")
    rec = bytearray(record_size)
    if spec.all_zero:
        return bytes(rec)
    if len(spec.signature) != 4:
        raise ValueError("signature must be 4 bytes")
    rec[0:4] = spec.signature

    n_sectors = record_size // SECTOR_SIZE
    usa_bytes = (n_sectors + 1) * 2
    # Attributes start after the USA array (must not overlap fix-up words).
    first_attr = _align8(0x30 + usa_bytes)
    _put_u16(rec, 0x04, 0x30)  # USA offset
    _put_u16(rec, 0x06, n_sectors + 1)
    _put_u16(rec, 0x10, spec.sequence)
    link_count = spec.hard_link_count
    if link_count is None:
        link_count = len(spec.file_names) if spec.file_names else 0
    _put_u16(rec, 0x12, link_count)
    _put_u16(rec, 0x14, first_attr)
    _put_u16(rec, 0x16, spec.flags)
    _put_u32(rec, 0x1C, record_size)
    if spec.base_entry:
        _put_u64(rec, 0x20, _file_ref(spec.base_entry, spec.base_sequence or 1))
    _put_u16(rec, 0x28, 8)  # next attribute id (arbitrary)
    _put_u32(rec, 0x2C, spec.index)  # record number (NTFS 3.1+)

    at = first_attr
    if spec.include_standard_info and spec.signature == b"FILE":
        at = _write_standard_info(rec, at, spec.standard_times)
    for fn in spec.file_names:
        at = _write_file_name(rec, at, fn)
    if spec.attr_list:
        at = _write_attr_list(rec, at, spec.attr_list)
    for stream in spec.data_streams:
        at = _write_data_stream(rec, at, stream)
    if not spec.skip_end_marker and at + 8 <= record_size:
        _put_u32(rec, at, ATTR_END)
        at += 8
    _put_u32(rec, 0x18, min(at, record_size))

    if spec.signature in (b"FILE", b"BAAD"):
        _stamp_fixups(rec, break_fixup=spec.break_fixup, record_size=record_size)
    return bytes(rec)


def build_mft(
    records: Sequence[RecordSpec],
    *,
    slot_count: Optional[int] = None,
    record_size: int = RECORD_SIZE,
) -> bytes:
    """Assemble a contiguous $MFT image from record specs (sparse indices allowed)."""
    if not records:
        raise ValueError("need at least one record")
    max_index = max(r.index for r in records)
    count = slot_count if slot_count is not None else max_index + 1
    if count <= max_index:
        raise ValueError("slot_count smaller than highest record index")
    image = bytearray(count * record_size)
    by_index = {r.index: r for r in records}
    for idx in range(count):
        if idx in by_index:
            image[idx * record_size : (idx + 1) * record_size] = build_record(
                by_index[idx], record_size=record_size
            )
        else:
            # Unallocated empty slot (all zeros) — FE skips these.
            pass
    return bytes(image)


def _root_and_mft_slots() -> list[RecordSpec]:
    """Minimal tree so path reconstruction has entry 0 ($MFT) and 5 (root)."""
    return [
        RecordSpec(
            index=0,
            sequence=1,
            flags=FLAG_IN_USE,
            file_names=[FileNameSpec(name="$MFT", parent=5, namespace=NS_WIN32)],
            data_streams=[
                DataStreamSpec(name="", resident=False, nonresident_size=16 * RECORD_SIZE)
            ],
            standard_times=BASE_FILETIME + 1,
        ),
        RecordSpec(
            index=5,
            sequence=1,
            flags=FLAG_IN_USE | FLAG_DIRECTORY,
            file_names=[FileNameSpec(name=".", parent=5, namespace=NS_WIN32, flags=0x10)],
            standard_times=BASE_FILETIME + 2,
        ),
    ]


def fixture_record_sizes() -> dict[str, int]:
    """Per-fixture record size (default 1024). ``record_size_4096`` uses 4 KiB."""
    return {"record_size_4096": RECORD_SIZE_4K}


def fixture_specs() -> dict[str, list[RecordSpec]]:
    """Named synthetic fixtures covering the #348/#349 edge-case list."""
    t = BASE_FILETIME
    fixtures: dict[str, list[RecordSpec]] = {}

    fixtures["deleted_file"] = _root_and_mft_slots() + [
        RecordSpec(
            index=8,
            sequence=3,
            flags=0,  # not in use
            file_names=[FileNameSpec(name="alice-deleted.txt", parent=5, times=t + 100)],
            data_streams=[DataStreamSpec(payload=b"gone")],
            standard_times=t + 100,
        )
    ]

    fixtures["deleted_directory"] = _root_and_mft_slots() + [
        RecordSpec(
            index=9,
            sequence=2,
            flags=FLAG_DIRECTORY,  # directory, not in use
            file_names=[FileNameSpec(name="old-dir", parent=5, times=t + 200, flags=0x10)],
            standard_times=t + 200,
        )
    ]

    fixtures["broken_fixup"] = _root_and_mft_slots() + [
        RecordSpec(
            index=10,
            sequence=1,
            flags=FLAG_IN_USE,
            file_names=[FileNameSpec(name="fixup-host-a.txt", parent=5, times=t + 300)],
            data_streams=[DataStreamSpec(payload=b"x")],
            standard_times=t + 300,
            break_fixup=True,
        )
    ]

    fixtures["baad_record"] = _root_and_mft_slots() + [
        RecordSpec(
            index=11,
            signature=b"BAAD",
            sequence=1,
            flags=FLAG_IN_USE,
            include_standard_info=False,
            file_names=[],
            data_streams=[],
        )
    ]

    fixtures["bad_signature"] = _root_and_mft_slots() + [
        RecordSpec(
            index=12,
            signature=b"XXXX",
            sequence=1,
            flags=FLAG_IN_USE,
            include_standard_info=False,
        )
    ]

    fixtures["all_zero_slot"] = _root_and_mft_slots() + [
        RecordSpec(index=13, all_zero=True),
        RecordSpec(
            index=14,
            sequence=1,
            flags=FLAG_IN_USE,
            file_names=[FileNameSpec(name="after-zero.txt", parent=5, times=t + 400)],
            data_streams=[DataStreamSpec(payload=b"ok")],
            standard_times=t + 400,
        ),
    ]

    fixtures["dos_and_win32_names"] = _root_and_mft_slots() + [
        RecordSpec(
            index=15,
            sequence=1,
            flags=FLAG_IN_USE,
            hard_link_count=2,
            file_names=[
                FileNameSpec(
                    name="LONGF~1.TXT",
                    parent=5,
                    namespace=NS_DOS,
                    times=t + 500,
                ),
                FileNameSpec(
                    name="long-filename-contoso.txt",
                    parent=5,
                    namespace=NS_WIN32,
                    times=t + 501,
                ),
            ],
            data_streams=[DataStreamSpec(payload=b"dual-name")],
            standard_times=t + 500,
        )
    ]

    fixtures["attribute_list_extension"] = _root_and_mft_slots() + [
        RecordSpec(
            index=20,
            sequence=1,
            flags=FLAG_IN_USE,
            # Base holds SI + ATTRIBUTE_LIST pointing at extension for $FILE_NAME.
            file_names=[],
            attr_list=[
                AttrListEntry(attr_type=0x30, target_entry=21, target_sequence=1),
            ],
            data_streams=[DataStreamSpec(payload=b"base")],
            standard_times=t + 600,
        ),
        RecordSpec(
            index=21,
            sequence=1,
            flags=FLAG_IN_USE,
            base_entry=20,
            base_sequence=1,
            include_standard_info=False,
            file_names=[FileNameSpec(name="from-attr-list.txt", parent=5, times=t + 601)],
            standard_times=t + 601,
        ),
    ]

    fixtures["named_data_in_extension"] = _root_and_mft_slots() + [
        RecordSpec(
            index=30,
            sequence=1,
            flags=FLAG_IN_USE,
            file_names=[FileNameSpec(name="ads-base.txt", parent=5, times=t + 700)],
            attr_list=[
                AttrListEntry(
                    attr_type=0x80,
                    target_entry=31,
                    target_sequence=1,
                    name="Zone.Identifier",
                ),
            ],
            data_streams=[DataStreamSpec(payload=b"primary")],
            standard_times=t + 700,
        ),
        RecordSpec(
            index=31,
            sequence=1,
            flags=FLAG_IN_USE,
            base_entry=30,
            base_sequence=1,
            include_standard_info=False,
            file_names=[],
            data_streams=[
                DataStreamSpec(
                    name="Zone.Identifier",
                    resident=True,
                    payload=b"[ZoneTransfer]\r\nZoneId=3\r\n",
                )
            ],
        ),
    ]

    fixtures["resident_and_nonresident_ads"] = _root_and_mft_slots() + [
        RecordSpec(
            index=40,
            sequence=1,
            flags=FLAG_IN_USE,
            file_names=[FileNameSpec(name="streams-contoso.bin", parent=5, times=t + 800)],
            data_streams=[
                DataStreamSpec(name="", resident=True, payload=b"main"),
                DataStreamSpec(
                    name="Zone.Identifier",
                    resident=True,
                    payload=b"[ZoneTransfer]\r\nZoneId=3\r\n",
                ),
                DataStreamSpec(
                    name="bigstream",
                    resident=False,
                    nonresident_size=8192,
                ),
            ],
            standard_times=t + 800,
        )
    ]

    fixtures["zero_and_invalid_filetimes"] = _root_and_mft_slots() + [
        RecordSpec(
            index=50,
            sequence=1,
            flags=FLAG_IN_USE,
            file_names=[FileNameSpec(name="zero-times.txt", parent=5, times=0, namespace=NS_WIN32)],
            data_streams=[DataStreamSpec(payload=b"z")],
            standard_times=0,
        ),
        RecordSpec(
            index=51,
            sequence=1,
            flags=FLAG_IN_USE,
            # Invalid / huge FILETIME tick value (parsers should not crash).
            file_names=[
                FileNameSpec(
                    name="bad-times.txt",
                    parent=5,
                    times=0xFFFFFFFFFFFFFFFF,
                    namespace=NS_WIN32,
                )
            ],
            data_streams=[DataStreamSpec(payload=b"z")],
            standard_times=0xFFFFFFFFFFFFFFFF,
        ),
    ]

    fixtures["subsecond_distinct_timestamps"] = _root_and_mft_slots() + [
        RecordSpec(
            index=60,
            sequence=1,
            flags=FLAG_IN_USE,
            # SI and FN differ by 7 ticks (< 1 µs) so fan-out may diverge if
            # one side truncates sub-second precision.
            file_names=[
                FileNameSpec(
                    name="subsec-alice.txt",
                    parent=5,
                    times=t + 900 + 7,
                    namespace=NS_WIN32,
                )
            ],
            data_streams=[DataStreamSpec(payload=b"s")],
            standard_times=t + 900,
        )
    ]

    # 4 KiB MFT records (common on recent Windows volumes). Exercises FE stride
    # detection: a 4096-byte probe must not miss the next-slot signature.
    fixtures["record_size_4096"] = [
        RecordSpec(
            index=0,
            sequence=1,
            flags=FLAG_IN_USE,
            file_names=[FileNameSpec(name="$MFT", parent=5, namespace=NS_WIN32)],
            data_streams=[
                DataStreamSpec(
                    name="",
                    resident=False,
                    nonresident_size=8 * RECORD_SIZE_4K,
                )
            ],
            standard_times=t + 1,
        ),
        RecordSpec(
            index=5,
            sequence=1,
            flags=FLAG_IN_USE | FLAG_DIRECTORY,
            file_names=[FileNameSpec(name=".", parent=5, namespace=NS_WIN32, flags=0x10)],
            standard_times=t + 2,
        ),
        RecordSpec(
            index=6,
            sequence=1,
            flags=FLAG_IN_USE,
            file_names=[FileNameSpec(name="alice-4k.txt", parent=5, times=t + 1000)],
            data_streams=[DataStreamSpec(payload=b"four-k")],
            standard_times=t + 1000,
        ),
        RecordSpec(
            index=7,
            sequence=2,
            flags=0,  # deleted / recoverable
            file_names=[FileNameSpec(name="alice-4k-deleted.txt", parent=5, times=t + 1001)],
            data_streams=[DataStreamSpec(payload=b"gone4k")],
            standard_times=t + 1001,
        ),
    ]

    return fixtures


def build_all_fixtures(out_dir: Path) -> dict[str, Path]:
    """Write every synthetic fixture under ``out_dir``; return name → path."""
    out_dir.mkdir(parents=True, exist_ok=True)
    sizes = fixture_record_sizes()
    written: dict[str, Path] = {}
    for name, specs in fixture_specs().items():
        path = out_dir / f"{name}.mft"
        path.write_bytes(build_mft(specs, record_size=sizes.get(name, RECORD_SIZE)))
        written[name] = path
    return written


def write_fixture_catalog(out_dir: Path, paths: dict[str, Path]) -> Path:
    """Write a content-free catalog (names + sizes only) beside the fixtures."""
    sizes = fixture_record_sizes()
    catalog = {
        "note": (
            "Synthetic $MFT fixtures for MFT parity (#348/#349). Placeholder names only. "
            "Built by processor.testbed.mft_fixtures.builder from the NTFS FILE "
            "record layout — not fe-mft --generate."
        ),
        "record_size_default": RECORD_SIZE,
        "fixtures": {
            name: {
                "file": path.name,
                "bytes": path.stat().st_size,
                "record_size": sizes.get(name, RECORD_SIZE),
            }
            for name, path in sorted(paths.items())
        },
    }
    catalog_path = out_dir / "catalog.json"
    catalog_path.write_text(json.dumps(catalog, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return catalog_path


def iter_fixture_names() -> Iterable[str]:
    return fixture_specs().keys()


# FILETIME for 1978-08-31T21:42:17.923000Z — Python ``int(dt.timestamp()*1000)``
# truncates to …922 (float-ms quirk; Grill Q3 / #339).
FLOAT_MS_FILETIME = 119_179_213_379_230_000

# FILETIME for 1969-12-31T23:59:59Z (pre-1970; toward-zero ms truncation).
PRE_1970_FILETIME = 116_444_735_990_000_000


def action_parity_fixture_specs() -> dict[str, list[RecordSpec]]:
    """Synthetic fixtures for #339 T1 action-stream parity (placeholders only)."""
    t = BASE_FILETIME
    fixtures: dict[str, list[RecordSpec]] = {}

    # ADS + Zone.Identifier MotW with contoso URLs.
    motw = (
        b"[ZoneTransfer]\r\nZoneId=3\r\n"
        b"HostUrl=https://files.contoso.com/drop.zip\r\n"
        b"ReferrerUrl=https://mail.contoso.com/\r\n"
    )
    fixtures["ads_motw_contoso"] = _root_and_mft_slots() + [
        RecordSpec(
            index=70,
            sequence=1,
            flags=FLAG_IN_USE,
            file_names=[FileNameSpec(name="drop.zip", parent=5, times=t + 1100)],
            data_streams=[
                DataStreamSpec(name="", resident=True, payload=b"payload"),
                DataStreamSpec(name="Zone.Identifier", resident=True, payload=motw),
            ],
            standard_times=t + 1100,
        )
    ]

    # Names with comma, quote, semicolon, newline, and FS (\\x1c).
    weird = 'a,b"c;d\ne\x1cf.txt'
    fixtures["special_char_names"] = _root_and_mft_slots() + [
        RecordSpec(
            index=71,
            sequence=1,
            flags=FLAG_IN_USE,
            file_names=[FileNameSpec(name=weird, parent=5, times=t + 1200)],
            data_streams=[DataStreamSpec(payload=b"weird")],
            standard_times=t + 1200,
        )
    ]

    # Deleted record (not in use).
    fixtures["deleted_record"] = _root_and_mft_slots() + [
        RecordSpec(
            index=72,
            sequence=4,
            flags=0,
            file_names=[FileNameSpec(name="alice-gone.txt", parent=5, times=t + 1300)],
            data_streams=[DataStreamSpec(payload=b"x")],
            standard_times=t + 1300,
        )
    ]

    # Parent entry missing → path reconstruction yields [Unknown].
    fixtures["unknown_parent"] = _root_and_mft_slots() + [
        RecordSpec(
            index=73,
            sequence=1,
            flags=FLAG_IN_USE,
            file_names=[FileNameSpec(name="orphan-alice.txt", parent=999, times=t + 1400)],
            data_streams=[DataStreamSpec(payload=b"orphan")],
            standard_times=t + 1400,
        )
    ]

    # Equal SI / FN timestamps (single fan-out group).
    fixtures["equal_si_fn_timestamps"] = _root_and_mft_slots() + [
        RecordSpec(
            index=74,
            sequence=1,
            flags=FLAG_IN_USE,
            file_names=[FileNameSpec(name="equal-ts.txt", parent=5, times=t + 1500)],
            data_streams=[DataStreamSpec(payload=b"eq")],
            standard_times=t + 1500,
        )
    ]

    # Pre-1970 FILETIME.
    fixtures["pre_1970_timestamps"] = _root_and_mft_slots() + [
        RecordSpec(
            index=75,
            sequence=1,
            flags=FLAG_IN_USE,
            file_names=[FileNameSpec(name="pre1970.txt", parent=5, times=PRE_1970_FILETIME)],
            data_streams=[DataStreamSpec(payload=b"old")],
            standard_times=PRE_1970_FILETIME,
        )
    ]

    # Float-ms edge (…17.923Z → …922 via int(timestamp*1000)).
    fixtures["float_ms_edge"] = _root_and_mft_slots() + [
        RecordSpec(
            index=76,
            sequence=1,
            flags=FLAG_IN_USE,
            file_names=[FileNameSpec(name="float-ms.txt", parent=5, times=FLOAT_MS_FILETIME)],
            data_streams=[DataStreamSpec(payload=b"ms")],
            standard_times=FLOAT_MS_FILETIME,
        )
    ]

    # Empty-path root: only $MFT + root "." (exercises empty / root path handling).
    fixtures["empty_path_root"] = _root_and_mft_slots()

    # Drive-prefix target: ordinary file; runner passes drive_letter=C:/.
    fixtures["drive_prefix"] = _root_and_mft_slots() + [
        RecordSpec(
            index=77,
            sequence=1,
            flags=FLAG_IN_USE,
            file_names=[FileNameSpec(name="drive-alice.txt", parent=5, times=t + 1600)],
            data_streams=[DataStreamSpec(payload=b"drv")],
            standard_times=t + 1600,
        )
    ]

    # Oversized search_blob: deep tree of long Unicode directory names so the
    # serialized OCSF document exceeds 8 KiB and truncates mid multi-byte char.
    # (MotW URLs alone cannot inflate past the FE 2048-char cap / resident record.)
    chain: list[RecordSpec] = _root_and_mft_slots()
    parent = 5
    idx = 80
    for depth in range(28):
        # ~200 chars with a multi-byte tail so a byte cut can land mid-character.
        name = (f"d{depth:02d}-" + ("a" * 180) + "中文尾")[:200]
        chain.append(
            RecordSpec(
                index=idx,
                sequence=1,
                flags=FLAG_IN_USE | FLAG_DIRECTORY,
                file_names=[
                    FileNameSpec(name=name, parent=parent, times=t + 1700 + depth, flags=0x10)
                ],
                standard_times=t + 1700 + depth,
            )
        )
        parent = idx
        idx += 1
    leaf = ("blob-" + ("x" * 80) + "\x1c" + "末端.txt")[:120]
    small_motw = (
        b"[ZoneTransfer]\r\nZoneId=3\r\n"
        b"HostUrl=https://files.contoso.com/oversized.zip\r\n"
        b"ReferrerUrl=https://mail.contoso.com/\r\n"
    )
    chain.append(
        RecordSpec(
            index=idx,
            sequence=1,
            flags=FLAG_IN_USE,
            file_names=[FileNameSpec(name=leaf, parent=parent, times=t + 1800)],
            data_streams=[
                DataStreamSpec(name="", resident=True, payload=b"body"),
                DataStreamSpec(name="Zone.Identifier", resident=True, payload=small_motw),
            ],
            standard_times=t + 1800,
        )
    )
    fixtures["search_blob_oversized"] = chain

    return fixtures


def build_action_parity_fixtures(out_dir: Path) -> dict[str, Path]:
    """Write #339 T1 synthetic fixtures under ``out_dir``; return name → path."""
    out_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}
    for name, specs in action_parity_fixture_specs().items():
        path = out_dir / f"{name}.mft"
        path.write_bytes(build_mft(specs))
        written[name] = path
    return written
