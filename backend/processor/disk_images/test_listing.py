"""Tests for $MFT extraction and file-listing rows (#511).

Public msuhanov sample fetched by ``scripts/disk-images/fetch_samples.py``
into ``.cache/disk-images/`` (gitignored). Independent expected listing is
the committed JSON fixture produced outside the listing builder. No client
data; placeholders ``contoso`` / ``WS-01`` only.
"""

from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dfir_ntfs import MFT as real_mft
from dfir_ntfs import Attributes

from processor.disk_images import (
    SOURCE_DIRECTORY_WALK,
    SOURCE_MFT,
    MftExtractError,
    MftTooLargeError,
    extract_and_list_image,
    open_raw,
)
from processor.disk_images.listing import (
    ListingRow,
    _extract_mft,
    build_listing_from_mft,
)
from processor.disk_images.partitions import Partition, list_partitions
from processor.testbed.mft_fixtures.builder import (
    DataStreamSpec,
    FileNameSpec,
    RecordSpec,
    build_record,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
CACHE = REPO_ROOT / ".cache" / "disk-images"
MANIFEST = REPO_ROOT / "docs" / "disk-images" / "samples" / "manifest.json"
FETCH_SCRIPT = REPO_ROOT / "scripts" / "disk-images" / "fetch_samples.py"
EXPECTED = (
    REPO_ROOT
    / "docs"
    / "disk-images"
    / "samples"
    / "expected-listing-msuhanov-ntfs-lastaccess.json"
)

PUBLIC_RAW = CACHE / "msuhanov-ntfs-lastaccess" / "ntfs-lastaccess.raw"
ROW_FIELDS = {
    "organization",
    "system",
    "image_id",
    "partition_index",
    "entry_number",
    "sequence",
    "full_path",
    "name",
    "type",
    "size",
    "is_deleted",
    "created",
    "modified",
    "accessed",
    "mft_modified",
    "source",
}


def _ensure_public_raw() -> Path:
    if PUBLIC_RAW.is_file():
        return PUBLIC_RAW
    if not FETCH_SCRIPT.is_file():
        raise unittest.SkipTest(f"missing fetch script {FETCH_SCRIPT}")
    subprocess.run(
        [
            sys.executable,
            str(FETCH_SCRIPT),
            "--cache-dir",
            str(CACHE),
            "--skip-derive",
        ],
        check=True,
        cwd=str(REPO_ROOT),
    )
    if not PUBLIC_RAW.is_file():
        raise unittest.SkipTest(f"public raw sample missing at {PUBLIC_RAW}")
    return PUBLIC_RAW


def _expected_entries() -> list[dict]:
    if not EXPECTED.is_file():
        raise unittest.SkipTest(f"missing independent listing fixture {EXPECTED}")
    doc = json.loads(EXPECTED.read_text(encoding="utf-8"))
    return list(doc["entries"])


@unittest.skipUnless(MANIFEST.is_file(), "disk-image sample manifest missing")
class MftExtractionAndListingTest(unittest.TestCase):
    def test_extract_mft_and_listing_from_public_sample(self) -> None:
        path = _ensure_public_raw()
        expected = _expected_entries()
        with tempfile.TemporaryDirectory() as tmp:
            result = extract_and_list_image(
                path,
                tmp,
                image_id="public-raw",
                organization="contoso",
                system="WS-01",
            )

            self.assertEqual(len(result.extracted), 1)
            extracted = result.extracted[0]
            self.assertEqual(extracted.partition_index, 0)
            self.assertEqual(extracted.offset, 65536)
            self.assertTrue(extracted.path.is_file())
            self.assertEqual(extracted.path.name, "$MFT")
            self.assertTrue(extracted.path.read_bytes().startswith(b"FILE"))
            provenance = json.loads(extracted.provenance_path.read_text(encoding="utf-8"))
            self.assertEqual(provenance["partition_index"], 0)
            self.assertEqual(provenance["offset"], 65536)
            self.assertEqual(provenance["image_id"], "public-raw")

        self.assertTrue(result.rows)
        self.assertTrue(all(row.source == SOURCE_MFT for row in result.rows))
        self.assertTrue(all(row.organization == "contoso" for row in result.rows))
        self.assertTrue(all(row.system == "WS-01" for row in result.rows))
        self.assertTrue(all(row.image_id == "public-raw" for row in result.rows))

        keys = [(row.partition_index, row.entry_number, row.sequence) for row in result.rows]
        self.assertEqual(len(keys), len(set(keys)), "each MFT entry must appear once")

        nested = [row for row in result.rows if row.full_path == "/test/1.txt"]
        self.assertEqual(len(nested), 1)
        self.assertEqual(nested[0].name, "1.txt")
        self.assertEqual(nested[0].type, "file")
        self.assertFalse(nested[0].is_deleted)
        self.assertGreater(nested[0].size, 0)
        folder = [row for row in result.rows if row.full_path == "/test"]
        self.assertEqual(len(folder), 1)
        self.assertEqual(folder[0].type, "folder")

        got = {
            (row.entry_number, row.sequence, row.full_path, row.type, row.is_deleted)
            for row in result.rows
        }
        want = {
            (
                item["entry_number"],
                item["sequence"],
                item["full_path"],
                item["type"],
                item["is_deleted"],
            )
            for item in expected
        }
        self.assertEqual(got, want)

        payload = nested[0].as_dict()
        self.assertEqual(set(payload.keys()), ROW_FIELDS)
        self.assertEqual(payload["source"], SOURCE_MFT)

    def test_stream_input_and_standalone_mft_paths(self) -> None:
        path = _ensure_public_raw()
        data = path.read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            result = extract_and_list_image(
                io.BytesIO(data),
                tmp,
                image_id="stream-raw",
                organization="contoso",
                system="WS-01",
            )
            standalone = build_listing_from_mft(
                result.extracted[0].path,
                image_id="stream-raw",
                partition_index=0,
                organization="contoso",
                system="WS-01",
            )
            with open_raw(path) as stream:
                via_reader = extract_and_list_image(
                    stream,
                    tmp,
                    image_id="open-raw",
                    organization="contoso",
                    system="WS-01",
                )
        paths = {row.full_path for row in result.rows}
        self.assertIn("/test/1.txt", paths)
        self.assertEqual(
            {(r.entry_number, r.sequence, r.full_path) for r in result.rows},
            {(r.entry_number, r.sequence, r.full_path) for r in standalone},
        )
        self.assertIn("/test/1.txt", {row.full_path for row in via_reader.rows})

    def test_directory_walk_fallback_same_shape(self) -> None:
        path = _ensure_public_raw()
        with tempfile.TemporaryDirectory() as tmp:
            forced = extract_and_list_image(
                path,
                tmp,
                image_id="walk-forced",
                organization="contoso",
                system="WS-01",
                force_directory_walk=True,
            )
            with patch(
                "processor.disk_images.listing._extract_mft",
                side_effect=RuntimeError("forced extract failure"),
            ):
                fallback = extract_and_list_image(
                    path,
                    tmp,
                    image_id="walk-fail",
                    organization="contoso",
                    system="WS-01",
                )
        for result in (forced, fallback):
            self.assertTrue(result.rows)
            self.assertTrue(all(row.source == SOURCE_DIRECTORY_WALK for row in result.rows))
            self.assertEqual(result.extracted, ())
            keys = [(row.entry_number, row.sequence) for row in result.rows]
            self.assertEqual(len(keys), len(set(keys)))
            payload = result.rows[0].as_dict()
            self.assertEqual(set(payload.keys()), ROW_FIELDS)
            paths = {row.full_path for row in result.rows}
            self.assertIn("/test/1.txt", paths)
            self.assertIn("/test", paths)
            nested = next(row for row in result.rows if row.full_path == "/test/1.txt")
            self.assertEqual(nested.type, "file")
            self.assertFalse(nested.is_deleted)

        with tempfile.TemporaryDirectory() as tmp:
            mft_rows = extract_and_list_image(
                path,
                tmp,
                image_id="mft-compare",
                organization="contoso",
                system="WS-01",
            ).rows
        mft_live = {(r.entry_number, r.sequence, r.full_path) for r in mft_rows if r.full_path}
        walk_live = {(r.entry_number, r.sequence, r.full_path) for r in forced.rows}
        # Walk is a subset of named MFT entries. Deleted MFT entries (none in
        # this public sample) would appear in MFT listing only.
        self.assertTrue(walk_live <= mft_live)

    def test_rejects_path_traversal_image_id(self) -> None:
        path = _ensure_public_raw()
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(Exception):
                extract_and_list_image(path, tmp, image_id="../escape")

    def test_refuses_mft_larger_than_partition_or_cap(self) -> None:
        path = _ensure_public_raw()

        class InflatedMftModule:
            def __getattr__(self, name: str):
                return getattr(real_mft, name)

            def FileSystemParser(self, stream, offset, *args, **kwargs):
                parser = real_mft.FileSystemParser(stream, offset, *args, **kwargs)
                parser.file_size = 10**12
                return parser

        table = list_partitions(path)
        part = next(p for p in table.partitions if p.processable)
        with tempfile.TemporaryDirectory() as tmp:
            with (
                path.open("rb") as fh,
                patch(
                    "processor.disk_images.listing._require_dfir_ntfs",
                    return_value=(Attributes, InflatedMftModule()),
                ),
            ):
                with self.assertRaises(MftExtractError) as raised:
                    _extract_mft(fh, part, Path(tmp), "oversize-claim", 5 * 1024**3)
            self.assertIn("exceeds cap", str(raised.exception))
            self.assertIsInstance(raised.exception, MftTooLargeError)
            self.assertFalse((Path(tmp) / "oversize-claim" / "p0" / "$MFT").exists())

            with self.assertRaises(MftTooLargeError) as capped:
                extract_and_list_image(
                    path,
                    tmp,
                    image_id="cap-small",
                    organization="contoso",
                    system="WS-01",
                    max_mft_bytes=1024,
                )
            self.assertIn("partition 0", str(capped.exception))
            self.assertFalse((Path(tmp) / "cap-small" / "p0" / "$MFT").exists())

    def test_extract_rejects_garbage_mft_signature(self) -> None:
        path = _ensure_public_raw()

        class GarbageMagicParser:
            def __init__(self, inner):
                self._inner = inner

            def __getattr__(self, name: str):
                return getattr(self._inner, name)

            def read(self, size: int = -1):
                data = self._inner.read(size)
                if data:
                    return b"XXXX" + data[4:] if len(data) >= 4 else b"XXXX"
                return data

        class GarbageMftModule:
            def __getattr__(self, name: str):
                return getattr(real_mft, name)

            def FileSystemParser(self, stream, offset, *args, **kwargs):
                parser = real_mft.FileSystemParser(stream, offset, *args, **kwargs)
                return GarbageMagicParser(parser)

        table = list_partitions(path)
        part = next(p for p in table.partitions if p.processable)
        with tempfile.TemporaryDirectory() as tmp:
            with (
                path.open("rb") as fh,
                patch(
                    "processor.disk_images.listing._require_dfir_ntfs",
                    return_value=(Attributes, GarbageMftModule()),
                ),
            ):
                with self.assertRaises(MftExtractError) as raised:
                    _extract_mft(fh, part, Path(tmp), "garbage-sig", 5 * 1024**3)
            self.assertIn("FILE/BAAD/CHKD", str(raised.exception))
            self.assertFalse((Path(tmp) / "garbage-sig" / "p0" / "$MFT").exists())

    def test_junk_and_truncated_mft_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            junk = Path(tmp) / "junk.mft"
            junk.write_bytes(b"XXXX" + b"\x00" * 4096)
            with self.assertRaises(MftExtractError):
                build_listing_from_mft(junk, image_id="junk", partition_index=0)

            path = _ensure_public_raw()
            result = extract_and_list_image(
                path,
                tmp,
                image_id="trunc-src",
                organization="contoso",
                system="WS-01",
            )
            truncated = Path(tmp) / "truncated.mft"
            truncated.write_bytes(result.extracted[0].path.read_bytes()[:100])
            with self.assertRaises(MftExtractError):
                build_listing_from_mft(truncated, image_id="trunc", partition_index=0)

            garbage = Path(tmp) / "garbage.mft"
            raw_mft = bytearray(result.extracted[0].path.read_bytes())
            raw_mft[:4] = b"XXXX"
            garbage.write_bytes(raw_mft)
            with self.assertRaises(MftExtractError):
                build_listing_from_mft(garbage, image_id="garbage", partition_index=0)

    def test_deleted_mft_entry_is_listed_and_marked(self) -> None:
        path = _ensure_public_raw()
        with tempfile.TemporaryDirectory() as tmp:
            result = extract_and_list_image(
                path,
                tmp,
                image_id="deleted-src",
                organization="contoso",
                system="WS-01",
            )
            target = next(row for row in result.rows if row.full_path == "/test/1.txt")
            self.assertFalse(target.is_deleted)
            mutated = bytearray(result.extracted[0].path.read_bytes())
            offset = target.entry_number * 1024
            flags = int.from_bytes(mutated[offset + 22 : offset + 24], "little")
            mutated[offset + 22 : offset + 24] = (flags & ~0x1).to_bytes(2, "little")
            deleted_mft = Path(tmp) / "deleted.mft"
            deleted_mft.write_bytes(mutated)
            rows = build_listing_from_mft(
                deleted_mft,
                image_id="deleted-src",
                partition_index=0,
                organization="contoso",
                system="WS-01",
            )
            hit = next(row for row in rows if row.entry_number == target.entry_number)
            self.assertEqual(hit.full_path, "/test/1.txt")
            self.assertTrue(hit.is_deleted)
            self.assertEqual(hit.source, SOURCE_MFT)

            record_size = int.from_bytes(mutated[0x1C:0x20], "little")
            new_index = len(mutated) // record_size
            appended = build_record(
                RecordSpec(
                    index=new_index,
                    sequence=3,
                    flags=0,
                    file_names=[FileNameSpec(name="alice-deleted.txt", parent=5)],
                    data_streams=[DataStreamSpec(payload=b"gone")],
                ),
                record_size=record_size,
            )
            synth_rows = build_listing_from_mft(
                io.BytesIO(bytes(mutated) + appended),
                image_id="deleted-src",
                partition_index=0,
                organization="contoso",
                system="WS-01",
            )
            synthetic = [row for row in synth_rows if row.name == "alice-deleted.txt"]
            self.assertEqual(len(synthetic), 1)
            self.assertTrue(synthetic[0].is_deleted)
            self.assertEqual(synthetic[0].entry_number, new_index)

    def test_listing_row_fields_stable(self) -> None:
        row = ListingRow(
            organization="contoso",
            system="WS-01",
            image_id="img",
            partition_index=0,
            entry_number=43,
            sequence=1,
            full_path="/test/1.txt",
            name="1.txt",
            type="file",
            size=143,
            is_deleted=False,
            created=None,
            modified=None,
            accessed=None,
            mft_modified=None,
            source=SOURCE_MFT,
        )
        self.assertEqual(set(row.as_dict().keys()), ROW_FIELDS)

    def test_partial_extract_is_unlinked_on_write_failure(self) -> None:
        class FailingWriteParser:
            file_size = 4096

            def __init__(self, *args: object, **kwargs: object) -> None:
                self._reads = 0

            def seek(self, *args: object, **kwargs: object) -> int:
                return 0

            def read(self, n: int = -1) -> bytes:
                self._reads += 1
                if self._reads == 1:
                    return b"FILE"[:n]
                if self._reads == 2:
                    return (b"FILE" + b"\x00" * 1020)[:n]
                raise OSError("simulated disk full")

        class FakeMftModule:
            FileSystemParser = FailingWriteParser

        part = Partition(
            index=0,
            offset=0,
            size=64 * 1024,
            filesystem="ntfs",
            processable=True,
            scheme="bare",
            type_id="0x07",
        )
        with tempfile.TemporaryDirectory() as tmp:
            with patch(
                "processor.disk_images.listing._require_dfir_ntfs",
                return_value=(None, FakeMftModule),
            ):
                with self.assertRaises(OSError):
                    _extract_mft(io.BytesIO(b"x"), part, Path(tmp), "partial-mft", 64 * 1024)
            self.assertFalse((Path(tmp) / "partial-mft" / "p0" / "$MFT").exists())


if __name__ == "__main__":
    unittest.main()
