"""Tests for container metadata seam (#539 / Spec v2 ticket 2a).

Public samples only (Digital Corpora, msuhanov, or built in CI via ewfacquire).
No client data, credentials, or engagement identifiers.
"""

from __future__ import annotations

import hashlib
import io
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
import uuid
from pathlib import Path
from unittest import mock

from processor.disk_images import metadata as metadata_mod
from processor.disk_images.metadata import (
    NOTE_NOT_RECORDED_IN_FORMAT,
    NOTE_STORED_HASH_UNVERIFIED,
    NOTE_TIME_ZONE_NOT_RECORDED,
    REASON_CORRUPT_HEADER,
    REASON_ENCRYPTED,
    REASON_INCOMPLETE_SET,
    REASON_READ_CAP_EXCEEDED,
    REASON_UNKNOWN_FORMAT,
    STATUS_OK,
    STATUS_PARTIAL,
    STATUS_UNAVAILABLE,
    read_container_metadata,
)
from processor.disk_images.readonly_counted import (
    METADATA_READ_CAP_BYTES,
    ByteBudget,
    ReadOnlyCountedIO,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
CACHE = REPO_ROOT / ".cache" / "disk-images"
CORPORA = CACHE / "digital-corpora"
PUBLIC_RAW = CACHE / "msuhanov-ntfs-lastaccess" / "ntfs-lastaccess.raw"
FETCH_SCRIPT = REPO_ROOT / "scripts" / "disk-images" / "fetch_samples.py"
PUBLIC_DERIVED = CACHE / "derived-from-public"
SYNTH_DERIVED = CACHE / "derived-from-synthetic"
SYNTH_RAW = CACHE / "synthetic-tiny-ntfs" / "synthetic.raw"

NTFS1_E01 = CORPORA / "ntfs1-gen0.E01"
CANON2_E01 = CORPORA / "nps-2009-canon2-gen6.E01"

# Spec / ticket listed 02:53:50; the public sample records 10:53:50 as-written.
NTFS1_ACQUISITION_DATE = "Fri Feb 22 10:53:50 2013"
NTFS1_MEDIA_SIZE = 516_554_752
CANON2_MEDIA_SIZE = 31_129_600

NTFS1_URL = "https://downloads.digitalcorpora.org/corpora/drives/nps-2009-ntfs1/ntfs1-gen0.E01"
NTFS1_SHA256 = "96e525f53d50f986461151f8e9c07588633215477a6b8a3f744b2eeebe512460"
CANON2_URL = (
    "https://downloads.digitalcorpora.org/corpora/drives/nps-2009-canon2/nps-2009-canon2-gen6.E01"
)
CANON2_SHA256 = "10483722d84e0cefcb693b11dea2d32dbd3ad2f06f8c9656688c8c730fe41579"


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _mtime_ns(path: Path) -> int:
    return path.stat().st_mtime_ns


def _fetch_corpora(name: str, url: str, sha256: str) -> Path:
    CORPORA.mkdir(parents=True, exist_ok=True)
    path = CORPORA / name
    if path.is_file() and _sha256_file(path) == sha256:
        return path
    req = urllib.request.Request(url, headers={"User-Agent": "fe-disk-image-metadata-539"})
    with urllib.request.urlopen(req, timeout=300) as resp:
        data = resp.read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != sha256:
        raise unittest.SkipTest(f"SHA-256 mismatch for {name}: got {digest}")
    path.write_bytes(data)
    return path


def _ensure_public_raw() -> Path:
    if PUBLIC_RAW.is_file():
        return PUBLIC_RAW
    if not FETCH_SCRIPT.is_file():
        raise unittest.SkipTest("fetch_samples.py missing")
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
        raise unittest.SkipTest(f"public raw missing at {PUBLIC_RAW}")
    return PUBLIC_RAW


def _require_ewfacquire() -> None:
    if shutil.which("ewfacquire") is None:
        raise unittest.SkipTest("ewfacquire not on PATH")


def _build_placeholder_e01(raw: Path, stem: Path) -> Path:
    _require_ewfacquire()
    for old in stem.parent.glob(stem.name + ".E0*"):
        old.unlink()
    subprocess.run(
        [
            "ewfacquire",
            "-u",
            "-q",
            "-t",
            str(stem),
            "-c",
            "none",
            "-f",
            "encase6",
            "-C",
            "PLACEHOLDER",
            "-D",
            "PLACEHOLDER",
            "-e",
            "PLACEHOLDER",
            "-E",
            "PLACEHOLDER",
            "-N",
            "PLACEHOLDER",
            "-m",
            "fixed",
            "-M",
            "logical",
            str(raw),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    e01 = Path(str(stem) + ".E01")
    if not e01.is_file():
        raise unittest.SkipTest(f"ewfacquire did not produce {e01}")
    return e01


def _build_multi_e01(raw: Path, stem: Path, segment_bytes: int = 1_048_576) -> list[Path]:
    _require_ewfacquire()
    for old in stem.parent.glob(stem.name + ".E0*"):
        old.unlink()
    subprocess.run(
        [
            "ewfacquire",
            "-u",
            "-q",
            "-t",
            str(stem),
            "-c",
            "none",
            "-f",
            "encase6",
            "-C",
            "PLACEHOLDER",
            "-D",
            "PLACEHOLDER",
            "-e",
            "PLACEHOLDER",
            "-E",
            "PLACEHOLDER",
            "-N",
            "PLACEHOLDER",
            "-m",
            "fixed",
            "-M",
            "logical",
            "-S",
            str(segment_bytes),
            str(raw),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    segments = sorted(stem.parent.glob(stem.name + ".E0*"))
    if len(segments) < 2:
        raise unittest.SkipTest("multi-segment E01 not produced")
    return segments


class ReadOnlyCountedIOTest(unittest.TestCase):
    def test_write_and_truncate_raise(self) -> None:
        budget = ByteBudget(limit=1024)
        raw = io.BytesIO(b"abcdef")
        wrapper = ReadOnlyCountedIO(raw, budget)
        with self.assertRaises(io.UnsupportedOperation):
            wrapper.write(b"x")
        with self.assertRaises(io.UnsupportedOperation):
            wrapper.truncate(1)
        self.assertEqual(wrapper.read(3), b"abc")
        self.assertEqual(budget.used, 3)


class MetadataReaderGrepTest(unittest.TestCase):
    def test_reader_module_uses_file_object_api_only(self) -> None:
        """Fail if the metadata reader uses path-based libyal open()."""
        source = Path(metadata_mod.__file__).read_text(encoding="utf-8")
        self.assertIn("open_file_objects", source)
        # Ban path-based opens only — ``open_file_objects`` is required.
        banned = re.compile(
            r"""(?x)
            \bhandle\.open\s*\((?!file_objects)
            | \bhandle\.open_extent_data_files\s*\(
            | \bpyewf\.open\s*\(
            | \bpyvhdi\.open\s*\(
            | \bpyvmdk\.open\s*\(
            | \.open\(\s*str\s*\(
            | \bewf_handle\.open\s*\((?!file_objects)
            """
        )
        match = banned.search(source)
        if match is not None:
            self.fail(f"path-based libyal open() found in metadata reader: {match.group(0)!r}")


class ContainerMetadataPublicSampleTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        try:
            import pyewf  # noqa: F401
        except ImportError as exc:
            raise unittest.SkipTest(f"pyewf unavailable: {exc}") from exc
        cls.ntfs1 = _fetch_corpora("ntfs1-gen0.E01", NTFS1_URL, NTFS1_SHA256)
        cls.canon2 = _fetch_corpora("nps-2009-canon2-gen6.E01", CANON2_URL, CANON2_SHA256)

    def test_canon2_media_size_and_sector(self) -> None:
        before_hash = _sha256_file(self.canon2)
        before_mtime = _mtime_ns(self.canon2)
        started = time.perf_counter()
        record = read_container_metadata(self.canon2)
        elapsed = time.perf_counter() - started
        self.assertEqual(record.status, STATUS_OK)
        self.assertIsNone(record.reason_code)
        self.assertEqual(record.detected_format, "ewf")
        self.assertEqual(record.fields["media_size"].value, CANON2_MEDIA_SIZE)
        self.assertEqual(record.fields["bytes_per_sector"].value, 512)
        self.assertLessEqual(elapsed, 5.0)
        self.assertLessEqual(record.bytes_read, METADATA_READ_CAP_BYTES)
        self.assertEqual(_sha256_file(self.canon2), before_hash)
        self.assertEqual(_mtime_ns(self.canon2), before_mtime)

    def test_ntfs1_media_size_and_acquisition_date(self) -> None:
        before_hash = _sha256_file(self.ntfs1)
        before_mtime = _mtime_ns(self.ntfs1)
        started = time.perf_counter()
        record = read_container_metadata(self.ntfs1)
        elapsed = time.perf_counter() - started
        self.assertEqual(record.status, STATUS_OK)
        self.assertEqual(record.fields["media_size"].value, NTFS1_MEDIA_SIZE)
        acquisition = record.fields["acquisition_date"]
        self.assertEqual(acquisition.value, NTFS1_ACQUISITION_DATE)
        self.assertEqual(acquisition.note, NOTE_TIME_ZONE_NOT_RECORDED)
        self.assertFalse(acquisition.sensitive)
        self.assertLessEqual(elapsed, 5.0)
        self.assertLessEqual(record.bytes_read, METADATA_READ_CAP_BYTES)
        self.assertEqual(_sha256_file(self.ntfs1), before_hash)
        self.assertEqual(_mtime_ns(self.ntfs1), before_mtime)
        # Description from the sample is sensitive header text.
        if "description" in record.fields:
            self.assertTrue(record.fields["description"].sensitive)

    def test_stream_input_ewf(self) -> None:
        data = self.ntfs1.read_bytes()
        record = read_container_metadata(io.BytesIO(data))
        self.assertEqual(record.status, STATUS_OK)
        self.assertEqual(record.fields["media_size"].value, NTFS1_MEDIA_SIZE)

    def test_non_disk_stream_unknown_format(self) -> None:
        record = read_container_metadata(io.BytesIO(b"not a disk image payload"))
        self.assertEqual(record.status, STATUS_UNAVAILABLE)
        self.assertEqual(record.reason_code, REASON_UNKNOWN_FORMAT)
        self.assertNotIn("message", record.to_dict())


class ContainerMetadataSyntheticTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        try:
            import pyewf  # noqa: F401
        except ImportError as exc:
            raise unittest.SkipTest(f"pyewf unavailable: {exc}") from exc
        _require_ewfacquire()
        cls._tmpdir = tempfile.TemporaryDirectory()
        root = Path(cls._tmpdir.name)
        cls.raw = root / "tiny.raw"
        cls.raw.write_bytes(b"\x00" * (1024 * 1024))
        cls.placeholder_e01 = _build_placeholder_e01(cls.raw, root / "placeholder")

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmpdir.cleanup()

    def test_placeholder_sensitive_fields(self) -> None:
        record = read_container_metadata(self.placeholder_e01)
        self.assertEqual(record.status, STATUS_OK)
        for key in (
            "examiner_name",
            "case_number",
            "evidence_number",
            "description",
            "notes",
        ):
            self.assertIn(key, record.fields)
            self.assertTrue(record.fields[key].sensitive, msg=key)
            self.assertEqual(record.fields[key].value, "PLACEHOLDER")
        if "stored_md5" in record.fields:
            self.assertEqual(record.fields["stored_md5"].note, NOTE_STORED_HASH_UNVERIFIED)

    def test_lone_e01_incomplete_set(self) -> None:
        multi_raw = Path(self._tmpdir.name) / "multi.raw"
        multi_raw.write_bytes(b"\x00" * (8 * 1024 * 1024))
        segments = _build_multi_e01(multi_raw, Path(self._tmpdir.name) / "multi")
        with tempfile.TemporaryDirectory() as tmp:
            lone = Path(tmp) / "multi.E01"
            shutil.copy(segments[0], lone)
            before = _sha256_file(lone)
            record = read_container_metadata(lone)
            self.assertEqual(record.status, STATUS_PARTIAL)
            self.assertEqual(record.reason_code, REASON_INCOMPLETE_SET)
            self.assertNotIn("segment_count", record.fields)
            # Header fields still present.
            self.assertIn("acquisition_date", record.fields)
            self.assertEqual(record.fields["acquisition_date"].note, NOTE_TIME_ZONE_NOT_RECORDED)
            self.assertEqual(_sha256_file(lone), before)
            # Coded errors only — no message text attribute on the record.
            as_dict = record.to_dict()
            self.assertNotIn("message", as_dict)
            self.assertNotIn("error", as_dict)

    def test_split_raw_incomplete_set(self) -> None:
        public = _ensure_public_raw()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            part0 = root / "disk.split.00.raw"
            part1 = root / "disk.split.01.raw"
            data = public.read_bytes()
            mid = len(data) // 2
            part0.write_bytes(data[:mid])
            part1.write_bytes(data[mid:])
            # Only the first piece is presented to the seam.
            alone = Path(tmp) / "alone"
            alone.mkdir()
            lone = alone / "disk.split.00.raw"
            shutil.copy(part0, lone)
            record = read_container_metadata(lone)
            self.assertEqual(record.status, STATUS_PARTIAL)
            self.assertEqual(record.reason_code, REASON_INCOMPLETE_SET)
            self.assertNotIn("piece_count", record.fields)
            self.assertEqual(record.fields["sector_size"].value, 512)

    def test_complete_split_raw(self) -> None:
        public = _ensure_public_raw()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            part0 = root / "disk.split.00.raw"
            part1 = root / "disk.split.01.raw"
            data = public.read_bytes()
            mid = len(data) // 2
            part0.write_bytes(data[:mid])
            part1.write_bytes(data[mid:])
            record = read_container_metadata(part0)
            self.assertEqual(record.status, STATUS_OK)
            self.assertEqual(record.fields["piece_count"].value, 2)
            self.assertEqual(record.fields["sector_size"].value, 512)

    def test_sparse_200gib_raw_under_limits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sparse-200gib.raw"
            # 200 GiB sparse file with an MBR signature only.
            with path.open("wb") as fh:
                fh.truncate(200 * 1024**3)
                fh.seek(510)
                fh.write(b"\x55\xaa")
            before = _mtime_ns(path)
            started = time.perf_counter()
            record = read_container_metadata(path)
            elapsed = time.perf_counter() - started
            self.assertEqual(record.status, STATUS_OK)
            self.assertEqual(record.detected_format, "raw")
            self.assertEqual(record.fields["piece_count"].value, 1)
            self.assertLessEqual(elapsed, 5.0)
            self.assertLessEqual(record.bytes_read, METADATA_READ_CAP_BYTES)
            self.assertEqual(_mtime_ns(path), before)

    def test_unknown_corrupt_encrypted_reason_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            unknown = root / "notes.txt"
            unknown.write_text("not an image\n", encoding="utf-8")
            record = read_container_metadata(unknown)
            self.assertEqual(record.status, STATUS_UNAVAILABLE)
            self.assertEqual(record.reason_code, REASON_UNKNOWN_FORMAT)
            self.assertNotIn("message", record.to_dict())

            corrupt = root / "broken.E01"
            corrupt.write_bytes(b"EVF\x09\x0d\x0a\xff\x00" + b"\x00" * 64)
            record = read_container_metadata(corrupt)
            self.assertEqual(record.status, STATUS_UNAVAILABLE)
            self.assertEqual(record.reason_code, REASON_CORRUPT_HEADER)
            self.assertNotIn("message", record.to_dict())

        # Encrypted Ex01 cannot be built reliably by header patching in this
        # environment; exercise the seam with a mocked library handle and say so.
        self._assert_encrypted_via_mocked_handle()

    def _assert_encrypted_via_mocked_handle(self) -> None:
        """Encrypted case via mocked pyewf handle (header patching not reliable)."""

        class _EncryptedHandle:
            def open_file_objects(self, _files):
                raise OSError("unable to open encrypted EWF image: password required")

            def close(self) -> None:
                return None

        class _FakePyewf:
            @staticmethod
            def handle():
                return _EncryptedHandle()

            @staticmethod
            def glob(path: str):
                return [path]

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.Ex01"
            path.write_bytes(b"EVF\x09\x0d\x0a\xff\x00" + b"\x00" * 128)
            with mock.patch.object(metadata_mod, "_require_pyewf", return_value=_FakePyewf()):
                record = read_container_metadata(path, format="ewf")
            self.assertEqual(record.status, STATUS_UNAVAILABLE)
            self.assertEqual(record.reason_code, REASON_ENCRYPTED)
            self.assertNotIn("message", record.to_dict())

    def test_read_cap_exceeded_on_multi_segment(self) -> None:
        multi_raw = Path(self._tmpdir.name) / "cap.raw"
        # ~8 MiB → several 1 MiB segments; a tiny cap forces read_cap_exceeded.
        multi_raw.write_bytes(b"\x00" * (8 * 1024 * 1024))
        segments = _build_multi_e01(multi_raw, Path(self._tmpdir.name) / "cap")
        record = read_container_metadata(segments[0], read_cap_bytes=64)
        self.assertEqual(record.status, STATUS_PARTIAL)
        self.assertEqual(record.reason_code, REASON_READ_CAP_EXCEEDED)
        self.assertLessEqual(record.bytes_read, METADATA_READ_CAP_BYTES)

    def test_synthetic_120_segment_e01(self) -> None:
        """120-segment E01 completes under the cap or returns partial/read_cap_exceeded."""
        import pyewf

        cache_dir = CACHE / "metadata-120-segment"
        cache_dir.mkdir(parents=True, exist_ok=True)
        marker = cache_dir / "wide.E01"
        segments = [Path(n) for n in pyewf.glob(str(marker))] if marker.is_file() else []
        if len(segments) < 120:
            raw = cache_dir / "wide.raw"
            # Minimum segment size is 1 MiB; 120 MiB → ~120 segments with -c none.
            if not raw.is_file() or raw.stat().st_size < 120 * 1024 * 1024:
                with raw.open("wb") as fh:
                    fh.truncate(120 * 1024 * 1024)
            _build_multi_e01(raw, cache_dir / "wide", segment_bytes=1_048_576)
            segments = [Path(n) for n in pyewf.glob(str(marker))]
        self.assertGreaterEqual(len(segments), 120, msg=f"got {len(segments)} segments")
        before = _sha256_file(segments[0])
        started = time.perf_counter()
        record = read_container_metadata(segments[0])
        elapsed = time.perf_counter() - started
        self.assertLessEqual(elapsed, 5.0)
        self.assertLessEqual(record.bytes_read, METADATA_READ_CAP_BYTES)
        if record.status == STATUS_OK:
            self.assertIsNone(record.reason_code)
            self.assertGreaterEqual(record.fields["segment_count"].value, 120)
        else:
            self.assertEqual(record.status, STATUS_PARTIAL)
            self.assertEqual(record.reason_code, REASON_READ_CAP_EXCEEDED)
        self.assertEqual(_sha256_file(segments[0]), before)


def _derive_tools_available() -> bool:
    return shutil.which("qemu-img") is not None and shutil.which("ewfacquire") is not None


def _ensure_derived_public() -> None:
    if (PUBLIC_DERIVED / "public.vhd").is_file():
        return
    if not _derive_tools_available():
        raise unittest.SkipTest("qemu-img / ewfacquire not on PATH for derived samples")
    subprocess.run(
        [sys.executable, str(FETCH_SCRIPT), "--cache-dir", str(CACHE)],
        check=True,
        cwd=str(REPO_ROOT),
    )


def _require_derived(path: Path) -> Path:
    if not path.is_file():
        raise unittest.SkipTest(f"derived sample missing at {path}")
    return path


class ContainerMetadataVhdiVmdkTest(unittest.TestCase):
    def test_synthetic_vhd_footer_timestamp_and_disk_type(self) -> None:
        try:
            import pyvhdi  # noqa: F401
        except ImportError as exc:
            raise unittest.SkipTest(f"pyvhdi unavailable: {exc}") from exc
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixed.vhd"
            size = 1024 * 1024
            footer = bytearray(512)
            footer[0:8] = b"conectix"
            struct.pack_into(">I", footer, 12, 0x00010000)
            struct.pack_into(">Q", footer, 16, 0xFFFFFFFFFFFFFFFF)
            from datetime import datetime, timezone

            epoch = datetime(2000, 1, 1, tzinfo=timezone.utc)
            now_ts = int((datetime.now(timezone.utc) - epoch).total_seconds())
            struct.pack_into(">I", footer, 24, now_ts)
            struct.pack_into(">Q", footer, 40, size)
            struct.pack_into(">Q", footer, 48, size)
            struct.pack_into(">I", footer, 60, 2)
            import uuid

            footer[68:84] = uuid.uuid4().bytes
            words = struct.unpack(">128I", footer)
            struct.pack_into(">I", footer, 64, (~(sum(words) & 0xFFFFFFFF)) & 0xFFFFFFFF)
            with path.open("wb") as fh:
                fh.truncate(size)
                fh.seek(size - 512)
                fh.write(footer)
            before = _sha256_file(path)
            started = time.perf_counter()
            record = read_container_metadata(path)
            elapsed = time.perf_counter() - started
            self.assertEqual(record.status, STATUS_OK)
            self.assertEqual(record.detected_format, "vhd")
            self.assertIn("embedded_creation_time", record.fields)
            creation = record.fields["embedded_creation_time"].value
            self.assertIsNotNone(creation)
            self.assertTrue(str(creation).endswith("Z"))
            self.assertEqual(record.fields["disk_type"].value, "fixed")
            self.assertLessEqual(elapsed, 5.0)
            self.assertLessEqual(record.bytes_read, METADATA_READ_CAP_BYTES)
            self.assertEqual(_sha256_file(path), before)

    def test_vmdk_encryption_descriptor_stub(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "encrypted.vmdk"
            path.write_text(
                "# Disk DescriptorFile\n"
                "version=1\n"
                'encryption.encoding="AES"\n'
                'createType="monolithicSparse"\n',
                encoding="utf-8",
            )
            record = read_container_metadata(path)
            self.assertEqual(record.status, STATUS_UNAVAILABLE)
            self.assertEqual(record.reason_code, REASON_ENCRYPTED)

    def test_split_vmdk_incomplete_set(self) -> None:
        try:
            import pyvmdk  # noqa: F401
        except ImportError as exc:
            raise unittest.SkipTest(f"pyvmdk unavailable: {exc}") from exc
        with tempfile.TemporaryDirectory() as tmp:
            descriptor = Path(tmp) / "split.vmdk"
            descriptor.write_text(
                "# Disk DescriptorFile\n"
                "version=1\n"
                "CID=deadbeef\n"
                'createType="twoGbMaxExtentSparse"\n'
                "\n"
                "# Extent description\n"
                'RW 1 SPARSE "split-s001.vmdk"\n',
                encoding="utf-8",
            )
            record = read_container_metadata(descriptor)
            self.assertEqual(record.status, STATUS_PARTIAL)
            self.assertEqual(record.reason_code, REASON_INCOMPLETE_SET)
            self.assertNotIn("extent_count", record.fields)
            self.assertIn("create_type", record.fields)

    def test_differencing_vmdk_shows_parent_cid(self) -> None:
        try:
            import pyvmdk  # noqa: F401
        except ImportError as exc:
            raise unittest.SkipTest(f"pyvmdk unavailable: {exc}") from exc
        if shutil.which("qemu-img") is None:
            raise unittest.SkipTest("qemu-img not on PATH")
        _ensure_derived_public()
        base = _require_derived(PUBLIC_DERIVED / "public.vmdk")
        with tempfile.TemporaryDirectory() as tmp:
            child = Path(tmp) / "child.vmdk"
            subprocess.run(
                [
                    "qemu-img",
                    "create",
                    "-f",
                    "vmdk",
                    "-b",
                    str(base),
                    "-F",
                    "vmdk",
                    str(child),
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            record = read_container_metadata(child)
            self.assertEqual(record.status, STATUS_OK)
            self.assertTrue(record.fields["has_parent"].value)
            self.assertIn("parent_content_identifier", record.fields)

    def test_derived_qemu_formats_when_available(self) -> None:
        try:
            import pyvhdi  # noqa: F401
            import pyvmdk  # noqa: F401
        except ImportError as exc:
            raise unittest.SkipTest(f"libyal bindings unavailable: {exc}") from exc
        _ensure_derived_public()
        from datetime import datetime, timedelta, timezone

        window_start = datetime.now(timezone.utc) - timedelta(hours=1)
        window_end = datetime.now(timezone.utc) + timedelta(hours=1)
        for name, fmt in (
            ("public.vhd", "vhd"),
            ("public.vhdx", "vhdx"),
            ("public.vmdk", "vmdk"),
        ):
            path = _require_derived(PUBLIC_DERIVED / name)
            record = read_container_metadata(path)
            self.assertEqual(record.status, STATUS_OK, msg=name)
            self.assertEqual(record.detected_format, fmt, msg=name)
            self.assertGreater(record.size_bytes or 0, 0)
            embedded = record.fields.get("embedded_creation_time")
            self.assertIsNotNone(embedded)
            if fmt in {"vhdx", "vmdk"}:
                self.assertEqual(embedded.note, NOTE_NOT_RECORDED_IN_FORMAT)
            elif fmt == "vhd" and embedded.value:
                created = datetime.strptime(embedded.value, "%Y-%m-%dT%H:%M:%SZ").replace(
                    tzinfo=timezone.utc
                )
                self.assertGreaterEqual(created, window_start)
                self.assertLessEqual(created, window_end)

    def test_synthetic_differencing_vhdx_parent_fields(self) -> None:
        try:
            import pyvhdi
        except ImportError as exc:
            raise unittest.SkipTest(f"pyvhdi unavailable: {exc}") from exc

        parent_uid = uuid.UUID("00000000-0000-0000-0000-000000000001")
        parent_rel = "..\\contoso\\parent.vhdx"

        class _SyntheticDifferencingHandle:
            def get_media_size(self):
                return 4 * 1024 * 1024

            def get_bytes_per_sector(self):
                return 512

            def get_disk_type(self):
                return int(pyvhdi.disk_types.DIFFERENTIAL)

            def get_identifier(self):
                return uuid.uuid4().bytes

            def get_parent_identifier(self):
                return parent_uid.bytes

            def get_parent_filename(self):
                return parent_rel

            def get_format_version(self):
                return "1.0"

        fields = metadata_mod._vhdi_fields_from_handle(
            pyvhdi,
            _SyntheticDifferencingHandle(),
            detected="vhdx",
        )
        self.assertTrue(fields["has_parent"].value)
        self.assertEqual(fields["parent_linkage_id"].value, str(parent_uid))
        self.assertIn("parent_relative_path", fields)
        self.assertTrue(fields["parent_relative_path"].sensitive)
        self.assertEqual(fields["parent_relative_path"].value, parent_rel)


class RawSectorSizeTest(unittest.TestCase):
    def test_gpt_at_4096_sets_sector_size(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "gpt4k.raw"
            data = bytearray(8192)
            data[4096:4104] = b"EFI PART"
            path.write_bytes(data)
            record = read_container_metadata(path, format="raw")
            self.assertEqual(record.status, STATUS_OK)
            self.assertEqual(record.fields["sector_size"].value, 4096)


if __name__ == "__main__":
    unittest.main()
