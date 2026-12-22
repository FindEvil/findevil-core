"""Tests for read-only disk image readers (#509).

Public samples only — fetched by ``scripts/disk-images/fetch_samples.py`` into
``.cache/disk-images/`` (gitignored). No client data.
"""

from __future__ import annotations

import hashlib
import io
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from processor.disk_images import (
    MissingPieceError,
    UnsupportedImageError,
    open_disk_image,
    open_ewf,
    open_raw,
    open_vhdi,
    open_vmdk,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
CACHE = REPO_ROOT / ".cache" / "disk-images"
MANIFEST = REPO_ROOT / "docs" / "disk-images" / "samples" / "manifest.json"
FETCH_SCRIPT = REPO_ROOT / "scripts" / "disk-images" / "fetch_samples.py"

PUBLIC_RAW = CACHE / "msuhanov-ntfs-lastaccess" / "ntfs-lastaccess.raw"
PUBLIC_DERIVED = CACHE / "derived-from-public"
SYNTH_RAW = CACHE / "synthetic-tiny-ntfs" / "synthetic.raw"
SYNTH_DERIVED = CACHE / "derived-from-synthetic"

# Offsets compared against the public raw for every container format.
_COMPARE_OFFSETS = (0, 65536, 65536 + 4096)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _derive_tools_available() -> bool:
    """True when fetch_samples.py can derive E01 / VHD / VMDK / synthetic NTFS."""
    return all(
        shutil.which(name) is not None for name in ("ewfacquire", "qemu-img", "mkntfs", "ntfscp")
    )


def _run_fetch(*, skip_derive: bool) -> None:
    cmd = [
        sys.executable,
        str(FETCH_SCRIPT),
        "--cache-dir",
        str(CACHE),
    ]
    if skip_derive:
        cmd.append("--skip-derive")
    subprocess.run(cmd, check=True, cwd=str(REPO_ROOT))


def _ensure_samples() -> None:
    """Fetch the public raw sample; derive formats only when CI tools exist.

    SDD ``validate`` does not install ewf-tools / qemu-utils. Those tools live on
    the disk-images spike workflow, which runs the derived-format reader tests.
    """
    if not FETCH_SCRIPT.is_file():
        raise unittest.SkipTest(f"missing fetch script {FETCH_SCRIPT}")
    derived_ready = (PUBLIC_DERIVED / "public.E01").is_file()
    if PUBLIC_RAW.is_file() and (derived_ready or not _derive_tools_available()):
        return
    if not PUBLIC_RAW.is_file():
        _run_fetch(skip_derive=True)
    if _derive_tools_available() and not derived_ready:
        _run_fetch(skip_derive=False)


def _require_derived(path: Path) -> Path:
    if not path.is_file():
        raise unittest.SkipTest(
            f"derived sample missing ({path.name}); install ewf-tools, "
            "qemu-utils, ntfs-3g and run scripts/disk-images/fetch_samples.py"
        )
    return path


def _assert_matches_raw(
    test: unittest.TestCase,
    stream,
    raw: bytes,
    *,
    label: str,
) -> None:
    compare_len = min(int(stream.media_size), len(raw))
    for offset in _COMPARE_OFFSETS:
        if offset + 512 > compare_len:
            continue
        stream.seek(offset)
        got = stream.read(512)
        test.assertEqual(got, raw[offset : offset + 512], msg=f"{label} @ {offset}")
    # Tail of the source raw (VHD media may be CHS-padded beyond raw length).
    tail = max(0, compare_len - 512)
    stream.seek(tail)
    test.assertEqual(stream.read(512), raw[tail : tail + 512], msg=f"{label} tail")


@unittest.skipUnless(MANIFEST.is_file(), "disk-image sample manifest missing")
class DiskImageReaderTest(unittest.TestCase):
    raw: bytes
    synth: bytes

    @classmethod
    def setUpClass(cls) -> None:
        _ensure_samples()
        if not PUBLIC_RAW.is_file():
            raise unittest.SkipTest(f"public raw sample missing at {PUBLIC_RAW}")
        cls.raw = PUBLIC_RAW.read_bytes()
        if SYNTH_RAW.is_file():
            cls.synth = SYNTH_RAW.read_bytes()
        else:
            cls.synth = b""

    def test_e01_path_matches_raw(self) -> None:
        path = _require_derived(PUBLIC_DERIVED / "public.E01")
        before = _sha256_file(path)
        with open_ewf(path) as stream:
            _assert_matches_raw(self, stream, self.raw, label="e01-path")
            self.assertEqual(stream.format_name, "ewf")
        self.assertEqual(_sha256_file(path), before, "E01 SHA-256 changed after read")

    def test_e01_stream_input(self) -> None:
        path = _require_derived(PUBLIC_DERIVED / "public.E01")
        data = path.read_bytes()
        with open_ewf(io.BytesIO(data)) as stream:
            _assert_matches_raw(self, stream, self.raw, label="e01-stream")

    def test_raw_single(self) -> None:
        before = _sha256_file(PUBLIC_RAW)
        with open_raw(PUBLIC_RAW) as stream:
            _assert_matches_raw(self, stream, self.raw, label="raw-single")
            self.assertEqual(stream.media_size, len(self.raw))
        self.assertEqual(_sha256_file(PUBLIC_RAW), before)

    def test_raw_split(self) -> None:
        split0 = _require_derived(PUBLIC_DERIVED / "public.split.00.raw")
        split1 = _require_derived(PUBLIC_DERIVED / "public.split.01.raw")
        with open_raw(split0) as stream:
            _assert_matches_raw(self, stream, self.raw, label="raw-split-discover")
        with open_raw([split0, split1]) as stream:
            _assert_matches_raw(self, stream, self.raw, label="raw-split-explicit")

    def test_raw_stream_input(self) -> None:
        with open_raw(io.BytesIO(self.raw)) as stream:
            _assert_matches_raw(self, stream, self.raw, label="raw-bytesio")

    def test_vhd_and_vhdx(self) -> None:
        for name in ("public.vhd", "public.vhdx"):
            path = _require_derived(PUBLIC_DERIVED / name)
            before = _sha256_file(path)
            with open_vhdi(path) as stream:
                _assert_matches_raw(self, stream, self.raw, label=name)
            self.assertEqual(_sha256_file(path), before, msg=name)

            with open_vhdi(io.BytesIO(path.read_bytes())) as stream:
                _assert_matches_raw(self, stream, self.raw, label=f"{name}-stream")

    def test_vmdk_monolithic(self) -> None:
        path = _require_derived(PUBLIC_DERIVED / "public.vmdk")
        before = _sha256_file(path)
        with open_vmdk(path) as stream:
            _assert_matches_raw(self, stream, self.raw, label="vmdk")
            self.assertEqual(stream.format_name, "vmdk")
        self.assertEqual(_sha256_file(path), before)

        with open_vmdk(io.BytesIO(path.read_bytes())) as stream:
            _assert_matches_raw(self, stream, self.raw, label="vmdk-stream")

    def test_open_disk_image_auto_detect(self) -> None:
        cases = {
            "public.E01": "ewf",
            "public.vhd": "vhd",
            "public.vhdx": "vhdx",
            "public.vmdk": "vmdk",
        }
        for name, expected in cases.items():
            path = _require_derived(PUBLIC_DERIVED / name)
            with open_disk_image(path) as stream:
                self.assertEqual(stream.format_name, expected, msg=name)
                _assert_matches_raw(self, stream, self.raw, label=f"auto-{name}")

    def test_missing_raw_piece(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first = root / "disk.001"
            first.write_bytes(self.raw[:4096])
            # Explicit incomplete set: .001 and claim .002 missing.
            with self.assertRaises(MissingPieceError):
                open_raw([first, root / "disk.002"])

    def test_missing_ewf_segment_fails_clearly(self) -> None:
        _ensure_multi_e01()
        segments = sorted(SYNTH_DERIVED.glob("multi.E0*"))
        self.assertGreaterEqual(len(segments), 2)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shutil.copy(segments[0], root / "multi.E01")
            # Only the first segment is present; probing the media end must fail.
            with self.assertRaises(MissingPieceError):
                open_ewf(root / "multi.E01")

    def test_missing_vmdk_extent_fails_clearly(self) -> None:
        _ensure_split_vmdk()
        descriptor = SYNTH_DERIVED / "split.vmdk"
        self.assertTrue(descriptor.is_file())
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shutil.copy(descriptor, root / "split.vmdk")
            # Omit split-s001.vmdk extent listed in the descriptor.
            with self.assertRaises(MissingPieceError):
                open_vmdk(root / "split.vmdk")

    def test_split_vmdk_opens_via_extent_list(self) -> None:
        _ensure_split_vmdk()
        if not self.synth:
            self.skipTest("synthetic raw missing")
        descriptor = SYNTH_DERIVED / "split.vmdk"
        with open_vmdk(descriptor) as stream:
            stream.seek(0)
            self.assertEqual(stream.read(8), self.synth[:8])
            self.assertEqual(stream.media_size, len(self.synth))

    def test_vmdk_snapshot_unsupported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "child.vmdk"
            path.write_text(
                "# Disk DescriptorFile\n"
                "version=1\n"
                "CID=12345678\n"
                "parentCID=abcdef01\n"
                'createType="twoGbMaxExtentSparse"\n'
                "\n"
                "# Extent description\n"
                'RW 64 SPARSE "child-s001.vmdk"\n',
                encoding="utf-8",
            )
            (Path(tmp) / "child-s001.vmdk").write_bytes(b"\x00" * 1024)
            with self.assertRaises(UnsupportedImageError) as ctx:
                open_vmdk(path)
            self.assertIn("unsupported in v1", str(ctx.exception).lower())

    def test_vhdi_differential_unsupported(self) -> None:
        # qemu-img in this environment cannot emit differencing VHD/VHDX, so
        # exercise the disk_type gate with a fake handle (pyvhdi.DIFFERENTIAL=4).
        import pyvhdi

        from processor.disk_images import vhdi as vhdi_mod

        class _FakeHandle:
            def get_disk_type(self) -> int:
                return int(pyvhdi.disk_types.DIFFERENTIAL)

            def get_parent_filename(self) -> str:
                return "parent.vhdx"

        with self.assertRaises(UnsupportedImageError) as ctx:
            vhdi_mod._reject_unsupported(pyvhdi, _FakeHandle())
        self.assertIn("unsupported in v1", str(ctx.exception).lower())

    def test_streams_are_read_only(self) -> None:
        with open_raw(io.BytesIO(self.raw[:4096])) as stream:
            with self.assertRaises(io.UnsupportedOperation):
                stream.write(b"x")


def _ensure_multi_e01() -> None:
    """Create a multi-segment E01 from the synthetic raw when missing."""
    marker = SYNTH_DERIVED / "multi.E02"
    if marker.is_file():
        return
    if shutil.which("ewfacquire") is None or not SYNTH_RAW.is_file():
        raise unittest.SkipTest("ewfacquire or synthetic raw unavailable for multi-E01")
    SYNTH_DERIVED.mkdir(parents=True, exist_ok=True)
    for old in SYNTH_DERIVED.glob("multi.E0*"):
        old.unlink()
    subprocess.run(
        [
            "ewfacquire",
            "-u",
            "-q",
            "-t",
            str(SYNTH_DERIVED / "multi"),
            "-c",
            "none",
            "-f",
            "encase6",
            "-C",
            "contoso",
            "-D",
            "public-sample-derived",
            "-e",
            "findevil",
            "-E",
            "509",
            "-N",
            "synthetic-placeholders-only",
            "-m",
            "fixed",
            "-M",
            "logical",
            "-S",
            "2097152",
            str(SYNTH_RAW),
        ],
        check=True,
    )


def _ensure_split_vmdk() -> None:
    """Create a two-file VMDK from the synthetic raw when missing."""
    descriptor = SYNTH_DERIVED / "split.vmdk"
    extent = SYNTH_DERIVED / "split-s001.vmdk"
    if descriptor.is_file() and extent.is_file():
        return
    if shutil.which("qemu-img") is None or not SYNTH_RAW.is_file():
        raise unittest.SkipTest("qemu-img or synthetic raw unavailable for split VMDK")
    SYNTH_DERIVED.mkdir(parents=True, exist_ok=True)
    for old in SYNTH_DERIVED.glob("split*.vmdk"):
        old.unlink()
    subprocess.run(
        [
            "qemu-img",
            "convert",
            "-f",
            "raw",
            "-O",
            "vmdk",
            "-o",
            "subformat=twoGbMaxExtentSparse",
            str(SYNTH_RAW),
            str(descriptor),
        ],
        check=True,
    )


if __name__ == "__main__":
    unittest.main()
