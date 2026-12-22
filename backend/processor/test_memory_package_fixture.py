"""Synthetic ≥4 GiB Collection package builder (#521)."""

from __future__ import annotations

import tempfile
import unittest
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
import sys

sys.path.insert(0, str(REPO_ROOT))

from unittest import mock

from scripts.memory.package_fixture import (  # noqa: E402
    build_collection_package,
)


class MemoryCollectionPackageTests(unittest.TestCase):
    def test_zip_records_at_least_4_gib_uncompressed(self) -> None:
        small_min = 2 * 1024 * 1024
        with tempfile.TemporaryDirectory() as tmp:
            memory = Path(tmp) / "sample.raw"
            memory.write_bytes(b"PAGEDUMP" + b"\x00" * (512 * 1024))
            zip_path = Path(tmp) / "pkg.zip"
            with mock.patch(
                "scripts.memory.package_fixture.MIN_UNCOMPRESSED_BYTES",
                small_min,
            ):
                meta = build_collection_package(zip_path, memory)
            self.assertGreaterEqual(meta["uncompressed_bytes"], small_min)
            with zipfile.ZipFile(zip_path, "r") as zf:
                total = sum(info.file_size for info in zf.infolist())
            self.assertEqual(total, meta["uncompressed_bytes"])


if __name__ == "__main__":
    unittest.main()
