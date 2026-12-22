import os
import tempfile
import zipfile
from io import BytesIO
from unittest.mock import MagicMock, patch

from django.test import SimpleTestCase

from processor.offline_ingest import format_ingest_error
from processor.utils import (
    ArchiveSafetyError,
    extract_archive_to_folder,
    safe_extract_7z_archive,
    safe_extract_rar_archive,
    safe_extract_tar_archive,
    safe_extract_zip_archive,
)


class ArchiveSafetyTests(SimpleTestCase):
    def test_extract_archive_reports_uncompressed_byte_progress(self):
        reports = []
        with tempfile.TemporaryDirectory() as dest_dir:
            archive_path = os.path.join(dest_dir, "mixed.zip")
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("large.bin", "b" * 99)
                archive.writestr("small.txt", "a")
            raw_dir = os.path.join(dest_dir, "raw")
            extract_archive_to_folder(
                archive_path,
                raw_dir,
                on_progress=lambda done, total: reports.append((done, total)),
            )

        self.assertEqual(reports, [(99, 100), (100, 100)])

    def test_safe_extract_zip_archive_rejects_parent_traversal(self):
        with tempfile.TemporaryDirectory() as dest_dir:
            payload = BytesIO()
            with zipfile.ZipFile(payload, "w") as archive:
                archive.writestr("../escape.txt", "owned")
            payload.seek(0)

            with zipfile.ZipFile(payload, "r") as archive:
                with self.assertRaises(ValueError):
                    safe_extract_zip_archive(archive, dest_dir)

            self.assertFalse(os.path.exists(os.path.join(os.path.dirname(dest_dir), "escape.txt")))

    def test_safe_extract_tar_archive_rejects_parent_traversal(self):
        import tarfile

        with tempfile.TemporaryDirectory() as dest_dir:
            payload = BytesIO()
            with tarfile.open(fileobj=payload, mode="w") as archive:
                info = tarfile.TarInfo(name="../escape.txt")
                info.size = 5
                archive.addfile(info, BytesIO(b"owned"))
            payload.seek(0)

            with tarfile.open(fileobj=payload, mode="r:") as archive:
                with self.assertRaises(ValueError):
                    safe_extract_tar_archive(archive, dest_dir)

            self.assertFalse(os.path.exists(os.path.join(os.path.dirname(dest_dir), "escape.txt")))

    def test_safe_extract_tar_archive_rejects_symlink_members(self):
        import tarfile

        with tempfile.TemporaryDirectory() as dest_dir:
            outside = os.path.join(os.path.dirname(dest_dir), "escape_via_symlink.txt")
            payload = BytesIO()
            with tarfile.open(fileobj=payload, mode="w") as archive:
                info = tarfile.TarInfo(name="link")
                info.type = tarfile.SYMTYPE
                info.linkname = "../escape_via_symlink.txt"
                archive.addfile(info)
            payload.seek(0)

            with tarfile.open(fileobj=payload, mode="r:") as archive:
                with self.assertRaises(ValueError):
                    safe_extract_tar_archive(archive, dest_dir)

            self.assertFalse(os.path.exists(outside))
            self.assertFalse(os.path.islink(os.path.join(dest_dir, "link")))

    def test_extract_archive_to_folder_rejects_parent_traversal(self):
        with tempfile.TemporaryDirectory() as dest_dir:
            archive_path = os.path.join(dest_dir, "evil.zip")
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("../escape.txt", "owned")

            raw_dir = os.path.join(dest_dir, "raw")
            with self.assertRaises(ValueError):
                extract_archive_to_folder(archive_path, raw_dir)

            self.assertFalse(os.path.exists(os.path.join(os.path.dirname(dest_dir), "escape.txt")))

    def test_extract_archive_to_folder_rejects_excessive_member_count(self):
        with tempfile.TemporaryDirectory() as dest_dir:
            archive_path = os.path.join(dest_dir, "bomb.zip")
            with zipfile.ZipFile(archive_path, "w") as archive:
                for i in range(10_001):
                    archive.writestr(f"file{i}.txt", "x")

            raw_dir = os.path.join(dest_dir, "raw")
            with self.assertRaises(ValueError):
                extract_archive_to_folder(archive_path, raw_dir)

    def test_safe_extract_zip_archive_rejects_excessive_uncompressed_size(self):
        with tempfile.TemporaryDirectory() as dest_dir:
            payload = BytesIO()
            with zipfile.ZipFile(payload, "w") as archive:
                archive.writestr("large.bin", b"x" * (2 * 1024 * 1024))
            payload.seek(0)

            with zipfile.ZipFile(payload, "r") as archive:
                with patch("processor.utils.MAX_ZIP_UNCOMPRESSED_BYTES", 1024 * 1024):
                    with self.assertRaises(ArchiveSafetyError) as ctx:
                        safe_extract_zip_archive(archive, dest_dir)
                    self.assertEqual(ctx.exception.code, "archive_uncompressed_too_large")
                    self.assertIn("2.0 MiB", str(ctx.exception))
                    self.assertIn("1.0 MiB", str(ctx.exception))

    def test_safe_extract_7z_archive_rejects_parent_traversal(self):
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as dest_dir:
            with patch("py7zr.SevenZipFile") as mock_7z:
                archive = mock_7z.return_value.__enter__.return_value
                archive.list.return_value = []
                archive.getnames.return_value = ["../escape.txt"]
                with self.assertRaises(ValueError):
                    safe_extract_7z_archive("/tmp/evil.7z", dest_dir)
            self.assertFalse(os.path.exists(os.path.join(os.path.dirname(dest_dir), "escape.txt")))

    def test_safe_extract_7z_archive_rejects_excessive_uncompressed_size(self):
        from unittest.mock import MagicMock, patch

        with tempfile.TemporaryDirectory() as dest_dir:
            with patch("py7zr.SevenZipFile") as mock_7z:
                archive = mock_7z.return_value.__enter__.return_value
                member = MagicMock()
                member.is_directory = False
                member.uncompressed = 2 * 1024 * 1024
                archive.list.return_value = [member]
                with patch("processor.utils.MAX_7Z_UNCOMPRESSED_BYTES", 1024 * 1024):
                    with self.assertRaises(ArchiveSafetyError) as ctx:
                        safe_extract_7z_archive("/tmp/bomb.7z", dest_dir)
                    self.assertEqual(ctx.exception.code, "archive_uncompressed_too_large")
                    self.assertIn("2.0 MiB", str(ctx.exception))
                    self.assertIn("1.0 MiB", str(ctx.exception))

    def test_format_ingest_error_maps_known_exceptions(self):
        import errno

        safety = ArchiveSafetyError(
            "ZIP archive expands to 10.85 GiB, exceeding the 10 GiB extraction limit.",
            code="archive_uncompressed_too_large",
        )
        self.assertEqual(
            format_ingest_error(safety),
            ("archive_uncompressed_too_large", str(safety)),
        )
        self.assertEqual(
            format_ingest_error(zipfile.BadZipFile("File is not a zip file")),
            ("corrupt_archive", "The uploaded file is not a valid or complete ZIP archive."),
        )
        self.assertEqual(
            format_ingest_error(OSError(errno.ENOSPC, "No space left on device")),
            ("disk_full", "Not enough temporary disk space to extract this archive."),
        )

    def test_safe_extract_7z_archive_rejects_excessive_member_count(self):
        from unittest.mock import MagicMock, patch

        with tempfile.TemporaryDirectory() as dest_dir:
            with patch("py7zr.SevenZipFile") as mock_7z:
                archive = mock_7z.return_value.__enter__.return_value
                member = MagicMock()
                member.is_directory = True
                archive.list.return_value = [member] * 10_001
                with self.assertRaises(ValueError):
                    safe_extract_7z_archive("/tmp/bomb.7z", dest_dir)

    def test_safe_extract_rar_archive_rejects_parent_traversal(self):
        class FakeRar:
            def __init__(self):
                self.extracted = False

            def namelist(self):
                return ["../escape.txt"]

            def extractall(self, dest_dir):
                self.extracted = True

        fake = FakeRar()
        with tempfile.TemporaryDirectory() as dest_dir:
            with self.assertRaises(ValueError):
                safe_extract_rar_archive(fake, dest_dir)
            self.assertFalse(fake.extracted)
            self.assertFalse(os.path.exists(os.path.join(os.path.dirname(dest_dir), "escape.txt")))

    def test_safe_extract_rar_archive_allows_relative_member(self):
        class FakeRar:
            def __init__(self):
                self.dest = None

            def namelist(self):
                return ["evidence/hello.txt"]

            def extractall(self, dest_dir):
                self.dest = dest_dir

        fake = FakeRar()
        with tempfile.TemporaryDirectory() as dest_dir:
            safe_extract_rar_archive(fake, dest_dir)
            self.assertEqual(fake.dest, dest_dir)

    @patch("processor.views.update_progress")
    @patch("processor.views.os.makedirs")
    @patch("processor.views.rarfile.RarFile")
    @patch("processor.views.CompressedFile.objects.get")
    def test_process_file_rar_rejects_parent_traversal_before_extract(
        self, get_file, rar_cls, _makedirs, _progress
    ):
        from processor.views import process_file

        compressed = MagicMock()
        compressed.id = 7
        compressed.file.path = "/tmp/evidence.rar"
        get_file.return_value = compressed
        rar_obj = rar_cls.return_value.__enter__.return_value
        rar_obj.namelist.return_value = ["../escape.txt"]

        process_file(7)

        rar_obj.extractall.assert_not_called()
        self.assertEqual(compressed.status, "Failed")

    @patch("processor.views.os.walk", return_value=[])
    @patch("processor.views.update_progress")
    @patch("processor.views.os.makedirs")
    @patch("processor.views.rarfile.RarFile")
    @patch("processor.views.CompressedFile.objects.get")
    def test_process_file_rar_extracts_safe_member_names(
        self, get_file, rar_cls, _makedirs, _progress, _walk
    ):
        from processor.views import process_file

        compressed = MagicMock()
        compressed.id = 8
        compressed.file.path = "/tmp/evidence.rar"
        get_file.return_value = compressed
        rar_obj = rar_cls.return_value.__enter__.return_value
        rar_obj.namelist.return_value = ["evidence/hello.txt"]

        process_file(8)

        rar_obj.extractall.assert_called_once()
        self.assertEqual(compressed.status, "Completed")
