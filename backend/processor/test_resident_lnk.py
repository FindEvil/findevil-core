"""Unit tests for resident LNK detection helpers and recovery flags."""

from __future__ import annotations

import hashlib
import os
import tempfile
from unittest.mock import MagicMock, patch

from django.test import SimpleTestCase, TestCase, override_settings
from django.utils import timezone

from processor.models import FileVaultFile, Organization, System
from processor.parsers.shellitems.lnk_files.lnk import parse_lnk_bytes
from processor.parsers.shellitems.lnk_files.test_lnk import build_minimal_lnk
from processor.resident_lnk import (
    build_recovered_lnk_filename,
    chunked,
    filevault_row_is_lnk_candidate,
    is_lnk_basename,
    is_lnk_candidate,
    is_lnk_magic,
    path_is_recovered_lnk,
    sha256_hex,
)


class ResidentLnkHelperTests(SimpleTestCase):
    def test_basename_and_magic(self):
        self.assertTrue(is_lnk_basename("budget.lnk"))
        self.assertTrue(is_lnk_basename("budget.lnk.dontrun"))
        self.assertFalse(is_lnk_basename("budget.txt"))
        self.assertTrue(is_lnk_magic(b"\x4c\x00\x00\x00xxxx"))
        self.assertFalse(is_lnk_magic(b"MZ\x90\x00"))

    def test_is_lnk_candidate_by_magic(self):
        self.assertTrue(is_lnk_candidate(peek_bytes=b"\x4c\x00\x00\x00" + b"\x00" * 20))
        self.assertFalse(is_lnk_candidate(filename="note.txt", peek_bytes=b"hello"))

    def test_recovered_filename_embeds_mft_token(self):
        name = build_recovered_lnk_filename(
            original_basename="budget.lnk",
            reference_number="55667-1",
            filevault_id=9,
        )
        self.assertEqual(name, "budget__55667-1__recovered.lnk")
        self.assertTrue(path_is_recovered_lnk(f"/media/org/sys/raw/recovered/lnk/{name}"))

    def test_chunked(self):
        self.assertEqual(chunked([1, 2, 3, 4, 5], 2), [[1, 2], [3, 4], [5]])

    def test_filevault_row_is_lnk_candidate(self):
        row = MagicMock()
        row.filename = "x.dontrun"
        row.original_path = None
        row.metadata = {"original_basename": "shortcut.lnk"}
        self.assertTrue(filevault_row_is_lnk_candidate(row))


class LnkContentHashAndRecoveryFlagTests(SimpleTestCase):
    def test_content_sha256_always_set(self):
        data = build_minimal_lnk()
        rec = parse_lnk_bytes(data, source_path="/tmp/budget.lnk")
        digest = hashlib.sha256(data).hexdigest()
        self.assertEqual(rec["unmapped"]["content_sha256"], digest)
        self.assertNotIn("recovered_from_mft_resident", rec["unmapped"])

    def test_recovered_path_sets_flags(self):
        data = build_minimal_lnk()
        path = "/media/contoso/ws-01/raw/recovered/lnk/budget__55667-1__recovered.lnk"
        rec = parse_lnk_bytes(data, source_path=path)
        self.assertTrue(rec["unmapped"]["recovered_from_mft_resident"])
        self.assertEqual(rec["unmapped"]["recovery_source"], "mft_resident")
        self.assertEqual(rec["unmapped"]["source_mft_reference"], "55667-1")
        self.assertEqual(rec["unmapped"]["content_sha256"], sha256_hex(data))


@override_settings(
    MEDIA_ROOT=tempfile.gettempdir(),
    INGEST_SCRATCH_ROOT=tempfile.gettempdir(),
)
class ResidentLnkRecoveryTaskTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(
            name="Contoso Org",
            folder_path="contoso_org",
            filevault_enabled=True,
        )
        self.system = System.objects.create(
            organization=self.org,
            name="WS-01",
            folder_path="ws01",
        )

    @patch("processor.filevault_tasks.filevault_recover_resident_lnk_task.delay")
    @patch("processor.filevault_tasks.create_filevault_file_from_local")
    @patch("processor.filevault_tasks._run_fe_mft_extract")
    @patch("processor.filevault_tasks._resolve_mft_local_path")
    def test_extract_enqueues_lnk_candidates(
        self, mock_resolve, mock_dump, mock_create, mock_delay
    ):
        from processor.filevault_tasks import filevault_extract_mft_resident_task

        mock_resolve.return_value = "/tmp/$MFT"
        lnk_bytes = build_minimal_lnk()

        def fake_extract(_mft, extract_dir):
            os.makedirs(extract_dir, exist_ok=True)
            target = os.path.join(
                extract_dir, "Users_alice_Recent_budget.lnk__12-1__abcd_0_.dontrun"
            )
            with open(target, "wb") as handle:
                handle.write(lnk_bytes)

        mock_dump.side_effect = fake_extract
        mock_create.return_value = FileVaultFile(
            id=42,
            system=self.system,
            filename="budget.lnk.dontrun",
            size=len(lnk_bytes),
            source="mft",
            metadata={"original_basename": "budget.lnk", "reference_number": "12-1"},
        )

        stats = filevault_extract_mft_resident_task(
            self.org.id,
            self.system.id,
            mft_path="/tmp/$MFT",
        )
        self.assertEqual(stats.get("lnk_candidates"), 1)
        self.assertEqual(stats.get("lnk_recovery_queued"), 1)
        mock_delay.assert_called_once()
        args = mock_delay.call_args[0]
        self.assertEqual(args[0], self.org.id)
        self.assertEqual(args[1], self.system.id)
        self.assertEqual(args[2], [42])

    @patch("processor.filevault_tasks._known_lnk_content_hashes", return_value=set())
    @patch("processor.filevault_tasks._lnk_hash_exists_in_es", return_value=False)
    @patch("processor.filevault_tasks._download_filevault_bytes")
    def test_recover_dispatches_new_lnk(self, mock_download, _exists, _known):
        from processor.filevault_tasks import _recover_resident_lnk_rows

        lnk_bytes = build_minimal_lnk()
        mock_download.return_value = lnk_bytes
        row = FileVaultFile.objects.create(
            system=self.system,
            filename="budget.lnk.dontrun",
            size=len(lnk_bytes),
            source="mft",
            hash_md5="a" * 32,
            hash_sha256=hashlib.sha256(lnk_bytes).hexdigest(),
            collected_at=timezone.now(),
            status=FileVaultFile.STATUS_AVAILABLE,
            cloud_object_key="find-evil/contoso_org/ws01/filevault/mft/1/x.dontrun",
            storage_provider="platform",
            metadata={
                "original_basename": "budget.lnk",
                "reference_number": "12-1",
            },
        )

        with patch("processor.tasks._dispatch_parser_task", return_value="task-1") as dispatch:
            with patch(
                "processor.filevault_tasks._get_system_raw_folder",
                return_value=tempfile.mkdtemp(prefix="raw-lnk-"),
            ):
                result = _recover_resident_lnk_rows(self.system, [row.id])

        self.assertEqual(result["dispatched"], 1)
        self.assertEqual(result["skipped_dup"], 0)
        dispatch.assert_called_once()
        written = dispatch.call_args[0][1]["full_path"]
        self.assertTrue(written.endswith(".lnk"))
        self.assertIn("recovered/lnk", written.replace("\\", "/"))
        self.assertTrue(os.path.isfile(written))

    @patch("processor.filevault_tasks._known_lnk_content_hashes")
    @patch("processor.filevault_tasks._download_filevault_bytes")
    def test_recover_skips_duplicate_hash(self, mock_download, mock_known):
        from processor.filevault_tasks import _recover_resident_lnk_rows

        lnk_bytes = build_minimal_lnk()
        digest = hashlib.sha256(lnk_bytes).hexdigest()
        mock_known.return_value = {digest.lower()}
        mock_download.return_value = lnk_bytes
        row = FileVaultFile.objects.create(
            system=self.system,
            filename="budget.lnk.dontrun",
            size=len(lnk_bytes),
            source="mft",
            hash_md5="a" * 32,
            hash_sha256=digest,
            collected_at=timezone.now(),
            status=FileVaultFile.STATUS_AVAILABLE,
            cloud_object_key="find-evil/contoso_org/ws01/filevault/mft/1/y.dontrun",
            storage_provider="platform",
            metadata={"original_basename": "budget.lnk", "reference_number": "12-1"},
        )
        with patch("processor.tasks._dispatch_parser_task") as dispatch:
            with patch(
                "processor.filevault_tasks._get_system_raw_folder",
                return_value=tempfile.mkdtemp(prefix="raw-lnk-"),
            ):
                result = _recover_resident_lnk_rows(self.system, [row.id])
        self.assertEqual(result["dispatched"], 0)
        self.assertEqual(result["skipped_dup"], 1)
        dispatch.assert_not_called()
