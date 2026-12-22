"""Unit tests for FileVault storage helpers."""

import os
import tempfile
from unittest.mock import MagicMock, patch

from django.test import TestCase
from django.utils import timezone

from processor.models import FileVaultFile, Organization, System
from processor.storage_backends.filevault import (
    _format_hex_dump,
    _text_preview_from_bytes,
    create_filevault_file_from_local,
    filevault_object_key,
    parse_mft_dontrun_filename,
    sanitize_vault_filename,
    upload_filevault_file,
)
from processor.storage_backends.key_policy import assert_object_key_for_system


class FileVaultStorageTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Acme", folder_path="acme-corp")
        self.system = System.objects.create(
            organization=self.org,
            name="HOST01",
            folder_path="host01",
        )

    def test_sanitize_vault_filename_neutralizes_executable(self):
        self.assertTrue(sanitize_vault_filename("malware.bat").endswith(".dontrun"))
        self.assertTrue(sanitize_vault_filename("payload.exe").endswith(".dontrun"))
        self.assertTrue(sanitize_vault_filename("script.ps1").endswith(".ps1.dontrun"))
        self.assertTrue(sanitize_vault_filename("safe.txt").endswith(".dontrun"))

    def test_sanitize_strips_path_separators(self):
        result = sanitize_vault_filename(r"C:\Users\admin\evil.ps1")
        self.assertNotIn("\\", result)
        self.assertNotIn("/", result)

    def test_filevault_object_key_layout(self):
        key = filevault_object_key(self.org, self.system, 42, "payload.txt.dontrun")
        self.assertEqual(
            key,
            "find-evil/acme-corp/host01/filevault/mft/42/payload.txt.dontrun",
        )
        assert_object_key_for_system(self.org, self.system, key)

    def test_filevault_object_key_4104_source(self):
        key = filevault_object_key(
            self.org,
            self.system,
            7,
            "demo.ps1.dontrun",
            source="4104",
        )
        self.assertEqual(
            key,
            "find-evil/acme-corp/host01/filevault/4104/7/demo.ps1.dontrun",
        )
        assert_object_key_for_system(self.org, self.system, key)

    def test_parse_mft_dontrun_filename(self):
        name = "C__Users_admin__a1b2c3d4_0_Data.dontrun"
        original, display = parse_mft_dontrun_filename(name)
        self.assertIsNotNone(original)
        self.assertFalse(display.endswith(".dontrun"))

    def test_parse_mft_dontrun_empty_stream_name(self):
        from processor.storage_backends.filevault import mft_provenance_from_scratch_name

        name = "Windows_Temp_NG1.bat__B4F33D4D4CBD_0_.dontrun"
        original, display = parse_mft_dontrun_filename(name)
        self.assertEqual(original, r"Windows\Temp\NG1.bat")
        self.assertEqual(display, "NG1.bat")
        prov = mft_provenance_from_scratch_name(name)
        self.assertEqual(prov["original_basename"], "NG1.bat")
        self.assertEqual(prov["approx_host_path"], r"Windows\Temp\NG1.bat")
        self.assertEqual(prov["stream_name"], "$DATA")
        self.assertNotIn("reference_number", prov)

    def test_parse_mft_dontrun_with_reference_number(self):
        from processor.storage_backends.filevault import mft_provenance_from_scratch_name

        name = "Windows_Temp_NG1.bat__108880-288__B4F33D4D4CBD_0_.dontrun"
        original, display = parse_mft_dontrun_filename(name)
        self.assertEqual(original, r"Windows\Temp\NG1.bat")
        self.assertEqual(display, "NG1.bat")
        prov = mft_provenance_from_scratch_name(name)
        self.assertEqual(prov["reference_number"], "108880-288")
        self.assertEqual(prov["index"], "mft")
        self.assertEqual(prov["naming_version"], 2)

    def test_parse_mft_dontrun_deterministic_zero_token(self):
        from processor.storage_backends.filevault import mft_provenance_from_scratch_name

        name = "Windows/Temp/NG1.bat__108880-288__0_0_.dontrun"
        original, display = parse_mft_dontrun_filename(name)
        self.assertEqual(original, r"Windows\Temp\NG1.bat")
        self.assertEqual(display, "NG1.bat")
        prov = mft_provenance_from_scratch_name(name)
        self.assertEqual(prov["reference_number"], "108880-288")
        self.assertEqual(prov["index"], "mft")
        self.assertEqual(prov["stream_number"], 0)
        self.assertEqual(prov["stream_name"], "$DATA")
        self.assertEqual(prov["naming_version"], 3)

    def test_parse_mft_dontrun_nested_real_path(self):
        from processor.models import FileVaultFile
        from processor.storage_backends.filevault import (
            filevault_list_filename,
            mft_provenance_from_scratch_name,
        )

        name = (
            "Windows/System32/config/systemprofile/AppData/Local/ngrok/"
            "ngrok.yml__121363-21__FAA76D104FB9_0_.dontrun"
        )
        original, display = parse_mft_dontrun_filename(name)
        self.assertEqual(
            original,
            r"Windows\System32\config\systemprofile\AppData\Local\ngrok\ngrok.yml",
        )
        self.assertEqual(display, "ngrok.yml")
        prov = mft_provenance_from_scratch_name(name)
        self.assertEqual(prov["reference_number"], "121363-21")
        self.assertEqual(prov["naming_version"], 3)
        self.assertEqual(prov["original_basename"], "ngrok.yml")
        self.assertEqual(
            prov["approx_host_path"],
            r"Windows\System32\config\systemprofile\AppData\Local\ngrok\ngrok.yml",
        )

        # List serializer-style: vault leaf in DB filename still shows clean basename.
        row = FileVaultFile(
            filename=name.split("/")[-1],
            original_path=None,
            source="mft",
            metadata={"scratch_name": name},
            size=1,
            system=self.system,
        )
        self.assertEqual(filevault_list_filename(row), "ngrok.yml")

    def test_assert_object_key_rejects_foreign_prefix(self):
        with self.assertRaises(Exception):
            assert_object_key_for_system(
                self.org,
                self.system,
                "find-evil/other-org/host01/filevault/mft/1/x.dontrun",
            )

    def test_format_hex_dump(self):
        lines = _format_hex_dump(b"hello")
        self.assertEqual(len(lines), 1)
        self.assertIn("68 65 6c 6c 6f", lines[0])
        self.assertIn("hello", lines[0])

    def test_text_preview_mostly_text(self):
        text, mostly = _text_preview_from_bytes(b"hello world")
        self.assertTrue(mostly)
        self.assertEqual(text, "hello world")

    def test_text_preview_binary(self):
        text, mostly = _text_preview_from_bytes(bytes(range(32)))
        self.assertFalse(mostly)
        self.assertIsNone(text)

    @patch("processor.storage_backends.filevault.upload_filevault_file")
    def test_4104_recovery_links_script_block_to_existing_mft_hash(self, mock_upload):
        from processor.storage_backends.filevault import compute_file_hashes

        content = b"Invoke-WMIExec payload same bytes"
        with tempfile.NamedTemporaryFile(suffix=".ps1.dontrun", delete=False) as handle:
            handle.write(content)
            scratch_path = handle.name
        md5_hex, sha256_hex = compute_file_hashes(scratch_path)
        mft_row = FileVaultFile.objects.create(
            system=self.system,
            filename="Invoke-WMIExec.ps1",
            size=len(content),
            hash_md5=md5_hex,
            hash_sha256=sha256_hex,
            source="mft",
            status=FileVaultFile.STATUS_AVAILABLE,
            collected_at=timezone.now(),
            metadata={"scratch_name": "Invoke-WMIExec.ps1.dontrun"},
        )
        try:
            linked = create_filevault_file_from_local(
                self.org,
                self.system,
                scratch_path,
                source="4104",
                metadata={"script_block_id": "sb-guid-contoso-1"},
                filename="Invoke-WMIExec.ps1",
            )
        finally:
            os.unlink(scratch_path)

        self.assertIsNotNone(linked)
        self.assertEqual(linked.id, mft_row.id)
        linked.refresh_from_db()
        self.assertEqual(linked.metadata.get("script_block_id"), "sb-guid-contoso-1")
        mock_upload.assert_not_called()
        self.assertEqual(
            FileVaultFile.objects.filter(system=self.system).count(),
            1,
        )


class FileVaultCreateFromLocalTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Acme", folder_path="acme-corp")
        self.system = System.objects.create(
            organization=self.org,
            name="HOST01",
            folder_path="host01",
        )

    @patch("processor.storage_backends.filevault.upload_filevault_file")
    def test_failed_upload_marks_failed_and_allows_retry(self, mock_upload):
        def _mark_available(org, system, local_path, row):
            row.status = FileVaultFile.STATUS_AVAILABLE
            row.save(update_fields=["status"])

        call_count = {"n": 0}

        def _upload_side_effect(org, system, local_path, row):
            # Iterable side_effect entries that are callables are returned, not invoked.
            call_count["n"] += 1
            if call_count["n"] == 1:
                raise RuntimeError("s3 unavailable")
            return _mark_available(org, system, local_path, row)

        mock_upload.side_effect = _upload_side_effect
        with tempfile.NamedTemporaryFile(suffix=".ps1.dontrun", delete=False) as handle:
            handle.write(b"Invoke-Expression 'test'")
            local_path = handle.name
        try:
            meta = {"script_block_id": "sb-retry-contoso-1"}
            with self.assertRaises(RuntimeError):
                create_filevault_file_from_local(
                    self.org,
                    self.system,
                    local_path,
                    source="4104",
                    metadata=meta,
                    filename="demo.ps1",
                )
            failed = FileVaultFile.objects.get(
                system=self.system,
                metadata__script_block_id="sb-retry-contoso-1",
            )
            self.assertEqual(failed.status, FileVaultFile.STATUS_FAILED)

            row = create_filevault_file_from_local(
                self.org,
                self.system,
                local_path,
                source="4104",
                metadata=meta,
                filename="demo.ps1",
            )
            self.assertIsNotNone(row)
            self.assertEqual(row.status, FileVaultFile.STATUS_AVAILABLE)
            self.assertEqual(mock_upload.call_count, 2)
        finally:
            os.unlink(local_path)

    @patch("processor.storage_backends.filevault.upload_filevault_file")
    def test_dedup_skips_in_flight_processing_row(self, mock_upload):
        FileVaultFile.objects.create(
            system=self.system,
            filename="inflight.ps1",
            size=8,
            source="4104",
            hash_sha256="e" * 64,
            collected_at=timezone.now(),
            status=FileVaultFile.STATUS_PROCESSING,
            metadata={"script_block_id": "sb-inflight-contoso"},
        )

        with tempfile.NamedTemporaryFile(suffix=".ps1.dontrun", delete=False) as handle:
            handle.write(b"in-flight-upload")
            local_path = handle.name
        try:
            with patch(
                "processor.storage_backends.filevault.compute_file_hashes",
                return_value=("f" * 32, "e" * 64),
            ):
                row = create_filevault_file_from_local(
                    self.org,
                    self.system,
                    local_path,
                    source="4104",
                    metadata={"script_block_id": "sb-inflight-contoso"},
                    filename="inflight.ps1",
                )
            self.assertIsNone(row)
            mock_upload.assert_not_called()
        finally:
            os.unlink(local_path)

    @patch("processor.storage_backends.filevault.upload_filevault_file")
    def test_dedup_ignores_failed_rows(self, mock_upload):
        FileVaultFile.objects.create(
            system=self.system,
            filename="stale.ps1",
            size=8,
            source="4104",
            hash_sha256="c" * 64,
            collected_at=timezone.now(),
            status=FileVaultFile.STATUS_FAILED,
            metadata={"script_block_id": "sb-stale-contoso"},
        )
        mock_upload.return_value = None

        def _mark_available(org, system, local_path, row):
            row.status = FileVaultFile.STATUS_AVAILABLE
            row.save(update_fields=["status"])

        mock_upload.side_effect = _mark_available

        with tempfile.NamedTemporaryFile(suffix=".ps1.dontrun", delete=False) as handle:
            handle.write(b"retry-me")
            local_path = handle.name
        try:
            with patch(
                "processor.storage_backends.filevault.compute_file_hashes",
                return_value=("d" * 32, "c" * 64),
            ):
                row = create_filevault_file_from_local(
                    self.org,
                    self.system,
                    local_path,
                    source="4104",
                    metadata={"script_block_id": "sb-stale-contoso"},
                    filename="stale.ps1",
                )
            self.assertIsNotNone(row)
            mock_upload.assert_called_once()
        finally:
            os.unlink(local_path)

    @patch("processor.storage_backends.filevault.resolve_storage_for_organization")
    @patch("processor.storage_backends.filevault._s3_client_for_resolved")
    def test_upload_retry_does_not_double_count_quota_on_save_failure(
        self, mock_s3_client, mock_resolve_storage
    ):
        """Quota must not increment until the vault row save succeeds."""
        from processor.storage_backends.resolver import ResolvedStorage

        self.org.storage_limit_bytes = 10 * 1024 * 1024
        self.org.save(update_fields=["storage_limit_bytes"])

        mock_resolve_storage.return_value = ResolvedStorage(
            provider="aws_s3",
            config={"bucket": "test-bucket"},
            credentials={},
            storage_provider="platform",
        )
        mock_s3_client.return_value = (MagicMock(), "bucket")

        row = FileVaultFile.objects.create(
            system=self.system,
            filename="quota.ps1",
            size=0,
            source="4104",
            hash_sha256="a" * 64,
            collected_at=timezone.now(),
            status=FileVaultFile.STATUS_PROCESSING,
            metadata={"script_block_id": "sb-quota-contoso"},
        )

        with tempfile.NamedTemporaryFile(suffix=".ps1.dontrun", delete=False) as handle:
            handle.write(b"quota-test-payload")
            local_path = handle.name
        try:
            payload_size = os.path.getsize(local_path)
            save_attempts = {"n": 0}
            original_save = FileVaultFile.save

            def _flaky_save(instance, *args, **kwargs):
                save_attempts["n"] += 1
                if save_attempts["n"] == 1:
                    raise RuntimeError("simulated db blip")
                return original_save(instance, *args, **kwargs)

            with patch.object(FileVaultFile, "save", _flaky_save):
                with self.assertRaises(RuntimeError):
                    upload_filevault_file(self.org, self.system, local_path, row)

            self.org.refresh_from_db()
            self.assertEqual(self.org.storage_used_bytes, 0)

            upload_filevault_file(self.org, self.system, local_path, row)
            self.org.refresh_from_db()
            self.assertEqual(self.org.storage_used_bytes, payload_size)
        finally:
            os.unlink(local_path)
