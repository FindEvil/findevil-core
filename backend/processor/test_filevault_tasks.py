"""Integration tests for FileVault Celery extract task."""

import os
import tempfile
from unittest.mock import MagicMock, patch

from botocore.exceptions import ClientError
from django.test import TestCase, override_settings
from django.utils import timezone

from processor.filevault_tasks import (
    _finalize_scan_if_complete,
    _merge_scan_progress,
    _mft_extract_failure_is_final,
    _recover_4104_for_system,
    discover_mft_paths_for_system,
    filevault_extract_mft_resident_task,
    filevault_recover_4104_task,
    filevault_scan_mft_task,
)
from processor.models import FileVaultFile, Organization, System


@override_settings(
    FILEVAULT_MAX_FILES_PER_MFT=100,
    FILEVAULT_MAX_BYTES_PER_MFT=1024 * 1024,
    INGEST_SCRATCH_ROOT=tempfile.gettempdir(),
)
class FileVaultTaskTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(
            name="Vault Org",
            folder_path="vault_org",
            filevault_enabled=True,
        )
        self.system = System.objects.create(
            organization=self.org,
            name="WS01",
            folder_path="ws01",
        )

    def test_discover_mft_in_raw_folder(self):
        raw = os.path.join(
            tempfile.gettempdir(),
            "fv-test-raw",
            self.org.folder_path,
            self.system.folder_path,
            "raw",
        )
        os.makedirs(raw, exist_ok=True)
        mft_path = os.path.join(raw, "Content", "C", "$MFT")
        os.makedirs(os.path.dirname(mft_path), exist_ok=True)
        with open(mft_path, "wb") as handle:
            handle.write(b"MFT")

        with patch("processor.filevault_tasks._get_system_raw_folder", return_value=raw):
            paths = discover_mft_paths_for_system(self.system)
        self.assertIn(mft_path, paths)

    @patch("processor.filevault_tasks.create_filevault_file_from_local")
    @patch("processor.filevault_tasks._run_fe_mft_extract")
    @patch("processor.filevault_tasks._resolve_mft_local_path")
    def test_extract_skips_when_disabled(self, mock_resolve, mock_dump, mock_create):
        self.org.filevault_enabled = False
        self.org.save(update_fields=["filevault_enabled"])
        result = filevault_extract_mft_resident_task(
            self.org.id,
            self.system.id,
            mft_path="/tmp/$MFT",
        )
        self.assertTrue(result.get("skipped"))
        mock_dump.assert_not_called()
        mock_create.assert_not_called()

    @patch("processor.storage_backends.filevault.upload_filevault_file")
    @patch("processor.filevault_tasks._run_fe_mft_extract")
    @patch("processor.filevault_tasks._resolve_mft_local_path")
    def test_dedup_skips_duplicate_hash(self, mock_resolve, mock_dump, mock_upload):
        mock_resolve.return_value = "/tmp/$MFT"

        scratch = tempfile.mkdtemp(prefix="fv-extract-")
        dontrun = os.path.join(scratch, "resident_data", "file.txt.dontrun")
        os.makedirs(os.path.dirname(dontrun), exist_ok=True)
        with open(dontrun, "wb") as handle:
            handle.write(b"duplicate-bytes")

        FileVaultFile.objects.create(
            system=self.system,
            filename="existing.dontrun",
            size=16,
            source="mft",
            hash_md5="a" * 32,
            hash_sha256="b" * 64,
            collected_at=timezone.now(),
            status=FileVaultFile.STATUS_AVAILABLE,
            cloud_object_key="find-evil/vault_org/ws01/filevault/mft/1/x.dontrun",
            storage_provider="platform",
        )

        def fake_extract(_mft, extract_dir):
            os.makedirs(extract_dir, exist_ok=True)
            target = os.path.join(extract_dir, "file.txt.dontrun")
            with open(target, "wb") as handle:
                handle.write(b"duplicate-bytes")

        mock_dump.side_effect = fake_extract

        with patch(
            "processor.storage_backends.filevault.compute_file_hashes",
            return_value=("a" * 32, "b" * 64),
        ):
            stats = filevault_extract_mft_resident_task(
                self.org.id,
                self.system.id,
                mft_path="/tmp/$MFT",
            )

        self.assertEqual(stats["files_uploaded"], 0)
        mock_upload.assert_not_called()

    def test_recover_4104_skips_when_disabled(self):
        self.org.filevault_enabled = False
        self.org.save(update_fields=["filevault_enabled"])
        result = filevault_recover_4104_task(self.system.id)
        self.assertTrue(result.get("skipped"))
        self.assertEqual(result.get("files_uploaded"), 0)

    @patch("processor.filevault_tasks.create_filevault_file_from_local")
    @patch("processor.parsers.base_parser.elasticsearch_client_from_settings")
    @patch("processor.user_artifacts.get_case_name_for_es", return_value="contoso")
    def test_recover_4104_uploads_from_es_hits(self, _case, mock_es_factory, mock_create):
        mock_create.return_value = FileVaultFile(
            id=99,
            system=self.system,
            filename="demo.ps1.dontrun",
            size=12,
            source="4104",
        )
        es = mock_es_factory.return_value
        es.search.return_value = {
            "hits": {
                "hits": [
                    {
                        "_id": "frag-1",
                        "_source": {
                            "time": 1673825305288,
                            "script": {
                                "uid": "sb-uid-1",
                                "script_content": "Write-Host 'hi'",
                            },
                            "unmapped": {
                                "message_number": 1,
                                "message_total": 1,
                                "evtx_event_data": {
                                    "Path": r"C:\Temp\demo.ps1",
                                    "ScriptBlockText": "Write-Host 'hi'",
                                    "MessageNumber": 1,
                                    "MessageTotal": 1,
                                },
                            },
                        },
                    }
                ]
            }
        }
        result = _recover_4104_for_system(self.system)
        self.assertEqual(result["files_uploaded"], 1)
        mock_create.assert_called_once()
        kwargs = mock_create.call_args.kwargs
        self.assertEqual(kwargs["source"], "4104")
        self.assertEqual(kwargs["filename"], "demo.ps1")
        self.assertEqual(kwargs["metadata"]["script_block_id"], "sb-uid-1")
        self.assertIn("reassembled_doc_id", kwargs["metadata"])

    @patch("processor.filevault_tasks.filevault_recover_4104_task.delay")
    @patch("processor.filevault_tasks.filevault_extract_mft_resident_task.delay")
    def test_scan_queues_4104_per_system(self, mock_mft_delay, mock_4104_delay):
        with patch(
            "processor.filevault_tasks.discover_mft_paths_for_system",
            return_value=[],
        ):
            result = filevault_scan_mft_task(self.org.id)
        self.assertEqual(result.get("systems_4104_queued"), 1)
        mock_4104_delay.assert_called_once_with(self.system.id)
        mock_mft_delay.assert_not_called()

    def test_scan_skips_when_coordinator_already_running(self):
        self.org.filevault_scan_status = Organization.FILEVAULT_SCAN_SCANNING
        self.org.filevault_scan_progress = {
            "mfts_discovered": 3,
            "mfts_processed": 1,
            "files_extracted": 0,
            "files_uploaded": 0,
            "errors": [],
        }
        self.org.save(update_fields=["filevault_scan_status", "filevault_scan_progress"])
        with patch(
            "processor.filevault_tasks.filevault_extract_mft_resident_task.delay"
        ) as mock_mft_delay:
            result = filevault_scan_mft_task(self.org.id)
        self.assertEqual(result.get("skipped"), True)
        self.assertEqual(result.get("reason"), "already_scanning")
        mock_mft_delay.assert_not_called()
        self.org.refresh_from_db()
        self.assertEqual(self.org.filevault_scan_progress["mfts_processed"], 1)

    def test_merge_scan_progress_ignores_stale_org_cache(self):
        self.org.filevault_scan_progress = {
            "mfts_discovered": 2,
            "mfts_processed": 0,
            "files_extracted": 0,
            "files_uploaded": 0,
            "errors": [],
        }
        self.org.save(update_fields=["filevault_scan_progress"])
        _merge_scan_progress(self.org, mfts_processed=1)
        self.assertEqual(self.org.filevault_scan_progress["mfts_processed"], 0)
        _merge_scan_progress(self.org, mfts_processed=1)
        self.org.refresh_from_db()
        self.assertEqual(self.org.filevault_scan_progress["mfts_processed"], 2)
        _finalize_scan_if_complete(self.org.id)
        self.org.refresh_from_db()
        self.assertEqual(self.org.filevault_scan_status, Organization.FILEVAULT_SCAN_COMPLETED)

    def test_mft_extract_failure_is_final_waits_for_retry_budget(self):
        task = MagicMock()
        task.request.retries = 1
        task.max_retries = 3
        exc = ClientError({"Error": {"Code": "503"}}, "PutObject")
        self.assertFalse(_mft_extract_failure_is_final(task, exc))
        task.request.retries = 3
        self.assertTrue(_mft_extract_failure_is_final(task, exc))

    def test_mft_extract_failure_is_final_for_non_transient_errors(self):
        task = MagicMock()
        task.request.retries = 0
        task.max_retries = 3
        self.assertTrue(_mft_extract_failure_is_final(task, RuntimeError("fe-mft failed")))

    @patch("processor.filevault_tasks._process_extracted_files")
    @patch("processor.filevault_tasks._run_fe_mft_extract")
    @patch("processor.filevault_tasks._resolve_mft_local_path")
    @patch("processor.filevault_tasks._merge_scan_progress")
    def test_transient_extract_failure_does_not_increment_until_final(
        self, mock_merge, mock_resolve, mock_dump, mock_process
    ):
        mock_resolve.return_value = "/tmp/$MFT"
        mock_dump.side_effect = ClientError({"Error": {"Code": "503"}}, "PutObject")

        with patch.object(filevault_extract_mft_resident_task.request, "retries", 0):
            with self.assertRaises(ClientError):
                filevault_extract_mft_resident_task(
                    self.org.id,
                    self.system.id,
                    mft_path="/tmp/$MFT",
                )

        mock_merge.assert_not_called()
        mock_process.assert_not_called()

        mock_dump.side_effect = None
        mock_process.return_value = {
            "files_extracted": 1,
            "files_uploaded": 1,
            "limit_hit": False,
            "errors": [],
        }
        filevault_extract_mft_resident_task(
            self.org.id,
            self.system.id,
            mft_path="/tmp/$MFT",
        )
        processed_calls = [
            merge_call
            for merge_call in mock_merge.call_args_list
            if merge_call.kwargs.get("mfts_processed") == 1
        ]
        self.assertEqual(len(processed_calls), 1)
