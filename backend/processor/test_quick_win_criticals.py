"""Targeted regression tests for Batch 1 performance/safety quick-win criticals."""

from __future__ import annotations

import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext

from enterprise.investigation_assistant import playbook_loader
from processor import ocsf_catalog
from processor.first_run import first_run_is_available
from processor.models import Organization
from processor.parsers.base_parser import (
    elasticsearch_client_from_settings,
    reset_elasticsearch_client_cache,
)
from processor.storage_backends.quota import (
    decrement_storage_used,
    finalize_presign_quota,
    reserve_presign_quota,
)
from processor.views import _safe_rmtree_under


class PresignQuotaMathTests(TestCase):
    def setUp(self):
        cache.clear()
        self.org = Organization.objects.create(
            name="Contoso",
            folder_path="contoso",
            storage_limit_bytes=10_000,
            storage_used_bytes=0,
        )

    def test_finalize_equal_size_keeps_committed_bytes(self):
        reserve_presign_quota(self.org, "prefix/a.zip", 1_000)
        finalize_presign_quota(self.org, "prefix/a.zip", 1_000)
        self.org.refresh_from_db()
        self.assertEqual(self.org.storage_used_bytes, 1_000)

    def test_finalize_larger_size_adds_only_delta(self):
        reserve_presign_quota(self.org, "prefix/b.zip", 1_000)
        finalize_presign_quota(self.org, "prefix/b.zip", 1_400)
        self.org.refresh_from_db()
        self.assertEqual(self.org.storage_used_bytes, 1_400)

    def test_finalize_smaller_size_refunds_difference(self):
        reserve_presign_quota(self.org, "prefix/c.zip", 1_000)
        finalize_presign_quota(self.org, "prefix/c.zip", 650)
        self.org.refresh_from_db()
        self.assertEqual(self.org.storage_used_bytes, 650)

    def test_finalize_without_reservation_increments_actual_size(self):
        finalize_presign_quota(self.org, "prefix/legacy.zip", 800)
        self.org.refresh_from_db()
        self.assertEqual(self.org.storage_used_bytes, 800)

    def test_decrement_storage_used_floors_at_zero(self):
        decrement_storage_used(self.org, 5_000)
        self.org.refresh_from_db()
        self.assertEqual(self.org.storage_used_bytes, 0)


class SafeRmtreeUnderTests(TestCase):
    def test_refuses_blank_dotdot_and_base_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "media"
            root.mkdir()
            outside = Path(tmp) / "outside"
            outside.mkdir()
            nested = root / "contoso"
            nested.mkdir()

            self.assertFalse(_safe_rmtree_under(str(root), "", "blank"))
            self.assertFalse(_safe_rmtree_under(str(root), "   ", "spaces"))
            self.assertFalse(_safe_rmtree_under(str(root), ".", "base"))
            self.assertFalse(_safe_rmtree_under(str(root), "..", "parent"))
            self.assertFalse(_safe_rmtree_under(str(root), "../outside", "escape"))
            self.assertTrue(root.exists())
            self.assertTrue(outside.exists())
            self.assertTrue(nested.exists())

            self.assertTrue(_safe_rmtree_under(str(root), "contoso", "valid"))
            self.assertFalse(nested.exists())
            self.assertTrue(root.exists())


class FirstRunReadOnlyTests(TestCase):
    def test_second_check_after_user_exists_performs_zero_writes(self):
        User = get_user_model()
        User.objects.create_user(username="admin_test", password="password123")
        self.assertFalse(first_run_is_available())

        with CaptureQueriesContext(connection) as ctx:
            self.assertFalse(first_run_is_available())

        writes = [
            q["sql"]
            for q in ctx.captured_queries
            if any(
                q["sql"].lstrip().upper().startswith(verb)
                for verb in ("INSERT", "UPDATE", "DELETE")
            )
        ]
        self.assertEqual(writes, [])


class FileVaultScratchCleanupTests(TestCase):
    @patch("processor.filevault_tasks.cleanup_scratch_dir")
    @patch("processor.filevault_tasks._process_extracted_files", return_value={"ok": True})
    @patch("processor.filevault_tasks._run_fe_mft_extract")
    @patch("processor.filevault_tasks._resolve_mft_local_path", return_value="/tmp/fake/$MFT")
    @patch("processor.filevault_tasks._finalize_scan_if_complete")
    @patch("processor.filevault_tasks._merge_scan_progress")
    def test_extract_mft_cleans_scratch_dir_on_success(
        self,
        _mock_merge,
        _mock_finalize,
        _mock_resolve,
        _mock_extract,
        _mock_process,
        mock_cleanup,
    ):
        from processor.filevault_tasks import filevault_extract_mft_resident_task
        from processor.models import System

        org = Organization.objects.create(
            name="Contoso", folder_path="contoso_fv", filevault_enabled=True
        )
        system = System.objects.create(organization=org, name="WS-01", folder_path="WS-01")

        filevault_extract_mft_resident_task.run(
            org.id,
            system.id,
            mft_object_key="contoso_fv/WS-01/$MFT",
        )
        mock_cleanup.assert_called_once()

    @patch("processor.filevault_tasks.cleanup_scratch_dir")
    @patch("processor.parsers.base_parser.elasticsearch_client_from_settings")
    @patch("processor.parsers.detection.reassembly_4104.build_4104_reassemblies", return_value=[])
    @patch("processor.parsers.detection.reassembly_4104.search_4104_fragment_hits", return_value=[])
    def test_recover_4104_cleans_scratch_dir(
        self,
        _mock_search,
        _mock_build,
        _mock_es,
        mock_cleanup,
    ):
        from processor.filevault_tasks import _recover_4104_for_system
        from processor.models import System

        org = Organization.objects.create(
            name="Contoso", folder_path="contoso_4104", filevault_enabled=True
        )
        system = System.objects.create(organization=org, name="WS-01", folder_path="WS-01")

        _recover_4104_for_system(system)
        mock_cleanup.assert_called_once()


class CatalogAndPlaybookCacheTests(TestCase):
    def test_ocsf_catalog_default_cache_avoids_reloading(self):
        ocsf_catalog._CATALOG_CACHE.clear()
        with patch.object(
            ocsf_catalog, "load_catalog_file", wraps=ocsf_catalog.load_catalog_file
        ) as spy:
            first = ocsf_catalog.list_catalog_summaries()
            first_calls = spy.call_count
            self.assertGreater(first_calls, 0)
            second = ocsf_catalog.list_catalog_summaries()
            self.assertEqual(spy.call_count, first_calls)
            self.assertEqual(first, second)

    def test_playbook_loader_cache_avoids_revalidating(self):
        playbook_loader._PLAYBOOK_CACHE.clear()
        pid = playbook_loader.default_playbook_id()
        ver = playbook_loader.default_playbook_version()
        with patch.object(
            playbook_loader.jsonschema,
            "validate",
            wraps=playbook_loader.jsonschema.validate,
        ) as spy:
            first = playbook_loader.load_playbook(pid, ver)
            self.assertEqual(spy.call_count, 1)
            second = playbook_loader.load_playbook(pid, ver)
            self.assertEqual(spy.call_count, 1)
            self.assertIs(first, second)


class EsClientTimeoutConfigTests(TestCase):
    def test_es_client_disables_retry_on_timeout(self):
        reset_elasticsearch_client_cache()
        fake_cls = MagicMock()
        with patch("processor.elasticsearch_client.Elasticsearch", fake_cls):
            elasticsearch_client_from_settings()
        kwargs = fake_cls.call_args.kwargs
        self.assertFalse(kwargs["retry_on_timeout"])
        self.assertEqual(kwargs["timeout"], 35)
        self.assertNotIn("request_timeout", kwargs)

    def test_es_client_applies_35s_connection_timeout(self):
        reset_elasticsearch_client_cache()
        try:
            client = elasticsearch_client_from_settings()
            self.assertEqual(client.transport.get_connection().timeout, 35)
            self.assertFalse(client.transport.retry_on_timeout)
        finally:
            reset_elasticsearch_client_cache()
