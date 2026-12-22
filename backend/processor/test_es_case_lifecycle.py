"""Tests for Elasticsearch case archive/restore and reindex swap (#667)."""

from __future__ import annotations

import unittest
import uuid
from unittest.mock import MagicMock, patch

from django.core.management import call_command
from django.test import SimpleTestCase, TestCase

from processor.es_case_lifecycle import (
    ArchiveRunPlan,
    IndexArchivePlan,
    build_archive_plan,
    case_archive_index_name,
    case_filter,
    copy_case_to_archive_index,
    recreate_case_and_system_aliases,
    reindex_archive_into_shared,
    safe_case_alias_token,
    swap_alias_atomically,
)
from processor.es_reparse import es_targets_for_parser, purge_system_parser_documents
from processor.models import CaseElasticsearchArchive, Organization
from processor.parsers.evtx.evtx import INDEX_ALIAS, INDEX_PHYSICAL_V2


class EsCaseLifecycleUnitTests(SimpleTestCase):
    def test_case_archive_index_name_is_stable(self):
        name = case_archive_index_name(organization_id=42, source_index="evtx-v2")
        self.assertEqual(name, "casearch-42-evtx-v2")

    def test_safe_case_alias_token(self):
        self.assertEqual(safe_case_alias_token("Acme/IR"), "Acme_IR")

    def test_parser_targets_evtx(self):
        self.assertIn("evtx-v2", es_targets_for_parser("evtx"))

    def test_build_archive_plan_counts(self):
        es = MagicMock()
        es.indices.exists_alias.return_value = False
        es.indices.exists.return_value = True
        es.count.return_value = {"count": 0}

        plan = build_archive_plan(
            es,
            organization_id=1,
            case_name="contoso",
            snapshot_name="snap-test",
        )
        self.assertEqual(plan.snapshot_name, "snap-test")
        self.assertTrue(plan.indices)

    def test_copy_case_raises_on_count_mismatch(self):
        es = MagicMock()
        es.indices.exists.side_effect = lambda **kwargs: kwargs.get("index") != "casearch-1-mft"
        es.indices.get_mapping.return_value = {"mft": {"mappings": {"properties": {}}}}
        es.indices.get_settings.return_value = {
            "mft": {"settings": {"index": {"number_of_replicas": "0"}}}
        }
        es.count.side_effect = [
            {"count": 5},
            {"count": 3},
        ]
        es.reindex.return_value = {"task": "task-1"}
        es.tasks.get.return_value = {"completed": True, "task": {"error": None}}
        es.indices.refresh.return_value = None

        with self.assertRaises(RuntimeError):
            copy_case_to_archive_index(
                es,
                organization_id=1,
                case_name="contoso",
                source_index="mft",
            )

    def test_swap_alias_removes_old_indices(self):
        es = MagicMock()
        es.indices.exists_alias.return_value = True
        es.indices.get_alias.return_value = {"evtx-v2": {}}
        swap_alias_atomically(es, alias=INDEX_ALIAS, new_index="evtx-v3", old_index="evtx-v2")
        actions = es.indices.update_aliases.call_args.kwargs["body"]["actions"]
        self.assertEqual(actions[-1]["add"]["index"], "evtx-v3")

    def test_purge_system_parser_dry_run(self):
        es = MagicMock()
        es.indices.exists_alias.return_value = False
        es.indices.exists.return_value = True
        es.count.return_value = {"count": 2}
        counts = purge_system_parser_documents(
            es,
            case_name="contoso",
            system_name="WS-01",
            parser_name="evtx",
            dry_run=True,
        )
        self.assertTrue(counts)
        es.delete_by_query.assert_not_called()


class EsCaseArchiveCommandTests(TestCase):
    @patch("processor.management.commands.es_archive_case.get_es_client")
    def test_archive_dry_run_does_not_write_db(self, mock_client):
        org = Organization.objects.create(name="Acme", folder_path="contoso")
        es = MagicMock()
        es.indices.exists_alias.return_value = False
        es.indices.exists.return_value = True
        es.count.return_value = {"count": 0}
        mock_client.return_value = es

        call_command("es_archive_case", "--organization-id", str(org.id))
        self.assertEqual(CaseElasticsearchArchive.objects.count(), 0)

    @patch("processor.management.commands.es_archive_case.build_archive_plan")
    @patch("processor.management.commands.es_archive_case.create_case_snapshot")
    @patch("processor.management.commands.es_archive_case.copy_case_to_archive_index")
    @patch("processor.management.commands.es_archive_case.delete_case_from_live_index")
    @patch("processor.management.commands.es_archive_case.get_es_client")
    def test_archive_resume_after_interrupted_copy(
        self, mock_client, mock_delete, mock_copy, mock_snapshot, mock_build_plan
    ):
        org = Organization.objects.create(name="Acme", folder_path="contoso")
        archive = CaseElasticsearchArchive.objects.create(
            organization=org,
            case_name="contoso",
            snapshot_name="snap-resume",
            snapshot_repo="fe_s3_snapshots",
            status=CaseElasticsearchArchive.STATUS_COPYING,
            index_stats={
                "evtx-v2": {
                    "copied": True,
                    "archive_index": "casearch-1-evtx-v2",
                    "source_count": 1,
                    "archive_count": 1,
                    "live_deleted": False,
                }
            },
        )
        es = MagicMock()
        mock_client.return_value = es
        mock_build_plan.return_value = ArchiveRunPlan(
            organization_id=org.id,
            case_name="contoso",
            snapshot_name="snap-resume",
            snapshot_repo="fe_s3_snapshots",
            indices=[
                IndexArchivePlan(
                    logical="evtx",
                    source_index="evtx-v2",
                    archive_index="casearch-1-evtx-v2",
                    source_count=1,
                )
            ],
        )
        mock_copy.return_value = ("casearch-1-evtx-v2", 0, 0)
        mock_snapshot.return_value = None
        mock_delete.return_value = 0

        call_command(
            "es_archive_case",
            "--organization-id",
            str(org.id),
            "--confirm",
            "--resume-archive-id",
            str(archive.id),
        )
        archive.refresh_from_db()
        self.assertEqual(archive.status, CaseElasticsearchArchive.STATUS_COMPLETED)
        mock_snapshot.assert_called_once()
        mock_delete.assert_called()


def _es_available() -> bool:
    try:
        from processor.elasticsearch_client import elasticsearch_client_from_settings

        return elasticsearch_client_from_settings().ping()
    except Exception:
        return False


@unittest.skipUnless(_es_available(), "Elasticsearch not available")
class EsCaseArchiveIntegrationTests(SimpleTestCase):
    """Live-cluster tests (public synthetic fixtures only)."""

    @classmethod
    def setUpClass(cls) -> None:
        from processor.elasticsearch_client import elasticsearch_client_from_settings

        cls.es = elasticsearch_client_from_settings()
        cls.case_a = f"case_a_{uuid.uuid4().hex[:8]}"
        cls.case_b = f"case_b_{uuid.uuid4().hex[:8]}"
        cls.system = "WS-01"
        cls.index = INDEX_PHYSICAL_V2
        if not cls.es.indices.exists(index=cls.index):
            raise unittest.SkipTest(f"{cls.index} missing")

    def _index_doc(self, case_name: str, doc_id: str) -> None:
        self.es.index(
            index=self.index,
            id=doc_id,
            body={
                "case_name": case_name,
                "system_name": self.system,
                "type": "evtx",
                "@timestamp": "2024-01-01T00:00:00Z",
                "message": "integration-fixture",
            },
            refresh=True,
        )

    def tearDown(self) -> None:
        for case in (self.case_a, self.case_b):
            self.es.delete_by_query(
                index=self.index,
                body={"query": case_filter(case)},
                conflicts="proceed",
                refresh=True,
            )

    def test_archive_copy_and_other_case_untouched(self):
        self._index_doc(self.case_a, "doc-a1")
        self._index_doc(self.case_b, "doc-b1")
        archive_index, src_n, arch_n = copy_case_to_archive_index(
            self.es,
            organization_id=99001,
            case_name=self.case_a,
            source_index=self.index,
        )
        self.assertEqual(src_n, 1)
        self.assertEqual(arch_n, 1)
        self.assertEqual(
            self.es.count(index=self.index, body={"query": case_filter(self.case_b)})["count"],
            1,
        )
        self.es.indices.delete(index=archive_index, ignore_unavailable=True)

    def test_restore_idempotent_same_doc_count(self):
        self._index_doc(self.case_a, "doc-idem")
        archive_index, _, _ = copy_case_to_archive_index(
            self.es,
            organization_id=99002,
            case_name=self.case_a,
            source_index=self.index,
        )
        self.es.delete_by_query(
            index=self.index,
            body={"query": case_filter(self.case_a)},
            refresh=True,
        )
        reindex_archive_into_shared(
            self.es,
            archive_index=archive_index,
            dest_index=self.index,
            case_name=self.case_a,
        )
        reindex_archive_into_shared(
            self.es,
            archive_index=archive_index,
            dest_index=self.index,
            case_name=self.case_a,
        )
        count = self.es.count(index=self.index, body={"query": case_filter(self.case_a)})["count"]
        self.assertEqual(count, 1)
        recreate_case_and_system_aliases(
            self.es,
            concrete_index=self.index,
            case_name=self.case_a,
            system_names=[self.system],
        )
        self.es.indices.delete(index=archive_index, ignore_unavailable=True)
