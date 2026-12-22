"""Tests for parser path context helpers."""

from pathlib import Path

from django.conf import settings
from django.test import SimpleTestCase, TestCase

from processor.identity_artifacts import get_system_name_for_es, lock_system_name_for_es
from processor.models import Organization, System
from processor.parsers.path_context import (
    extract_case_system_from_paths,
    extract_raw_case_system_from_paths,
    override_case_system_context,
)
from processor.serializers import SystemSerializer


class ExtractCaseSystemFromPathsTests(SimpleTestCase):
    def test_media_system_folder(self):
        output = Path(settings.MEDIA_ROOT) / "BetaOrg" / "WS-01"
        case, system = extract_case_system_from_paths(
            Path("/tmp/fe-ingest/finalize-1/raw/WS-01/Content/C/$MFT"),
            output,
        )
        self.assertEqual(case, "BetaOrg")
        self.assertEqual(system, "WS-01")

    def test_scratch_input_only_falls_back_to_output_dir(self):
        output = Path(settings.MEDIA_ROOT) / "BetaOrg" / "WS-01"
        case, system = extract_case_system_from_paths(
            Path("/tmp/fe-ingest/finalize-1/raw/WS-01/Content/C/Windows/Prefetch/a.pf"),
            output,
        )
        self.assertEqual(case, "BetaOrg")
        self.assertEqual(system, "WS-01")

    def test_legacy_media_input_path(self):
        input_file = Path(settings.MEDIA_ROOT) / "BetaOrg" / "WS-01" / "raw" / "Content" / "C" / "x.evtx"
        case, system = extract_case_system_from_paths(input_file, None)
        self.assertEqual(case, "BetaOrg")
        self.assertEqual(system, "WS-01")

    def test_override_context_overrides_system_name_and_restores(self):
        output = Path(settings.MEDIA_ROOT) / "Beta_IR" / "20260909162406-LA-LLCP-BDR"
        input_file = output / "raw" / "x.evtx"
        with override_case_system_context(case_name="Beta_IR", system_name="LA-LLCP-BDR"):
            self.assertEqual(
                extract_case_system_from_paths(input_file, output),
                ("Beta_IR", "LA-LLCP-BDR"),
            )
            self.assertEqual(
                extract_raw_case_system_from_paths(input_file, output),
                ("Beta_IR", "20260909162406-LA-LLCP-BDR"),
            )
        self.assertEqual(
            extract_case_system_from_paths(input_file, output),
            ("Beta_IR", "20260909162406-LA-LLCP-BDR"),
        )


class SystemNameForEsTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Test Org", folder_path="test_org")

    def test_prefers_hostname_when_unlocked(self):
        system = System.objects.create(
            organization=self.org,
            name="20260909162406-WS-01",
            folder_path="20260909162406-WS-01",
            hostname="WS-01",
        )
        self.assertEqual(get_system_name_for_es(system), "WS-01")
        self.assertEqual(SystemSerializer(system).data["system_name_for_es"], "WS-01")

    def test_falls_back_to_folder_path_then_name(self):
        system = System.objects.create(
            organization=self.org,
            name="Archive",
            folder_path="20260909-archive",
            hostname="",
        )
        self.assertEqual(get_system_name_for_es(system), "20260909-archive")

    def test_lock_system_name_for_es_is_atomic_and_sticky(self):
        system = System.objects.create(
            organization=self.org,
            name="20260909162406-WS-01",
            folder_path="20260909162406-WS-01",
            hostname="WS-01",
        )
        self.assertEqual(lock_system_name_for_es(system), "WS-01")
        system.hostname = "WS-01-RENAMED"
        system.save(update_fields=["hostname"])
        self.assertEqual(get_system_name_for_es(system), "WS-01")
        self.assertEqual(lock_system_name_for_es(system), "WS-01")

    def test_locked_folder_path_wins_over_hostname(self):
        system = System.objects.create(
            organization=self.org,
            name="LA-LLCP-BDR",
            folder_path="20260909162406-LA-LLCP-BDR",
            hostname="LA-LLCP-BDR",
            es_system_name="20260909162406-LA-LLCP-BDR",
        )
        self.assertEqual(get_system_name_for_es(system), "20260909162406-LA-LLCP-BDR")
        self.assertEqual(
            SystemSerializer(system).data["system_name_for_es"],
            "20260909162406-LA-LLCP-BDR",
        )

    def test_base_parser_sanitizes_alias_but_keeps_filter_exact(self):
        from unittest.mock import MagicMock

        from processor.parsers.base_parser import BaseParser

        class DummyParser(BaseParser):
            INDEX_NAME = "dummy"

            def get_index_mapping(self):
                return {}

            def prepare_actions(self, data, case_name, system_name):
                return []

        es = MagicMock()
        parser = DummyParser(es_client=es)
        parser.create_aliases("Beta_IR", "HOST 01/A", "dummy")
        body = es.indices.update_aliases.call_args.kwargs["body"]["actions"]
        self.assertEqual(body[1]["add"]["alias"], "system_HOST_01_A")
        self.assertEqual(body[1]["add"]["filter"], {"term": {"system_name": "HOST 01/A"}})
