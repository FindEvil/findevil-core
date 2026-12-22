"""Trigger wiring for USN full-path enrichment (#554)."""

from unittest.mock import MagicMock, patch

from django.test import TestCase

from processor.models import Organization, ProcessedFile, System
from processor.parsers.usnjrnl.path_enrichment import (
    PATH_STATUS_NO_MFT,
    PATH_STATUS_RESOLVED,
    run_usn_path_enrichment_for_system,
    usn_path_enrichment_ready,
)

_MEDIA = "/media/contoso/WS-01"
_RESOLVED_STATS = {
    "statuses": {PATH_STATUS_RESOLVED: 1},
    "updated": 1,
    "skipped_unchanged": 0,
}
_NO_MFT_STATS = {
    "statuses": {PATH_STATUS_NO_MFT: 2},
    "updated": 2,
    "skipped_unchanged": 0,
}


class UsnPathEnrichmentReadyTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="contoso", folder_path="contoso")
        self.system = System.objects.create(
            organization=self.org,
            name="WS-01",
            os="Windows",
            folder_path="WS-01",
            status="Parsing Files",
        )

    def test_not_ready_usn_in_progress(self):
        ProcessedFile.objects.create(
            system=self.system,
            file_name="$J",
            file_path=f"{_MEDIA}/C/$Extend/$UsnJrnl_$J",
            file_type="usn",
            parser_name="usn",
            status="PARSING",
        )
        ready, reason = usn_path_enrichment_ready(self.system)
        self.assertFalse(ready)
        self.assertEqual(reason, "usn_in_progress")

    def test_not_ready_mft_in_progress(self):
        ProcessedFile.objects.create(
            system=self.system,
            file_name="$J",
            file_path=f"{_MEDIA}/C/$Extend/$UsnJrnl_$J",
            file_type="usn",
            parser_name="usn",
            status="COMPLETED",
        )
        ProcessedFile.objects.create(
            system=self.system,
            file_name="$MFT",
            file_path=f"{_MEDIA}/C/$MFT",
            file_type="mft",
            parser_name="mft2es",
            status="PARSING",
        )
        ready, reason = usn_path_enrichment_ready(self.system)
        self.assertFalse(ready)
        self.assertEqual(reason, "mft_in_progress")


class UsnPathEnrichmentOrderTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="contoso", folder_path="contoso")
        self.system = System.objects.create(
            organization=self.org,
            name="WS-01",
            os="Windows",
            folder_path="WS-01",
            status="Parsing Files",
        )
        self.es = MagicMock()

    @patch("processor.parsers.usnjrnl.path_enrichment.enrich_usn_full_paths")
    def test_usn_first_skips_until_mft_parsed(self, mock_enrich):
        usn_pf = ProcessedFile.objects.create(
            system=self.system,
            file_name="$J",
            file_path=f"{_MEDIA}/C/$Extend/$UsnJrnl_$J",
            file_type="usn",
            parser_name="usn",
            status="COMPLETED",
        )
        mft_pf = ProcessedFile.objects.create(
            system=self.system,
            file_name="$MFT",
            file_path=f"{_MEDIA}/C/$MFT",
            file_type="mft",
            parser_name="mft2es",
            status="PARSING",
        )

        out_early = run_usn_path_enrichment_for_system(self.es, self.system)
        self.assertTrue(out_early["skipped"])
        mock_enrich.assert_not_called()

        mft_pf.status = "COMPLETED"
        mft_pf.save(update_fields=["status"])
        mock_enrich.return_value = _RESOLVED_STATS

        out_late = run_usn_path_enrichment_for_system(self.es, self.system)
        self.assertFalse(out_late["skipped"])
        mock_enrich.assert_called_once()
        kwargs = mock_enrich.call_args.kwargs
        self.assertEqual(kwargs.get("volume_key"), f"{_MEDIA}/C")

        del usn_pf, mft_pf  # quiet linter

    @patch("processor.parsers.usnjrnl.path_enrichment.enrich_usn_full_paths")
    def test_mft_first_skips_until_usn_parsed(self, mock_enrich):
        mft_pf = ProcessedFile.objects.create(
            system=self.system,
            file_name="$MFT",
            file_path=f"{_MEDIA}/C/$MFT",
            file_type="mft",
            parser_name="mft2es",
            status="COMPLETED",
        )
        usn_pf = ProcessedFile.objects.create(
            system=self.system,
            file_name="$J",
            file_path=f"{_MEDIA}/C/$Extend/$UsnJrnl_$J",
            file_type="usn",
            parser_name="usn",
            status="PARSING",
        )

        out_early = run_usn_path_enrichment_for_system(self.es, self.system)
        self.assertTrue(out_early["skipped"])
        mock_enrich.assert_not_called()

        usn_pf.status = "COMPLETED"
        usn_pf.save(update_fields=["status"])
        mock_enrich.return_value = _RESOLVED_STATS

        out_late = run_usn_path_enrichment_for_system(self.es, self.system)
        self.assertFalse(out_late["skipped"])
        mock_enrich.assert_called_once()

        del mft_pf

    @patch("processor.parsers.usnjrnl.path_enrichment.enrich_usn_full_paths")
    def test_mft_absent_sets_no_mft_without_error(self, mock_enrich):
        ProcessedFile.objects.create(
            system=self.system,
            file_name="$J",
            file_path=f"{_MEDIA}/C/$Extend/$UsnJrnl_$J",
            file_type="usn",
            parser_name="usn",
            status="COMPLETED",
        )
        mock_enrich.return_value = _NO_MFT_STATS

        out = run_usn_path_enrichment_for_system(self.es, self.system)
        self.assertFalse(out["skipped"])
        mock_enrich.assert_called_once()
        self.assertTrue(mock_enrich.call_args.kwargs.get("mft_available") is False)
        self.assertEqual(out["volumes"][0]["stats"]["statuses"][PATH_STATUS_NO_MFT], 2)


class UsnPathEnrichmentIdempotencyTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="contoso", folder_path="contoso")
        self.system = System.objects.create(
            organization=self.org,
            name="WS-01",
            os="Windows",
            folder_path="WS-01",
            status="Parsing Files",
        )
        self.es = MagicMock()
        ProcessedFile.objects.create(
            system=self.system,
            file_name="$J",
            file_path=f"{_MEDIA}/C/$Extend/$UsnJrnl_$J",
            file_type="usn",
            parser_name="usn",
            status="COMPLETED",
        )
        ProcessedFile.objects.create(
            system=self.system,
            file_name="$MFT",
            file_path=f"{_MEDIA}/C/$MFT",
            file_type="mft",
            parser_name="mft2es",
            status="COMPLETED",
        )

    @patch("processor.parsers.usnjrnl.path_enrichment.enrich_usn_full_paths")
    def test_two_enqueues_same_arguments(self, mock_enrich):
        stable = _RESOLVED_STATS.copy()
        stable["skipped_unchanged"] = 1
        stable["updated"] = 0
        mock_enrich.return_value = stable

        first = run_usn_path_enrichment_for_system(self.es, self.system)
        second = run_usn_path_enrichment_for_system(self.es, self.system)
        self.assertEqual(mock_enrich.call_count, 2)
        self.assertEqual(mock_enrich.call_args_list[0], mock_enrich.call_args_list[1])
        self.assertEqual(first["volumes"][0]["stats"], second["volumes"][0]["stats"])


class UsnPathEnrichmentMultiVolumeTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="contoso", folder_path="contoso")
        self.system = System.objects.create(
            organization=self.org,
            name="WS-01",
            os="Windows",
            folder_path="WS-01",
            status="Parsing Files",
        )
        self.es = MagicMock()
        for vol in ("C", "D"):
            ProcessedFile.objects.create(
                system=self.system,
                file_name="$MFT",
                file_path=f"{_MEDIA}/{vol}/$MFT",
                file_type="mft",
                parser_name="mft2es",
                status="COMPLETED",
            )
            ProcessedFile.objects.create(
                system=self.system,
                file_name="$J",
                file_path=f"{_MEDIA}/{vol}/$Extend/$UsnJrnl_$J",
                file_type="usn",
                parser_name="usn",
                status="COMPLETED",
            )

    @patch("processor.parsers.usnjrnl.path_enrichment.enrich_usn_full_paths")
    def test_multi_volume_one_enrich_call_per_pair(self, mock_enrich):
        mock_enrich.return_value = _RESOLVED_STATS

        out = run_usn_path_enrichment_for_system(self.es, self.system)
        self.assertFalse(out["skipped"])
        self.assertEqual(mock_enrich.call_count, 2)
        keys = {call.kwargs["volume_key"] for call in mock_enrich.call_args_list}
        self.assertEqual(keys, {f"{_MEDIA}/C", f"{_MEDIA}/D"})
        for call in mock_enrich.call_args_list:
            vol_key = call.kwargs["volume_key"]
            self.assertIn(vol_key.replace(f"{_MEDIA}/", ""), vol_key)
            self.assertNotIn(
                "/D/" if vol_key.endswith("/C") else "/C/",
                vol_key,
            )
        self.assertEqual(len(out["volumes"]), 2)