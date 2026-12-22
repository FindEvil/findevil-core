"""Tests for per-file parse status, quarantine, and evidence-files API."""

from __future__ import annotations

import tempfile
import unittest
from unittest.mock import MagicMock

from django.contrib.auth.models import User
from django.test import TestCase
from rest_framework.test import APIClient

from processor.models import Organization, ProcessedFile, System
from processor.parse_file_status import (
    ERROR_PARSE,
    ERROR_TRANSIENT,
    classify_exception,
    outcome_label,
    resolve_success_status,
    status_query_values,
)
from processor.tasks import TRANSIENT_PARSER_EXCEPTIONS, _should_mark_parser_failed


class ParseOutcomeHelpersTest(unittest.TestCase):
    def test_resolve_success_partial(self) -> None:
        self.assertEqual(
            resolve_success_status(records_processed=10, failed_records=2),
            "PARTIAL",
        )
        self.assertEqual(
            resolve_success_status(records_processed=10, failed_records=0),
            "COMPLETED",
        )
        self.assertEqual(
            resolve_success_status(records_processed=0, failed_records=5),
            "FAILED",
        )

    def test_outcome_labels(self) -> None:
        self.assertEqual(outcome_label("COMPLETED"), "parsed")
        self.assertEqual(outcome_label("PARTIAL"), "partial")
        self.assertEqual(outcome_label("UNSUPPORTED"), "unsupported")

    def test_status_query_aliases(self) -> None:
        self.assertEqual(status_query_values("failed,partial"), ["FAILED", "PARTIAL"])
        self.assertEqual(status_query_values("parsed"), ["COMPLETED"])
        self.assertEqual(status_query_values("UNSUPPORTED"), ["UNSUPPORTED"])

    def test_classify_transient_vs_parse(self) -> None:
        self.assertEqual(classify_exception(ConnectionError("reset")), ERROR_TRANSIENT)
        self.assertEqual(classify_exception(ValueError("corrupt hive")), ERROR_PARSE)

    def test_django_operational_error_is_transient_tuple(self) -> None:
        from django.db import OperationalError

        self.assertIn(OperationalError, TRANSIENT_PARSER_EXCEPTIONS)


class DeterministicErrorsDoNotRetryMarkingTest(unittest.TestCase):
    def test_value_error_marks_failed_immediately(self) -> None:
        request = MagicMock(retries=0, id="t1")
        task = MagicMock(request=request, max_retries=3)
        self.assertTrue(_should_mark_parser_failed(task, ValueError("bad")))

    def test_connection_error_waits_for_retries(self) -> None:
        request = MagicMock(retries=0, id="t1")
        task = MagicMock(request=request, max_retries=3)
        self.assertFalse(_should_mark_parser_failed(task, ConnectionError("reset")))


class EvidenceFilesApiTest(TestCase):
    def setUp(self) -> None:
        self.user = User.objects.create_user("analyst", password="test-pass-123")
        self.org = Organization.objects.create(name="Acme", folder_path="Acme")
        self.system = System.objects.create(
            organization=self.org,
            name="WS-01",
            os="Windows",
            folder_path="WS-01",
            status="Ready for Analysis",
        )
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)
        # Staff bypasses tenant assignment checks in many endpoints; ensure access.
        self.user.is_staff = True
        self.user.save(update_fields=["is_staff"])

        ProcessedFile.objects.create(
            system=self.system,
            file_name="good.evtx",
            file_path="/data/raw/good.evtx",
            file_type="evtx",
            parser_name="evtx",
            status="COMPLETED",
            records_processed=10,
        )
        ProcessedFile.objects.create(
            system=self.system,
            file_name="bad.dat",
            file_path="/data/raw/bad.dat",
            file_type="registry",
            parser_name="registry",
            status="FAILED",
            error_class=ERROR_PARSE,
            error_message="corrupt",
            quarantined=True,
            quarantine_reason="corrupt",
        )
        ProcessedFile.objects.create(
            system=self.system,
            file_name="report.doc",
            file_path="/data/raw/report.doc",
            file_type="ole_cfb",
            parser_name="",
            status="UNSUPPORTED",
            error_class="unsupported",
            quarantined=True,
            quarantine_reason="Detected ole_cfb but no parser is registered",
            detected_type="ole_cfb",
        )

    def test_list_failed_and_unsupported(self) -> None:
        url = f"/api/organizations/{self.org.id}/evidence-files/?status=failed,unsupported"
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertEqual(payload["count"], 2)
        statuses = {row["status"] for row in payload["files"]}
        self.assertEqual(statuses, {"FAILED", "UNSUPPORTED"})
        outcomes = {row["outcome"] for row in payload["files"]}
        self.assertEqual(outcomes, {"failed", "unsupported"})

    def test_quarantined_filter(self) -> None:
        url = f"/api/organizations/{self.org.id}/evidence-files/?quarantined=true"
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["count"], 2)


class UnsupportedDiscoveryTest(TestCase):
    def test_ole_jumplist_routes_to_jumplist2es(self) -> None:
        from processor.scanner_discovery import discover_scannable_artifacts

        with tempfile.TemporaryDirectory() as tmp:
            path = f"{tmp}/foo.automaticDestinations-ms"
            with open(path, "wb") as handle:
                handle.write(bytes.fromhex("d0cf11e0a1b11ae1") + b"\x00" * 32)
            matches = discover_scannable_artifacts(tmp)
            supported = [m for m in matches if not m.get("unsupported")]
            parsers = {(m.get("parser_info") or {}).get("parser") for m in supported}
            self.assertIn("jumplist2es", parsers)
            unsupported = [m for m in matches if m.get("unsupported")]
            self.assertEqual(unsupported, [])

    def test_office_ole_still_unsupported(self) -> None:
        from processor.scanner_discovery import discover_scannable_artifacts

        with tempfile.TemporaryDirectory() as tmp:
            path = f"{tmp}/report.doc"
            with open(path, "wb") as handle:
                handle.write(bytes.fromhex("d0cf11e0a1b11ae1") + b"\x00" * 32)
            matches = discover_scannable_artifacts(tmp)
            unsupported = [m for m in matches if m.get("unsupported")]
            self.assertEqual(len(unsupported), 1)
            self.assertEqual(unsupported[0]["file_type"], "ole_cfb")


if __name__ == "__main__":
    unittest.main()
