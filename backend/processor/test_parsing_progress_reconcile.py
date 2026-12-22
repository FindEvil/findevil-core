"""Tests that parsing progress endpoints reconcile stale ProcessedFile rows."""

from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth.models import User
from django.test import TestCase
from django.utils import timezone
from rest_framework.test import APIClient

from processor.models import Organization, ProcessedFile, System, UserProfile


class ParsingProgressReconcileTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="proguser", password="pass")
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)
        self.org = Organization.objects.create(name="ProgOrg", folder_path="ProgOrg")
        profile, _ = UserProfile.get_or_create_for_user(self.user)
        profile.organization = self.org
        profile.save(update_fields=["organization"])
        self.system = System.objects.create(
            organization=self.org,
            name="PROG-HOST",
            os="Windows",
            folder_path="PROG-HOST",
        )

    @patch("processor.tasks.enqueue_parser_for_processed_file")
    def test_parsing_progress_get_does_not_enqueue_reclaim(self, mock_enqueue):
        stale = ProcessedFile.objects.create(
            system=self.system,
            file_name="stale.evtx",
            file_path="/data/stale.evtx",
            file_type="evtx",
            status="PARSING",
            parser_name="evtx",
            parse_attempts=1,
        )
        ProcessedFile.objects.filter(pk=stale.pk).update(
            started_at=timezone.now() - timedelta(minutes=5),
            heartbeat_at=timezone.now() - timedelta(minutes=5),
        )
        response = self.client.get(f"/api/systems/{self.system.id}/parsing-progress/")
        self.assertEqual(response.status_code, 200)
        mock_enqueue.assert_not_called()

    @patch("processor.tasks.enqueue_parser_for_processed_file")
    def test_system_detail_get_does_not_enqueue_reclaim(self, mock_enqueue):
        stale = ProcessedFile.objects.create(
            system=self.system,
            file_name="stale.evtx",
            file_path="/data/stale.evtx",
            file_type="evtx",
            status="PARSING",
            parser_name="evtx",
            parse_attempts=1,
        )
        ProcessedFile.objects.filter(pk=stale.pk).update(
            started_at=timezone.now() - timedelta(minutes=5),
            heartbeat_at=timezone.now() - timedelta(minutes=5),
        )
        response = self.client.get(f"/api/systems/{self.system.id}/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["name"], "PROG-HOST")
        mock_enqueue.assert_not_called()

    @patch(
        "processor.acquisition_parse_summary.reconcile_parsing_state_for_system",
        side_effect=RuntimeError("broker down"),
    )
    def test_system_detail_get_succeeds_when_reconcile_raises(self, _mock_recon):
        response = self.client.get(f"/api/systems/{self.system.id}/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["name"], "PROG-HOST")

    def test_system_detail_get_returns_reconciled_status(self):
        ProcessedFile.objects.create(
            system=self.system,
            file_name="done.evtx",
            file_path="/data/done.evtx",
            file_type="evtx",
            parser_name="evtx",
            status="COMPLETED",
            records_processed=1,
        )
        self.system.status = "Parsing in Progress"
        self.system.save(update_fields=["status"])

        response = self.client.get(f"/api/systems/{self.system.id}/")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "Ready for Analysis")
        self.system.refresh_from_db()
        self.assertEqual(self.system.status, "Ready for Analysis")
