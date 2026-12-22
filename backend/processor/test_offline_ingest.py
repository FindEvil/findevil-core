from django.contrib.auth.models import User
from django.core.cache import cache
from django.test import SimpleTestCase, TestCase
from rest_framework.test import APIClient

from processor.models import Organization, System, UserProfile
from processor.offline_ingest import (
    PHASE_QUEUED,
    acquire_unzip_lock,
    mark_ingest_queued,
    release_unzip_lock,
    set_ingest_progress,
)


class UnzipLockTests(SimpleTestCase):
    def setUp(self):
        cache.clear()

    def tearDown(self):
        cache.clear()

    def test_only_one_unzip_lock_holder(self):
        self.assertTrue(acquire_unzip_lock(1))
        self.assertFalse(acquire_unzip_lock(2))
        self.assertTrue(acquire_unzip_lock(1))
        release_unzip_lock(1)
        self.assertTrue(acquire_unzip_lock(2))


class IngestProgressHelperTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="IngestOrg", folder_path="IngestOrg")
        self.system = System.objects.create(
            organization=self.org,
            name="WS-01",
            os="Windows",
        )

    def test_set_ingest_progress_persists_phase_and_bytes(self):
        set_ingest_progress(
            self.system,
            phase="unzipping",
            bytes_done=250,
            bytes_total=1000,
        )
        self.system.refresh_from_db()
        self.assertEqual(self.system.ingest_progress["phase"], "unzipping")
        self.assertEqual(self.system.ingest_progress["bytes_done"], 250)
        self.assertEqual(self.system.ingest_progress["bytes_total"], 1000)
        self.assertEqual(self.system.processing_progress, 68)

    def test_mark_ingest_queued_sets_extracting_status(self):
        mark_ingest_queued(self.system)
        self.system.refresh_from_db()
        self.assertEqual(self.system.ingest_progress["phase"], PHASE_QUEUED)
        self.assertEqual(self.system.status, "Extracting")


class SystemIngestProgressApiTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="analyst", password="pass")
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)
        self.org = Organization.objects.create(name="ApiIngestOrg", folder_path="ApiIngestOrg")
        profile, _ = UserProfile.get_or_create_for_user(self.user)
        profile.organization = self.org
        profile.save(update_fields=["organization"])
        self.system = System.objects.create(
            organization=self.org,
            name="WS-02",
            os="Windows",
            ingest_progress={
                "phase": "preparing_archive",
                "bytes_done": 40,
                "bytes_total": 100,
            },
        )

    def test_system_detail_includes_ingest_progress(self):
        res = self.client.get(f"/api/systems/{self.system.id}/")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.data["ingest_progress"]["phase"], "preparing_archive")
        self.assertEqual(res.data["ingest_progress"]["bytes_done"], 40)
        self.assertEqual(res.data["ingest_progress"]["bytes_total"], 100)
