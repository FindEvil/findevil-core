"""Tests for acquisition profiles and job orchestration."""

from unittest.mock import MagicMock, patch

from django.contrib.auth.models import User
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from processor.acquisition_job_service import create_edr_acquisition_job, execute_acquisition_job
from processor.acquisition_profiles import (
    clear_profile_cache,
    get_profile,
    list_profiles,
    profile_to_dict,
)
from processor.falcon_acquire import AcquireResult
from processor.falcon_crypto import encrypt_secret
from processor.models import (
    AcquisitionArtifact,
    AcquisitionJob,
    Organization,
    OrganizationFalconIntegration,
    System,
    SystemAcquisition,
    UserProfile,
)


class AcquisitionProfileTests(TestCase):
    def setUp(self):
        clear_profile_cache()

    def test_list_windows_profiles(self):
        profiles = list_profiles("Windows")
        ids = {profile.id for profile in profiles}
        self.assertIn("windows_quick", ids)

    def test_list_macos_profiles(self):
        profiles = list_profiles("macOS")
        ids = {profile.id for profile in profiles}
        self.assertIn("macos_quick", ids)

    def test_get_profile_has_artifacts(self):
        profile = get_profile("windows_quick")
        self.assertIsNotNone(profile)
        assert profile is not None
        self.assertGreater(len(profile.artifacts), 0)
        payload = profile_to_dict(profile)
        self.assertEqual(payload["id"], "windows_quick")


@override_settings(MEDIA_ROOT="/tmp/acquisition_job_test")
class AcquisitionJobServiceTests(TestCase):
    def setUp(self):
        clear_profile_cache()
        self.org = Organization.objects.create(name="TestOrg", folder_path="TestOrg")
        self.system = System.objects.create(
            organization=self.org,
            name="HOST01",
            os="Windows",
            folder_path="HOST01",
            system_info_source="edr_api",
            system_metadata={
                "edr_system_id": "a" * 32,
                "edr_online_state": "online",
            },
        )
        OrganizationFalconIntegration.objects.create(
            organization=self.org,
            api_base_url="https://api.crowdstrike.com",
            client_id="client",
            client_secret_encrypted=encrypt_secret("secret"),
            capabilities_snapshot={
                "capabilities": [{"id": "rtr_acquire", "available": True}],
            },
        )

    def test_create_edr_job_assigns_storage_folder(self):
        job = create_edr_acquisition_job(
            self.system,
            profile_id="windows_quick",
        )
        self.assertTrue(job.storage_folder.startswith(f"job_{job.id}_"))

    def test_run_acquisition_job_task_is_registered(self):
        from processor.tasks import run_acquisition_job

        result = run_acquisition_job.run(999999)

        self.assertFalse(result["success"])
        self.assertEqual(result["error"], "Acquisition job not found.")

    @patch("processor.acquisition_job_service._acquire_artifact_with_retries")
    @patch("processor.acquisition_job_service._build_connector")
    def test_execute_job_success_persists_acquisition_metadata(
        self, mock_build_connector, mock_acquire
    ):
        user = User.objects.create_user(username="job-runner")
        connector = MagicMock()
        connector.init_rtr_session.return_value = ("sess-1", None)
        connector.rtr_delete_session = MagicMock()
        mock_build_connector.return_value = (connector, None)
        mock_acquire.return_value = AcquireResult(
            success=True,
            saved_path="/tmp/acquisition_job_test/TestOrg/HOST01/acquisitions/sam.7z",
            saved_filename="sam.7z",
            sha256="abc",
            size_bytes=100,
            remote_path="C:\\Windows\\System32\\config\\SAM",
        )
        job = create_edr_acquisition_job(
            self.system,
            remote_paths=[{"label": "SAM", "remote_path": "C:\\Windows\\System32\\config\\SAM"}],
            initiated_by=user,
        )

        result = execute_acquisition_job(job.id)

        self.assertTrue(result["success"])
        job.refresh_from_db()
        self.assertEqual(job.status, AcquisitionJob.STATUS_COMPLETE)
        acquisition = SystemAcquisition.objects.get(job=job)
        self.assertEqual(acquisition.initiated_by, user)
        self.assertEqual(acquisition.status, SystemAcquisition.STATUS_SUCCESS)
        artifact = job.artifacts.get()
        self.assertEqual(artifact.system_acquisition, acquisition)

    @patch("processor.acquisition_job_service._acquire_artifact_with_retries")
    @patch("processor.acquisition_job_service._build_connector")
    def test_execute_job_partial_failure(self, mock_build_connector, mock_acquire):
        connector = MagicMock()
        connector.init_rtr_session.return_value = ("sess-1", None)
        connector.rtr_delete_session = MagicMock()
        mock_build_connector.return_value = (connector, None)

        success_result = AcquireResult(
            success=True,
            saved_path="/tmp/acquisition_job_test/TestOrg/HOST01/acquisitions/file1.7z",
            saved_filename="file1.7z",
            sha256="abc",
            size_bytes=100,
            remote_path="C:\\Windows\\System32\\config\\SAM",
        )
        fail_result = AcquireResult(
            success=False,
            remote_path="C:\\Windows\\System32\\config\\SOFTWARE",
            error="Access denied",
        )
        mock_acquire.side_effect = [success_result, fail_result]

        job = create_edr_acquisition_job(
            self.system,
            remote_paths=[
                {"label": "SAM", "remote_path": "C:\\Windows\\System32\\config\\SAM"},
                {"label": "SOFTWARE", "remote_path": "C:\\Windows\\System32\\config\\SOFTWARE"},
            ],
        )

        with patch(
            "processor.storage_backends.upload.persist_and_upload_acquisition"
        ) as mock_persist:

            def persist_side_effect(*args, **kwargs):
                acquisition = SystemAcquisition.objects.create(
                    system=self.system,
                    organization=self.org,
                    job=kwargs.get("job"),
                    initiated_by=kwargs.get("initiated_by"),
                    remote_path=kwargs.get("remote_path", ""),
                    local_filename=kwargs.get("saved_filename", "file1.7z"),
                    local_path=kwargs.get("saved_path", ""),
                    sha256=kwargs.get("sha256", ""),
                    size_bytes=kwargs.get("size_bytes", 0),
                    status=SystemAcquisition.STATUS_SUCCESS,
                )
                return {
                    "cloud_uploaded": True,
                    "cloud_object_key": "key",
                    "cloud_upload_error": None,
                    "acquisition_id": acquisition.id,
                }

            mock_persist.side_effect = persist_side_effect
            result = execute_acquisition_job(job.id)

        self.assertTrue(result["success"])
        job.refresh_from_db()
        self.assertEqual(job.status, AcquisitionJob.STATUS_PARTIAL)
        self.assertEqual(job.summary["succeeded"], 1)
        self.assertEqual(job.summary["failed"], 1)

    @patch("processor.acquisition_job_service.acquire_file_in_session")
    def test_acquire_artifact_retries_transient_failure(self, mock_acquire):
        from processor.acquisition_job_service import _acquire_artifact_with_retries

        mock_acquire.side_effect = [
            AcquireResult(success=False, remote_path="/x", error="Timed out waiting for Falcon"),
            AcquireResult(
                success=True,
                remote_path="/x",
                saved_path="/tmp/x.7z",
                saved_filename="x.7z",
                sha256="abc",
                size_bytes=10,
            ),
        ]
        connector = MagicMock()
        with patch("time.sleep"):
            result = _acquire_artifact_with_retries(
                connector,
                "sess",
                "/x",
                "/tmp",
                label="system.log",
            )
        self.assertTrue(result.success)
        self.assertEqual(mock_acquire.call_count, 2)

    @patch("time.sleep")
    @patch("processor.acquisition_job_service.acquire_file_in_session")
    def test_acquire_artifact_fails_after_max_attempts(self, mock_acquire, _mock_sleep):
        from processor.acquisition_job_service import _acquire_artifact_with_retries

        mock_acquire.return_value = AcquireResult(
            success=False,
            remote_path="/x",
            error="Timed out waiting for Falcon",
        )
        connector = MagicMock()
        result = _acquire_artifact_with_retries(
            connector,
            "sess",
            "/x",
            "/tmp",
            label="system.log",
            max_attempts=3,
        )
        self.assertFalse(result.success)
        self.assertEqual(mock_acquire.call_count, 3)
        self.assertIn("Failed after 3 attempts", result.error)

    @patch("celery.result.AsyncResult")
    def test_reconcile_stale_acquisition_job(self, mock_async_result):
        from datetime import timedelta

        from django.utils import timezone

        from processor.acquisition_job_service import reconcile_stale_acquisition_job

        mock_async_result.return_value.state = "PENDING"

        job = AcquisitionJob.objects.create(
            organization=self.org,
            system=self.system,
            source=AcquisitionJob.SOURCE_EDR,
            profile_id="macos_quick",
            status=AcquisitionJob.STATUS_QUEUED,
            celery_task_id="stale-task-id",
            summary={"total": 1, "succeeded": 0, "failed": 0, "skipped": 0},
        )
        AcquisitionJob.objects.filter(id=job.id).update(
            created_at=timezone.now() - timedelta(minutes=5)
        )
        job.refresh_from_db()
        AcquisitionArtifact.objects.create(
            job=job,
            label="system.log",
            remote_path="/var/log/system.log",
            status=AcquisitionArtifact.STATUS_PENDING,
        )

        updated = reconcile_stale_acquisition_job(job)
        self.assertTrue(updated)
        job.refresh_from_db()
        self.assertEqual(job.status, AcquisitionJob.STATUS_FAILED)
        self.assertIn("Celery worker", job.error)


class AcquisitionJobApiTests(TestCase):
    def setUp(self):
        clear_profile_cache()
        self.user = User.objects.create_user(username="analyst", password="pass")
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)
        self.org = Organization.objects.create(name="ApiOrg", folder_path="ApiOrg")
        profile, _ = UserProfile.get_or_create_for_user(self.user)
        profile.organization = self.org
        profile.save(update_fields=["organization"])
        self.system = System.objects.create(
            organization=self.org,
            name="APIHOST",
            os="Windows",
            folder_path="APIHOST",
            system_info_source="edr_api",
            system_metadata={
                "edr_system_id": "b" * 32,
                "edr_online_state": "online",
                "edr_platform": "CrowdStrike",
            },
        )

    def test_list_acquisition_profiles(self):
        res = self.client.get("/api/acquisition-profiles/?os=windows")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertTrue(any(p["id"] == "windows_quick" for p in data["profiles"]))

    def test_organization_acquisition_hosts(self):
        res = self.client.get(f"/api/organizations/{self.org.id}/acquisition-hosts/")
        self.assertEqual(res.status_code, 200)
        hosts = res.json()["hosts"]
        self.assertEqual(len(hosts), 1)
        self.assertEqual(hosts[0]["id"], self.system.id)

    @patch("processor.views_acquire._queue_acquisition_job")
    def test_create_acquisition_job(self, mock_queue):
        mock_queue.return_value = "task-123"
        OrganizationFalconIntegration.objects.create(
            organization=self.org,
            api_base_url="https://api.crowdstrike.com",
            client_id="client",
            client_secret_encrypted=encrypt_secret("secret"),
        )
        res = self.client.post(
            f"/api/systems/{self.system.id}/acquisition-jobs/",
            {"profile_id": "windows_quick"},
            format="json",
        )
        self.assertIn(res.status_code, (200, 202))
        job = AcquisitionJob.objects.get(system=self.system)
        self.assertEqual(job.profile_id, "windows_quick")
        self.assertEqual(job.initiated_by, self.user)

    def test_create_offline_acquisition_job(self):
        res = self.client.post(
            f"/api/systems/{self.system.id}/acquisition-jobs/",
            {"source": "offline", "upload_filename": "collection.zip"},
            format="json",
        )
        self.assertEqual(res.status_code, 201)
        job = AcquisitionJob.objects.get(system=self.system)
        self.assertEqual(job.source, AcquisitionJob.SOURCE_OFFLINE)
        self.assertEqual(job.status, AcquisitionJob.STATUS_COMPLETE)
        list_res = self.client.get(f"/api/systems/{self.system.id}/acquisition-jobs/")
        self.assertEqual(list_res.status_code, 200)
        jobs = list_res.json()["jobs"]
        self.assertEqual(jobs[0]["offline_upload_label"], "collection.zip")
        self.assertEqual(jobs[0]["summary"]["upload_filename"], "collection.zip")

    def test_create_offline_acquisition_job_with_discovered_artifacts(self):
        from processor.acquisition_job_service import create_offline_acquisition_job

        job = create_offline_acquisition_job(
            self.system,
            initiated_by=self.user,
            upload_filename="host.zip",
            discovered_artifacts=[
                {"label": "Registry (SYSTEM)", "remote_path": "config/SYSTEM"},
                {"label": "MFT", "remote_path": "$MFT"},
            ],
        )
        artifacts = list(job.artifacts.order_by("id"))
        self.assertEqual(len(artifacts), 2)
        self.assertEqual(artifacts[0].label, "Registry (SYSTEM)")
        self.assertEqual(artifacts[0].remote_path, "config/SYSTEM")
        self.assertEqual(job.summary["upload_filename"], "host.zip")
        self.assertEqual(job.summary["total"], 2)

        list_res = self.client.get(f"/api/systems/{self.system.id}/acquisition-jobs/")
        jobs = list_res.json()["jobs"]
        self.assertEqual(jobs[0]["offline_upload_label"], "host.zip")
        detail = self.client.get(f"/api/systems/{self.system.id}/acquisition-jobs/{job.id}/")
        self.assertEqual(detail.status_code, 200)
        detail_artifacts = detail.json()["artifacts"]
        self.assertEqual(len(detail_artifacts), 2)
        self.assertEqual(detail_artifacts[0]["label"], "Registry (SYSTEM)")

    def test_list_acquisition_jobs(self):
        job = AcquisitionJob.objects.create(
            organization=self.org,
            system=self.system,
            initiated_by=self.user,
            source=AcquisitionJob.SOURCE_EDR,
            profile_id="windows_quick",
            status=AcquisitionJob.STATUS_COMPLETE,
            summary={"total": 1, "succeeded": 1, "failed": 0, "skipped": 0},
        )
        AcquisitionArtifact.objects.create(
            job=job,
            label="MFT",
            remote_path="\\\\?\\C:\\$MFT",
            status=AcquisitionArtifact.STATUS_SUCCESS,
        )
        res = self.client.get(f"/api/systems/{self.system.id}/acquisition-jobs/")
        self.assertEqual(res.status_code, 200)
        jobs = res.json()["jobs"]
        self.assertEqual(len(jobs), 1)
        self.assertEqual(jobs[0]["profile_id"], "windows_quick")

    def test_acquisition_job_detail(self):
        job = AcquisitionJob.objects.create(
            organization=self.org,
            system=self.system,
            initiated_by=self.user,
            source=AcquisitionJob.SOURCE_OFFLINE,
            status=AcquisitionJob.STATUS_COMPLETE,
        )
        AcquisitionArtifact.objects.create(
            job=job,
            label="upload.zip",
            remote_path="",
            status=AcquisitionArtifact.STATUS_SUCCESS,
        )
        res = self.client.get(f"/api/systems/{self.system.id}/acquisition-jobs/{job.id}/")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(len(data["artifacts"]), 1)

    def test_cross_user_cannot_read_other_analyst_acquisition_jobs(self):
        victim = User.objects.create_user(username="victim", password="pass")
        victim_profile, _ = UserProfile.get_or_create_for_user(victim)
        victim_profile.organization = self.org
        victim_profile.save(update_fields=["organization"])

        attacker = User.objects.create_user(username="attacker", password="pass")
        attacker_profile, _ = UserProfile.get_or_create_for_user(attacker)
        attacker_profile.organization = self.org
        attacker_profile.save(update_fields=["organization"])

        job = AcquisitionJob.objects.create(
            organization=self.org,
            system=self.system,
            initiated_by=victim,
            source=AcquisitionJob.SOURCE_EDR,
            profile_id="windows_quick",
            status=AcquisitionJob.STATUS_COMPLETE,
            summary={"total": 1, "succeeded": 1, "failed": 0, "skipped": 0},
        )
        AcquisitionArtifact.objects.create(
            job=job,
            label="MFT",
            remote_path="\\\\?\\C:\\$MFT",
            status=AcquisitionArtifact.STATUS_SUCCESS,
        )

        self.client.force_authenticate(user=attacker)
        list_res = self.client.get(f"/api/systems/{self.system.id}/acquisition-jobs/")
        self.assertEqual(list_res.status_code, 200)
        self.assertEqual(list_res.json()["jobs"], [])

        org_list_res = self.client.get(f"/api/organizations/{self.org.id}/acquisition-jobs/")
        self.assertEqual(org_list_res.status_code, 200)
        self.assertEqual(org_list_res.json()["jobs"], [])

        detail_res = self.client.get(f"/api/systems/{self.system.id}/acquisition-jobs/{job.id}/")
        self.assertEqual(detail_res.status_code, 404)

        status_res = self.client.get(
            f"/api/systems/{self.system.id}/acquisition-jobs/{job.id}/status/"
        )
        self.assertEqual(status_res.status_code, 404)

    def test_ac_005_cross_org_job_detail_is_403_without_kpis(self):
        job = AcquisitionJob.objects.create(
            organization=self.org,
            system=self.system,
            initiated_by=self.user,
            source=AcquisitionJob.SOURCE_EDR,
            status=AcquisitionJob.STATUS_COMPLETE,
            summary={"total": 1, "succeeded": 1, "failed": 0, "skipped": 0},
        )
        outsider = User.objects.create_user(username="outsider", password="pass")
        other_org = Organization.objects.create(name="fabrikam", folder_path="fabrikam")
        profile, _ = UserProfile.get_or_create_for_user(outsider)
        profile.organization = other_org
        profile.save(update_fields=["organization"])
        self.client.force_authenticate(user=outsider)
        detail = self.client.get(f"/api/systems/{self.system.id}/acquisition-jobs/{job.id}/")
        self.assertEqual(detail.status_code, 403)
        body = detail.json()
        self.assertNotIn("parse_summary", body)
        self.assertNotIn("parse_by_type", body)
        self.assertIn("error", body)
        status_res = self.client.get(
            f"/api/systems/{self.system.id}/acquisition-jobs/{job.id}/status/"
        )
        self.assertEqual(status_res.status_code, 403)
        self.assertNotIn("parse_summary", status_res.json())

    def test_ac_001_job_list_and_detail_kpi_shape(self):
        from datetime import timedelta

        from django.utils import timezone

        from processor.models import ProcessedFile, SystemAcquisition

        started = timezone.now()
        job = AcquisitionJob.objects.create(
            organization=self.org,
            system=self.system,
            initiated_by=self.user,
            source=AcquisitionJob.SOURCE_EDR,
            status=AcquisitionJob.STATUS_COMPLETE,
            storage_folder="job_7_kpis",
            summary={"total": 1, "succeeded": 1, "failed": 0, "skipped": 0},
        )
        acquisition = SystemAcquisition.objects.create(
            system=self.system,
            organization=self.org,
            job=job,
            remote_path="C:\\Windows\\$MFT",
            local_filename="$MFT",
            status=SystemAcquisition.STATUS_SUCCESS,
            size_bytes=536870912,
        )
        AcquisitionArtifact.objects.create(
            job=job,
            label="Master File Table",
            remote_path="C:\\Windows\\$MFT",
            status=AcquisitionArtifact.STATUS_SUCCESS,
            system_acquisition=acquisition,
        )
        ProcessedFile.objects.create(
            system=self.system,
            acquisition_job=job,
            file_name="$MFT",
            file_path="/data/contoso/WS-01/raw/job_7_kpis/C/Windows/$MFT",
            file_type="mft",
            parser_name="mft2es",
            status="COMPLETED",
            records_processed=600000,
            size_bytes=536870912,
            duration_ms=30000,
            started_at=started,
            completed_at=started + timedelta(seconds=30),
        )
        list_res = self.client.get(f"/api/systems/{self.system.id}/acquisition-jobs/")
        self.assertEqual(list_res.status_code, 200)
        listed = list_res.json()["jobs"][0]
        self.assertEqual(listed["parse_summary"]["size_bytes"], 536870912)
        self.assertEqual(listed["parse_summary"]["duration_ms"], 30000)
        self.assertEqual(listed["parse_summary"]["work_duration_ms"], 30000)
        self.assertNotIn("parse_by_type", listed)

        detail = self.client.get(f"/api/systems/{self.system.id}/acquisition-jobs/{job.id}/")
        self.assertEqual(detail.status_code, 200)
        data = detail.json()
        self.assertEqual(data["parse_summary"]["records_indexed"], 600000)
        self.assertEqual(data["parse_by_type"][0]["file_type"], "mft")
        self.assertEqual(data["parse_by_type"][0]["display_name"], "MFT")
        self.assertEqual(data["artifacts"][0]["size_bytes"], 536870912)
        self.assertEqual(data["artifacts"][0]["processed_files"][0]["duration_ms"], 30000)

        status_res = self.client.get(
            f"/api/systems/{self.system.id}/acquisition-jobs/{job.id}/status/"
        )
        self.assertEqual(status_res.status_code, 200)
        status_data = status_res.json()
        self.assertEqual(status_data["parse_by_type"][0]["size_bytes"], 536870912)
        self.assertEqual(status_data["parse_summary"]["duration_ms"], 30000)
