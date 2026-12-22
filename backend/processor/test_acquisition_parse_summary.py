"""Tests for acquisition job parse summary linkage."""

from django.contrib.auth.models import User
from django.core.cache import cache
from django.test import TestCase
from rest_framework.test import APIClient

from processor.acquisition_parse_summary import (
    aggregate_artifact_parse,
    compose_artifact_notes,
    enrich_job_payload,
)
from processor.models import (
    AcquisitionArtifact,
    AcquisitionJob,
    Organization,
    ProcessedFile,
    System,
    SystemAcquisition,
    UserProfile,
)


class AcquisitionParseSummaryTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="ParseOrg", folder_path="ParseOrg")
        self.system = System.objects.create(
            organization=self.org,
            name="HOST01",
            os="Windows",
            folder_path="HOST01",
        )
        self.job = AcquisitionJob.objects.create(
            organization=self.org,
            system=self.system,
            source=AcquisitionJob.SOURCE_EDR,
            status=AcquisitionJob.STATUS_COMPLETE,
            storage_folder="job_1_20260623_120000",
            summary={"total": 1, "succeeded": 1, "failed": 0, "skipped": 0},
        )
        self.acquisition = SystemAcquisition.objects.create(
            system=self.system,
            organization=self.org,
            job=self.job,
            remote_path="C:\\Windows\\System32\\winevt\\Logs\\Security.evtx",
            local_filename="Security.evtx.7z",
            local_path="/data/ParseOrg/HOST01/acquisitions/Security.evtx.7z",
            status=SystemAcquisition.STATUS_SUCCESS,
        )
        self.artifact = AcquisitionArtifact.objects.create(
            job=self.job,
            label="Windows.EventLogs.Security",
            remote_path="C:\\Windows\\System32\\winevt\\Logs\\Security.evtx",
            status=AcquisitionArtifact.STATUS_SUCCESS,
            system_acquisition=self.acquisition,
        )
        ProcessedFile.objects.create(
            system=self.system,
            file_name="Security.evtx",
            file_path=("/data/ParseOrg/HOST01/raw/job_1_20260623_120000/Security.evtx"),
            file_type="evtx",
            status="COMPLETED",
            records_processed=12340,
            failed_records=3,
            parser_name="evtx",
        )

    def test_aggregate_artifact_parse_from_processed_file(self):
        files = list(ProcessedFile.objects.filter(system=self.system))
        data = aggregate_artifact_parse(self.artifact, self.job, files)
        self.assertEqual(data["parse_status"], "complete")
        self.assertEqual(data["records_indexed"], 12340)
        self.assertEqual(data["records_failed"], 3)

    def test_compose_artifact_notes_prefers_parse_summary(self):
        parse_data = {
            "records_indexed": 12340,
            "records_failed": 3,
            "parse_status": "complete",
        }
        notes = compose_artifact_notes(self.artifact, parse_data)
        self.assertEqual(notes, "12,340 indexed / 3 failed")

    def test_enrich_job_payload_includes_parse_summary(self):
        payload = enrich_job_payload(self.job, include_artifacts=True)
        self.assertEqual(payload["parse_status"], "complete")
        self.assertEqual(payload["parse_summary"]["records_indexed"], 12340)
        self.assertEqual(payload["parse_summary"]["records_failed"], 3)
        self.assertEqual(payload["parse_summary"]["files_total"], 1)
        self.assertEqual(payload["parse_summary"]["files_completed"], 1)
        self.assertEqual(payload["parse_summary"]["files_failed"], 0)
        artifact_payload = payload["artifact_parse_by_id"][self.artifact.id]
        self.assertEqual(artifact_payload["notes"], "12,340 indexed / 3 failed")
        self.assertEqual(len(artifact_payload["processed_files"]), 1)
        pf = artifact_payload["processed_files"][0]
        self.assertEqual(pf["file_name"], "Security.evtx")
        self.assertEqual(pf["parser_name"], "evtx")
        self.assertEqual(pf["records_processed"], 12340)

    def test_failed_processed_file_marks_job_parse_failed(self):
        ProcessedFile.objects.create(
            system=self.system,
            file_name="bad.hive",
            file_path="/data/ParseOrg/HOST01/raw/job_1_20260623_120000/bad.hive",
            file_type="registry",
            status="FAILED",
            parser_name="registry",
            error_message="Parse error",
        )
        failed_artifact = AcquisitionArtifact.objects.create(
            job=self.job,
            label="Registry (bad.hive)",
            remote_path="bad.hive",
            status=AcquisitionArtifact.STATUS_SUCCESS,
        )
        payload = enrich_job_payload(self.job, include_artifacts=True)
        self.assertEqual(payload["parse_status"], "partial")
        self.assertEqual(payload["parse_summary"]["files_failed"], 1)
        self.assertEqual(payload["parse_summary"]["files_completed"], 1)
        self.assertEqual(payload["parse_summary"]["files_total"], 2)
        failed_payload = payload["artifact_parse_by_id"][failed_artifact.id]
        self.assertEqual(failed_payload["parse_status"], "failed")

    def test_regback_failure_non_blocking_when_primary_indexed(self):
        ProcessedFile.objects.create(
            system=self.system,
            file_name="SOFTWARE",
            file_path=(
                "/data/ParseOrg/HOST01/raw/job_1_20260623_120000/"
                "Content/C/Windows/System32/config/SOFTWARE"
            ),
            file_type="registry",
            status="COMPLETED",
            records_processed=1000,
            parser_name="registry",
        )
        ProcessedFile.objects.create(
            system=self.system,
            file_name="SOFTWARE",
            file_path=(
                "/data/ParseOrg/HOST01/raw/job_1_20260623_120000/"
                "Content/C/Windows/System32/config/RegBack/SOFTWARE"
            ),
            file_type="registry",
            status="FAILED",
            records_processed=0,
            parser_name="registry",
            error_message="Invalid signature",
        )
        reg_artifact = AcquisitionArtifact.objects.create(
            job=self.job,
            label="Registry (SOFTWARE)",
            remote_path="C:\\Windows\\System32\\config\\SOFTWARE",
            status=AcquisitionArtifact.STATUS_SUCCESS,
        )
        data = aggregate_artifact_parse(
            reg_artifact,
            self.job,
            list(ProcessedFile.objects.filter(system=self.system)),
        )
        self.assertEqual(data["parse_status"], "complete")
        self.assertEqual(data["records_indexed"], 1000)

    def test_regback_artifact_complete_when_primary_security_indexed(self):
        base = "/data/ParseOrg/HOST01/raw/job_1_20260623_120000"
        ProcessedFile.objects.create(
            system=self.system,
            file_name="SECURITY",
            file_path=f"{base}/Content/C/Windows/System32/config/SECURITY",
            file_type="registry",
            status="COMPLETED",
            records_processed=281,
            parser_name="registry",
        )
        ProcessedFile.objects.create(
            system=self.system,
            file_name="SECURITY",
            file_path=f"{base}/Content/C/Windows/System32/config/RegBack/SECURITY",
            file_type="registry",
            status="FAILED",
            records_processed=0,
            parser_name="registry",
            error_message="No registry records recovered from hive",
        )
        regback_artifact = AcquisitionArtifact.objects.create(
            job=self.job,
            label="Registry (RegBack/SECURITY)",
            remote_path="C:\\Windows\\System32\\config\\RegBack\\SECURITY",
            status=AcquisitionArtifact.STATUS_SUCCESS,
        )
        data = aggregate_artifact_parse(
            regback_artifact,
            self.job,
            list(ProcessedFile.objects.filter(system=self.system)),
        )
        self.assertEqual(data["parse_status"], "complete")
        self.assertEqual(data["records_indexed"], 0)
        notes = compose_artifact_notes(regback_artifact, data)
        self.assertEqual(notes, "0 indexed / 0 failed")

    def test_ntuser_registry_and_shellbags_do_not_cross_match(self):
        hive_rel = "collection-contoso/Content/C/Users/alice/NTUSER.DAT"
        other_user_rel = "collection-contoso/Content/C/Users/bob/NTUSER.DAT"
        base = "/data/ParseOrg/HOST01/raw"
        ProcessedFile.objects.create(
            system=self.system,
            file_name="NTUSER.DAT",
            file_path=f"{base}/{hive_rel}",
            file_type="registry",
            status="COMPLETED",
            records_processed=2355,
            parser_name="registry",
        )
        ProcessedFile.objects.create(
            system=self.system,
            file_name="NTUSER.DAT",
            file_path=f"{base}/{hive_rel}",
            file_type="shellbags",
            status="COMPLETED",
            records_processed=39,
            parser_name="shellbags2es",
        )
        ProcessedFile.objects.create(
            system=self.system,
            file_name="NTUSER.DAT",
            file_path=f"{base}/{other_user_rel}",
            file_type="registry",
            status="COMPLETED",
            records_processed=5000,
            parser_name="registry",
        )
        registry_artifact = AcquisitionArtifact.objects.create(
            job=self.job,
            label="Registry (NTUSER.DAT)",
            remote_path=hive_rel,
            status=AcquisitionArtifact.STATUS_SUCCESS,
        )
        shellbags_artifact = AcquisitionArtifact.objects.create(
            job=self.job,
            label="ShellBags Parser (NTUSER.DAT)",
            remote_path=hive_rel,
            status=AcquisitionArtifact.STATUS_SUCCESS,
        )
        files = list(ProcessedFile.objects.filter(system=self.system))
        reg_payload = enrich_job_payload(self.job, include_artifacts=True, processed_files=files)
        reg_files = reg_payload["artifact_parse_by_id"][registry_artifact.id]["processed_files"]
        shell_files = reg_payload["artifact_parse_by_id"][shellbags_artifact.id]["processed_files"]
        self.assertEqual(len(reg_files), 1)
        self.assertEqual(reg_files[0]["parser_name"], "registry")
        self.assertEqual(reg_files[0]["records_processed"], 2355)
        self.assertEqual(len(shell_files), 1)
        self.assertEqual(shell_files[0]["parser_name"], "shellbags2es")
        self.assertEqual(shell_files[0]["records_processed"], 39)

    def test_registry_log_artifact_parse_not_applicable(self):
        log_artifact = AcquisitionArtifact.objects.create(
            job=self.job,
            label="SOFTWARE.LOG1",
            remote_path="C:\\Windows\\System32\\config\\SOFTWARE.LOG1",
            status=AcquisitionArtifact.STATUS_SUCCESS,
        )
        data = aggregate_artifact_parse(
            log_artifact,
            self.job,
            list(ProcessedFile.objects.filter(system=self.system)),
        )
        self.assertEqual(data["parse_status"], "not_applicable")

    def test_stale_system_cache_does_not_override_linked_parse_status(self):
        cache.set(f"parsing_progress_{self.system.id}", 42, 300)
        payload = enrich_job_payload(self.job, include_artifacts=True)
        self.assertEqual(payload["parse_status"], "complete")
        self.assertEqual(payload["parse_progress_percent"], 100)

    def test_stale_system_cache_does_not_mark_new_job_complete(self):
        cache.set(f"parsing_progress_{self.system.id}", 100, 300)
        second_job = AcquisitionJob.objects.create(
            organization=self.org,
            system=self.system,
            source=AcquisitionJob.SOURCE_EDR,
            status=AcquisitionJob.STATUS_COMPLETE,
            storage_folder="job_2_20260624_120000",
            summary={"total": 1, "succeeded": 1, "failed": 0, "skipped": 0},
        )
        AcquisitionArtifact.objects.create(
            job=second_job,
            label="Windows.EventLogs.Security",
            remote_path="C:\\Windows\\System32\\winevt\\Logs\\Security.evtx",
            status=AcquisitionArtifact.STATUS_SUCCESS,
        )
        payload = enrich_job_payload(
            second_job,
            include_artifacts=True,
            is_most_recent_completed=True,
        )
        self.assertEqual(payload["parse_status"], "not_applicable")
        self.assertIsNone(payload["parse_progress_percent"])

    def test_exhausted_parsing_file_poisoned_to_failed(self):
        from datetime import timedelta

        from django.utils import timezone

        from processor.acquisition_parse_summary import (
            STRANDED_RECLAIM_LIMIT,
            enrich_job_payload,
            reconcile_stale_parsing_files_for_system,
        )

        stale = ProcessedFile.objects.create(
            system=self.system,
            file_name="$MFT",
            file_path="/data/ParseOrg/HOST01/raw/stale/$MFT",
            file_type="mft",
            status="PARSING",
            parser_name="mft2es",
            parse_attempts=STRANDED_RECLAIM_LIMIT,
        )
        ProcessedFile.objects.filter(pk=stale.pk).update(
            started_at=timezone.now() - timedelta(hours=2),
            heartbeat_at=timezone.now() - timedelta(hours=2),
        )
        failed_artifact = AcquisitionArtifact.objects.create(
            job=self.job,
            label="MFT ($MFT)",
            remote_path="$MFT",
            status=AcquisitionArtifact.STATUS_SUCCESS,
        )
        updated = reconcile_stale_parsing_files_for_system(self.system.id)
        self.assertEqual(updated, 1)
        stale.refresh_from_db()
        self.assertEqual(stale.status, "FAILED")
        self.assertIn("stale", (stale.error_message or "").lower())

        payload = enrich_job_payload(self.job, include_artifacts=True)
        self.assertIn(payload["parse_status"], {"failed", "partial"})
        self.assertEqual(payload["parse_summary"]["files_failed"], 1)
        failed_payload = payload["artifact_parse_by_id"][failed_artifact.id]
        self.assertEqual(failed_payload["parse_status"], "failed")

    def test_live_mft_heartbeat_is_not_reclaimed(self):
        from datetime import timedelta

        from django.utils import timezone

        from processor.acquisition_parse_summary import (
            LARGE_PARSE_BYTES,
            reconcile_stale_parsing_files_for_system,
        )

        large = ProcessedFile.objects.create(
            system=self.system,
            file_name="$MFT",
            file_path="/data/ParseOrg/HOST01/raw/large/$MFT",
            file_type="mft",
            status="PARSING",
            parser_name="mft2es",
            size_bytes=LARGE_PARSE_BYTES,
        )
        now = timezone.now()
        ProcessedFile.objects.filter(pk=large.pk).update(
            started_at=now - timedelta(minutes=30),
            heartbeat_at=now,
        )
        updated = reconcile_stale_parsing_files_for_system(self.system.id)
        self.assertEqual(updated, 0)
        large.refresh_from_db()
        self.assertEqual(large.status, "PARSING")

    def test_stale_pending_file_reconciled_to_failed(self):
        from datetime import timedelta

        from django.utils import timezone

        from processor.acquisition_parse_summary import (
            STALE_PENDING_MESSAGE,
            STRANDED_RECLAIM_LIMIT,
            reconcile_stale_parsing_files_for_system,
            reconcile_system_parsing_terminal_state,
        )

        ProcessedFile.objects.filter(system=self.system).delete()
        self.system.status = "Parsing Files"
        self.system.save(update_fields=["status"])
        stale = ProcessedFile.objects.create(
            system=self.system,
            file_name="queued.evtx",
            file_path="/data/ParseOrg/HOST01/raw/queued.evtx",
            file_type="evtx",
            status="PENDING",
            parser_name="evtx",
            parse_attempts=STRANDED_RECLAIM_LIMIT,
        )
        ProcessedFile.objects.filter(pk=stale.pk).update(
            started_at=timezone.now() - timedelta(hours=2),
            heartbeat_at=timezone.now() - timedelta(hours=2),
        )
        ProcessedFile.objects.create(
            system=self.system,
            file_name="done.evtx",
            file_path="/data/ParseOrg/HOST01/raw/done.evtx",
            file_type="evtx",
            status="COMPLETED",
            parser_name="evtx",
        )
        updated = reconcile_stale_parsing_files_for_system(self.system.id)
        self.assertEqual(updated, 1)
        stale.refresh_from_db()
        self.assertEqual(stale.status, "FAILED")
        self.assertEqual(stale.error_message, STALE_PENDING_MESSAGE)
        self.assertTrue(reconcile_system_parsing_terminal_state(self.system.id))
        self.system.refresh_from_db()
        self.assertEqual(self.system.status, "Ready for Analysis")

    def test_reconcile_system_parsing_terminal_state_ready(self):
        from processor.acquisition_parse_summary import reconcile_system_parsing_terminal_state

        ProcessedFile.objects.filter(system=self.system).delete()
        self.system.status = "Parsing Files"
        self.system.save(update_fields=["status"])
        ProcessedFile.objects.create(
            system=self.system,
            file_name="done.evtx",
            file_path="/data/done.evtx",
            file_type="evtx",
            status="COMPLETED",
            parser_name="evtx",
        )
        updated = reconcile_system_parsing_terminal_state(self.system.id)
        self.assertTrue(updated)
        self.system.refresh_from_db()
        self.assertEqual(self.system.status, "Ready for Analysis")
        self.assertEqual(self.system.processing_progress, 100)

    def test_reconcile_system_parsing_terminal_state_all_failed(self):
        from processor.acquisition_parse_summary import reconcile_system_parsing_terminal_state

        ProcessedFile.objects.filter(system=self.system).delete()
        self.system.status = "Parsing Files"
        self.system.save(update_fields=["status"])
        ProcessedFile.objects.create(
            system=self.system,
            file_name="bad.evtx",
            file_path="/data/bad.evtx",
            file_type="evtx",
            status="FAILED",
            parser_name="evtx",
        )
        reconcile_system_parsing_terminal_state(self.system.id)
        self.system.refresh_from_db()
        self.assertEqual(self.system.status, "Parsing Failed")

    def test_reconcile_system_parsing_terminal_state_noop_while_parsing(self):
        from processor.acquisition_parse_summary import reconcile_system_parsing_terminal_state

        ProcessedFile.objects.filter(system=self.system).delete()
        self.system.status = "Parsing Files"
        self.system.save(update_fields=["status"])
        ProcessedFile.objects.create(
            system=self.system,
            file_name="active.evtx",
            file_path="/data/active.evtx",
            file_type="evtx",
            status="PARSING",
            parser_name="evtx",
        )
        updated = reconcile_system_parsing_terminal_state(self.system.id)
        self.assertFalse(updated)
        self.system.refresh_from_db()
        self.assertEqual(self.system.status, "Parsing Files")

    def test_reconcile_system_parsing_terminal_state_noop_while_pending(self):
        from processor.acquisition_parse_summary import reconcile_system_parsing_terminal_state

        ProcessedFile.objects.filter(system=self.system).delete()
        self.system.status = "Parsing Files"
        self.system.save(update_fields=["status"])
        ProcessedFile.objects.create(
            system=self.system,
            file_name="queued.evtx",
            file_path="/data/queued.evtx",
            file_type="evtx",
            status="PENDING",
            parser_name="evtx",
        )
        ProcessedFile.objects.create(
            system=self.system,
            file_name="done.evtx",
            file_path="/data/done.evtx",
            file_type="evtx",
            status="COMPLETED",
            parser_name="evtx",
        )
        updated = reconcile_system_parsing_terminal_state(self.system.id)
        self.assertFalse(updated)
        self.system.refresh_from_db()
        self.assertEqual(self.system.status, "Parsing Files")

    def test_incomplete_parse_count_includes_pending_and_parsing(self):
        from processor.acquisition_parse_summary import incomplete_parse_count_for_system

        ProcessedFile.objects.filter(system=self.system).delete()
        ProcessedFile.objects.create(
            system=self.system,
            file_name="queued.evtx",
            file_path="/data/queued.evtx",
            file_type="evtx",
            parser_name="evtx",
            status="PENDING",
        )
        ProcessedFile.objects.create(
            system=self.system,
            file_name="active.evtx",
            file_path="/data/active.evtx",
            file_type="evtx",
            parser_name="evtx",
            status="PARSING",
        )
        ProcessedFile.objects.create(
            system=self.system,
            file_name="done.evtx",
            file_path="/data/done.evtx",
            file_type="evtx",
            parser_name="evtx",
            status="COMPLETED",
        )
        self.assertEqual(incomplete_parse_count_for_system(self.system.id), 2)

    def test_expected_parser_names_distinguishes_logfile_from_logfiles_ual(self):
        from processor.acquisition_parse_summary import _expected_parser_names
        from processor.models import AcquisitionArtifact

        ual_artifact = AcquisitionArtifact(
            label="LogFiles SUM (SystemIdentity.mdb)",
            remote_path="C:\\Windows\\System32\\LogFiles\\Sum\\SystemIdentity.mdb",
        )
        logfile_artifact = AcquisitionArtifact(
            label="NTFS $LogFile",
            remote_path="C:\\$LogFile",
        )

        self.assertEqual(_expected_parser_names(ual_artifact), frozenset({"ual2es"}))
        self.assertEqual(_expected_parser_names(logfile_artifact), frozenset({"logfile2es"}))

    def test_remaining_incomplete_excludes_finishing_terminal_row(self):
        from processor.acquisition_parse_summary import (
            incomplete_parse_count_for_system,
            remaining_incomplete_after_finishing_file,
        )

        ProcessedFile.objects.filter(system=self.system).delete()
        finishing = ProcessedFile.objects.create(
            system=self.system,
            file_name="active.evtx",
            file_path="/data/active.evtx",
            file_type="evtx",
            parser_name="evtx",
            status="PARSING",
        )
        self.assertEqual(incomplete_parse_count_for_system(self.system.id), 1)

        finishing.status = "COMPLETED"
        self.assertEqual(remaining_incomplete_after_finishing_file(self.system.id, finishing), 0)

    def test_remaining_incomplete_still_counts_other_pending_rows(self):
        from processor.acquisition_parse_summary import remaining_incomplete_after_finishing_file

        ProcessedFile.objects.filter(system=self.system).delete()
        finishing = ProcessedFile.objects.create(
            system=self.system,
            file_name="active.evtx",
            file_path="/data/active.evtx",
            file_type="evtx",
            parser_name="evtx",
            status="PARSING",
        )
        ProcessedFile.objects.create(
            system=self.system,
            file_name="queued.evtx",
            file_path="/data/queued.evtx",
            file_type="evtx",
            parser_name="evtx",
            status="PENDING",
        )

        finishing.status = "COMPLETED"
        self.assertEqual(remaining_incomplete_after_finishing_file(self.system.id, finishing), 1)


class AcquisitionJobParseApiTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="parseuser", password="pass")
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)
        self.org = Organization.objects.create(name="ApiParseOrg", folder_path="ApiParseOrg")
        profile, _ = UserProfile.get_or_create_for_user(self.user)
        profile.organization = self.org
        profile.save(update_fields=["organization"])
        self.system = System.objects.create(
            organization=self.org,
            name="API-HOST",
            os="Windows",
            folder_path="API-HOST",
        )
        self.job = AcquisitionJob.objects.create(
            organization=self.org,
            system=self.system,
            initiated_by=self.user,
            source=AcquisitionJob.SOURCE_EDR,
            status=AcquisitionJob.STATUS_COMPLETE,
            storage_folder="job_9_20260623_150000",
            summary={"total": 1, "succeeded": 1, "failed": 0, "skipped": 0},
        )
        acquisition = SystemAcquisition.objects.create(
            system=self.system,
            organization=self.org,
            job=self.job,
            remote_path="C:\\$MFT",
            local_filename="mft.7z",
            local_path="/data/ApiParseOrg/API-HOST/acquisitions/mft.7z",
            status=SystemAcquisition.STATUS_SUCCESS,
        )
        AcquisitionArtifact.objects.create(
            job=self.job,
            label="MFT",
            remote_path="C:\\$MFT",
            status=AcquisitionArtifact.STATUS_SUCCESS,
            system_acquisition=acquisition,
        )
        ProcessedFile.objects.create(
            system=self.system,
            file_name="$MFT",
            file_path="/data/ApiParseOrg/API-HOST/raw/job_9_20260623_150000/mft",
            file_type="mft",
            status="COMPLETED",
            records_processed=500,
            failed_records=0,
            parser_name="mft",
        )

    def test_job_detail_returns_parse_fields(self):
        res = self.client.get(f"/api/systems/{self.system.id}/acquisition-jobs/{self.job.id}/")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["parse_status"], "complete")
        self.assertEqual(data["parse_summary"]["records_indexed"], 500)
        self.assertEqual(data["parse_summary"]["files_total"], 1)
        self.assertEqual(len(data["artifacts"]), 1)
        self.assertIn("notes", data["artifacts"][0])
        self.assertEqual(data["artifacts"][0]["notes"], "500 indexed / 0 failed")
        self.assertEqual(len(data["artifacts"][0]["processed_files"]), 1)
        self.assertEqual(data["artifacts"][0]["processed_files"][0]["parser_name"], "mft")


class AcquisitionParseKpiTests(TestCase):
    """Phase 1 parse KPI aggregation (AC-001, AC-003, AC-004, AC-006, AC-007)."""

    def setUp(self):
        self.org = Organization.objects.create(name="contoso", folder_path="contoso")
        self.system = System.objects.create(
            organization=self.org,
            name="WS-01",
            os="Windows",
            folder_path="WS-01",
        )
        self.job = AcquisitionJob.objects.create(
            organization=self.org,
            system=self.system,
            source=AcquisitionJob.SOURCE_EDR,
            status=AcquisitionJob.STATUS_COMPLETE,
            storage_folder="job_7_20260820_120000",
            summary={"total": 1, "succeeded": 1, "failed": 0, "skipped": 0},
        )
        self.mft_path = "/data/contoso/WS-01/raw/job_7_20260820_120000/C/Windows/$MFT"

    def _mft_artifact(self):
        acquisition = SystemAcquisition.objects.create(
            system=self.system,
            organization=self.org,
            job=self.job,
            remote_path="C:\\Windows\\$MFT",
            local_filename="$MFT",
            status=SystemAcquisition.STATUS_SUCCESS,
            size_bytes=536870912,
        )
        return AcquisitionArtifact.objects.create(
            job=self.job,
            label="Master File Table",
            remote_path="C:\\Windows\\$MFT",
            status=AcquisitionArtifact.STATUS_SUCCESS,
            system_acquisition=acquisition,
        )

    def test_ac_001_completed_mft_kpis(self):
        from datetime import timedelta

        from django.utils import timezone

        from processor.acquisition_parse_summary import artifact_area_for_processed_file

        started = timezone.now()
        completed = started + timedelta(seconds=30)
        self._mft_artifact()
        pf = ProcessedFile.objects.create(
            system=self.system,
            acquisition_job=self.job,
            file_name="$MFT",
            file_path=self.mft_path,
            file_type="mft",
            parser_name="mft2es",
            status="COMPLETED",
            records_processed=600000,
            failed_records=0,
            size_bytes=536870912,
            duration_ms=30000,
            started_at=started,
            completed_at=completed,
        )
        area_key, display_name = artifact_area_for_processed_file(pf)
        self.assertEqual(area_key, "mft")
        self.assertEqual(display_name, "MFT")

        payload = enrich_job_payload(self.job, include_artifacts=True)
        summary = payload["parse_summary"]
        self.assertEqual(summary["size_bytes"], 536870912)
        self.assertEqual(summary["duration_ms"], 30000)
        self.assertEqual(summary["work_duration_ms"], 30000)
        self.assertEqual(summary["records_indexed"], 600000)
        self.assertEqual(len(payload["parse_by_type"]), 1)
        by_type = payload["parse_by_type"][0]
        self.assertEqual(by_type["file_type"], "mft")
        self.assertEqual(by_type["display_name"], "MFT")
        self.assertEqual(by_type["size_bytes"], 536870912)
        self.assertEqual(by_type["duration_ms"], 30000)
        self.assertEqual(by_type["records_indexed"], 600000)

    def test_ac_003_in_progress_span_is_null(self):
        from datetime import timedelta

        from django.utils import timezone

        started = timezone.now()
        self._mft_artifact()
        AcquisitionArtifact.objects.create(
            job=self.job,
            label="Windows.EventLogs.Security",
            remote_path="C:\\Windows\\System32\\winevt\\Logs\\Security.evtx",
            status=AcquisitionArtifact.STATUS_SUCCESS,
        )
        ProcessedFile.objects.create(
            system=self.system,
            acquisition_job=self.job,
            file_name="$MFT",
            file_path=self.mft_path,
            file_type="mft",
            parser_name="mft2es",
            status="COMPLETED",
            records_processed=600000,
            size_bytes=536870912,
            duration_ms=30000,
            started_at=started,
            completed_at=started + timedelta(seconds=30),
        )
        evtx = ProcessedFile.objects.create(
            system=self.system,
            acquisition_job=self.job,
            file_name="Security.evtx",
            file_path="/data/contoso/WS-01/raw/job_7_20260820_120000/Security.evtx",
            file_type="evtx",
            parser_name="evtx",
            status="PARSING",
            records_processed=0,
            size_bytes=104857600,
            duration_ms=None,
            started_at=started + timedelta(seconds=5),
        )
        payload = enrich_job_payload(self.job, include_artifacts=True)
        self.assertEqual(payload["parse_status"], "parsing")
        self.assertEqual(payload["parse_summary"]["size_bytes"], 641728512)
        self.assertIsNone(payload["parse_summary"]["duration_ms"])
        self.assertEqual(payload["parse_summary"]["work_duration_ms"], 30000)
        self.assertEqual(payload["parse_summary"]["records_indexed"], 600000)
        evtx_payload = None
        for row in payload["artifact_parse_by_id"].values():
            files = row.get("processed_files") or []
            if any(item["id"] == evtx.id for item in files):
                evtx_payload = next(item for item in files if item["id"] == evtx.id)
        self.assertIsNotNone(evtx_payload)
        self.assertIsNone(evtx_payload["duration_ms"])

    def test_ac_004_historical_unknown_size_is_null(self):
        from datetime import timedelta

        from django.utils import timezone

        started = timezone.now()
        AcquisitionArtifact.objects.create(
            job=self.job,
            label="Windows.EventLogs.Security",
            remote_path="C:\\Windows\\System32\\winevt\\Logs\\Security.evtx",
            status=AcquisitionArtifact.STATUS_SUCCESS,
        )
        ProcessedFile.objects.create(
            system=self.system,
            acquisition_job=self.job,
            file_name="Security.evtx",
            file_path="/data/contoso/WS-01/raw/job_7_20260820_120000/Security.evtx",
            file_type="evtx",
            parser_name="evtx",
            status="COMPLETED",
            records_processed=12000,
            size_bytes=None,
            duration_ms=None,
            started_at=started,
            completed_at=started + timedelta(seconds=45),
        )
        payload = enrich_job_payload(self.job, include_artifacts=True)
        self.assertIsNone(payload["parse_summary"]["size_bytes"])
        self.assertEqual(payload["parse_summary"]["duration_ms"], 45000)
        self.assertEqual(payload["parse_summary"]["work_duration_ms"], 45000)

    def test_ac_006_unique_path_size_not_double_counted(self):
        hive_path = "/data/contoso/WS-01/raw/Windows/System32/config/SYSTEM"
        AcquisitionArtifact.objects.create(
            job=self.job,
            label="Registry (SYSTEM)",
            remote_path="C:\\Windows\\System32\\config\\SYSTEM",
            status=AcquisitionArtifact.STATUS_SUCCESS,
        )
        ProcessedFile.objects.create(
            system=self.system,
            acquisition_job=self.job,
            file_name="SYSTEM",
            file_path=hive_path,
            file_type="registry",
            parser_name="registry",
            status="COMPLETED",
            records_processed=1000,
            size_bytes=1000,
        )
        ProcessedFile.objects.create(
            system=self.system,
            acquisition_job=self.job,
            file_name="SYSTEM",
            file_path=hive_path,
            file_type="registry",
            parser_name="shellbags2es",
            status="COMPLETED",
            records_processed=50,
            size_bytes=1000,
        )
        payload = enrich_job_payload(self.job, include_artifacts=True)
        self.assertEqual(payload["parse_summary"]["size_bytes"], 1000)
        self.assertEqual(payload["parse_summary"]["records_indexed"], 1050)

    def test_ac_007_measured_empty_file_is_zero(self):
        AcquisitionArtifact.objects.create(
            job=self.job,
            label="Windows.EventLogs.Security",
            remote_path="C:\\Windows\\System32\\winevt\\Logs\\Security.evtx",
            status=AcquisitionArtifact.STATUS_SUCCESS,
        )
        ProcessedFile.objects.create(
            system=self.system,
            acquisition_job=self.job,
            file_name="Security.evtx",
            file_path="/data/contoso/WS-01/raw/job_7_20260820_120000/Security.evtx",
            file_type="evtx",
            parser_name="evtx",
            status="COMPLETED",
            records_processed=0,
            size_bytes=0,
            duration_ms=12,
        )
        payload = enrich_job_payload(self.job, include_artifacts=True)
        self.assertEqual(payload["parse_summary"]["size_bytes"], 0)
        self.assertEqual(payload["parse_summary"]["records_indexed"], 0)
        self.assertEqual(payload["parse_summary"]["duration_ms"], None)

    def test_pending_without_size_does_not_poison_or_stale(self):
        from processor.acquisition_parse_summary import reconcile_stale_parsing_files_for_system

        self._mft_artifact()
        ProcessedFile.objects.create(
            system=self.system,
            acquisition_job=self.job,
            file_name="$MFT",
            file_path=self.mft_path,
            file_type="mft",
            parser_name="mft2es",
            status="COMPLETED",
            records_processed=10,
            size_bytes=100,
            duration_ms=1000,
        )
        pending = ProcessedFile.objects.create(
            system=self.system,
            acquisition_job=self.job,
            file_name="Security.evtx",
            file_path="/data/contoso/WS-01/raw/job_7_20260820_120000/Security.evtx",
            file_type="evtx",
            parser_name="evtx",
            status="PENDING",
            started_at=None,
            size_bytes=None,
        )
        AcquisitionArtifact.objects.create(
            job=self.job,
            label="Windows.EventLogs.Security",
            remote_path="C:\\Windows\\System32\\winevt\\Logs\\Security.evtx",
            status=AcquisitionArtifact.STATUS_SUCCESS,
        )
        payload = enrich_job_payload(self.job, include_artifacts=True)
        self.assertEqual(payload["parse_summary"]["size_bytes"], 100)
        updated = reconcile_stale_parsing_files_for_system(self.system.id)
        self.assertEqual(updated, 0)
        pending.refresh_from_db()
        self.assertEqual(pending.status, "PENDING")

    def test_worker_started_unknown_size_poisons_aggregate(self):
        self._mft_artifact()
        ProcessedFile.objects.create(
            system=self.system,
            acquisition_job=self.job,
            file_name="$MFT",
            file_path=self.mft_path,
            file_type="mft",
            parser_name="mft2es",
            status="COMPLETED",
            records_processed=10,
            size_bytes=100,
        )
        ProcessedFile.objects.create(
            system=self.system,
            acquisition_job=self.job,
            file_name="Security.evtx",
            file_path="/data/contoso/WS-01/raw/Security.evtx",
            file_type="evtx",
            parser_name="evtx",
            status="PARSING",
            size_bytes=None,
        )
        AcquisitionArtifact.objects.create(
            job=self.job,
            label="Windows.EventLogs.Security",
            remote_path="C:\\Windows\\System32\\winevt\\Logs\\Security.evtx",
            status=AcquisitionArtifact.STATUS_SUCCESS,
        )
        payload = enrich_job_payload(self.job, include_artifacts=True)
        self.assertIsNone(payload["parse_summary"]["size_bytes"])

    def test_fk_wins_over_path_heuristics(self):
        other_job = AcquisitionJob.objects.create(
            organization=self.org,
            system=self.system,
            source=AcquisitionJob.SOURCE_OFFLINE,
            status=AcquisitionJob.STATUS_COMPLETE,
            storage_folder="job_8_other",
            summary={"total": 1, "succeeded": 1, "failed": 0, "skipped": 0},
        )
        self._mft_artifact()
        ProcessedFile.objects.create(
            system=self.system,
            acquisition_job=other_job,
            file_name="$MFT",
            file_path=self.mft_path,
            file_type="mft",
            parser_name="mft2es",
            status="COMPLETED",
            records_processed=99,
            size_bytes=50,
        )
        payload = enrich_job_payload(self.job, include_artifacts=True)
        self.assertEqual(payload["parse_status"], "not_applicable")
        self.assertIsNone(payload["parse_summary"])
        self.assertEqual(payload["parse_by_type"], [])

    def test_not_applicable_parse_by_type_empty(self):
        payload = enrich_job_payload(self.job, include_artifacts=True)
        self.assertEqual(payload["parse_status"], "not_applicable")
        self.assertIsNone(payload["parse_summary"])
        self.assertEqual(payload["parse_by_type"], [])

    def test_iis_log_artifact_reports_actual_parse_status(self):
        iis_artifact = AcquisitionArtifact.objects.create(
            job=self.job,
            label="IIS web server logs (u_ex250628.log)",
            remote_path="WS-01/tout/C/inetpub/logs/LogFiles/W3SVC1/u_ex250628.log",
            status=AcquisitionArtifact.STATUS_SUCCESS,
        )
        ProcessedFile.objects.create(
            system=self.system,
            acquisition_job=self.job,
            file_name="u_ex250628.log",
            file_path=(
                "/data/contoso/WS-01/raw/WS-01/tout/C/inetpub/logs/LogFiles/W3SVC1/u_ex250628.log"
            ),
            file_type="iis",
            parser_name="iis2es",
            status="COMPLETED",
            records_processed=42,
            failed_records=0,
            size_bytes=2048,
        )
        payload = enrich_job_payload(self.job, include_artifacts=True)
        art_data = payload["artifact_parse_by_id"][iis_artifact.id]
        self.assertEqual(art_data["parse_status"], "complete")
        self.assertEqual(art_data["records_indexed"], 42)
        self.assertEqual(len(art_data["processed_files"]), 1)

    def test_indexed_enrichment_scales_linearly_for_large_jobs(self):
        import time

        artifacts = AcquisitionArtifact.objects.bulk_create(
            [
                AcquisitionArtifact(
                    job=self.job,
                    label=f"IIS web server logs (u_ex{i:04d}.log)",
                    remote_path=f"WS-01/tout/C/inetpub/logs/LogFiles/W3SVC1/u_ex{i:04d}.log",
                    status=AcquisitionArtifact.STATUS_SUCCESS,
                )
                for i in range(500)
            ]
        )
        ProcessedFile.objects.bulk_create(
            [
                ProcessedFile(
                    system=self.system,
                    acquisition_job=self.job,
                    file_name=f"u_ex{i:04d}.log",
                    file_path=(
                        f"/data/contoso/WS-01/raw/WS-01/tout/C/inetpub/logs/LogFiles/W3SVC1/u_ex{i:04d}.log"
                    ),
                    file_type="iis",
                    parser_name="iis2es",
                    status="COMPLETED",
                    records_processed=10,
                    failed_records=0,
                    size_bytes=1024,
                )
                for i in range(500)
            ]
        )
        job = AcquisitionJob.objects.prefetch_related("artifacts__system_acquisition").get(
            pk=self.job.pk
        )
        t0 = time.perf_counter()
        list_payload = enrich_job_payload(job, include_artifacts=False)
        detail_payload = enrich_job_payload(job, include_artifacts=True)
        elapsed = time.perf_counter() - t0

        self.assertLess(elapsed, 1.0)
        self.assertEqual(list_payload["parse_status"], "complete")
        self.assertEqual(detail_payload["parse_status"], "complete")
        self.assertEqual(len(detail_payload["artifact_parse_by_id"]), len(artifacts))
        self.assertEqual(
            detail_payload["artifact_parse_by_id"][artifacts[-1].id]["parse_status"],
            "complete",
        )
