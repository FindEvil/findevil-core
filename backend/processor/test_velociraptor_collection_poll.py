"""Spec v3 ticket C2 / #645: Velociraptor collection poll, expiry, and cancel."""

from __future__ import annotations

import json
from datetime import timedelta
from unittest.mock import patch

from cryptography.fernet import Fernet
from django.test import TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from processor.edr_connectors.velociraptor.address_policy import ResolvedEndpoint
from processor.edr_connectors.velociraptor.collection_poll import (
    map_flow_state,
    poll_open_velociraptor_jobs,
    poll_velociraptor_jobs_for_integration,
)
from processor.edr_connectors.velociraptor.errors import VelociraptorError, VelociraptorErrorKind
from processor.edr_connectors.velociraptor.fake_server import (
    FAKE_CLIENT_ID,
    FakeServerScenario,
    default_seed_rows,
    start_fake_server,
)
from processor.integration_crypto import encrypt_secret
from processor.models import (
    AcquisitionJob,
    CollectionAuditEvent,
    Organization,
    OrganizationVelociraptorIntegration,
    System,
)
from processor.test_tenant_permissions import make_tenant

_VR_TEST_KEY = Fernet.generate_key().decode("ascii")


class FlowStateMappingTests(TestCase):
    def test_map_flow_state_values(self):
        self.assertEqual(map_flow_state("QUEUED"), "queued")
        self.assertEqual(map_flow_state("RUNNING"), "running")
        self.assertEqual(map_flow_state("FINISHED"), "finished")
        self.assertEqual(map_flow_state("ERROR"), "failed")
        self.assertEqual(map_flow_state(""), "unknown")


@override_settings(INTEGRATION_CREDENTIALS_KEY=_VR_TEST_KEY)
class VelociraptorCollectionPollTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Contoso Org", folder_path="contoso_c2")
        self.user = make_tenant("c2_analyst", self.org)
        self.system = System.objects.create(
            organization=self.org,
            name="WS-01",
            os="Windows",
            folder_path="WS-01",
            system_metadata={"velociraptor": {"client_id": FAKE_CLIENT_ID}},
        )
        rows = default_seed_rows()
        rows["flows"] = [
            {
                "session_id": "F.CONTOSO-POLL1",
                "client_id": FAKE_CLIENT_ID,
                "state": "QUEUED",
            },
            {
                "session_id": "F.CONTOSO-POLL2",
                "client_id": FAKE_CLIENT_ID,
                "state": "RUNNING",
            },
        ]
        self.scenario = FakeServerScenario(
            query_rows=rows,
            identity_roles=["investigator", "api"],
        )
        self.server = start_fake_server(scenario=self.scenario)
        self.addCleanup(self.server.stop)
        self.integration = OrganizationVelociraptorIntegration.objects.create(
            organization=self.org,
            server_address=self.server.host,
            api_port=self.server.port,
            api_client_name="fe-test",
            api_client_yaml_encrypted=encrypt_secret(self.server.api_client_yaml_bytes().decode()),
            capabilities_snapshot={"start_collections": True},
        )
        from processor.edr_connectors.velociraptor import client as vr_client

        vr_client._test_endpoint_override = ResolvedEndpoint(
            original_host=self.server.host,
            dial_host=self.server.host,
            port=self.server.port,
            checked_addresses=(self.server.host,),
        )
        self.addCleanup(lambda: setattr(vr_client, "_test_endpoint_override", None))

    def _open_job(self, flow_id: str, *, status=AcquisitionJob.STATUS_RUNNING) -> AcquisitionJob:
        return AcquisitionJob.objects.create(
            organization=self.org,
            system=self.system,
            initiated_by=self.user,
            provider=AcquisitionJob.PROVIDER_VELOCIRAPTOR,
            trigger=AcquisitionJob.TRIGGER_MANUAL,
            profile_id="windows_quick",
            status=status,
            provenance_client_id=FAKE_CLIENT_ID,
            provenance_flow_id=flow_id,
        )

    def test_one_flows_call_per_client_with_multiple_jobs(self):
        self._open_job("F.CONTOSO-POLL1")
        self._open_job("F.CONTOSO-POLL2")
        stats = poll_open_velociraptor_jobs(self.integration)
        self.assertEqual(self.scenario.flows_call_count, 1)
        self.assertEqual(stats["clients"], 1)
        self.assertEqual(stats["jobs"], 2)
        self.assertGreaterEqual(stats["updated"], 1)

    def test_state_map_updates_job_status(self):
        job_queued = self._open_job("F.CONTOSO-POLL1", status=AcquisitionJob.STATUS_RUNNING)
        job_running = self._open_job("F.CONTOSO-POLL2", status=AcquisitionJob.STATUS_QUEUED)
        poll_open_velociraptor_jobs(self.integration)
        job_queued.refresh_from_db()
        job_running.refresh_from_db()
        self.assertEqual(job_queued.status, AcquisitionJob.STATUS_QUEUED)
        self.assertEqual(job_running.status, AcquisitionJob.STATUS_RUNNING)
        self.assertEqual(job_queued.summary.get("flow_state"), "queued")

    def test_retries_paused_skips_poll(self):
        self.integration.retries_paused = True
        self.integration.save(update_fields=["retries_paused"])
        self._open_job("F.CONTOSO-POLL1")
        stats = poll_velociraptor_jobs_for_integration(self.integration)
        self.assertTrue(stats.get("skipped"))
        self.assertEqual(self.scenario.flows_call_count, 0)

    def test_queued_over_seven_days_expires_and_audits(self):
        job = self._open_job("F.CONTOSO-POLL1")
        old = timezone.now() - timedelta(days=8)
        AcquisitionJob.objects.filter(pk=job.pk).update(
            created_at=old,
            started_at=old,
            summary={"flow_state": "queued"},
        )
        poll_open_velociraptor_jobs(self.integration)
        job.refresh_from_db()
        self.assertEqual(job.status, AcquisitionJob.STATUS_CANCELLED)
        self.assertEqual(job.summary.get("cancel_reason"), "expired")
        self.assertEqual(self.scenario.last_write_name, "cancel_flow")
        event = CollectionAuditEvent.objects.get(
            acquisition_job=job, event_type="collection_expired"
        )
        blob = json.dumps(event.details)
        self.assertNotIn("BEGIN PRIVATE KEY", blob)

    def test_missing_flow_does_not_expire_finished_or_running_snapshot(self):
        old = timezone.now() - timedelta(days=8)
        for flow_state in ("finished", "running"):
            self.scenario.last_write_name = ""
            flow_id = f"F.CONTOSO-MISS-{flow_state}"
            job = self._open_job(flow_id)
            AcquisitionJob.objects.filter(pk=job.pk).update(
                created_at=old,
                started_at=old,
                summary={"flow_state": flow_state},
            )
            rows = dict(self.scenario.query_rows)
            rows["flows"] = [
                {
                    "session_id": "F.CONTOSO-POLL2",
                    "client_id": FAKE_CLIENT_ID,
                    "state": "RUNNING",
                }
            ]
            self.scenario.query_rows = rows
            poll_open_velociraptor_jobs(self.integration)
            job.refresh_from_db()
            self.assertEqual(job.status, AcquisitionJob.STATUS_RUNNING, flow_state)
            self.assertNotEqual(self.scenario.last_write_name, "cancel_flow")

    def test_flows_read_error_does_not_expire_queued_jobs(self):
        job = self._open_job("F.CONTOSO-ERR1")
        old = timezone.now() - timedelta(days=8)
        AcquisitionJob.objects.filter(pk=job.pk).update(
            created_at=old,
            started_at=old,
            summary={"flow_state": "queued"},
        )
        from processor.edr_connectors.velociraptor.import_job import client_for_integration

        client = client_for_integration(self.integration)

        def _fail_flows(*_args, **_kwargs):
            raise VelociraptorError(
                VelociraptorErrorKind.CANNOT_REACH, "Cannot reach the Velociraptor server or port."
            )

        with patch.object(client, "run_query", side_effect=_fail_flows):
            stats = poll_open_velociraptor_jobs(self.integration, client=client)
        job.refresh_from_db()
        self.assertEqual(job.status, AcquisitionJob.STATUS_RUNNING)
        self.assertNotEqual((job.summary or {}).get("cancel_reason"), "expired")
        self.assertNotEqual(self.scenario.last_write_name, "cancel_flow")
        self.assertEqual(len(stats["errors"]), 1)

    def test_cancel_endpoint_idempotent_and_active_only(self):
        api = APIClient()
        api.force_authenticate(user=self.user)
        job = self._open_job("F.CONTOSO-POLL2")
        url = f"/api/systems/{self.system.id}/acquisition-jobs/{job.id}/cancel/"
        first = api.post(url)
        self.assertEqual(first.status_code, 200)
        self.assertEqual(first.json()["status"], "cancelled")
        second = api.post(url)
        self.assertEqual(second.status_code, 200)
        self.assertEqual(second.json()["status"], "cancelled")
        job.refresh_from_db()
        job.status = AcquisitionJob.STATUS_COMPLETE
        job.save(update_fields=["status"])
        third = api.post(url)
        self.assertEqual(third.status_code, 400)

    def test_cancel_refuses_non_velociraptor_job(self):
        api = APIClient()
        api.force_authenticate(user=self.user)
        job = AcquisitionJob.objects.create(
            organization=self.org,
            system=self.system,
            initiated_by=self.user,
            provider=AcquisitionJob.PROVIDER_FALCON,
            status=AcquisitionJob.STATUS_RUNNING,
        )
        url = f"/api/systems/{self.system.id}/acquisition-jobs/{job.id}/cancel/"
        res = api.post(url)
        self.assertEqual(res.status_code, 400)
        self.assertIn("Velociraptor", res.json()["error"])

    def test_beat_schedule_has_collection_poll(self):
        from file_processor.celery import app

        entry = app.conf.beat_schedule["poll-all-velociraptor-collections-periodic"]
        self.assertEqual(entry["task"], "processor.tasks.poll_all_velociraptor_collection_jobs")
        self.assertEqual(entry["schedule"], 300.0)

    @patch("processor.tasks.poll_velociraptor_collection_jobs_for_org.delay")
    def test_poll_all_skips_retries_paused_orgs(self, mock_delay):
        from processor.tasks import poll_all_velociraptor_collection_jobs

        OrganizationVelociraptorIntegration.objects.create(
            organization=Organization.objects.create(name="Paused Org", folder_path="paused"),
            server_address="127.0.0.1",
            api_port=9,
            api_client_yaml_encrypted=encrypt_secret("name: x\n"),
            retries_paused=True,
        )
        poll_all_velociraptor_collection_jobs()
        mock_delay.assert_called_once_with(self.org.id)
