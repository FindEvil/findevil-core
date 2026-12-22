"""Spec v3 ticket C3 / #646: finished flow → same-row import, caps, idempotency."""

from __future__ import annotations

import hashlib
from unittest.mock import patch

from cryptography.fernet import Fernet
from django.test import TestCase, override_settings

from processor.edr_connectors.velociraptor.address_policy import ResolvedEndpoint
from processor.edr_connectors.velociraptor.collection_finish import (
    COLLECTION_PARTIAL_MAX_BYTES_NOTICE,
    apply_finished_flow_to_job,
    flow_stopped_at_max_bytes,
)
from processor.edr_connectors.velociraptor.collection_poll import poll_open_velociraptor_jobs
from processor.edr_connectors.velociraptor.collections import COLLECTION_CAP_MESSAGE
from processor.edr_connectors.velociraptor.fake_server import (
    FAKE_CLIENT_ID,
    FAKE_FLOW_ID,
    FakeServerScenario,
    default_seed_rows,
    start_fake_server,
)
from processor.edr_connectors.velociraptor.import_job import execute_import_job
from processor.integration_crypto import encrypt_secret
from processor.models import (
    AcquisitionJob,
    Organization,
    OrganizationVelociraptorIntegration,
    System,
)

_VR_TEST_KEY = Fernet.generate_key().decode("ascii")
_SYNTHETIC = b"contoso-synthetic-upload"
_SYNTHETIC_SHA = hashlib.sha256(_SYNTHETIC).hexdigest()


@override_settings(INTEGRATION_CREDENTIALS_KEY=_VR_TEST_KEY)
class VelociraptorCollectionFinishTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Contoso Org", folder_path="contoso_c3")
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
                "session_id": FAKE_FLOW_ID,
                "client_id": FAKE_CLIENT_ID,
                "state": "FINISHED",
                "total_uploaded_bytes": len(_SYNTHETIC),
                "total_uploaded_files": 1,
            }
        ]
        rows["uploads"] = [
            {
                "ClientId": FAKE_CLIENT_ID,
                "FlowId": FAKE_FLOW_ID,
                "Components": [
                    "clients",
                    FAKE_CLIENT_ID,
                    "collections",
                    FAKE_FLOW_ID,
                    "uploads",
                    "C:",
                    "Windows",
                    "Temp",
                    "contoso.bin",
                ],
                "client_path": r"C:\Windows\Temp\contoso.bin",
                "Size": len(_SYNTHETIC),
            }
        ]
        self.scenario = FakeServerScenario(
            query_rows=rows,
            identity_roles=["investigator", "api"],
            vfs_data=_SYNTHETIC,
        )
        self.server = start_fake_server(scenario=self.scenario)
        self.addCleanup(self.server.stop)
        self.integration = OrganizationVelociraptorIntegration.objects.create(
            organization=self.org,
            server_address=self.server.host,
            api_port=self.server.port,
            api_client_name="fe-test",
            api_client_yaml_encrypted=encrypt_secret(self.server.api_client_yaml_bytes().decode()),
            max_collection_bytes=20 * 1024**3,
            max_file_bytes=4 * 1024**3,
        )
        from processor.edr_connectors.velociraptor import client as vr_client

        vr_client._test_endpoint_override = ResolvedEndpoint(
            original_host=self.server.host,
            dial_host=self.server.host,
            port=self.server.port,
            checked_addresses=(self.server.host,),
        )
        self.addCleanup(lambda: setattr(vr_client, "_test_endpoint_override", None))

    def _collection_job(self, flow_id: str = FAKE_FLOW_ID) -> AcquisitionJob:
        return AcquisitionJob.objects.create(
            organization=self.org,
            system=self.system,
            source=AcquisitionJob.SOURCE_EDR,
            provider=AcquisitionJob.PROVIDER_VELOCIRAPTOR,
            profile_id="windows_quick",
            provenance_client_id=FAKE_CLIENT_ID,
            provenance_flow_id=flow_id,
            status=AcquisitionJob.STATUS_RUNNING,
            plan={"limits": {"max_bytes": 1024}},
        )

    @patch(
        "processor.edr_connectors.velociraptor.collection_finish.queue_velociraptor_collection_import"
    )
    def test_finished_queues_import_once(self, mock_queue):
        mock_queue.return_value = True
        job = self._collection_job()
        poll_open_velociraptor_jobs(self.integration)
        job.refresh_from_db()
        self.assertTrue((job.summary or {}).get("vr_import_queued"))
        self.assertEqual((job.summary or {}).get("flow_state"), "finished")
        self.assertEqual(mock_queue.call_count, 1)

        poll_open_velociraptor_jobs(self.integration)
        self.assertEqual(mock_queue.call_count, 1)

    def test_over_cap_refuses_import_with_cap_message(self):
        self.integration.max_collection_bytes = 10
        self.integration.save(update_fields=["max_collection_bytes", "updated_at"])
        job = self._collection_job()
        with patch(
            "processor.edr_connectors.velociraptor.collection_finish.queue_velociraptor_collection_import"
        ) as mock_queue:
            poll_open_velociraptor_jobs(self.integration)
            mock_queue.assert_not_called()
        job.refresh_from_db()
        self.assertEqual(job.status, AcquisitionJob.STATUS_FAILED)
        self.assertEqual(job.error, COLLECTION_CAP_MESSAGE)

    @patch("processor.tasks.scan_and_parse_system_task.delay")
    def test_import_on_same_row_idempotent(self, mock_parse):
        from processor.models import SystemAcquisition

        mock_parse.return_value = type("R", (), {"id": "task-1"})()
        job = self._collection_job()
        from processor.edr_connectors.velociraptor.import_job import client_for_integration

        client = client_for_integration(self.integration)
        flow_row = self.scenario.query_rows["flows"][0]
        apply_finished_flow_to_job(job, self.integration, flow_row, client=client)
        job.refresh_from_db()
        execute_import_job(job, client=client)
        first_count = SystemAcquisition.objects.filter(job=job).count()

        second = execute_import_job(job, client=client)
        self.assertGreaterEqual(second["summary"]["skipped"], 1)
        self.assertEqual(SystemAcquisition.objects.filter(job=job).count(), first_count)

    @patch(
        "processor.edr_connectors.velociraptor.collection_finish.queue_velociraptor_collection_import"
    )
    def test_queue_failure_leaves_flag_unset_and_retries(self, mock_queue):
        mock_queue.side_effect = [False, True]
        job = self._collection_job()
        poll_open_velociraptor_jobs(self.integration)
        job.refresh_from_db()
        self.assertFalse((job.summary or {}).get("vr_import_queued"))
        self.assertEqual(mock_queue.call_count, 1)

        poll_open_velociraptor_jobs(self.integration)
        job.refresh_from_db()
        self.assertTrue((job.summary or {}).get("vr_import_queued"))
        self.assertEqual(mock_queue.call_count, 2)

    @patch(
        "processor.edr_connectors.velociraptor.collection_finish.queue_velociraptor_collection_import"
    )
    def test_double_finish_trigger_imports_once(self, mock_queue):
        mock_queue.return_value = True
        self._collection_job()
        poll_open_velociraptor_jobs(self.integration)
        poll_open_velociraptor_jobs(self.integration)
        self.assertEqual(mock_queue.call_count, 1)

    @patch("processor.tasks.scan_and_parse_system_task.delay")
    def test_max_bytes_stop_yields_partial_with_notice(self, mock_parse):
        mock_parse.return_value = type("R", (), {"id": "task-1"})()
        flow_row = dict(self.scenario.query_rows["flows"][0])
        flow_row["stopped_at_max_bytes"] = True
        job = self._collection_job()
        from processor.edr_connectors.velociraptor.import_job import client_for_integration

        client = client_for_integration(self.integration)
        apply_finished_flow_to_job(job, self.integration, flow_row, client=client)
        job.refresh_from_db()
        self.assertEqual(
            (job.summary or {}).get("collection_notice"), COLLECTION_PARTIAL_MAX_BYTES_NOTICE
        )
        result = execute_import_job(job, client=client)
        self.assertEqual(result["status"], AcquisitionJob.STATUS_PARTIAL)
        job.refresh_from_db()
        self.assertEqual(job.status, AcquisitionJob.STATUS_PARTIAL)

    def test_flow_stopped_at_max_bytes_heuristic(self):
        job = self._collection_job()
        row = {"status": "FINISHED with max_bytes limit"}
        self.assertTrue(
            flow_stopped_at_max_bytes(row, job, self.integration, listed_bytes=len(_SYNTHETIC))
        )
