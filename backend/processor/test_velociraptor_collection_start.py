"""Spec v3 ticket C1 / #644: Velociraptor translator + collect_client start."""

from __future__ import annotations

import csv
import io
import json
from unittest.mock import patch

from cryptography.fernet import Fernet
from django.test import SimpleTestCase, TestCase, override_settings
from rest_framework.test import APIClient

from processor.acquisition_profiles import clear_profile_cache, get_profile, list_profiles
from processor.edr_collection.dispatch import dispatch_collection_job
from processor.edr_collection.planner import plan
from processor.edr_collection.registry import get_collection_backend
from processor.edr_connectors.velociraptor.address_policy import ResolvedEndpoint
from processor.edr_connectors.velociraptor.fake_server import (
    FAKE_CLIENT_ID,
    FakeServerScenario,
    default_seed_rows,
    start_fake_server,
)
from processor.edr_connectors.velociraptor.translate import (
    ARTIFACT_GENERIC_COLLECTORS_FILE,
    DEFAULT_TIMEOUT_SECONDS,
    SECOND_DRIVE_REASON,
    build_collection_spec_csv,
    clamp_timeout_seconds,
    normalize_profile_path,
    translate_paths,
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


class TranslatorRuleTests(SimpleTestCase):
    def test_strip_prefix_and_collapse_backslashes(self):
        item = normalize_profile_path(r"\\?\C:\\Windows\\System32\\config\\SAM")
        self.assertTrue(item.ok)
        self.assertEqual(item.root, "C:")
        self.assertEqual(item.glob, r"Windows\System32\config\SAM")

    def test_reject_dotdot_and_control_and_empty(self):
        self.assertEqual(normalize_profile_path(r"C:\Windows\..\etc").status, "unsupported")
        self.assertEqual(normalize_profile_path("C:\\Windows\\\x00SAM").status, "unsupported")
        self.assertEqual(normalize_profile_path("   ").status, "unsupported")

    def test_macos_root_and_glob(self):
        item = normalize_profile_path("/var/log/system.log")
        self.assertTrue(item.ok)
        self.assertEqual(item.root, "/")
        self.assertEqual(item.glob, "var/log/system.log")

    def test_second_drive_unsupported(self):
        spec, items = translate_paths(
            [r"C:\Windows\System32\config\SAM", r"D:\Other\file.dat"],
            max_file_size=1024,
        )
        self.assertIsNotNone(spec)
        assert spec is not None
        self.assertEqual(spec.root, "C:")
        self.assertEqual(items[0].status, "ok")
        self.assertEqual(items[1].status, "unsupported")
        self.assertEqual(items[1].reason, SECOND_DRIVE_REASON)

    def test_csv_quoting_commas_quotes_newlines(self):
        csv_text = build_collection_spec_csv(
            [
                r"Users\*\AppData\Local\Temp\a,b.txt",
                'path with "quotes"',
                "line\nbreak",
            ]
        )
        reader = csv.DictReader(io.StringIO(csv_text))
        rows = list(reader)
        self.assertEqual(reader.fieldnames, ["Glob"])
        self.assertEqual(len(rows), 3)
        self.assertIn(",", rows[0]["Glob"])
        self.assertIn('"', rows[1]["Glob"])
        self.assertIn("\n", rows[2]["Glob"])

    def test_timeout_clamp(self):
        self.assertEqual(clamp_timeout_seconds(None), DEFAULT_TIMEOUT_SECONDS)
        self.assertEqual(clamp_timeout_seconds(99999), 14400)
        self.assertEqual(clamp_timeout_seconds(60), 60)


class TranslatorGoldenProfileTests(SimpleTestCase):
    def setUp(self):
        clear_profile_cache()

    def test_golden_three_shipped_profiles(self):
        for profile in list_profiles():
            paths = [a.remote_path for a in profile.artifacts]
            spec, items = translate_paths(paths, max_file_size=4 * 1024**3)
            self.assertIsNotNone(spec, msg=profile.id)
            assert spec is not None
            self.assertEqual(len(items), len(profile.artifacts))
            self.assertTrue(all(item.ok for item in items), msg=profile.id)
            self.assertEqual(spec.collection_spec_csv.splitlines()[0], "Glob")
            self.assertEqual(len(spec.globs), len(profile.artifacts))
            if profile.id.startswith("windows"):
                self.assertEqual(spec.root, "C:")
                self.assertEqual(spec.accessor, "ntfs")
                self.assertTrue(spec.globs[0])
                # Extended-length MFT path becomes $MFT glob under C:.
                mft = next(
                    (a for a in profile.artifacts if a.label == "MFT"),
                    None,
                )
                if mft:
                    mft_item = next(i for i in items if i.original == mft.remote_path)
                    self.assertEqual(mft_item.glob, "$MFT")
            if profile.id.startswith("macos"):
                self.assertEqual(spec.root, "/")
                self.assertEqual(spec.accessor, "auto")
            env = spec.env_dict()
            self.assertEqual(env["UPLOAD_IS_RESUMABLE"], "Y")
            self.assertIn("collectionSpec", env)
            self.assertEqual(env["Root"], spec.root)


@override_settings(INTEGRATION_CREDENTIALS_KEY=_VR_TEST_KEY)
class VelociraptorStartBackendTests(TestCase):
    def setUp(self):
        clear_profile_cache()
        self.org = Organization.objects.create(name="Contoso Org", folder_path="contoso_c1")
        self.user = make_tenant("c1_analyst", self.org)
        self.system = System.objects.create(
            organization=self.org,
            name="WS-01",
            os="Windows",
            folder_path="WS-01",
            system_info_source="edr_api",
            system_metadata={
                "velociraptor": {
                    "client_id": FAKE_CLIENT_ID,
                    "online": False,
                }
            },
        )
        self.integration = OrganizationVelociraptorIntegration.objects.create(
            organization=self.org,
            server_address="127.0.0.1",
            api_port=8001,
            api_client_name="fe-test",
            api_client_yaml_encrypted=encrypt_secret(
                "name: fe-test\nca_certificate: |\n  x\nclient_cert: |\n  x\n"
                "client_private_key: |\n  x\napi_connection_string: 127.0.0.1:8001\n"
            ),
            max_file_bytes=4 * 1024**3,
            max_collection_bytes=20 * 1024**3,
            capabilities_snapshot={"start_collections": True},
        )
        self.api = APIClient()
        self.api.force_authenticate(user=self.user)

    def _start_fake(self, *, roles=None, deny_writes=None):
        scenario = FakeServerScenario(
            query_rows=default_seed_rows(),
            identity_roles=roles or ["investigator", "api"],
            deny_writes=deny_writes,
        )
        server = start_fake_server(scenario=scenario)
        self.addCleanup(server.stop)
        yaml_bytes = server.api_client_yaml_bytes()
        self.integration.api_client_yaml_encrypted = encrypt_secret(yaml_bytes.decode("utf-8"))
        self.integration.server_address = server.host
        self.integration.api_port = server.port
        self.integration.save(
            update_fields=[
                "api_client_yaml_encrypted",
                "server_address",
                "api_port",
            ]
        )
        return server, scenario

    def test_capability_false_no_collect_call(self):
        self.integration.capabilities_snapshot = {"start_collections": False}
        self.integration.save(update_fields=["capabilities_snapshot"])
        server, scenario = self._start_fake()
        backend = get_collection_backend("velociraptor")
        assert backend is not None
        cap = backend.capability(self.system)
        self.assertEqual(cap.state, "needs_permission")

        profile = get_profile("windows_quick")
        assert profile is not None
        job = AcquisitionJob.objects.create(
            organization=self.org,
            system=self.system,
            initiated_by=self.user,
            provider=AcquisitionJob.PROVIDER_VELOCIRAPTOR,
            trigger=AcquisitionJob.TRIGGER_MANUAL,
            profile_id="windows_quick",
            plan=plan(profile, self.system, "velociraptor").to_dict(),
            status=AcquisitionJob.STATUS_QUEUED,
        )
        with patch(
            "processor.edr_connectors.velociraptor.client.VelociraptorClient._open_channel"
        ) as dial:
            result = backend.start(job, plan(profile, self.system, "velociraptor"), actor=self.user)
        self.assertFalse(result["success"])
        dial.assert_not_called()
        self.assertEqual(scenario.collect_call_count, 0)
        job.refresh_from_db()
        self.assertEqual(job.status, AcquisitionJob.STATUS_FAILED)

    def test_start_collect_client_records_provenance_and_audit(self):
        from processor.edr_connectors.velociraptor import client as vr_client

        server, scenario = self._start_fake()
        vr_client._test_endpoint_override = ResolvedEndpoint(
            original_host=server.host,
            dial_host=server.host,
            port=server.port,
            checked_addresses=(server.host,),
        )
        self.addCleanup(lambda: setattr(vr_client, "_test_endpoint_override", None))

        profile = get_profile("windows_quick")
        assert profile is not None
        collection_plan = plan(profile, self.system, "velociraptor")
        job = AcquisitionJob.objects.create(
            organization=self.org,
            system=self.system,
            initiated_by=self.user,
            provider=AcquisitionJob.PROVIDER_VELOCIRAPTOR,
            trigger=AcquisitionJob.TRIGGER_MANUAL,
            profile_id="windows_quick",
            plan=collection_plan.to_dict(),
            status=AcquisitionJob.STATUS_QUEUED,
        )

        # Same shared dispatch path Falcon uses (planner plan → backend.translate → start).
        result = dispatch_collection_job(job.id)

        self.assertTrue(result.get("success"), result)
        job.refresh_from_db()
        self.assertEqual(job.provider, "velociraptor")
        self.assertEqual(job.trigger, "manual")
        self.assertTrue(isinstance(job.plan, dict) and job.plan.get("steps"))
        self.assertEqual(job.provenance_client_id, FAKE_CLIENT_ID)
        self.assertTrue(job.provenance_flow_id)
        self.assertEqual(job.status, AcquisitionJob.STATUS_RUNNING)
        self.assertEqual(scenario.collect_call_count, 1)
        env = scenario.last_collect_env
        self.assertEqual(env.get("ClientId"), FAKE_CLIENT_ID)
        artifacts = json.loads(env["ArtifactsJson"])
        self.assertEqual(artifacts, [ARTIFACT_GENERIC_COLLECTORS_FILE])
        env_json = json.loads(env["EnvJson"])
        self.assertEqual(env_json["Root"], "C:")
        self.assertEqual(env_json["Accessor"], "ntfs")
        self.assertEqual(env_json["UPLOAD_IS_RESUMABLE"], "Y")
        self.assertEqual(env["MaxBytes"], str(self.integration.max_collection_bytes))
        self.assertEqual(env["TimeoutSeconds"], str(DEFAULT_TIMEOUT_SECONDS))
        # org_id only when set — connection has blank org id.
        self.assertFalse(self.integration.velociraptor_org_id)
        event = CollectionAuditEvent.objects.get(acquisition_job=job)
        self.assertEqual(event.event_type, "collection_start")
        self.assertEqual(event.provider, "velociraptor")
        blob = json.dumps(event.details)
        self.assertNotIn("BEGIN PRIVATE KEY", blob)
        self.assertNotIn("client_private_key", blob)

    def test_no_client_id_api_400(self):
        System.objects.filter(id=self.system.id).update(system_metadata={})
        res = self.api.post(
            f"/api/systems/{self.system.id}/acquisition-jobs/",
            {"profile_id": "windows_quick", "provider": "velociraptor"},
            format="json",
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("client id", res.json()["error"].lower())

    def test_os_mismatch_windows_profile_on_linux_400(self):
        System.objects.filter(id=self.system.id).update(os="Linux")
        self.system.refresh_from_db()
        res = self.api.post(
            f"/api/systems/{self.system.id}/acquisition-jobs/",
            {"profile_id": "windows_quick", "provider": "velociraptor"},
            format="json",
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("does not match", res.json()["error"].lower())

    def test_offline_host_capability_supported(self):
        backend = get_collection_backend("velociraptor")
        assert backend is not None
        cap = backend.capability(self.system)
        self.assertEqual(cap.state, "supported")

    def test_planner_velociraptor_marks_supported_steps(self):
        profile = get_profile("windows_quick")
        assert profile is not None
        collection_plan = plan(profile, self.system, "velociraptor")
        self.assertEqual(collection_plan.unsupported_count, 0)
        self.assertEqual(collection_plan.supported_count, len(profile.artifacts))
        self.assertEqual(collection_plan.limits.timeout_seconds, DEFAULT_TIMEOUT_SECONDS)
