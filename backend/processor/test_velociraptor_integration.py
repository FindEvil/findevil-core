"""Tests for Velociraptor connection API (issue #483, ACs 9-15, 31a)."""

from __future__ import annotations

import json
import logging
from unittest.mock import patch

import yaml
from cryptography.fernet import Fernet
from django.apps import apps
from django.contrib.auth.models import User
from django.core.cache import cache
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import models as dj_models
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from processor.edr_connectors.velociraptor import client as vr_client
from processor.edr_connectors.velociraptor.address_policy import ResolvedEndpoint
from processor.edr_connectors.velociraptor.fake_server import (
    FAKE_CLIENT_ID,
    start_fake_server,
)
from processor.edr_connectors.velociraptor.limits import (
    LimitValidationError,
    assert_collection_within_cap,
    assert_file_within_cap,
    default_limits,
    limits_from_gib,
)
from processor.integration_crypto import decrypt_secret
from processor.models import (
    DELETE_KEEPS_EVIDENCE_MESSAGE,
    AcquisitionJob,
    Organization,
    OrganizationVelociraptorIntegration,
    System,
    SystemAcquisition,
    UserProfile,
    VelociraptorIntegrationAudit,
)

_VR_TEST_KEY = Fernet.generate_key().decode()


def _make_member(username: str, org: Organization, *, staff: bool = False) -> User:
    user = User.objects.create_user(username=username, password="pass12345", is_staff=staff)
    profile, _ = UserProfile.get_or_create_for_user(user)
    profile.organization = org
    profile.save(update_fields=["organization"])
    return user


@override_settings(INTEGRATION_CREDENTIALS_KEY=_VR_TEST_KEY)
class VelociraptorLimitsUnitTests(TestCase):
    def test_defaults(self):
        limits = default_limits()
        self.assertEqual(limits.max_file_gib, 4)
        self.assertEqual(limits.max_collection_gib, 20)

    def test_raise_valid(self):
        limits = limits_from_gib(max_file_gib=8, max_collection_gib=40)
        self.assertEqual(limits.max_file_bytes, 8 * (1024**3))
        self.assertEqual(limits.max_collection_bytes, 40 * (1024**3))

    def test_reject_file_larger_than_collection(self):
        with self.assertRaises(LimitValidationError):
            limits_from_gib(max_file_gib=30, max_collection_gib=20)

    def test_reject_below_one_gib(self):
        with self.assertRaises(LimitValidationError):
            limits_from_gib(max_file_gib=0, max_collection_gib=20)

    def test_reject_over_1024_collection(self):
        with self.assertRaises(LimitValidationError):
            limits_from_gib(max_file_gib=1, max_collection_gib=1025)

    def test_boundary_file_cap(self):
        cap = 4 * (1024**3)
        assert_file_within_cap(cap, cap)
        with self.assertRaises(LimitValidationError):
            assert_file_within_cap(cap + 1, cap)

    def test_boundary_collection_cap(self):
        cap = 20 * (1024**3)
        assert_collection_within_cap(cap, cap)
        with self.assertRaises(LimitValidationError):
            assert_collection_within_cap(cap + 1, cap)


@override_settings(INTEGRATION_CREDENTIALS_KEY=_VR_TEST_KEY)
class VelociraptorIntegrationApiTests(TestCase):
    def setUp(self):
        cache.clear()
        self.organization = Organization.objects.create(name="Contoso", folder_path="org_contoso")
        self.org_b = Organization.objects.create(name="Fabrikam", folder_path="org_fabrikam")
        self.member = _make_member("vr_member", self.organization)
        self.staff = _make_member("vr_staff", self.organization, staff=True)
        self.member_b = _make_member("vr_member_b", self.org_b)
        self.client = APIClient()
        self.base = f"/api/organizations/{self.organization.id}/integrations/velociraptor"
        self.server = start_fake_server()
        self.yaml_text = self.server.api_client_yaml_bytes().decode("utf-8")
        self.addCleanup(self.server.stop)
        vr_client._test_endpoint_override = ResolvedEndpoint(
            original_host=self.server.host,
            dial_host=self.server.host,
            port=self.server.port,
            checked_addresses=(self.server.host,),
        )
        self.addCleanup(lambda: setattr(vr_client, "_test_endpoint_override", None))
        # Ticket D: save queues agent sync — keep connection tests broker-free.
        sync_patch = patch("processor.tasks.sync_velociraptor_agents_for_org.delay")
        sync_patch.start()
        self.addCleanup(sync_patch.stop)
        alerts_patch = patch("processor.tasks.import_velociraptor_alerts_for_org.delay")
        alerts_patch.start()
        self.addCleanup(alerts_patch.stop)

    def _body(self, **overrides):
        payload = {
            "server_address": self.server.host,
            "api_port": self.server.port,
            "velociraptor_org_id": "",
            "api_client_yaml": self.yaml_text,
        }
        payload.update(overrides)
        return payload

    def _yaml_with_connection(self, connection: str) -> str:
        loaded = yaml.safe_load(self.yaml_text)
        loaded["api_connection_string"] = connection
        return yaml.safe_dump(loaded)

    def _assert_no_secret_leak(self, blob: str) -> None:
        self.assertNotIn("BEGIN PRIVATE KEY", blob)
        self.assertNotIn("BEGIN CERTIFICATE", blob)
        self.assertNotIn(self.yaml_text[:48], blob)

    def _post_capturing_logs(self, path: str, payload, *, fmt: str = "json"):
        records: list[str] = []

        class _Capture(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                records.append(record.getMessage())

        handler = _Capture(level=logging.DEBUG)
        root = logging.getLogger()
        root.addHandler(handler)
        try:
            res = self.client.post(path, payload, format=fmt)
        finally:
            root.removeHandler(handler)
        return res, "\n".join(records)

    def test_get_requires_auth(self):
        anon = APIClient()
        res = anon.get(f"{self.base}/")
        self.assertEqual(res.status_code, 401)

    def test_get_not_configured(self):
        self.client.force_authenticate(user=self.member)
        res = self.client.get(f"{self.base}/")
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertFalse(body["configured"])
        self.assertIn("evidence", body["delete_confirmation_message"].lower())
        self.assertEqual(body["limits"]["max_file_gib"], 4)

    def test_test_does_not_persist(self):
        self.client.force_authenticate(user=self.member)
        res = self.client.post(f"{self.base}/test/", self._body(), format="json")
        self.assertEqual(res.status_code, 200, res.content)
        body = res.json()
        self.assertTrue(body["ok"])
        self.assertFalse(body["persisted"])
        self.assertIn("server_version", body)
        feature_ids = {f["id"] for f in body["features"]}
        self.assertIn("agents", feature_ids)
        self.assertIn("alerts", feature_ids)
        self.assertIn("existing_collections", feature_ids)
        self.assertFalse(
            OrganizationVelociraptorIntegration.objects.filter(
                organization=self.organization
            ).exists()
        )
        blob = json.dumps(body)
        self.assertNotIn("BEGIN PRIVATE KEY", blob)
        self.assertNotIn(self.yaml_text[:40], blob)

    @patch("processor.tasks.sync_velociraptor_agents_for_org.delay")
    def test_save_encrypts_and_never_returns_yaml(self, _mock_sync_delay):
        self.client.force_authenticate(user=self.member)
        with self.assertLogs(level=logging.INFO) as captured:
            res = self.client.post(f"{self.base}/save/", self._body(), format="json")
        self.assertEqual(res.status_code, 200, res.content)
        body = res.json()
        serialized = json.dumps(body)
        self.assertNotIn("BEGIN PRIVATE KEY", serialized)
        self.assertNotIn("BEGIN CERTIFICATE", serialized)
        self.assertNotIn("api_client_yaml", body)
        self.assertTrue(body.get("yaml_saved"))
        self.assertTrue(body.get("configured"))

        joined = "\n".join(captured.output)
        self.assertNotIn("BEGIN PRIVATE KEY", joined)
        self.assertNotIn(self.yaml_text[:48], joined)

        row = OrganizationVelociraptorIntegration.objects.get(organization=self.organization)
        plain = decrypt_secret(row.api_client_yaml_encrypted)
        self.assertIn("client_private_key", plain)
        self.assertEqual(row.max_file_bytes, 4 * (1024**3))
        self.assertEqual(row.max_collection_bytes, 20 * (1024**3))

        audit = VelociraptorIntegrationAudit.objects.filter(
            organization=self.organization,
            action=VelociraptorIntegrationAudit.ACTION_CONNECT,
        ).first()
        self.assertIsNotNone(audit)
        self.assertEqual(audit.actor_id, self.member.id)
        self.assertNotIn("BEGIN ", json.dumps(audit.details))

    def test_second_save_refused(self):
        self.client.force_authenticate(user=self.member)
        self.assertEqual(
            self.client.post(f"{self.base}/save/", self._body(), format="json").status_code,
            200,
        )
        res = self.client.post(f"{self.base}/save/", self._body(), format="json")
        self.assertEqual(res.status_code, 400)
        self.assertIn("already has", res.json()["error"].lower())

    def test_member_cannot_replace_or_delete_or_change_limits(self):
        self.client.force_authenticate(user=self.member)
        self.assertEqual(
            self.client.post(f"{self.base}/save/", self._body(), format="json").status_code,
            200,
        )

        res = self.client.put(f"{self.base}/replace/", self._body(), format="json")
        self.assertEqual(res.status_code, 403)
        self.assertEqual(res.json().get("code"), "staff_required")

        res = self.client.delete(f"{self.base}/")
        self.assertEqual(res.status_code, 403)
        self.assertTrue(
            OrganizationVelociraptorIntegration.objects.filter(
                organization=self.organization
            ).exists()
        )

        res = self.client.patch(
            f"{self.base}/limits/",
            {"max_file_gib": 8, "max_collection_gib": 40},
            format="json",
        )
        self.assertEqual(res.status_code, 403)

    def test_staff_replace_blank_yaml_keeps_existing(self):
        self.client.force_authenticate(user=self.member)
        self.assertEqual(
            self.client.post(f"{self.base}/save/", self._body(), format="json").status_code,
            200,
        )
        before = OrganizationVelociraptorIntegration.objects.get(
            organization=self.organization
        ).api_client_yaml_encrypted

        self.client.force_authenticate(user=self.staff)
        res = self.client.put(
            f"{self.base}/replace/",
            {
                "server_address": self.server.host,
                "api_port": self.server.port,
                "api_client_yaml": "",
            },
            format="json",
        )
        self.assertEqual(res.status_code, 200, res.content)
        after = OrganizationVelociraptorIntegration.objects.get(organization=self.organization)
        self.assertEqual(decrypt_secret(after.api_client_yaml_encrypted), decrypt_secret(before))
        self.assertTrue(
            VelociraptorIntegrationAudit.objects.filter(
                action=VelociraptorIntegrationAudit.ACTION_REPLACE
            ).exists()
        )

    def test_staff_limits_update_audited(self):
        self.client.force_authenticate(user=self.member)
        self.client.post(f"{self.base}/save/", self._body(), format="json")
        self.client.force_authenticate(user=self.staff)
        res = self.client.patch(
            f"{self.base}/limits/",
            {"max_file_gib": 8, "max_collection_gib": 40},
            format="json",
        )
        self.assertEqual(res.status_code, 200, res.content)
        body = res.json()
        self.assertEqual(body["max_file_gib"], 8)
        self.assertEqual(body["max_collection_gib"], 40)
        row = OrganizationVelociraptorIntegration.objects.get(organization=self.organization)
        self.assertEqual(row.max_file_bytes, 8 * (1024**3))
        audit = VelociraptorIntegrationAudit.objects.filter(
            action=VelociraptorIntegrationAudit.ACTION_LIMIT_CHANGE
        ).first()
        self.assertIsNotNone(audit)
        self.assertEqual(audit.details["old"]["max_file_gib"], 4)
        self.assertEqual(audit.details["new"]["max_file_gib"], 8)

    def test_limits_reject_invalid(self):
        self.client.force_authenticate(user=self.member)
        self.client.post(f"{self.base}/save/", self._body(), format="json")
        self.client.force_authenticate(user=self.staff)
        res = self.client.patch(
            f"{self.base}/limits/",
            {"max_file_gib": 50, "max_collection_gib": 20},
            format="json",
        )
        self.assertEqual(res.status_code, 400)

    def test_verify_and_capabilities(self):
        self.client.force_authenticate(user=self.member)
        save = self.client.post(f"{self.base}/save/", self._body(), format="json")
        self.assertEqual(save.status_code, 200, save.content)
        res = self.client.post(f"{self.base}/verify/")
        self.assertEqual(res.status_code, 200, res.content)
        self.assertTrue(res.json()["ok"])

        res = self.client.get(f"{self.base}/capabilities/")
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.json().get("cached") or res.json().get("ok"))

        res = self.client.get(f"{self.base}/capabilities/?refresh=1")
        self.assertEqual(res.status_code, 200)
        self.assertFalse(res.json().get("cached"))

    def test_delete_keeps_evidence_and_no_cascade_fk(self):
        # Ensure no evidence model CASCADE-deletes via this integration.
        for model in apps.get_models():
            for field in model._meta.get_fields():
                if not getattr(field, "is_relation", False):
                    continue
                remote = getattr(field, "related_model", None)
                if remote is not OrganizationVelociraptorIntegration:
                    continue
                on_delete = getattr(getattr(field, "remote_field", None), "on_delete", None)
                self.assertNotEqual(
                    on_delete,
                    dj_models.CASCADE,
                    msg=f"{model.__name__}.{field.name} must not CASCADE to Velociraptor",
                )

        self.client.force_authenticate(user=self.member)
        self.client.post(f"{self.base}/save/", self._body(), format="json")

        system = System.objects.create(
            organization=self.organization,
            name="WS-01",
            folder_path="WS-01",
            system_metadata={"velociraptor": {"client_id": FAKE_CLIENT_ID, "server": "contoso-vr"}},
        )
        job = AcquisitionJob.objects.create(
            organization=self.organization,
            system=system,
            source=AcquisitionJob.SOURCE_EDR,
            status=AcquisitionJob.STATUS_COMPLETE,
            summary={
                "provider": "velociraptor",
                "client_id": FAKE_CLIENT_ID,
                "flow_id": "F.CONTOSO0001",
            },
        )
        acq = SystemAcquisition.objects.create(
            organization=self.organization,
            system=system,
            job=job,
            remote_path="C:\\Windows\\Temp\\contoso.bin",
            local_filename="contoso.bin",
            sha256="a" * 64,
            size_bytes=24,
            status=SystemAcquisition.STATUS_SUCCESS,
            cloud_object_key=(
                "org_contoso/WS-01/acquisitions/velociraptor/F.CONTOSO0001/contoso.bin"
            ),
        )

        self.client.force_authenticate(user=self.staff)
        res = self.client.delete(f"{self.base}/")
        self.assertEqual(res.status_code, 204)
        self.assertFalse(
            OrganizationVelociraptorIntegration.objects.filter(
                organization=self.organization
            ).exists()
        )
        self.assertTrue(System.objects.filter(id=system.id).exists())
        self.assertTrue(AcquisitionJob.objects.filter(id=job.id).exists())
        self.assertTrue(SystemAcquisition.objects.filter(id=acq.id).exists())
        self.assertIn("kept", DELETE_KEEPS_EVIDENCE_MESSAGE.lower())
        self.assertTrue(
            VelociraptorIntegrationAudit.objects.filter(
                action=VelociraptorIntegrationAudit.ACTION_DELETE
            ).exists()
        )

        # Recreate resets limits to defaults (AC 31a).
        res = self.client.post(f"{self.base}/save/", self._body(), format="json")
        self.assertEqual(res.status_code, 200)
        row = OrganizationVelociraptorIntegration.objects.get(organization=self.organization)
        self.assertEqual(row.max_file_bytes, 4 * (1024**3))

    def test_org_isolation_two_org_paths(self):
        self.client.force_authenticate(user=self.member)
        self.client.post(f"{self.base}/save/", self._body(), format="json")

        self.client.force_authenticate(user=self.member_b)
        other = f"/api/organizations/{self.org_b.id}/integrations/velociraptor"
        res = self.client.get(f"{self.base}/")
        self.assertIn(res.status_code, (403, 404))
        res = self.client.get(f"{other}/")
        self.assertEqual(res.status_code, 200)
        self.assertFalse(res.json()["configured"])

    def test_error_path_does_not_leak_yaml(self):
        self.client.force_authenticate(user=self.member)
        bad = self._body(api_client_yaml="name: only\n")
        with self.assertLogs(level=logging.DEBUG) as captured:
            res = self.client.post(f"{self.base}/test/", bad, format="json")
        self.assertEqual(res.status_code, 400)
        blob = json.dumps(res.json()) + "\n".join(captured.output)
        self.assertNotIn("BEGIN PRIVATE KEY", blob)

    def test_permission_denied_pauses_retries_on_verify(self):
        self.client.force_authenticate(user=self.member)
        self.client.post(f"{self.base}/save/", self._body(), format="json")

        self.server.scenario.permission_denied = True
        res = self.client.post(f"{self.base}/verify/")
        self.assertEqual(res.status_code, 400)
        row = OrganizationVelociraptorIntegration.objects.get(organization=self.organization)
        self.assertTrue(row.retries_paused)
        self.assertTrue(row.last_error)

    @override_settings(
        REST_FRAMEWORK={
            "DEFAULT_AUTHENTICATION_CLASSES": [
                "rest_framework_simplejwt.authentication.JWTAuthentication",
                "rest_framework.authentication.SessionAuthentication",
            ],
            "DEFAULT_PERMISSION_CLASSES": [
                "rest_framework.permissions.IsAuthenticated",
            ],
            "DEFAULT_THROTTLE_RATES": {
                "velociraptor_test": "2/min",
                "velociraptor_save": "10/min",
            },
        }
    )
    def test_test_endpoint_rate_limited(self):
        cache.clear()
        self.client.force_authenticate(user=self.member)
        self.assertEqual(
            self.client.post(f"{self.base}/test/", self._body(), format="json").status_code,
            200,
        )
        self.assertEqual(
            self.client.post(f"{self.base}/test/", self._body(), format="json").status_code,
            200,
        )
        res = self.client.post(f"{self.base}/test/", self._body(), format="json")
        self.assertEqual(res.status_code, 429, res.content)

    def test_yaml_only_test_dials_connection_string(self):
        self.client.force_authenticate(user=self.member)
        res, logs = self._post_capturing_logs(
            f"{self.base}/test/",
            {"api_client_yaml": self.yaml_text},
        )
        self.assertEqual(res.status_code, 200, res.content)
        body = res.json()
        self.assertTrue(body["ok"])
        self.assertEqual(body["dialed_host"], self.server.host)
        self.assertEqual(body["dialed_port"], self.server.port)
        self.assertFalse(body["persisted"])
        self.assertFalse(
            OrganizationVelociraptorIntegration.objects.filter(
                organization=self.organization
            ).exists()
        )
        self._assert_no_secret_leak(json.dumps(body) + logs)

    def test_yaml_only_save_persists_dialed_host_port(self):
        self.client.force_authenticate(user=self.member)
        with self.assertLogs(level=logging.INFO) as captured:
            res = self.client.post(
                f"{self.base}/save/",
                {"api_client_yaml": self.yaml_text},
                format="json",
            )
        self.assertEqual(res.status_code, 200, res.content)
        body = res.json()
        self.assertEqual(body["server_address"], self.server.host)
        self.assertEqual(body["api_port"], self.server.port)
        self._assert_no_secret_leak(json.dumps(body) + "\n".join(captured.output))
        row = OrganizationVelociraptorIntegration.objects.get(organization=self.organization)
        self.assertEqual(row.server_address, self.server.host)
        self.assertEqual(row.api_port, self.server.port)

    def test_yaml_only_multipart_save(self):
        self.client.force_authenticate(user=self.member)
        upload = SimpleUploadedFile(
            "api_client.yaml",
            self.yaml_text.encode("utf-8"),
            content_type="application/x-yaml",
        )
        res = self.client.post(
            f"{self.base}/save/",
            {"api_client_yaml": upload},
            format="multipart",
        )
        self.assertEqual(res.status_code, 200, res.content)
        body = res.json()
        self.assertEqual(body["server_address"], self.server.host)
        self.assertEqual(body["api_port"], self.server.port)
        self._assert_no_secret_leak(json.dumps(body))

    def test_yaml_connection_string_without_port_defaults_8001(self):
        self.client.force_authenticate(user=self.member)
        yaml_text = self._yaml_with_connection(self.server.host)
        res = self.client.post(
            f"{self.base}/test/",
            {"api_client_yaml": yaml_text},
            format="json",
        )
        self.assertEqual(res.status_code, 200, res.content)
        self.assertEqual(res.json()["dialed_host"], self.server.host)
        self.assertEqual(res.json()["dialed_port"], 8001)

    def test_yaml_private_address_refused_by_policy(self):
        self.client.force_authenticate(user=self.member)
        vr_client._test_endpoint_override = None
        yaml_text = self._yaml_with_connection("10.0.0.1:8001")
        res, logs = self._post_capturing_logs(
            f"{self.base}/test/",
            {"api_client_yaml": yaml_text},
        )
        self.assertEqual(res.status_code, 400, res.content)
        body = res.json()
        self.assertFalse(body["ok"])
        self.assertEqual(body["dialed_host"], "10.0.0.1")
        self.assertEqual(body["error_kind"], "address_refused")
        blob = json.dumps(body) + logs
        self.assertNotIn("BEGIN PRIVATE KEY", blob)
        self.assertNotIn("BEGIN CERTIFICATE", blob)

    def test_unparseable_connection_string_is_plain_error(self):
        self.client.force_authenticate(user=self.member)
        yaml_text = self._yaml_with_connection("not a host")
        res, logs = self._post_capturing_logs(
            f"{self.base}/test/",
            {"api_client_yaml": yaml_text},
        )
        self.assertEqual(res.status_code, 400, res.content)
        error = res.json().get("error", "")
        self.assertIn("server address", error.lower())
        blob = json.dumps(res.json()) + logs
        self.assertNotIn("BEGIN PRIVATE KEY", blob)
        self.assertNotIn("BEGIN CERTIFICATE", blob)
        self.assertNotIn("not a host", blob)

    def test_oversized_yaml_text_rejected_on_test_save_replace(self):
        """AC: UTF-8 byte limit + exact shared message on all write paths."""
        from processor.edr_connectors.velociraptor.config import (
            MAX_YAML_BYTES,
            YAML_TOO_LARGE_MESSAGE,
        )

        self.client.force_authenticate(user=self.member)
        oversize = "x" * (MAX_YAML_BYTES + 1)
        for path, method in (
            (f"{self.base}/test/", "post"),
            (f"{self.base}/save/", "post"),
        ):
            res = getattr(self.client, method)(
                path,
                {"api_client_yaml": oversize},
                format="json",
            )
            self.assertEqual(res.status_code, 400, res.content)
            body = res.json()
            self.assertEqual(body.get("error"), YAML_TOO_LARGE_MESSAGE)
            blob = json.dumps(body)
            self.assertNotIn(oversize[:64], blob)

        # Replace requires an existing connection and staff.
        self.client.force_authenticate(user=self.staff)
        save = self.client.post(
            f"{self.base}/save/",
            self._body(),
            format="json",
        )
        self.assertEqual(save.status_code, 200, save.content)
        res = self.client.put(
            f"{self.base}/replace/",
            {"api_client_yaml": oversize},
            format="json",
        )
        self.assertEqual(res.status_code, 400, res.content)
        self.assertEqual(res.json().get("error"), YAML_TOO_LARGE_MESSAGE)
        self.assertNotIn(oversize[:64], json.dumps(res.json()))

    def test_oversized_yaml_multipart_rejected(self):
        from processor.edr_connectors.velociraptor.config import (
            MAX_YAML_BYTES,
            YAML_TOO_LARGE_MESSAGE,
        )

        self.client.force_authenticate(user=self.member)
        raw = b"y" * (MAX_YAML_BYTES + 1)
        upload = SimpleUploadedFile(
            "api_client.yaml",
            raw,
            content_type="application/x-yaml",
        )
        res = self.client.post(
            f"{self.base}/test/",
            {"api_client_yaml": upload},
            format="multipart",
        )
        self.assertEqual(res.status_code, 400, res.content)
        body = res.json()
        self.assertEqual(body.get("error"), YAML_TOO_LARGE_MESSAGE)
        self.assertNotIn("yyyy", json.dumps(body))

    def test_exact_64kib_yaml_not_rejected_for_size(self):
        """Exactly 65,536 bytes is allowed by the size gate (may still fail YAML)."""
        from processor.edr_connectors.velociraptor.config import (
            MAX_YAML_BYTES,
            YAML_TOO_LARGE_MESSAGE,
        )

        self.client.force_authenticate(user=self.member)
        # Pad a valid mapping with a comment so size is exact and parse still works.
        base = self.yaml_text.rstrip() + "\n# "
        pad = "z" * (MAX_YAML_BYTES - len(base.encode("utf-8")))
        exact = base + pad
        self.assertEqual(len(exact.encode("utf-8")), MAX_YAML_BYTES)
        res = self.client.post(
            f"{self.base}/test/",
            {"api_client_yaml": exact},
            format="json",
        )
        self.assertNotEqual(res.json().get("error"), YAML_TOO_LARGE_MESSAGE)
        # Live test should succeed (fake server + valid certs).
        self.assertEqual(res.status_code, 200, res.content)
        self.assertTrue(res.json().get("ok"))


class PrefillConnectionStringTests(TestCase):
    def test_prefill_host_port(self):
        from processor.edr_connectors.velociraptor.connection_string import (
            prefill_host_port_from_connection_string,
        )

        host, port = prefill_host_port_from_connection_string("vr.contoso.example:8001")
        self.assertEqual(host, "vr.contoso.example")
        self.assertEqual(port, 8001)

        host, port = prefill_host_port_from_connection_string("[2001:db8::1]:8001")
        self.assertEqual(host, "2001:db8::1")
        self.assertEqual(port, 8001)

        host, port = prefill_host_port_from_connection_string("not a host")
        self.assertIsNone(host)
        self.assertIsNone(port)
