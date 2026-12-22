"""Spec v3 ticket B / #643: Velociraptor write gate, probe, and read-only error."""

from __future__ import annotations

import inspect
import io
import logging
import pathlib
from unittest.mock import patch

from cryptography.fernet import Fernet
from django.contrib.auth.models import User
from django.core.cache import cache
from django.test import SimpleTestCase, TestCase, override_settings
from rest_framework.test import APIClient

from processor.edr_connectors.velociraptor import client as vr_client
from processor.edr_connectors.velociraptor.address_policy import ResolvedEndpoint
from processor.edr_connectors.velociraptor.capabilities import (
    apply_write_permission_denied,
    probe_live_capabilities,
    probe_start_collections,
)
from processor.edr_connectors.velociraptor.client import (
    VelociraptorClient,
    VelociraptorClientSettings,
)
from processor.edr_connectors.velociraptor.config import parse_api_client_yaml
from processor.edr_connectors.velociraptor.errors import VelociraptorError, VelociraptorErrorKind
from processor.edr_connectors.velociraptor.fake_server import (
    FAKE_CLIENT_ID,
    FAKE_FLOW_ID,
    FakeServerScenario,
    default_seed_rows,
    start_fake_server,
)
from processor.edr_connectors.velociraptor.queries import ALLOWED_QUERIES, FORBIDDEN_WRITE_PLUGINS
from processor.edr_connectors.velociraptor.queries_write import (
    FORBIDDEN_WRITE_MODULE_PLUGINS,
    PROBE_QUERIES,
    PROBE_QUERY_NAMES,
    WRITE_QUERIES,
    WRITE_QUERY_NAMES,
)
from processor.edr_connectors.velociraptor.write_gate import (
    CapabilityGrant,
    interpret_self_user_roles,
    permission_denied_payload,
    read_only_key_message,
    require_start_collections,
)
from processor.integration_crypto import encrypt_secret
from processor.models import (
    AcquisitionJob,
    CollectionAuditEvent,
    Organization,
    OrganizationVelociraptorIntegration,
    System,
    UserProfile,
)

_VR_TEST_KEY = Fernet.generate_key().decode("ascii")
_PKG = pathlib.Path(__file__).resolve().parent / "edr_connectors" / "velociraptor"


def _make_member(username: str, organization: Organization, *, staff: bool = False) -> User:
    user = User.objects.create_user(username=username, password="pass12345", is_staff=staff)
    profile, _ = UserProfile.get_or_create_for_user(user)
    profile.organization = organization
    profile.save(update_fields=["organization"])
    return user


def _assert_no_secret_leak(blob: str) -> None:
    upper = blob.upper()
    assert "BEGIN PRIVATE KEY" not in upper
    assert "BEGIN CERTIFICATE" not in upper
    assert "-----BEGIN" not in upper
    # Responses/logs must not echo YAML key material; attribute names in source are OK.


class AllowlistExactSetTests(SimpleTestCase):
    def test_allowed_queries_exact_set(self):
        self.assertEqual(
            set(ALLOWED_QUERIES),
            {"info", "clients", "alerts_source", "flows", "uploads"},
        )

    def test_forbidden_token_test_unchanged(self):
        blob = "\n".join(ALLOWED_QUERIES.values()).lower()
        for plugin in FORBIDDEN_WRITE_PLUGINS:
            token = f"{plugin.lower()}("
            self.assertNotIn(token, blob, msg=plugin)

    def test_write_queries_exact_set(self):
        self.assertEqual(set(WRITE_QUERIES), {"collect_client", "cancel_flow"})
        self.assertEqual(WRITE_QUERY_NAMES, frozenset({"collect_client", "cancel_flow"}))

    def test_write_module_has_no_forbidden_plugins(self):
        # Scan allowlisted VQL values (not the forbidden-list constant itself).
        blob = "\n".join({**WRITE_QUERIES, **PROBE_QUERIES}.values()).lower()
        for plugin in FORBIDDEN_WRITE_MODULE_PLUGINS:
            if plugin == "Generic.Client.VQL":
                self.assertNotIn("generic.client.vql", blob)
                continue
            if plugin.startswith("notebook_"):
                self.assertNotIn(plugin.lower(), blob, msg=plugin)
            else:
                self.assertNotIn(f"{plugin.lower()}(", blob, msg=plugin)

    def test_user_values_only_via_env_placeholders(self):
        for name, vql in {**WRITE_QUERIES, **PROBE_QUERIES}.items():
            # No quoted literal host/user/path values in templates.
            self.assertNotIn("C.contoso", vql)
            self.assertNotIn("WS-01", vql)
            self.assertNotIn("contoso\\", vql.lower())
            self.assertNotIn("'investigator'", vql.lower())
            # Env keys appear as bare identifiers, not pasted secrets.
            if name == "collect_client":
                self.assertIn("ArtifactsJson", vql)
                self.assertIn("EnvJson", vql)
                self.assertIn("ClientId", vql)
                self.assertIn("MaxBytes", vql)
                self.assertIn("TimeoutSeconds", vql)
                self.assertIn("parse_json", vql)
            if name == "cancel_flow":
                self.assertIn("ClientId", vql)
                self.assertIn("FlowId", vql)


class WriteGateUnitTests(SimpleTestCase):
    def test_interpret_reader_false_investigator_true(self):
        self.assertEqual(
            interpret_self_user_roles([{"name": "findevil", "roles": ["reader", "api"]}]),
            False,
        )
        self.assertEqual(
            interpret_self_user_roles([{"name": "findevil", "roles": ["investigator", "api"]}]),
            True,
        )
        self.assertEqual(interpret_self_user_roles([]), "unknown")

    def test_read_only_message_uses_client_name(self):
        msg = read_only_key_message("fe-test")
        self.assertIn("acl grant fe-test", msg)
        self.assertIn("investigator,api", msg)
        self.assertIn("Re-check permissions", msg)
        self.assertIn("Replace", msg)
        _assert_no_secret_leak(msg)


@override_settings(INTEGRATION_CREDENTIALS_KEY=_VR_TEST_KEY)
class FakeServerWriteGateTests(SimpleTestCase):
    def setUp(self):
        self.settings = VelociraptorClientSettings(
            call_deadline_seconds=5.0,
            read_max_attempts=1,
            read_backoff_seconds=0.01,
        )

    def _loopback(self, server) -> ResolvedEndpoint:
        return ResolvedEndpoint(
            original_host=server.host,
            dial_host=server.host,
            port=server.port,
            checked_addresses=(server.host,),
        )

    def _client(self, server, **kwargs):
        parsed = parse_api_client_yaml(server.api_client_yaml_bytes())
        return VelociraptorClient(
            parsed,
            host=server.host,
            port=server.port,
            block_private=False,
            client_settings=self.settings,
            _test_only_resolved_endpoint=self._loopback(server),
            **kwargs,
        )

    def test_run_query_rejects_write_and_probe_names(self):
        server = start_fake_server()
        self.addCleanup(server.stop)
        client = self._client(server)
        for name in list(WRITE_QUERY_NAMES) + list(PROBE_QUERY_NAMES):
            with self.assertRaises(VelociraptorError) as ctx:
                client.run_query(name)
            self.assertEqual(ctx.exception.kind, VelociraptorErrorKind.QUERY_NOT_ALLOWED)

    def test_run_write_requires_capability_grant(self):
        server = start_fake_server(
            scenario=FakeServerScenario(
                query_rows=default_seed_rows(),
                identity_roles=["investigator", "api"],
            )
        )
        self.addCleanup(server.stop)
        client = self._client(server)
        with self.assertRaises(VelociraptorError):
            client.run_write(
                "collect_client",
                {"ClientId": FAKE_CLIENT_ID, "ArtifactsJson": '["Generic.Client.Info"]'},
                grant=object(),  # type: ignore[arg-type]
            )

    def test_reader_probe_false_investigator_true_failure_unknown(self):
        reader = start_fake_server(
            scenario=FakeServerScenario(
                query_rows=default_seed_rows(),
                identity_roles=["reader", "api"],
            )
        )
        self.addCleanup(reader.stop)
        self.assertEqual(probe_start_collections(self._client(reader)), False)

        investigator = start_fake_server(
            scenario=FakeServerScenario(
                query_rows=default_seed_rows(),
                identity_roles=["investigator", "api"],
            )
        )
        self.addCleanup(investigator.stop)
        self.assertEqual(probe_start_collections(self._client(investigator)), True)

        broken = start_fake_server(scenario=FakeServerScenario(permission_denied=True))
        self.addCleanup(broken.stop)
        # info fails first in full probe; dedicated start probe → unknown on RPC deny
        self.assertEqual(probe_start_collections(self._client(broken)), "unknown")

    def test_probe_live_never_calls_run_write(self):
        server = start_fake_server(
            scenario=FakeServerScenario(
                query_rows=default_seed_rows(),
                identity_roles=["reader", "api"],
            )
        )
        self.addCleanup(server.stop)
        client = self._client(server)
        with patch.object(client, "run_write", wraps=client.run_write) as spy:
            result = probe_live_capabilities(client, api_client_name="fe-test")
            spy.assert_not_called()
        self.assertTrue(result["ok"])
        self.assertIs(result["start_collections"], False)


@override_settings(INTEGRATION_CREDENTIALS_KEY=_VR_TEST_KEY)
class WriteGateDbTests(TestCase):
    def setUp(self):
        cache.clear()
        self.organization = Organization.objects.create(name="Contoso", folder_path="org_contoso")
        self.member = _make_member("vr_wg_member", self.organization)
        self.system = System.objects.create(
            organization=self.organization,
            name="WS-01",
            folder_path="ws01_vr_wg",
            system_metadata={"velociraptor": {"client_id": FAKE_CLIENT_ID}},
        )
        # Placeholder encrypted blob; tests that dial overwrite with real fake-server YAML.
        self.integration = OrganizationVelociraptorIntegration.objects.create(
            organization=self.organization,
            server_address="127.0.0.1",
            api_port=8001,
            api_client_name="fe-test",
            api_client_yaml_encrypted=encrypt_secret(
                "name: fe-test\nca_certificate: |\n  x\nclient_cert: |\n  x\n"
                "client_private_key: |\n  x\napi_connection_string: 127.0.0.1:8001\n"
            ),
            capabilities_snapshot={"ok": True, "start_collections": False},
        )
        self.api = APIClient()
        self.base = f"/api/organizations/{self.organization.id}/integrations/velociraptor"

    def test_require_start_collections_false_raises_without_dial(self):
        with patch(
            "processor.edr_connectors.velociraptor.client.VelociraptorClient._open_channel"
        ) as dial:
            with self.assertRaises(VelociraptorError) as ctx:
                require_start_collections(self.integration)
            self.assertEqual(ctx.exception.kind, VelociraptorErrorKind.PERMISSION_DENIED)
            self.assertIn("read-only", ctx.exception.plain_message)
            dial.assert_not_called()

        payload = permission_denied_payload(self.integration)
        self.assertEqual(payload["error_kind"], "permission_denied")
        self.assertIn("acl grant fe-test", payload["error"])
        _assert_no_secret_leak(payload["error"])

    def test_require_start_collections_true_returns_grant(self):
        self.integration.capabilities_snapshot = {"start_collections": True}
        self.integration.save(update_fields=["capabilities_snapshot"])
        grant = require_start_collections(self.integration)
        self.assertIsInstance(grant, CapabilityGrant)
        self.assertEqual(grant.integration_id, self.integration.id)

    def test_cancel_flow_requires_job_row(self):
        self.integration.capabilities_snapshot = {"start_collections": True}
        self.integration.save(update_fields=["capabilities_snapshot"])
        grant = require_start_collections(self.integration)
        server = start_fake_server(
            scenario=FakeServerScenario(
                query_rows=default_seed_rows(),
                identity_roles=["investigator", "api"],
            )
        )
        self.addCleanup(server.stop)
        parsed = parse_api_client_yaml(server.api_client_yaml_bytes())
        client = VelociraptorClient(
            parsed,
            host=server.host,
            port=server.port,
            block_private=False,
            client_settings=VelociraptorClientSettings(read_max_attempts=1),
            _test_only_resolved_endpoint=ResolvedEndpoint(
                original_host=server.host,
                dial_host=server.host,
                port=server.port,
                checked_addresses=(server.host,),
            ),
        )
        with self.assertRaises(VelociraptorError) as ctx:
            client.run_write(
                "cancel_flow",
                {"ClientId": FAKE_CLIENT_ID, "FlowId": FAKE_FLOW_ID},
                grant=grant,
            )
        self.assertEqual(ctx.exception.kind, VelociraptorErrorKind.QUERY_NOT_ALLOWED)

        AcquisitionJob.objects.create(
            organization=self.organization,
            system=self.system,
            provider=AcquisitionJob.PROVIDER_VELOCIRAPTOR,
            provenance_client_id=FAKE_CLIENT_ID,
            provenance_flow_id=FAKE_FLOW_ID,
            status=AcquisitionJob.STATUS_RUNNING,
        )
        rows = client.run_write(
            "cancel_flow",
            {"ClientId": FAKE_CLIENT_ID, "FlowId": FAKE_FLOW_ID},
            grant=grant,
        )
        self.assertTrue(rows)

    def test_write_permission_denied_refreshes_cache_without_pausing_sync(self):
        self.integration.retries_paused = False
        self.integration.capabilities_snapshot = {"ok": True, "start_collections": True}
        self.integration.save(update_fields=["retries_paused", "capabilities_snapshot"])
        body = apply_write_permission_denied(self.integration)
        self.integration.refresh_from_db()
        self.assertFalse(self.integration.retries_paused)
        self.assertIs(self.integration.capabilities_snapshot.get("start_collections"), False)
        self.assertEqual(body["error_kind"], "permission_denied")
        _assert_no_secret_leak(str(body))

    def test_recheck_endpoint_audited_and_rate_limited(self):
        server = start_fake_server(
            scenario=FakeServerScenario(
                query_rows=default_seed_rows(),
                identity_roles=["reader", "api"],
            )
        )
        self.addCleanup(server.stop)
        self.integration.api_client_yaml_encrypted = encrypt_secret(
            server.api_client_yaml_bytes().decode("utf-8")
        )
        self.integration.server_address = server.host
        self.integration.api_port = server.port
        self.integration.save(
            update_fields=["api_client_yaml_encrypted", "server_address", "api_port"]
        )
        vr_client._test_endpoint_override = ResolvedEndpoint(
            original_host=server.host,
            dial_host=server.host,
            port=server.port,
            checked_addresses=(server.host,),
        )
        self.addCleanup(lambda: setattr(vr_client, "_test_endpoint_override", None))

        self.api.force_authenticate(user=self.member)
        log_capture = io.StringIO()
        handler = logging.StreamHandler(log_capture)
        logging.getLogger("processor.edr_connectors.velociraptor").addHandler(handler)
        try:
            with override_settings(
                REST_FRAMEWORK={
                    "DEFAULT_AUTHENTICATION_CLASSES": [
                        "rest_framework_simplejwt.authentication.JWTAuthentication",
                        "rest_framework.authentication.SessionAuthentication",
                    ],
                    "DEFAULT_PERMISSION_CLASSES": [
                        "rest_framework.permissions.IsAuthenticated",
                    ],
                    "DEFAULT_THROTTLE_RATES": {
                        "velociraptor_test": "30/min",
                        "velociraptor_save": "10/min",
                        "velociraptor_permission_recheck": "1/min",
                    },
                }
            ):
                cache.clear()
                res = self.api.post(f"{self.base}/permissions/recheck/")
                self.assertEqual(res.status_code, 200, res.content)
                body = res.json()
                self.assertIn(body.get("start_collections"), (False, True, "unknown"))
                self.assertEqual(
                    CollectionAuditEvent.objects.filter(
                        organization=self.organization,
                        event_type="capability_recheck",
                    ).count(),
                    1,
                )
                _assert_no_secret_leak(res.content.decode("utf-8", errors="replace"))
                _assert_no_secret_leak(log_capture.getvalue())

                res2 = self.api.post(f"{self.base}/permissions/recheck/")
                self.assertEqual(res2.status_code, 429, res2.content)
        finally:
            logging.getLogger("processor.edr_connectors.velociraptor").removeHandler(handler)

    def test_read_paths_never_call_run_write(self):
        """Test, verify, probe, sync, alert import, collection import never call run_write."""
        from processor.edr_connectors.velociraptor import capabilities as caps_mod
        from processor.edr_connectors.velociraptor.collections import list_system_collections
        from processor.velociraptor_alerts import import_velociraptor_alerts
        from processor.velociraptor_sync import sync_velociraptor_agents

        server = start_fake_server(
            scenario=FakeServerScenario(
                query_rows=default_seed_rows(),
                identity_roles=["reader", "api"],
            )
        )
        self.addCleanup(server.stop)
        yaml_text = server.api_client_yaml_bytes().decode("utf-8")
        self.integration.api_client_yaml_encrypted = encrypt_secret(yaml_text)
        self.integration.server_address = server.host
        self.integration.api_port = server.port
        self.integration.save(
            update_fields=["api_client_yaml_encrypted", "server_address", "api_port"]
        )
        vr_client._test_endpoint_override = ResolvedEndpoint(
            original_host=server.host,
            dial_host=server.host,
            port=server.port,
            checked_addresses=(server.host,),
        )
        self.addCleanup(lambda: setattr(vr_client, "_test_endpoint_override", None))

        with patch.object(VelociraptorClient, "run_write", autospec=True) as spy:
            self.api.force_authenticate(user=self.member)
            test_res = self.api.post(
                f"{self.base}/test/",
                {"api_client_yaml": yaml_text},
                format="json",
            )
            self.assertEqual(test_res.status_code, 200, test_res.content)

            verify_res = self.api.post(f"{self.base}/verify/")
            self.assertIn(verify_res.status_code, (200, 400), verify_res.content)

            caps_mod.refresh_and_store_capabilities(self.integration)
            sync_velociraptor_agents(self.organization, self.integration, acquire_lock=False)
            import_velociraptor_alerts(self.organization, self.integration, acquire_lock=False)
            try:
                list_system_collections(
                    case=self.organization,
                    system=self.system,
                    integration=self.integration,
                    client=VelociraptorClient(
                        parse_api_client_yaml(yaml_text.encode("utf-8")),
                        host=server.host,
                        port=server.port,
                        block_private=False,
                        client_settings=VelociraptorClientSettings(read_max_attempts=1),
                        _test_only_resolved_endpoint=ResolvedEndpoint(
                            original_host=server.host,
                            dial_host=server.host,
                            port=server.port,
                            checked_addresses=(server.host,),
                        ),
                    ),
                )
            except Exception:
                pass

            spy.assert_not_called()
            _assert_no_secret_leak(test_res.content.decode("utf-8", errors="replace"))


class SourceHygieneTests(SimpleTestCase):
    def test_write_gate_sources_have_no_pem_literals(self):
        for path in (
            _PKG / "queries_write.py",
            _PKG / "write_gate.py",
            _PKG / "client.py",
            _PKG / "capabilities.py",
        ):
            text = path.read_text(encoding="utf-8")
            _assert_no_secret_leak(text)

    def test_run_write_signature_requires_grant(self):
        sig = inspect.signature(VelociraptorClient.run_write)
        self.assertIn("grant", sig.parameters)
