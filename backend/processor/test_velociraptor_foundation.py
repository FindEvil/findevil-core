"""Unit tests for Velociraptor foundation (issue #421, ACs 1-8)."""

from __future__ import annotations

import ipaddress
import os
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

import grpc
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from django.test import SimpleTestCase, override_settings

from processor.edr_connectors.velociraptor import (
    VelociraptorClient,
    VelociraptorClientSettings,
    VelociraptorError,
    VelociraptorErrorKind,
    normalize_org_id,
    parse_api_client_yaml,
    resolve_and_check_endpoint,
)
from processor.edr_connectors.velociraptor.address_policy import (
    AddressPolicyError,
    ResolvedEndpoint,
    block_private_networks_enabled,
)
from processor.edr_connectors.velociraptor.config import MAX_YAML_BYTES
from processor.edr_connectors.velociraptor.fake_server import (
    FAKE_CLIENT_ID,
    FAKE_HOSTNAME,
    FakeServerScenario,
    generate_mtls_material,
    start_fake_server,
)
from processor.edr_connectors.velociraptor.queries import (
    ALLOWED_QUERIES,
    FORBIDDEN_WRITE_PLUGINS,
)


def _password_protected_key_pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.BestAvailableEncryption(b"secret"),
    ).decode("utf-8")


class ConfigParserTests(SimpleTestCase):
    def test_parses_generated_yaml_in_memory(self):
        material = generate_mtls_material()
        raw = material.api_client_yaml_bytes("vr.example.com", 8001)
        parsed = parse_api_client_yaml(raw)
        self.assertEqual(parsed.name, "fe-test")
        self.assertIn("BEGIN CERTIFICATE", parsed.ca_certificate)
        self.assertFalse(parsed.client_cert_expires_soon)

    def test_rejects_oversized_yaml(self):
        from processor.edr_connectors.velociraptor.config import YAML_TOO_LARGE_MESSAGE

        blob = b"a: " + (b"x" * (MAX_YAML_BYTES + 10))
        with self.assertRaises(VelociraptorError) as ctx:
            parse_api_client_yaml(blob)
        self.assertEqual(ctx.exception.kind, VelociraptorErrorKind.INVALID_CONFIG)
        self.assertEqual(str(ctx.exception), YAML_TOO_LARGE_MESSAGE)

    def test_rejects_missing_fields(self):
        with self.assertRaises(VelociraptorError):
            parse_api_client_yaml(b"name: only\n")

    def test_rejects_password_protected_key(self):
        material = generate_mtls_material()
        data = material.api_client_yaml_dict("vr.example.com", 8001)
        data["client_private_key"] = _password_protected_key_pem()
        with self.assertRaises(VelociraptorError) as ctx:
            parse_api_client_yaml(yaml.safe_dump(data).encode("utf-8"))
        self.assertIn("Password-protected", str(ctx.exception))

    def test_rejects_expired_client_cert(self):
        material = generate_mtls_material(
            client_not_after=datetime.now(timezone.utc) - timedelta(days=1)
        )
        with self.assertRaises(VelociraptorError) as ctx:
            parse_api_client_yaml(material.api_client_yaml_bytes("vr.example.com", 8001))
        self.assertEqual(ctx.exception.kind, VelociraptorErrorKind.CERTIFICATE_EXPIRED)

    def test_warns_when_cert_expires_within_30_days(self):
        material = generate_mtls_material(
            client_not_after=datetime.now(timezone.utc) + timedelta(days=10)
        )
        parsed = parse_api_client_yaml(material.api_client_yaml_bytes("vr.example.com", 8001))
        self.assertTrue(parsed.client_cert_expires_soon)

    def test_never_imports_upstream_on_disk_config_loader(self):
        import processor.edr_connectors.velociraptor.client as client_mod
        import processor.edr_connectors.velociraptor.config as config_mod

        for mod in (config_mod, client_mod):
            source = open(mod.__file__, encoding="utf-8").read()
            self.assertNotIn("pyvelociraptor.LoadConfigFile", source)
            self.assertNotIn("LoadConfigFile(", source)
            self.assertNotRegex(source, r"from pyvelociraptor import[^\n]*LoadConfigFile")


class OrgIdTests(SimpleTestCase):
    def test_blank_is_default(self):
        self.assertEqual(normalize_org_id(""), "")
        self.assertEqual(normalize_org_id(None), "")
        self.assertEqual(normalize_org_id("  "), "")

    def test_accepts_safe_chars(self):
        self.assertEqual(normalize_org_id("Org_ID-1.2"), "Org_ID-1.2")

    def test_rejects_bad_chars_and_length(self):
        with self.assertRaises(VelociraptorError):
            normalize_org_id("bad/id")
        with self.assertRaises(VelociraptorError):
            normalize_org_id("x" * 65)


class AddressPolicyTests(SimpleTestCase):
    def test_unset_env_means_blocking_on(self):
        self.assertTrue(block_private_networks_enabled(env={}))

    def test_public_ip_allowed_with_blocking_on_and_off(self):
        for blocking in (True, False):
            ep = resolve_and_check_endpoint(
                "8.8.8.8",
                8001,
                block_private=blocking,
                resolver=lambda h, p: ["8.8.8.8"],
            )
            self.assertEqual(ep.dial_host, "8.8.8.8")
            self.assertEqual(ep.dial_target, "8.8.8.8:8001")

    def test_private_ip_allowed_when_blocking_off(self):
        ep = resolve_and_check_endpoint("10.0.0.5", 8001, block_private=False)
        self.assertEqual(ep.dial_host, "10.0.0.5")

    def test_private_ip_refused_when_blocking_on(self):
        with self.assertRaises(AddressPolicyError):
            resolve_and_check_endpoint("10.0.0.5", 8001, block_private=True)

    def test_host_docker_internal_gateway_allowed_when_blocking_off(self):
        for gateway in ("172.17.0.1", "192.168.65.254"):
            ep = resolve_and_check_endpoint(
                "host.docker.internal",
                8001,
                block_private=False,
                resolver=lambda h, p, g=gateway: [g],
            )
            self.assertEqual(ep.dial_host, gateway)

    def test_name_resolving_to_blocked_ip_refused(self):
        with self.assertRaises(AddressPolicyError):
            resolve_and_check_endpoint(
                "meta.example",
                8001,
                block_private=True,
                resolver=lambda h, p: ["169.254.169.254"],
            )

    def test_mixed_good_and_bad_ips_refused(self):
        with self.assertRaises(AddressPolicyError):
            resolve_and_check_endpoint(
                "mixed.example",
                8001,
                block_private=True,
                resolver=lambda h, p: ["8.8.8.8", "10.0.0.1"],
            )

    def test_refused_classes(self):
        cases = [
            ("127.0.0.1", False),
            ("169.254.1.1", False),
            ("0.0.0.0", False),
            ("224.0.0.1", False),
            ("240.0.0.1", False),
            ("::1", False),
            ("fe80::1", False),
        ]
        for addr, blocking in cases:
            with self.subTest(addr=addr):
                with self.assertRaises(AddressPolicyError):
                    resolve_and_check_endpoint(addr, 8001, block_private=blocking)

    def test_bad_ports_refused(self):
        for port in (0, -1, 65536):
            with self.assertRaises(AddressPolicyError):
                resolve_and_check_endpoint("8.8.8.8", port, block_private=True)

    def test_embedded_ipv4_forms(self):
        # IPv4-mapped loopback / private must be refused.
        mapped_loop = str(ipaddress.IPv6Address("::ffff:127.0.0.1"))
        mapped_priv = str(ipaddress.IPv6Address("::ffff:10.0.0.1"))
        nat64_priv = str(ipaddress.IPv6Address("64:ff9b::10.0.0.1"))
        sixto4_priv = str(ipaddress.IPv6Address("2002:0a00:0001::"))
        # Teredo encoding of 10.0.0.1 (XOR 0xffffffff on last 4 bytes).
        teredo_raw = bytearray(ipaddress.IPv6Address("2001::").packed)
        teredo_raw[12:] = (int(ipaddress.IPv4Address("10.0.0.1")) ^ 0xFFFFFFFF).to_bytes(4, "big")
        teredo_priv = str(ipaddress.IPv6Address(bytes(teredo_raw)))
        compatible_priv = str(ipaddress.IPv6Address("::10.0.0.1"))

        for addr in (
            mapped_loop,
            mapped_priv,
            nat64_priv,
            sixto4_priv,
            teredo_priv,
            compatible_priv,
        ):
            with self.subTest(addr=addr):
                with self.assertRaises(AddressPolicyError):
                    resolve_and_check_endpoint(addr, 8001, block_private=True)

        # Public mapped IPv4 is allowed.
        mapped_pub = str(ipaddress.IPv6Address("::ffff:8.8.8.8"))
        ep = resolve_and_check_endpoint(mapped_pub, 8001, block_private=True)
        self.assertEqual(ep.dial_host, mapped_pub)

    def test_cgnat_treated_as_private(self):
        with self.assertRaises(AddressPolicyError):
            resolve_and_check_endpoint("100.64.1.1", 8001, block_private=True)
        ep = resolve_and_check_endpoint("100.64.1.1", 8001, block_private=False)
        self.assertEqual(ep.dial_host, "100.64.1.1")

    def test_allowlist_permits_private_when_blocking_on(self):
        ep = resolve_and_check_endpoint(
            "10.1.2.3",
            8001,
            block_private=True,
            allowlist=(ipaddress.ip_network("10.0.0.0/8"),),
        )
        self.assertEqual(ep.dial_host, "10.1.2.3")


class AllowlistTests(SimpleTestCase):
    def test_allowlist_has_no_write_plugins(self):
        blob = "\n".join(ALLOWED_QUERIES.values()).lower()
        for plugin in FORBIDDEN_WRITE_PLUGINS:
            token = f"{plugin.lower()}("
            self.assertNotIn(token, blob, msg=plugin)

    def test_wrapper_rejects_free_form_query_text(self):
        material = generate_mtls_material()
        parsed = parse_api_client_yaml(material.api_client_yaml_bytes("8.8.8.8", 8001))
        client = VelociraptorClient(
            parsed,
            host="8.8.8.8",
            port=8001,
            block_private=False,
            client_settings=VelociraptorClientSettings(read_max_attempts=1),
        )
        with self.assertRaises(VelociraptorError) as ctx:
            client.run_query("SELECT * FROM info()")
        self.assertEqual(ctx.exception.kind, VelociraptorErrorKind.QUERY_NOT_ALLOWED)

        with self.assertRaises(VelociraptorError):
            client.run_query("collect_client")


class FakeServerClientTests(SimpleTestCase):
    def setUp(self):
        self.server = start_fake_server()
        self.addCleanup(self.server.stop)
        self.parsed = parse_api_client_yaml(self.server.api_client_yaml_bytes())
        self.settings = VelociraptorClientSettings(
            call_deadline_seconds=5.0,
            read_max_attempts=2,
            read_backoff_seconds=0.05,
        )

    def _loopback_endpoint(self) -> ResolvedEndpoint:
        # Loopback is always refused by the address policy (AC 3). Tests dial the
        # in-process fake server via a prebuilt endpoint after policy checks in
        # production paths.
        return ResolvedEndpoint(
            original_host=self.server.host,
            dial_host=self.server.host,
            port=self.server.port,
            checked_addresses=(self.server.host,),
        )

    def _client(self, **kwargs):
        kwargs.setdefault("_test_only_resolved_endpoint", self._loopback_endpoint())
        return VelociraptorClient(
            self.parsed,
            host=self.server.host,
            port=self.server.port,
            block_private=False,
            client_settings=self.settings,
            **kwargs,
        )

    def test_good_path_info_and_clients(self):
        client = self._client()
        info = client.run_query("info")
        self.assertEqual(info[0]["Version"], "0.0.0-test")
        clients = client.run_query("clients")
        self.assertEqual(clients[0]["client_id"], FAKE_CLIENT_ID)
        self.assertEqual(clients[0]["os_info"]["hostname"], FAKE_HOSTNAME)

    def test_vfs_get_buffer(self):
        client = self._client()
        data = client.vfs_get_buffer(components=["a", "b"], offset=0, length=64)
        self.assertTrue(data.startswith(b"contoso-synthetic"))

    def test_permission_denied(self):
        self.server.stop()
        self.server = start_fake_server(
            material=generate_mtls_material(),
            scenario=FakeServerScenario(permission_denied=True),
        )
        self.addCleanup(self.server.stop)
        self.parsed = parse_api_client_yaml(self.server.api_client_yaml_bytes())
        client = self._client()
        with self.assertRaises(VelociraptorError) as ctx:
            client.run_query("info")
        self.assertEqual(ctx.exception.kind, VelociraptorErrorKind.PERMISSION_DENIED)

    def test_wrong_ca_rejected(self):
        self.server.stop()
        server_mat = generate_mtls_material()
        client_mat = generate_mtls_material()
        self.server = start_fake_server(material=server_mat, require_client_cert=False)
        self.addCleanup(self.server.stop)
        parsed = parse_api_client_yaml(
            client_mat.api_client_yaml_bytes(self.server.host, self.server.port)
        )
        client = VelociraptorClient(
            parsed,
            host=self.server.host,
            port=self.server.port,
            block_private=False,
            client_settings=VelociraptorClientSettings(
                connect_timeout_seconds=5.0,
                read_max_attempts=1,
            ),
            _test_only_resolved_endpoint=self._loopback_endpoint(),
        )
        with self.assertRaises(VelociraptorError) as ctx:
            client.run_query("info")
        self.assertEqual(ctx.exception.kind, VelociraptorErrorKind.CERTIFICATE_REJECTED)

    def test_missing_client_cert(self):
        self.server.stop()
        material = generate_mtls_material()
        self.server = start_fake_server(material=material, require_client_cert=True)
        self.addCleanup(self.server.stop)
        # Build channel credentials with empty client key/cert.
        parsed = parse_api_client_yaml(self.server.api_client_yaml_bytes())

        def bad_channel(target, creds, options=None):
            # Replace creds with server-only trust (no client identity).
            server_only = grpc.ssl_channel_credentials(
                root_certificates=parsed.ca_certificate.encode("utf-8")
            )
            return grpc.secure_channel(target, server_only, options=options)

        client = VelociraptorClient(
            parsed,
            host=self.server.host,
            port=self.server.port,
            block_private=False,
            client_settings=VelociraptorClientSettings(read_max_attempts=1),
            channel_factory=bad_channel,
            _test_only_resolved_endpoint=self._loopback_endpoint(),
        )
        with self.assertRaises(VelociraptorError):
            client.run_query("info")

    def test_expired_client_cert_handshake_rejected(self):
        """Channel open refuses an expired client cert before dial (beyond parse-time)."""
        self.server.stop()
        material = generate_mtls_material(
            client_not_after=datetime.now(timezone.utc) - timedelta(days=1)
        )
        self.server = start_fake_server(material=material, require_client_cert=True)
        self.addCleanup(self.server.stop)
        # Bypass parse_api_client_yaml expiry refuse so we exercise open-time refusal.
        from processor.edr_connectors.velociraptor.config import ParsedApiClientConfig

        parsed = ParsedApiClientConfig(
            name=material.client_name,
            ca_certificate=material.ca_cert_pem.decode("utf-8"),
            client_cert=material.client_cert_pem.decode("utf-8"),
            client_private_key=material.client_key_pem.decode("utf-8"),
            api_connection_string=f"{self.server.host}:{self.server.port}",
            client_cert_not_after=datetime.now(timezone.utc) - timedelta(days=1),
            client_cert_expires_soon=False,
            raw={},
        )
        client = VelociraptorClient(
            parsed,
            host=self.server.host,
            port=self.server.port,
            block_private=False,
            client_settings=VelociraptorClientSettings(
                connect_timeout_seconds=5.0,
                read_max_attempts=1,
            ),
            _test_only_resolved_endpoint=self._loopback_endpoint(),
        )
        with self.assertRaises(VelociraptorError) as ctx:
            client.run_query("info")
        # Client refuses expired certs on every channel open (AC 2), before dial.
        self.assertEqual(ctx.exception.kind, VelociraptorErrorKind.CERTIFICATE_EXPIRED)

    def test_slow_times_out(self):
        self.server.stop()
        self.server = start_fake_server(
            scenario=FakeServerScenario(slow_seconds=2.0),
        )
        self.addCleanup(self.server.stop)
        self.parsed = parse_api_client_yaml(self.server.api_client_yaml_bytes())
        client = VelociraptorClient(
            self.parsed,
            host=self.server.host,
            port=self.server.port,
            block_private=False,
            client_settings=VelociraptorClientSettings(
                call_deadline_seconds=0.2,
                read_max_attempts=1,
            ),
            _test_only_resolved_endpoint=self._loopback_endpoint(),
        )
        with self.assertRaises(VelociraptorError) as ctx:
            client.run_query("info")
        self.assertEqual(ctx.exception.kind, VelociraptorErrorKind.TIMED_OUT)

    def test_streamed_parts(self):
        self.server.stop()
        self.server = start_fake_server(
            scenario=FakeServerScenario(
                stream_parts=3,
                query_rows={
                    "info": [{"n": 1}, {"n": 2}, {"n": 3}],
                },
            ),
        )
        self.addCleanup(self.server.stop)
        self.parsed = parse_api_client_yaml(self.server.api_client_yaml_bytes())
        rows = self._client().run_query("info")
        self.assertEqual([r["n"] for r in rows], [1, 2, 3])

    def test_truncated_stream(self):
        self.server.stop()
        self.server = start_fake_server(
            scenario=FakeServerScenario(
                stream_parts=3,
                truncate_stream_after=1,
                query_rows={"info": [{"n": 1}, {"n": 2}, {"n": 3}]},
            ),
        )
        self.addCleanup(self.server.stop)
        self.parsed = parse_api_client_yaml(self.server.api_client_yaml_bytes())
        with self.assertRaises(VelociraptorError) as ctx:
            self._client().run_query("info")
        self.assertIn(
            ctx.exception.kind,
            {VelociraptorErrorKind.CANNOT_REACH, VelociraptorErrorKind.UNKNOWN_RESPONSE},
        )

    def test_oversized_response_hits_message_limit(self):
        self.server.stop()
        self.server = start_fake_server(
            scenario=FakeServerScenario(oversized_response_bytes=2_000_000),
        )
        self.addCleanup(self.server.stop)
        self.parsed = parse_api_client_yaml(self.server.api_client_yaml_bytes())
        client = VelociraptorClient(
            self.parsed,
            host=self.server.host,
            port=self.server.port,
            block_private=False,
            client_settings=VelociraptorClientSettings(
                max_receive_message_bytes=64 * 1024,
                read_max_attempts=1,
            ),
            _test_only_resolved_endpoint=self._loopback_endpoint(),
        )
        with self.assertRaises(VelociraptorError):
            client.run_query("info")

    def test_proxy_env_does_not_change_dialed_ip(self):
        recorded: list[str] = []
        real_factory = grpc.secure_channel

        def wrapping_factory(target, creds, options=None):
            recorded.append(target)
            return real_factory(target, creds, options=options)

        with mock.patch.dict(
            os.environ,
            {"https_proxy": "http://127.0.0.1:9", "HTTP_PROXY": "http://127.0.0.1:9"},
        ):
            client = VelociraptorClient(
                self.parsed,
                host=self.server.host,
                port=self.server.port,
                block_private=False,
                client_settings=self.settings,
                channel_factory=wrapping_factory,
                _test_only_resolved_endpoint=self._loopback_endpoint(),
            )
            client.run_query("info")
        self.assertEqual(recorded, [f"{self.server.host}:{self.server.port}"])
        # Channel options must disable HTTP proxy.
        # Re-open and inspect options via a spy.
        seen_options = []

        def spy(target, creds, options=None):
            seen_options.append(options)
            return real_factory(target, creds, options=options)

        client = VelociraptorClient(
            self.parsed,
            host=self.server.host,
            port=self.server.port,
            block_private=False,
            client_settings=self.settings,
            channel_factory=spy,
            _test_only_resolved_endpoint=self._loopback_endpoint(),
        )
        client.run_query("info")
        flat = dict(seen_options[0])
        self.assertEqual(flat.get("grpc.enable_http_proxy"), 0)
        self.assertEqual(flat.get("grpc.ssl_target_name_override"), "VelociraptorServer")


class ChannelOpenPolicyTests(SimpleTestCase):
    def test_resolver_consulted_again_on_second_channel_open(self):
        batches = [["8.8.8.8"], ["1.1.1.1"]]
        calls: list[int] = []

        def resolver(host: str, port: int):
            calls.append(1)
            return batches[len(calls) - 1]

        material = generate_mtls_material()
        parsed = parse_api_client_yaml(material.api_client_yaml_bytes("vr.example.com", 8001))
        targets: list[str] = []

        def factory(target, creds, options=None):
            targets.append(target)
            return mock.MagicMock()

        client = VelociraptorClient(
            parsed,
            host="vr.example.com",
            port=8001,
            block_private=False,
            resolver=resolver,
            channel_factory=factory,
            client_settings=VelociraptorClientSettings(read_max_attempts=1),
        )
        with mock.patch.object(VelociraptorClient, "_wait_until_ready"):
            client._open_channel()
            client._open_channel()
        self.assertEqual(len(calls), 2)
        self.assertEqual(targets, ["8.8.8.8:8001", "1.1.1.1:8001"])

    def test_connect_timeout_on_blackhole_dial(self):
        # TEST-NET-1 is non-routable; with blocking off the policy allows it.
        material = generate_mtls_material()
        parsed = parse_api_client_yaml(material.api_client_yaml_bytes("192.0.2.1", 8001))
        client = VelociraptorClient(
            parsed,
            host="192.0.2.1",
            port=8001,
            block_private=False,
            client_settings=VelociraptorClientSettings(
                connect_timeout_seconds=1.0,
                read_max_attempts=1,
            ),
        )
        started = time.monotonic()
        with self.assertRaises(VelociraptorError) as ctx:
            client.run_query("info")
        elapsed = time.monotonic() - started
        self.assertIn(
            ctx.exception.kind,
            {VelociraptorErrorKind.TIMED_OUT, VelociraptorErrorKind.CANNOT_REACH},
        )
        self.assertLess(elapsed, 3.0)
        self.assertGreaterEqual(elapsed, 0.5)


class SettingsDefaultTests(SimpleTestCase):
    @override_settings()
    def test_django_setting_defaults_block_private_true(self):
        from django.conf import settings as dj_settings

        # settings module evaluates at import; check the helper default.
        self.assertTrue(block_private_networks_enabled(env={}))
        self.assertTrue(getattr(dj_settings, "VELOCIRAPTOR_BLOCK_PRIVATE_NETWORKS"))

    @override_settings(VELOCIRAPTOR_BLOCK_PRIVATE_NETWORKS=False)
    def test_block_private_reads_django_settings(self):
        self.assertFalse(block_private_networks_enabled())


if __name__ == "__main__":
    unittest.main()
