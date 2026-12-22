"""In-process fake Velociraptor gRPC API with real mTLS (AC 8).

Certificates are generated in the test process and never committed.
Synthetic seed data uses placeholders only (contoso, WS-01).
"""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

import grpc
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from pyvelociraptor import api_pb2, api_pb2_grpc

# Synthetic placeholders only — never real client data.
FAKE_CLIENT_ID = "C.contoso00000001"
FAKE_HOSTNAME = "WS-01"
FAKE_DOMAIN = "contoso"
FAKE_FLOW_ID = "F.CONTOSO0001"


@dataclass
class FakeServerScenario:
    """Controls how the fake server responds."""

    permission_denied: bool = False
    slow_seconds: float = 0.0
    stream_parts: int = 1
    oversized_response_bytes: int = 0
    truncate_stream_after: int | None = None
    vfs_data: bytes = b"contoso-synthetic-upload"
    vfs_files: dict[str, bytes] = field(default_factory=dict)
    query_rows: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    # Synthetic ACL identity for user(whoami()) / write gating.
    identity_name: str = "fe-test"
    identity_roles: list[str] = field(default_factory=lambda: ["reader", "api"])
    # When True, collect_client / cancel_flow abort with PERMISSION_DENIED.
    deny_writes: bool | None = None
    # Last collect_client / cancel_flow env captured for tests (C1).
    last_collect_env: dict[str, str] = field(default_factory=dict)
    last_write_name: str = ""
    collect_call_count: int = 0
    flows_call_count: int = 0


@dataclass(frozen=True)
class GeneratedMtlsMaterial:
    ca_cert_pem: bytes
    ca_key_pem: bytes
    server_cert_pem: bytes
    server_key_pem: bytes
    client_cert_pem: bytes
    client_key_pem: bytes
    client_name: str = "fe-test"
    api_connection_string: str = "127.0.0.1:0"

    def api_client_yaml_dict(self, host: str, port: int) -> dict[str, str]:
        return {
            "name": self.client_name,
            "ca_certificate": self.ca_cert_pem.decode("utf-8"),
            "client_cert": self.client_cert_pem.decode("utf-8"),
            "client_private_key": self.client_key_pem.decode("utf-8"),
            "api_connection_string": f"{host}:{port}",
        }

    def api_client_yaml_bytes(self, host: str, port: int) -> bytes:
        import yaml

        return yaml.safe_dump(self.api_client_yaml_dict(host, port)).encode("utf-8")


def generate_mtls_material(
    *,
    client_not_after: datetime | None = None,
    server_cn: str = "VelociraptorServer",
    client_cn: str = "fe-test",
) -> GeneratedMtlsMaterial:
    """Create a throwaway CA, server cert, and client cert in memory."""
    now = datetime.now(timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fe-test-ca")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, server_cn)])
    server_cert = (
        x509.CertificateBuilder()
        .subject_name(server_name)
        .issuer_name(ca_name)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(server_cn)]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    client_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    client_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, client_cn)])
    client_expiry = client_not_after or (now + timedelta(days=365))
    client_not_before = min(now - timedelta(days=2), client_expiry - timedelta(minutes=1))
    client_cert = (
        x509.CertificateBuilder()
        .subject_name(client_name)
        .issuer_name(ca_name)
        .public_key(client_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(client_not_before)
        .not_valid_after(client_expiry)
        .sign(ca_key, hashes.SHA256())
    )

    return GeneratedMtlsMaterial(
        ca_cert_pem=_cert_pem(ca_cert),
        ca_key_pem=_key_pem(ca_key),
        server_cert_pem=_cert_pem(server_cert),
        server_key_pem=_key_pem(server_key),
        client_cert_pem=_cert_pem(client_cert),
        client_key_pem=_key_pem(client_key),
        client_name=client_cn,
    )


def default_seed_rows() -> dict[str, list[dict[str, Any]]]:
    return {
        "info": [{"Name": "velociraptor", "Version": "0.0.0-test", "Org": FAKE_DOMAIN}],
        "clients": [
            {
                "client_id": FAKE_CLIENT_ID,
                "os_info": {"hostname": FAKE_HOSTNAME, "system": "windows"},
                "last_seen_at": 1_700_000_000,
                "labels": ["contoso-lab"],
            }
        ],
        "alerts_source": [
            {
                "client_id": FAKE_CLIENT_ID,
                "name": "contoso-synthetic-alert",
                "timestamp": 1_700_000_100,
                "artifact": "Server.Internal.Alerts",
                "event_data": {"note": "synthetic"},
                "flow_id": FAKE_FLOW_ID,
                "actioned": False,
            },
            {
                "client_id": "",
                "name": "contoso-server-alert",
                "timestamp": 1_700_000_200,
                "artifact": "Server.Internal.Alerts",
                "event_data": {"scope": "server"},
                "flow_id": "F.CONTOSO-SRV1",
                "actioned": True,
            },
        ],
        "flows": [
            {
                "session_id": FAKE_FLOW_ID,
                "client_id": FAKE_CLIENT_ID,
                "state": "FINISHED",
                "artifacts_with_results": ["Windows.KapeFiles.Targets"],
                "request": {
                    "creator": "contoso.analyst",
                    "artifacts": ["Windows.KapeFiles.Targets"],
                },
                "create_time": 1_700_000_000,
                "start_time": 1_700_000_000,
                "active_time": 1_700_000_100,
                "total_uploaded_files": 1,
                "total_uploaded_bytes": 24,
            }
        ],
        "uploads": [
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
                "Size": 24,
            }
        ],
        "artifact_defs": [
            {"name": "Generic.Collectors.File"},
            {"name": "Windows.KapeFiles.Targets"},
        ],
        "collect_client": [
            {
                "flow_id": "F.CONTOSO-NEW1",
                "client_id": FAKE_CLIENT_ID,
                "status": "RUNNING",
            }
        ],
        "cancel_flow": [{"flow_id": FAKE_FLOW_ID, "cancelled": True}],
    }


class FakeVelociraptorServicer(api_pb2_grpc.APIServicer):
    def __init__(self, scenario: FakeServerScenario | None = None):
        self.scenario = scenario or FakeServerScenario(query_rows=default_seed_rows())
        if not self.scenario.query_rows:
            self.scenario.query_rows = default_seed_rows()

    def _writes_denied(self) -> bool:
        if self.scenario.deny_writes is not None:
            return bool(self.scenario.deny_writes)
        roles = {str(r).lower() for r in (self.scenario.identity_roles or [])}
        return "investigator" not in roles

    def Query(self, request, context):  # noqa: N802 — gRPC API
        if self.scenario.permission_denied:
            context.abort(grpc.StatusCode.PERMISSION_DENIED, "missing role")
            return
        if self.scenario.slow_seconds > 0:
            time.sleep(self.scenario.slow_seconds)

        vql = ""
        if request.Query:
            vql = request.Query[0].VQL or ""
        env = {item.key: item.value for item in (request.env or [])}
        lowered = vql.lower()
        if ("collect_client(" in lowered or "cancel_flow(" in lowered) and self._writes_denied():
            context.abort(grpc.StatusCode.PERMISSION_DENIED, "missing COLLECT_CLIENT")
            return
        rows = self._rows_for_vql(vql, env)

        if self.scenario.oversized_response_bytes > 0:
            pad = "x" * self.scenario.oversized_response_bytes
            rows = [{"pad": pad}]

        parts = max(1, self.scenario.stream_parts)
        chunk_size = max(1, (len(rows) + parts - 1) // parts) if rows else 1
        emitted = 0
        for part_idx in range(parts):
            if (
                self.scenario.truncate_stream_after is not None
                and emitted >= self.scenario.truncate_stream_after
            ):
                context.abort(grpc.StatusCode.UNAVAILABLE, "truncated stream")
                return
            start = part_idx * chunk_size
            chunk = rows[start : start + chunk_size]
            if not chunk and part_idx > 0:
                break
            yield api_pb2.VQLResponse(
                Response=json.dumps(chunk),
                total_rows=len(rows),
                part=part_idx,
            )
            emitted += 1

    def VFSGetBuffer(self, request, context):  # noqa: N802
        if self.scenario.permission_denied:
            context.abort(grpc.StatusCode.PERMISSION_DENIED, "missing role")
            return api_pb2.VFSFileBuffer()
        data = self.scenario.vfs_data
        key = "/".join(str(part) for part in request.components)
        if key in self.scenario.vfs_files:
            data = self.scenario.vfs_files[key]
        start = int(request.offset or 0)
        length = int(request.length or 0)
        if length <= 0:
            chunk = b""
        else:
            chunk = data[start : start + length]
        return api_pb2.VFSFileBuffer(
            data=chunk,
            offset=start,
            length=len(chunk),
            components=list(request.components),
            client_id=request.client_id,
            org_id=request.org_id,
        )

    def _rows_for_vql(self, vql: str, env: dict[str, str] | None = None) -> list[dict[str, Any]]:
        lowered = vql.lower()
        mapping = self.scenario.query_rows
        env = env or {}
        if "from info()" in lowered:
            return list(mapping.get("info", []))
        if "from clients(" in lowered:
            return list(mapping.get("clients", []))
        if "from source(" in lowered:
            return list(mapping.get("alerts_source", []))
        if "from flows(" in lowered:
            self.scenario.flows_call_count += 1
            rows = list(mapping.get("flows", []))
            client_id = env.get("ClientId") or ""
            if client_id:
                rows = [
                    row
                    for row in rows
                    if str(row.get("client_id") or row.get("ClientId") or "") == client_id
                ]
            return rows
        if "from uploads(" in lowered:
            rows = list(mapping.get("uploads", []))
            client_id = env.get("ClientId") or ""
            flow_id = env.get("FlowId") or ""
            if client_id:
                rows = [
                    row
                    for row in rows
                    if str(row.get("ClientId") or row.get("client_id") or "") == client_id
                ]
            if flow_id:
                rows = [
                    row
                    for row in rows
                    if str(row.get("FlowId") or row.get("flow_id") or "") == flow_id
                ]
            return rows
        if "from user(" in lowered or "user(user=whoami()" in lowered:
            if "self_user" in mapping:
                return list(mapping["self_user"])
            return [
                {
                    "name": self.scenario.identity_name,
                    "roles": list(self.scenario.identity_roles),
                }
            ]
        if "artifact_definitions(" in lowered:
            return list(mapping.get("artifact_defs", []))
        if "collect_client(" in lowered:
            self.scenario.last_write_name = "collect_client"
            self.scenario.last_collect_env = dict(env)
            self.scenario.collect_call_count += 1
            rows = list(mapping.get("collect_client", []))
            # Echo client_id from env when present so start tests can assert provenance.
            client_id = env.get("ClientId") or ""
            if client_id and rows:
                patched = []
                for row in rows:
                    if isinstance(row, dict):
                        updated = dict(row)
                        updated.setdefault("client_id", client_id)
                        patched.append(updated)
                    else:
                        patched.append(row)
                return patched
            return rows
        if "cancel_flow(" in lowered:
            self.scenario.last_write_name = "cancel_flow"
            self.scenario.last_collect_env = dict(env)
            return list(mapping.get("cancel_flow", []))
        return []


@dataclass
class FakeVelociraptorServer:
    host: str
    port: int
    material: GeneratedMtlsMaterial
    scenario: FakeServerScenario
    _server: grpc.Server | None = field(default=None, repr=False)
    _thread: threading.Thread | None = field(default=None, repr=False)

    @property
    def address(self) -> str:
        return f"{self.host}:{self.port}"

    def api_client_yaml_bytes(self) -> bytes:
        return self.material.api_client_yaml_bytes(self.host, self.port)

    def stop(self, grace: float = 0.5) -> None:
        if self._server is not None:
            self._server.stop(grace)
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


def start_fake_server(
    *,
    material: GeneratedMtlsMaterial | None = None,
    scenario: FakeServerScenario | None = None,
    require_client_cert: bool = True,
    alternate_ca_for_server: GeneratedMtlsMaterial | None = None,
) -> FakeVelociraptorServer:
    """Start a mutual-TLS gRPC server on an ephemeral port."""
    material = material or generate_mtls_material()
    scenario = scenario or FakeServerScenario(query_rows=default_seed_rows())

    server_material = alternate_ca_for_server or material
    server_creds = grpc.ssl_server_credentials(
        [(server_material.server_key_pem, server_material.server_cert_pem)],
        root_certificates=material.ca_cert_pem if require_client_cert else None,
        require_client_auth=require_client_cert,
    )

    server = grpc.server(
        thread_pool=_thread_pool(),
        options=(
            ("grpc.max_send_message_length", 32 * 1024 * 1024),
            ("grpc.max_receive_message_length", 32 * 1024 * 1024),
        ),
    )
    api_pb2_grpc.add_APIServicer_to_server(FakeVelociraptorServicer(scenario), server)
    bound_port = server.add_secure_port("127.0.0.1:0", server_creds)
    if bound_port == 0:
        raise RuntimeError("Failed to bind fake Velociraptor server")

    server.start()
    return FakeVelociraptorServer(
        host="127.0.0.1",
        port=bound_port,
        material=material,
        scenario=scenario,
        _server=server,
        _thread=None,
    )


def _thread_pool():
    from concurrent.futures import ThreadPoolExecutor

    return ThreadPoolExecutor(max_workers=4)


def _cert_pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _key_pem(key: rsa.RSAPrivateKey) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
