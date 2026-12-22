"""Velociraptor gRPC client: allowlisted reads, gated writes, probes (ADR 0019)."""

from __future__ import annotations

import json
import logging
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Iterator, Mapping, Sequence

import grpc
from django.conf import settings
from pyvelociraptor import api_pb2, api_pb2_grpc

from .address_policy import ResolvedEndpoint, resolve_and_check_endpoint
from .config import ParsedApiClientConfig
from .errors import VelociraptorError, VelociraptorErrorKind
from .org_id import normalize_org_id
from .queries import ALLOWED_QUERY_NAMES, get_query_vql
from .queries_write import (
    PROBE_QUERY_NAMES,
    WRITE_QUERY_NAMES,
    get_probe_query_vql,
    get_write_query_vql,
)
from .write_gate import CapabilityGrant, assert_cancel_flow_in_job_table

logger = logging.getLogger(__name__)

SSL_TARGET_NAME_OVERRIDE = "VelociraptorServer"

# Test-only: dial a pre-checked endpoint (e.g. in-process fake server on
# loopback). Product code must never set this.
_test_endpoint_override: ResolvedEndpoint | None = None


@dataclass(frozen=True)
class VelociraptorClientSettings:
    connect_timeout_seconds: float = 20.0
    call_deadline_seconds: float = 120.0
    max_receive_message_bytes: int = 16 * 1024 * 1024
    max_send_message_bytes: int = 4 * 1024 * 1024
    read_max_attempts: int = 3
    read_backoff_seconds: float = 0.5

    @classmethod
    def from_django_settings(cls) -> VelociraptorClientSettings:
        return cls(
            connect_timeout_seconds=float(
                getattr(settings, "VELOCIRAPTOR_CONNECT_TIMEOUT_SECONDS", 20.0)
            ),
            call_deadline_seconds=float(
                getattr(settings, "VELOCIRAPTOR_CALL_DEADLINE_SECONDS", 120.0)
            ),
            max_receive_message_bytes=int(
                getattr(settings, "VELOCIRAPTOR_MAX_RECEIVE_MESSAGE_BYTES", 16 * 1024 * 1024)
            ),
            max_send_message_bytes=int(
                getattr(settings, "VELOCIRAPTOR_MAX_SEND_MESSAGE_BYTES", 4 * 1024 * 1024)
            ),
            read_max_attempts=int(getattr(settings, "VELOCIRAPTOR_READ_MAX_ATTEMPTS", 3)),
            read_backoff_seconds=float(getattr(settings, "VELOCIRAPTOR_READ_BACKOFF_SECONDS", 0.5)),
        )


class VelociraptorClient:
    """Allowlisted reads via ``run_query``; gated writes via ``run_write``."""

    def __init__(
        self,
        config: ParsedApiClientConfig,
        *,
        host: str,
        port: int,
        org_id: str | None = "",
        client_settings: VelociraptorClientSettings | None = None,
        channel_factory: Callable[..., grpc.Channel] | None = None,
        block_private: bool | None = None,
        resolver=None,
        # Test-only: skip address policy for the in-process fake server on
        # loopback (always refused by AC 3). Must not be wired from product code.
        _test_only_resolved_endpoint: ResolvedEndpoint | None = None,
    ):
        self._config = config
        self._org_id = normalize_org_id(org_id)
        self._settings = client_settings or VelociraptorClientSettings.from_django_settings()
        self._channel_factory = channel_factory or grpc.secure_channel
        self._host = host
        self._port = port
        self._block_private = block_private
        self._resolver = resolver
        self._test_only_resolved_endpoint = _test_only_resolved_endpoint
        self._endpoint: ResolvedEndpoint | None = None

    @property
    def endpoint(self) -> ResolvedEndpoint | None:
        """Last endpoint from channel open (None until the first open)."""
        return self._endpoint

    @property
    def org_id(self) -> str:
        return self._org_id

    def run_query(
        self,
        query_name: str,
        env: Mapping[str, str] | None = None,
    ) -> list[dict[str, Any]]:
        """Run a named allowlisted read query; returns parsed JSON row dicts.

        Write and probe query names are rejected here — use ``run_write`` /
        ``run_probe`` instead.
        """
        if query_name in WRITE_QUERY_NAMES or query_name in PROBE_QUERY_NAMES:
            raise VelociraptorError(VelociraptorErrorKind.QUERY_NOT_ALLOWED)
        if query_name not in ALLOWED_QUERY_NAMES:
            raise VelociraptorError(VelociraptorErrorKind.QUERY_NOT_ALLOWED)
        vql = get_query_vql(query_name)
        return self._collect_rows(vql, env or {})

    def run_probe(
        self,
        query_name: str,
        env: Mapping[str, str] | None = None,
    ) -> list[dict[str, Any]]:
        """Run a named probe query (permission / artifact-def reads only)."""
        if query_name not in PROBE_QUERY_NAMES:
            raise VelociraptorError(VelociraptorErrorKind.QUERY_NOT_ALLOWED)
        vql = get_probe_query_vql(query_name)
        return self._collect_rows(vql, env or {})

    def run_write(
        self,
        query_name: str,
        env: Mapping[str, str] | None,
        grant: CapabilityGrant,
    ) -> list[dict[str, Any]]:
        """Run a named write query; requires a ``CapabilityGrant``.

        ``cancel_flow`` is refused unless ``ClientId``/``FlowId`` match a row in
        Find Evil Core's acquisition job table.
        """
        if not isinstance(grant, CapabilityGrant):
            raise VelociraptorError(VelociraptorErrorKind.QUERY_NOT_ALLOWED)
        if grant.purpose != "start_collections":
            raise VelociraptorError(VelociraptorErrorKind.QUERY_NOT_ALLOWED)
        if query_name not in WRITE_QUERY_NAMES:
            raise VelociraptorError(VelociraptorErrorKind.QUERY_NOT_ALLOWED)
        env_map = {str(k): str(v) for k, v in (env or {}).items()}
        if query_name == "cancel_flow":
            assert_cancel_flow_in_job_table(
                client_id=env_map.get("ClientId", ""),
                flow_id=env_map.get("FlowId", ""),
            )
        vql = get_write_query_vql(query_name)
        return self._collect_rows(vql, env_map)

    def _collect_rows(self, vql: str, env: Mapping[str, str]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for package in self._query_stream(vql, env):
            rows.extend(package)
        return rows

    def vfs_get_buffer(
        self,
        *,
        components: Sequence[str],
        offset: int,
        length: int,
        client_id: str = "",
    ) -> bytes:
        """Allowlisted VFSGetBuffer RPC (AC 4)."""
        request = api_pb2.VFSFileBuffer(
            org_id=self._org_id,
            client_id=client_id or "",
            components=list(components),
            offset=offset,
            length=length,
        )

        def _call(stub: api_pb2_grpc.APIStub):
            return stub.VFSGetBuffer(request, timeout=self._settings.call_deadline_seconds)

        response = self._with_retries(_call)
        return bytes(response.data or b"")

    def _query_stream(
        self,
        vql: str,
        env: Mapping[str, str],
    ) -> Iterator[list[dict[str, Any]]]:
        env_msgs = [api_pb2.VQLEnv(key=str(k), value=str(v)) for k, v in env.items()]
        request = api_pb2.VQLCollectorArgs(
            org_id=self._org_id,
            max_wait=1,
            max_row=1000,
            timeout=int(self._settings.call_deadline_seconds),
            Query=[api_pb2.VQLRequest(Name="findevil", VQL=vql)],
            env=env_msgs,
        )

        def _call(stub: api_pb2_grpc.APIStub):
            return list(stub.Query(request, timeout=self._settings.call_deadline_seconds))

        responses = self._with_retries(_call)
        for response in responses:
            if response.log and not response.Response:
                continue
            if not response.Response:
                continue
            try:
                package = json.loads(response.Response)
            except json.JSONDecodeError as e:
                raise VelociraptorError(VelociraptorErrorKind.UNKNOWN_RESPONSE) from e
            if not isinstance(package, list):
                raise VelociraptorError(VelociraptorErrorKind.UNKNOWN_RESPONSE)
            yield package

    def _with_retries(self, call: Callable[[api_pb2_grpc.APIStub], Any]) -> Any:
        attempts = max(1, self._settings.read_max_attempts)
        last_exc: BaseException | None = None
        for attempt in range(attempts):
            try:
                with self._open_channel() as channel:
                    stub = api_pb2_grpc.APIStub(channel)
                    return call(stub)
            except VelociraptorError:
                raise
            except grpc.RpcError as e:
                last_exc = e
                mapped = _map_rpc_error(e)
                if (
                    mapped.kind
                    in {
                        VelociraptorErrorKind.TIMED_OUT,
                        VelociraptorErrorKind.CANNOT_REACH,
                    }
                    and attempt + 1 < attempts
                ):
                    time.sleep(self._settings.read_backoff_seconds * (2**attempt))
                    continue
                raise mapped from e
            except OSError as e:
                last_exc = e
                if attempt + 1 < attempts:
                    time.sleep(self._settings.read_backoff_seconds * (2**attempt))
                    continue
                raise VelociraptorError(VelociraptorErrorKind.CANNOT_REACH) from e
        if last_exc is not None:
            raise VelociraptorError(VelociraptorErrorKind.CANNOT_REACH) from last_exc
        raise VelociraptorError(VelociraptorErrorKind.UNKNOWN_RESPONSE)

    def _resolve_endpoint(self) -> ResolvedEndpoint:
        """Run address policy (resolve + check) for this dial."""
        if self._test_only_resolved_endpoint is not None:
            return self._test_only_resolved_endpoint
        if _test_endpoint_override is not None:
            return _test_endpoint_override
        return resolve_and_check_endpoint(
            self._host,
            self._port,
            block_private=self._block_private,
            resolver=self._resolver,
        )

    def _ensure_client_cert_not_expired(self) -> None:
        """Refuse dialing when the API client certificate is past expiry (AC 2)."""
        not_after = self._config.client_cert_not_after
        if not_after.tzinfo is None:
            not_after = not_after.replace(tzinfo=timezone.utc)
        if not_after <= datetime.now(timezone.utc):
            raise VelociraptorError(VelociraptorErrorKind.CERTIFICATE_EXPIRED)

    def _open_channel(self) -> grpc.Channel:
        self._ensure_client_cert_not_expired()
        # AC 3: resolve and check on every channel creation (including retries).
        endpoint = self._resolve_endpoint()
        self._endpoint = endpoint

        creds = grpc.ssl_channel_credentials(
            root_certificates=self._config.ca_certificate.encode("utf-8"),
            private_key=self._config.client_private_key.encode("utf-8"),
            certificate_chain=self._config.client_cert.encode("utf-8"),
        )
        options = (
            ("grpc.ssl_target_name_override", SSL_TARGET_NAME_OVERRIDE),
            ("grpc.enable_http_proxy", 0),
            (
                "grpc.max_receive_message_length",
                self._settings.max_receive_message_bytes,
            ),
            (
                "grpc.max_send_message_length",
                self._settings.max_send_message_bytes,
            ),
            (
                "grpc.primary_user_agent",
                "fe-velociraptor-client",
            ),
        )
        # Dial the checked IP only; no second DNS lookup via hostname.
        channel = self._channel_factory(
            endpoint.dial_target,
            creds,
            options=options,
        )
        try:
            self._wait_until_ready(channel)
        except Exception:
            channel.close()
            raise
        return channel

    def _wait_until_ready(self, channel: grpc.Channel) -> None:
        """Apply connect_timeout_seconds before the first RPC (AC 5).

        Wait until READY or a terminal connect failure. A black-hole dial
        times out as TIMED_OUT; TLS/handshake failures become TRANSIENT_FAILURE
        here so the first RPC can map them to CERTIFICATE_* kinds.
        """
        done = threading.Event()
        seen: dict[str, grpc.ChannelConnectivity | None] = {"state": None}

        def _on_connectivity(connectivity: grpc.ChannelConnectivity) -> None:
            seen["state"] = connectivity
            if connectivity in (
                grpc.ChannelConnectivity.READY,
                grpc.ChannelConnectivity.TRANSIENT_FAILURE,
                grpc.ChannelConnectivity.SHUTDOWN,
            ):
                done.set()

        try:
            channel.subscribe(_on_connectivity, try_to_connect=True)
            if not done.wait(self._settings.connect_timeout_seconds):
                raise VelociraptorError(VelociraptorErrorKind.TIMED_OUT)
        except OSError as e:
            raise VelociraptorError(VelociraptorErrorKind.CANNOT_REACH) from e
        finally:
            try:
                channel.unsubscribe(_on_connectivity)
            except Exception:
                pass


def _exception_text(exc: BaseException) -> str:
    parts = [str(exc), repr(exc)]
    details = getattr(exc, "details", None)
    if callable(details):
        try:
            parts.append(str(details() or ""))
        except Exception:
            pass
    return " ".join(parts).lower()


def _map_rpc_error(exc: grpc.RpcError) -> VelociraptorError:
    code = exc.code()
    text = _exception_text(exc)
    tls_tokens = ("ssl", "tls", "certificate", "handshake", "x509", "cert")
    if any(token in text for token in tls_tokens):
        if "expir" in text:
            return VelociraptorError(VelociraptorErrorKind.CERTIFICATE_EXPIRED)
        return VelociraptorError(VelociraptorErrorKind.CERTIFICATE_REJECTED)
    if code == grpc.StatusCode.DEADLINE_EXCEEDED:
        return VelociraptorError(VelociraptorErrorKind.TIMED_OUT)
    if code == grpc.StatusCode.UNAVAILABLE:
        return VelociraptorError(VelociraptorErrorKind.CANNOT_REACH)
    if code in {grpc.StatusCode.UNAUTHENTICATED, grpc.StatusCode.PERMISSION_DENIED}:
        if "cert" in text and "expir" in text:
            return VelociraptorError(VelociraptorErrorKind.CERTIFICATE_EXPIRED)
        return VelociraptorError(VelociraptorErrorKind.PERMISSION_DENIED)
    return VelociraptorError(VelociraptorErrorKind.UNKNOWN_RESPONSE)
