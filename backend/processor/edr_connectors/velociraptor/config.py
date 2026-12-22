"""In-memory api_client.yaml parsing (AC 1, AC 2 certificate expiry)."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import yaml
from cryptography import x509
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from .errors import VelociraptorError, VelociraptorErrorKind

logger = logging.getLogger(__name__)

MAX_YAML_BYTES = 64 * 1024
# Shared with the browser drop/click/paste path and multipart upload gate.
YAML_TOO_LARGE_MESSAGE = "File is too large: the API client file must be under 64 KiB"
REQUIRED_KEYS = (
    "ca_certificate",
    "client_cert",
    "client_private_key",
    "api_connection_string",
    "name",
)
CERT_EXPIRY_WARNING_DAYS = 30


@dataclass(frozen=True)
class ParsedApiClientConfig:
    name: str
    ca_certificate: str
    client_cert: str
    client_private_key: str
    api_connection_string: str
    client_cert_not_after: datetime
    client_cert_expires_soon: bool
    raw: dict[str, Any]


def parse_api_client_yaml(data: bytes | str) -> ParsedApiClientConfig:
    """Parse an uploaded api_client YAML in memory.

    Never writes to disk. Never uses the upstream on-disk config loader.
    """
    if isinstance(data, str):
        raw_bytes = data.encode("utf-8")
    else:
        raw_bytes = data

    if len(raw_bytes) > MAX_YAML_BYTES:
        raise VelociraptorError(
            VelociraptorErrorKind.INVALID_CONFIG,
            YAML_TOO_LARGE_MESSAGE,
        )
    if not raw_bytes.strip():
        raise VelociraptorError(
            VelociraptorErrorKind.INVALID_CONFIG,
            "The API client file is empty.",
        )

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as e:
        raise VelociraptorError(
            VelociraptorErrorKind.INVALID_CONFIG,
            "The API client file is not valid UTF-8.",
        ) from e

    try:
        loaded = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise VelociraptorError(
            VelociraptorErrorKind.INVALID_CONFIG,
            "The API client file is not valid YAML.",
        ) from e

    if not isinstance(loaded, dict):
        raise VelociraptorError(
            VelociraptorErrorKind.INVALID_CONFIG,
            "The API client file must be a YAML mapping.",
        )

    missing = [k for k in REQUIRED_KEYS if not str(loaded.get(k) or "").strip()]
    if missing:
        raise VelociraptorError(
            VelociraptorErrorKind.INVALID_CONFIG,
            "The API client file is missing required fields.",
        )

    ca = str(loaded["ca_certificate"])
    client_cert = str(loaded["client_cert"])
    private_key = str(loaded["client_private_key"])
    connection = str(loaded["api_connection_string"]).strip()
    name = str(loaded["name"]).strip()

    _reject_password_protected_key(private_key)
    not_after = _read_client_cert_expiry(client_cert)
    now = datetime.now(timezone.utc)
    if not_after.tzinfo is None:
        not_after = not_after.replace(tzinfo=timezone.utc)
    if not_after <= now:
        raise VelociraptorError(VelociraptorErrorKind.CERTIFICATE_EXPIRED)

    expires_soon = not_after <= now + timedelta(days=CERT_EXPIRY_WARNING_DAYS)
    if expires_soon:
        # Non-secret: API client name only — never log PEM material.
        logger.warning(
            "Velociraptor API client %r certificate expires within %s days",
            name,
            CERT_EXPIRY_WARNING_DAYS,
        )

    return ParsedApiClientConfig(
        name=name,
        ca_certificate=ca,
        client_cert=client_cert,
        client_private_key=private_key,
        api_connection_string=connection,
        client_cert_not_after=not_after,
        client_cert_expires_soon=expires_soon,
        raw={k: loaded[k] for k in REQUIRED_KEYS},
    )


def _reject_password_protected_key(pem: str) -> None:
    if "ENCRYPTED" in pem.upper():
        raise VelociraptorError(
            VelociraptorErrorKind.INVALID_CONFIG,
            "Password-protected private keys are not supported. "
            "Export an unencrypted API client key.",
        )
    try:
        load_pem_private_key(pem.encode("utf-8"), password=None)
    except TypeError as e:
        # cryptography raises TypeError when a password is required.
        raise VelociraptorError(
            VelociraptorErrorKind.INVALID_CONFIG,
            "Password-protected private keys are not supported. "
            "Export an unencrypted API client key.",
        ) from e
    except ValueError as e:
        raise VelociraptorError(
            VelociraptorErrorKind.INVALID_CONFIG,
            "The client private key could not be read.",
        ) from e


def _read_client_cert_expiry(pem: str) -> datetime:
    try:
        cert = x509.load_pem_x509_certificate(pem.encode("utf-8"))
    except ValueError as e:
        raise VelociraptorError(
            VelociraptorErrorKind.INVALID_CONFIG,
            "The client certificate could not be read.",
        ) from e
    # cryptography >=42: not_valid_after_utc; older: not_valid_after
    not_after = getattr(cert, "not_valid_after_utc", None)
    if not_after is None:
        not_after = cert.not_valid_after
        if not_after.tzinfo is None:
            not_after = not_after.replace(tzinfo=timezone.utc)
    return not_after
