"""Velociraptor gRPC client foundation (read allowlist + gated writes / ADR 0019)."""

from .address_policy import (
    AddressPolicyError,
    ResolvedEndpoint,
    resolve_and_check_endpoint,
)
from .client import VelociraptorClient, VelociraptorClientSettings
from .config import ParsedApiClientConfig, parse_api_client_yaml
from .errors import VelociraptorError, VelociraptorErrorKind
from .org_id import normalize_org_id
from .queries import ALLOWED_QUERY_NAMES, get_query_vql
from .write_gate import (
    CapabilityGrant,
    permission_denied_payload,
    read_only_key_message,
    require_start_collections,
)

__all__ = [
    "ALLOWED_QUERY_NAMES",
    "AddressPolicyError",
    "CapabilityGrant",
    "ParsedApiClientConfig",
    "ResolvedEndpoint",
    "VelociraptorClient",
    "VelociraptorClientSettings",
    "VelociraptorError",
    "VelociraptorErrorKind",
    "get_query_vql",
    "normalize_org_id",
    "parse_api_client_yaml",
    "permission_denied_payload",
    "read_only_key_message",
    "require_start_collections",
    "resolve_and_check_endpoint",
]
