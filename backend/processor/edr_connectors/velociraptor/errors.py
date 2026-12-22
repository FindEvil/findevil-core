"""Plain-language Velociraptor client errors (AC 5)."""

from __future__ import annotations

from enum import Enum


class VelociraptorErrorKind(str, Enum):
    CANNOT_REACH = "cannot_reach"
    CERTIFICATE_REJECTED = "certificate_rejected"
    PERMISSION_DENIED = "permission_denied"
    CERTIFICATE_EXPIRED = "certificate_expired"
    TIMED_OUT = "timed_out"
    UNKNOWN_RESPONSE = "unknown_response"
    INVALID_CONFIG = "invalid_config"
    ADDRESS_REFUSED = "address_refused"
    INVALID_ORG = "invalid_org"
    QUERY_NOT_ALLOWED = "query_not_allowed"


_PLAIN: dict[VelociraptorErrorKind, str] = {
    VelociraptorErrorKind.CANNOT_REACH: "Cannot reach the Velociraptor server or port.",
    VelociraptorErrorKind.CERTIFICATE_REJECTED: "The server certificate was rejected.",
    VelociraptorErrorKind.PERMISSION_DENIED: (
        "Permission denied. The API client is missing a required role."
    ),
    VelociraptorErrorKind.CERTIFICATE_EXPIRED: "The API client certificate has expired.",
    VelociraptorErrorKind.TIMED_OUT: "The Velociraptor request timed out.",
    VelociraptorErrorKind.UNKNOWN_RESPONSE: "The Velociraptor server returned an unknown response.",
    VelociraptorErrorKind.INVALID_CONFIG: "The API client configuration is invalid.",
    VelociraptorErrorKind.ADDRESS_REFUSED: "That server address is not allowed.",
    VelociraptorErrorKind.INVALID_ORG: "The Velociraptor organization id is invalid.",
    VelociraptorErrorKind.QUERY_NOT_ALLOWED: "That query is not allowed.",
}


class VelociraptorError(Exception):
    """Fixed-category error; message never reveals more than the category."""

    def __init__(self, kind: VelociraptorErrorKind, message: str | None = None):
        self.kind = kind
        plain = message or _PLAIN[kind]
        super().__init__(plain)

    @property
    def plain_message(self) -> str:
        return str(self)
