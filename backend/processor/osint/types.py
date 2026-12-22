"""Shared types for OSINT enrichment."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

OsintResponseStatus = Literal[
    "ok",
    "not_configured",
    "not_found",
    "rate_limited",
    "blocked_private",
    "offline",
    "error",
    "disabled",
]

RAW_STATUSES = frozenset(
    {
        "ok",
        "not_found",
        "rate_limited",
        "error",
        "blocked_private",
        "offline",
    }
)

SUPPORTED_IOC_TYPES = frozenset(
    {
        "ip",
        "sha256",
        "sha1",
        "md5",
        "domain",
        "url",
    }
)


@dataclass(frozen=True)
class IocSpec:
    ioc_type: str
    value: str
    normalized_value: str


@dataclass
class OsintNormalizedResult:
    """Provider-normalized enrichment payload stored in cache and returned to clients."""

    provider: str
    ioc_type: str
    value: str
    tags: list[str] = field(default_factory=list)
    summary: str = ""
    fetched_at: datetime | None = None
    expires_at: datetime | None = None
    raw_status: str = "ok"
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "ioc_type": self.ioc_type,
            "value": self.value,
            "tags": list(self.tags),
            "summary": self.summary,
            "fetched_at": self.fetched_at.isoformat() if self.fetched_at else None,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "raw_status": self.raw_status,
            **({k: v for k, v in self.extra.items()} if self.extra else {}),
        }


@dataclass
class ProviderLookupOutcome:
    """Result of a single provider lookup attempt (before cache envelope)."""

    raw_status: str
    result: OsintNormalizedResult | None = None
    retry_after_seconds: int | None = None
    error_detail: str = ""
    integration_settings_patch: dict[str, Any] | None = None
