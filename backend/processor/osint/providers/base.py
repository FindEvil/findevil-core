"""OsintProvider interface."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

from processor.osint.types import SUPPORTED_IOC_TYPES, IocSpec, ProviderLookupOutcome


@dataclass(frozen=True)
class ProviderCredentials:
    api_key: str
    api_base_url: str = ""
    metadata: tuple[tuple[str, Any], ...] = ()


class OsintProvider(ABC):
    """Provider plug-in for the unified OSINT enrichment framework."""

    provider_id: str
    supported_ioc_types: frozenset[str]
    ttl_seconds_by_type: dict[str, int]
    negative_ttl_seconds: int = 300
    allowed_api_host_suffixes: tuple[str, ...] = ()

    @abstractmethod
    def verify_credentials(self, credentials: ProviderCredentials) -> tuple[bool, str]:
        """Live credential check before save."""

    @abstractmethod
    def lookup(
        self,
        credentials: ProviderCredentials,
        ioc: IocSpec,
    ) -> ProviderLookupOutcome:
        """Single IOC lookup. Must not bypass egress guardrails (callers enforce IOC policy)."""

    def lookup_batch(
        self,
        credentials: ProviderCredentials,
        iocs: list[IocSpec],
    ) -> list[ProviderLookupOutcome]:
        """Optional batch API; default is sequential lookup."""
        return [self.lookup(credentials, ioc) for ioc in iocs]

    def ttl_for(self, ioc_type: str, *, raw_status: str) -> int:
        if raw_status == "not_found":
            return self.negative_ttl_seconds
        return int(self.ttl_seconds_by_type.get(ioc_type, 3600))

    def validate_ioc_type(self, ioc_type: str) -> bool:
        t = (ioc_type or "").strip().lower()
        return t in self.supported_ioc_types and t in SUPPORTED_IOC_TYPES


def manifest_extra() -> dict[str, Any]:
    return {}
