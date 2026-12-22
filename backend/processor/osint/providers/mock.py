"""Mock OSINT provider for unit tests (no real outbound HTTP)."""

from __future__ import annotations

from datetime import datetime, timezone

from processor.osint.providers.base import OsintProvider, ProviderCredentials
from processor.osint.types import IocSpec, OsintNormalizedResult, ProviderLookupOutcome

# Test-only counters (reset in tests).
MOCK_LOOKUP_CALL_COUNT = 0


def reset_mock_lookup_call_count() -> None:
    global MOCK_LOOKUP_CALL_COUNT
    MOCK_LOOKUP_CALL_COUNT = 0


class MockOsintProvider(OsintProvider):
    provider_id = "mock"
    supported_ioc_types = frozenset({"ip", "domain", "sha256"})
    ttl_seconds_by_type = {"ip": 120, "domain": 120, "sha256": 120}
    negative_ttl_seconds = 60
    allowed_api_host_suffixes = ("mockosint.example",)

    def verify_credentials(self, credentials: ProviderCredentials) -> tuple[bool, str]:
        if (credentials.api_key or "").strip() == "bad":
            return False, "mock rejected key"
        if not (credentials.api_key or "").strip():
            return False, "api_key is required"
        return True, "mock key ok"

    def lookup(self, credentials: ProviderCredentials, ioc: IocSpec) -> ProviderLookupOutcome:
        global MOCK_LOOKUP_CALL_COUNT
        MOCK_LOOKUP_CALL_COUNT += 1
        if credentials.api_key.strip() == "rate-limit":
            return ProviderLookupOutcome(raw_status="rate_limited", retry_after_seconds=30)
        if ioc.normalized_value == "8.8.8.8":
            now = datetime.now(timezone.utc)
            result = OsintNormalizedResult(
                provider=self.provider_id,
                ioc_type=ioc.ioc_type,
                value=ioc.normalized_value,
                tags=["mock"],
                summary="mock ok",
                fetched_at=now,
                raw_status="ok",
            )
            return ProviderLookupOutcome(raw_status="ok", result=result)
        return ProviderLookupOutcome(raw_status="not_found")
