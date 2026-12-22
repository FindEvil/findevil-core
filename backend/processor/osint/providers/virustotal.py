"""VirusTotal OsintProvider (hash lookup; org credentials from VT integration row)."""

from __future__ import annotations

from datetime import datetime, timezone

from processor.osint.providers.base import OsintProvider, ProviderCredentials
from processor.osint.types import IocSpec, OsintNormalizedResult, ProviderLookupOutcome
from processor.virustotal_client import (
    VirusTotalClientError,
    assert_allowed_vt_api_base_url,
    lookup_file_hash,
    verify_api_key,
)


class VirusTotalOsintProvider(OsintProvider):
    provider_id = "virustotal"
    supported_ioc_types = frozenset({"sha256", "sha1", "md5"})
    ttl_seconds_by_type = {"sha256": 3600, "sha1": 3600, "md5": 3600}
    negative_ttl_seconds = 600
    allowed_api_host_suffixes = ("virustotal.com",)

    def verify_credentials(self, credentials: ProviderCredentials) -> tuple[bool, str]:
        base = assert_allowed_vt_api_base_url(credentials.api_base_url or None)
        return verify_api_key(credentials.api_key, base)

    def lookup(self, credentials: ProviderCredentials, ioc: IocSpec) -> ProviderLookupOutcome:
        t = ioc.ioc_type
        if t not in self.supported_ioc_types:
            return ProviderLookupOutcome(raw_status="error", error_detail="unsupported ioc_type")
        if t != "sha256":
            return ProviderLookupOutcome(
                raw_status="error",
                error_detail="VirusTotal provider v1 supports sha256 only",
            )
        try:
            base = assert_allowed_vt_api_base_url(credentials.api_base_url or None)
            report = lookup_file_hash(credentials.api_key, ioc.normalized_value, base)
        except VirusTotalClientError as exc:
            code = exc.code or "error"
            if code == "virustotal_not_found":
                return ProviderLookupOutcome(raw_status="not_found")
            if code == "virustotal_rate_limited":
                return ProviderLookupOutcome(raw_status="rate_limited", retry_after_seconds=60)
            return ProviderLookupOutcome(raw_status="error", error_detail=exc.message or code)

        now = datetime.now(timezone.utc)
        malicious = int(report.get("malicious") or 0)
        tags = [str(x) for x in (report.get("tags") or []) if x][:20]
        summary = str(report.get("summary") or report.get("meaningful_name") or "").strip()
        if malicious > 0:
            tags.insert(0, "malicious")
        result = OsintNormalizedResult(
            provider=self.provider_id,
            ioc_type=ioc.ioc_type,
            value=ioc.normalized_value,
            tags=tags,
            summary=summary or f"VirusTotal: {malicious} detections",
            fetched_at=now,
            raw_status="ok",
            extra={"malicious": malicious, "total": report.get("total")},
        )
        return ProviderLookupOutcome(raw_status="ok", result=result)
