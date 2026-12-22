"""DRF views for unified OSINT provider integrations and enrichment."""

from __future__ import annotations

import logging

from django.utils import timezone
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from processor.models import (
    Organization,
    OrganizationOsintIntegration,
    OrganizationVirusTotalIntegration,
)
from processor.osint.credentials import (
    load_provider_credentials,
    mask_api_key,
    set_integration_secrets,
)
from processor.osint.egress import assert_allowed_https_base_url
from processor.osint.greynoise_client import TIER_COMMUNITY, detect_api_tier
from processor.osint.integration_policy import resolve_ipinfo_enrichment
from processor.osint.integration_state import merge_provider_settings
from processor.osint.ipinfo.mmdb import (
    IPINFO_ATTRIBUTION,
    IPINFO_ATTRIBUTION_URL,
    IPINFO_LICENSE,
    install_mmdb_bytes,
    mmdb_metadata_payload,
)
from processor.osint.ipinfo.refresh import refresh_from_ipinfo_token, refresh_from_mirror
from processor.osint.providers.base import ProviderCredentials
from processor.osint.registry import get_provider, list_provider_ids, provider_manifest
from processor.osint.service import enrich_bulk, enrich_ioc
from processor.serializers import (
    OrganizationOsintEnrichSerializer,
    OrganizationOsintIntegrationWriteSerializer,
)
from processor.tenant_permissions import check_org_access, check_staff_access
from processor.virustotal_client import assert_allowed_vt_api_base_url

logger = logging.getLogger(__name__)


def _status_payload(org: Organization, provider_id: str) -> dict:
    pid = provider_id.lower()
    provider = get_provider(pid)
    if not provider:
        return {"configured": False, "error": "unknown provider"}

    creds, integration, decrypt_err = load_provider_credentials(org, pid)
    base = {
        "provider_id": pid,
        "configured": integration.configured,
        "enabled": integration.enabled,
        "auto_enrich": integration.auto_enrich,
        "connected_at": integration.connected_at,
        "verified_at": integration.verified_at,
        "last_error": integration.last_error,
        "quota_remaining": integration.quota_remaining,
        "quota_reset_at": integration.quota_reset_at,
        "rate_limited_until": integration.rate_limited_until,
        "supported_ioc_types": sorted(provider.supported_ioc_types),
    }
    if pid == "virustotal":
        row = OrganizationVirusTotalIntegration.objects.filter(organization=org).first()
        if row:
            base["api_base_url"] = row.api_base_url
            base["updated_at"] = row.updated_at
    else:
        row = OrganizationOsintIntegration.objects.filter(organization=org, provider_id=pid).first()
        if row:
            base["api_base_url"] = row.api_base_url
            base["updated_at"] = row.updated_at
            if pid == "greynoise":
                ps = dict(row.provider_settings or {})
                base["provider_settings"] = {
                    "tier": ps.get("tier"),
                    "community_auto_enrich_override": bool(
                        ps.get("community_auto_enrich_override")
                    ),
                }

    if pid == "ipinfo":
        _creds, ipinfo_status, _ = resolve_ipinfo_enrichment(org)
        base.update(
            {
                "configured": ipinfo_status.configured,
                "enabled": ipinfo_status.enabled,
                "auto_enrich": ipinfo_status.auto_enrich,
                "mmdb": mmdb_metadata_payload(),
                "attribution": {
                    "text": IPINFO_ATTRIBUTION,
                    "url": IPINFO_ATTRIBUTION_URL,
                    "license": IPINFO_LICENSE,
                },
                "rest_api_configured": bool(_creds and (_creds.api_key or "").strip()),
            }
        )
        creds = _creds
        integration = ipinfo_status

    if decrypt_err:
        base["last_error"] = decrypt_err
    if creds and creds.api_key:
        base["api_key_masked"] = mask_api_key(creds.api_key)
    elif integration.configured and pid != "ipinfo":
        base["api_key_masked"] = "****"
    return base


def _resolve_credentials_for_write(
    org: Organization,
    provider_id: str,
    validated: dict,
) -> tuple[tuple[str, str] | None, str | None]:
    """Return (api_base_url, api_key_plain) or error."""
    pid = provider_id.lower()
    provider = get_provider(pid)
    if not provider:
        return None, "unknown provider"

    if pid == "virustotal":
        integration = OrganizationVirusTotalIntegration.objects.filter(organization=org).first()
        try:
            api_base_url = assert_allowed_vt_api_base_url(
                validated.get("api_base_url") or (integration.api_base_url if integration else None)
            )
        except ValueError as exc:
            return None, str(exc)
    else:
        raw_base = validated.get("api_base_url") or ""
        if raw_base:
            try:
                api_base_url = assert_allowed_https_base_url(
                    raw_base,
                    allowed_host_suffixes=provider.allowed_api_host_suffixes,
                )
            except ValueError as exc:
                return None, str(exc)
        else:
            api_base_url = ""

    key_in_body = validated.get("api_key")
    if pid == "virustotal":
        integration = OrganizationVirusTotalIntegration.objects.filter(organization=org).first()
    else:
        integration = OrganizationOsintIntegration.objects.filter(
            organization=org, provider_id=pid
        ).first()

    if not integration:
        if pid == "ipinfo":
            key_plain = str(key_in_body).strip() if key_in_body is not None else ""
            if not key_plain:
                from processor.osint.ipinfo.mmdb import mmdb_is_available

                if mmdb_is_available():
                    return (api_base_url, ""), None
                return None, "api_key is required when local Lite MMDB is not available."
            return (api_base_url, key_plain), None
        if key_in_body is None or not str(key_in_body).strip():
            return None, "api_key is required when creating a new integration."
        return (api_base_url, str(key_in_body).strip()), None

    if key_in_body is None or str(key_in_body).strip() == "":
        try:
            from processor.integration_crypto import decrypt_secret

            plain = decrypt_secret(integration.api_key_encrypted)
        except ValueError as e:
            return None, str(e)
        return (api_base_url, plain), None

    return (api_base_url, str(key_in_body).strip()), None


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def organization_osint_providers(request, organization_id):
    if denied := check_org_access(request, organization_id, "organization_osint_providers"):
        return denied
    manifests = [provider_manifest(pid) for pid in list_provider_ids()]
    return Response({"providers": [m for m in manifests if m]})


@api_view(["GET", "PUT", "PATCH", "DELETE"])
@permission_classes([IsAuthenticated])
def organization_osint_integration(request, organization_id, provider_id):
    if denied := check_org_access(request, organization_id, "organization_osint_integration"):
        return denied
    try:
        org = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    pid = (provider_id or "").lower()
    if not get_provider(pid):
        return Response({"error": "unknown provider"}, status=status.HTTP_404_NOT_FOUND)

    if request.method == "GET":
        return Response(_status_payload(org, pid))

    if request.method == "DELETE":
        if pid == "virustotal":
            if OrganizationVirusTotalIntegration.objects.filter(organization=org).exists():
                if denied := check_staff_access(request, "organization_osint_integration_delete"):
                    return denied
            OrganizationVirusTotalIntegration.objects.filter(organization=org).delete()
        else:
            if OrganizationOsintIntegration.objects.filter(
                organization=org, provider_id=pid
            ).exists():
                if denied := check_staff_access(request, "organization_osint_integration_delete"):
                    return denied
            OrganizationOsintIntegration.objects.filter(organization=org, provider_id=pid).delete()
        return Response(status=status.HTTP_204_NO_CONTENT)

    exists = (
        OrganizationVirusTotalIntegration.objects.filter(organization=org).exists()
        if pid == "virustotal"
        else OrganizationOsintIntegration.objects.filter(organization=org, provider_id=pid).exists()
    )
    if exists:
        if denied := check_staff_access(request, "organization_osint_integration_update"):
            return denied

    partial = request.method == "PATCH"
    write_ser = OrganizationOsintIntegrationWriteSerializer(data=request.data, partial=partial)
    write_ser.is_valid(raise_exception=True)
    v = write_ser.validated_data

    enabled = v.get("enabled") if "enabled" in v else None
    auto_enrich = v.get("auto_enrich") if "auto_enrich" in v else None
    community_override = v.get("community_auto_enrich_override")
    credential_fields = {"api_key", "api_base_url"}
    touches_credentials = any(k in v for k in credential_fields)

    if touches_credentials or not partial:
        creds_pair, cred_err = _resolve_credentials_for_write(org, pid, v)
        if cred_err:
            return Response({"error": cred_err}, status=status.HTTP_400_BAD_REQUEST)
        api_base_url, api_key = creds_pair

        provider = get_provider(pid)
        ok, detail = provider.verify_credentials(
            ProviderCredentials(api_key=api_key, api_base_url=api_base_url)
        )
        if not ok:
            return Response({"error": detail}, status=status.HTTP_400_BAD_REQUEST)

        if pid == "greynoise":
            try:
                tier = detect_api_tier(api_key, api_base_url or None)
            except Exception:
                tier = None
        else:
            tier = None

        try:
            set_integration_secrets(
                org=org,
                provider_id=pid,
                api_key_plain=api_key,
                api_base_url=api_base_url,
                enabled=enabled,
                auto_enrich=auto_enrich,
                from_verify=True,
            )
        except ValueError as e:
            logger.exception(
                "OSINT credential encryption failed org_id=%s provider=%s",
                organization_id,
                pid,
            )
            return Response({"error": str(e)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
        if pid == "greynoise" and tier:
            merge_provider_settings(org, pid, {"tier": tier})
    elif enabled is not None or auto_enrich is not None or community_override is not None:
        if not exists:
            return Response(
                {"error": "integration not configured"},
                status=status.HTTP_400_BAD_REQUEST,
            )
        gn_row = None
        if pid == "greynoise":
            gn_row = OrganizationOsintIntegration.objects.filter(
                organization=org, provider_id=pid
            ).first()
        if (
            pid == "greynoise"
            and auto_enrich is True
            and gn_row
            and str((gn_row.provider_settings or {}).get("tier") or "").lower() == TIER_COMMUNITY
            and not community_override
            and not (gn_row.provider_settings or {}).get("community_auto_enrich_override")
        ):
            return Response(
                {
                    "error": (
                        "Community GreyNoise keys are limited to about 50 lookups per week. "
                        "Set community_auto_enrich_override to enable background auto-enrich."
                    )
                },
                status=status.HTTP_400_BAD_REQUEST,
            )

        updates = {}
        if enabled is not None:
            updates["enabled"] = enabled
        if auto_enrich is not None:
            updates["auto_enrich"] = auto_enrich
        if pid == "virustotal":
            OrganizationVirusTotalIntegration.objects.filter(organization=org).update(**updates)
        else:
            OrganizationOsintIntegration.objects.filter(organization=org, provider_id=pid).update(
                **updates
            )
        if pid == "greynoise" and community_override is not None:
            merge_provider_settings(
                org,
                pid,
                {"community_auto_enrich_override": bool(community_override)},
            )

    return Response(_status_payload(org, pid))


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def organization_osint_test_credentials(request, organization_id, provider_id):
    if denied := check_org_access(request, organization_id, "organization_osint_test_credentials"):
        return denied
    try:
        org = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    pid = (provider_id or "").lower()
    provider = get_provider(pid)
    if not provider:
        return Response({"error": "unknown provider"}, status=status.HTTP_404_NOT_FOUND)

    write_ser = OrganizationOsintIntegrationWriteSerializer(data=request.data or {}, partial=True)
    write_ser.is_valid(raise_exception=True)
    creds_pair, cred_err = _resolve_credentials_for_write(org, pid, write_ser.validated_data)
    if cred_err:
        return Response({"error": cred_err, "ok": False}, status=status.HTTP_400_BAD_REQUEST)
    api_base_url, api_key = creds_pair
    ok, detail = provider.verify_credentials(
        ProviderCredentials(api_key=api_key, api_base_url=api_base_url)
    )
    if not ok:
        return Response({"error": detail, "ok": False}, status=status.HTTP_400_BAD_REQUEST)

    now = timezone.now()
    if pid != "virustotal":
        OrganizationOsintIntegration.objects.filter(organization=org, provider_id=pid).update(
            last_test_at=now
        )
    return Response({"ok": True, "detail": detail})


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def organization_osint_enrich(request, organization_id):
    if denied := check_org_access(request, organization_id, "organization_osint_enrich"):
        return denied
    try:
        org = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    ser = OrganizationOsintEnrichSerializer(data=request.data)
    ser.is_valid(raise_exception=True)
    data = ser.validated_data
    provider_ids = data.get("provider_ids") or None

    if data.get("items"):
        payload = enrich_bulk(org, data["items"], provider_ids=provider_ids)
        return Response(payload)

    payload = enrich_ioc(
        org,
        data["ioc_type"],
        data["value"],
        provider_ids=provider_ids,
    )
    return Response(payload)


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def organization_osint_ipinfo_mmdb_upload(request, organization_id):
    if denied := check_org_access(
        request, organization_id, "organization_osint_ipinfo_mmdb_upload"
    ):
        return denied
    if denied := check_staff_access(request, "organization_osint_ipinfo_mmdb_upload"):
        return denied
    try:
        Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)
    upload = request.FILES.get("file") or request.FILES.get("mmdb")
    if not upload:
        return Response({"error": "file is required"}, status=status.HTTP_400_BAD_REQUEST)
    raw = upload.read()
    if not raw:
        return Response({"error": "empty file"}, status=status.HTTP_400_BAD_REQUEST)
    expected_sha = (request.data.get("sha256") or request.data.get("sha256_hex") or "").strip()
    try:
        path = install_mmdb_bytes(
            raw,
            source="upload",
            sha256_hex=expected_sha.lower() if expected_sha else "",
        )
    except ValueError as exc:
        return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
    return Response({"ok": True, "path": str(path), "mmdb": mmdb_metadata_payload()})


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def organization_osint_ipinfo_mmdb_refresh(request, organization_id):
    if denied := check_org_access(
        request, organization_id, "organization_osint_ipinfo_mmdb_refresh"
    ):
        return denied
    if denied := check_staff_access(request, "organization_osint_ipinfo_mmdb_refresh"):
        return denied
    try:
        org = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    mode = (request.data.get("mode") or "mirror").strip().lower()
    try:
        if mode == "mirror":
            result = refresh_from_mirror()
        elif mode == "ipinfo":
            token = (request.data.get("api_key") or "").strip()
            if not token:
                creds, _status, _ = resolve_ipinfo_enrichment(org)
                token = (creds.api_key if creds else "") or ""
            if not token:
                return Response(
                    {"error": "api_key is required for ipinfo refresh"},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            result = refresh_from_ipinfo_token(token)
        else:
            return Response(
                {"error": "mode must be mirror or ipinfo"},
                status=status.HTTP_400_BAD_REQUEST,
            )
    except ValueError as exc:
        return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

    return Response({"ok": True, **result, "mmdb": mmdb_metadata_payload()})
