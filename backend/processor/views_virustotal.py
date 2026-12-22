"""DRF views for org-scoped VirusTotal OSINT integration."""

from __future__ import annotations

import logging

from django.utils import timezone
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from .integration_crypto import decrypt_secret, encrypt_secret, try_decrypt_secret
from .models import Organization, OrganizationVirusTotalIntegration
from .serializers import (
    OrganizationVirusTotalIntegrationReadSerializer,
    OrganizationVirusTotalIntegrationWriteSerializer,
)
from .tenant_permissions import check_org_access, check_staff_access
from .virustotal_client import assert_allowed_vt_api_base_url, verify_api_key

logger = logging.getLogger(__name__)


def _mask_api_key(key: str) -> str:
    raw = (key or "").strip()
    if len(raw) <= 4:
        return "****"
    return f"…{raw[-4:]}"


def _resolve_vt_credentials(
    org: Organization, v: dict
) -> tuple[tuple[str, str] | None, str | None]:
    """
    Merge request with saved integration.

    Returns ((api_base_url, api_key_plain), None) or (None, error).
    """
    integration = OrganizationVirusTotalIntegration.objects.filter(organization=org).first()
    try:
        api_base_url = assert_allowed_vt_api_base_url(
            v.get("api_base_url") or (integration.api_base_url if integration else None)
        )
    except ValueError as exc:
        return None, str(exc)
    if "api_key" in v:
        key_in_body = v.get("api_key")
    else:
        key_in_body = None

    if not integration:
        if key_in_body is None or not str(key_in_body).strip():
            return None, "api_key is required when creating a new integration."
        return (api_base_url, str(key_in_body).strip()), None

    if key_in_body is None or str(key_in_body).strip() == "":
        try:
            plain = decrypt_secret(integration.api_key_encrypted)
        except ValueError as e:
            return None, str(e)
        return (api_base_url, plain), None

    return (api_base_url, str(key_in_body).strip()), None


def _status_payload(integration: OrganizationVirusTotalIntegration) -> dict:
    data = OrganizationVirusTotalIntegrationReadSerializer(integration).data
    data["configured"] = True
    plain, err = try_decrypt_secret(integration.api_key_encrypted)
    if plain is not None:
        data["api_key_masked"] = _mask_api_key(plain)
    else:
        data["api_key_masked"] = "****"
        if err:
            data["last_error"] = err
    return data


@api_view(["GET", "PUT", "PATCH", "DELETE"])
@permission_classes([IsAuthenticated])
def organization_virustotal_integration(request, organization_id):
    if denied := check_org_access(request, organization_id, "organization_virustotal_integration"):
        return denied
    try:
        org = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    if request.method == "GET":
        integration = OrganizationVirusTotalIntegration.objects.filter(organization=org).first()
        if not integration:
            return Response({"configured": False})
        return Response(_status_payload(integration))

    if request.method == "DELETE":
        if OrganizationVirusTotalIntegration.objects.filter(organization=org).exists():
            if denied := check_staff_access(request, "organization_virustotal_integration_delete"):
                return denied
        OrganizationVirusTotalIntegration.objects.filter(organization=org).delete()
        return Response(status=status.HTTP_204_NO_CONTENT)

    if OrganizationVirusTotalIntegration.objects.filter(organization=org).exists():
        if denied := check_staff_access(request, "organization_virustotal_integration_update"):
            return denied

    partial = request.method == "PATCH"
    write_ser = OrganizationVirusTotalIntegrationWriteSerializer(data=request.data, partial=partial)
    write_ser.is_valid(raise_exception=True)
    v = write_ser.validated_data

    toggle_only = partial and not any(k in v for k in ("api_key", "api_base_url"))
    if toggle_only and ("enabled" in v or "auto_enrich" in v):
        integration = OrganizationVirusTotalIntegration.objects.filter(organization=org).first()
        if not integration:
            return Response(
                {"error": "integration not configured"},
                status=status.HTTP_400_BAD_REQUEST,
            )
        updates = {}
        if "enabled" in v:
            updates["enabled"] = v["enabled"]
        if "auto_enrich" in v:
            updates["auto_enrich"] = v["auto_enrich"]
        OrganizationVirusTotalIntegration.objects.filter(organization=org).update(**updates)
        integration.refresh_from_db()
        return Response(_status_payload(integration))

    creds, cred_err = _resolve_vt_credentials(org, v)
    if cred_err:
        return Response({"error": cred_err}, status=status.HTTP_400_BAD_REQUEST)
    api_base_url, api_key = creds

    ok, detail = verify_api_key(api_key, api_base_url)
    if not ok:
        return Response({"error": detail}, status=status.HTTP_400_BAD_REQUEST)

    try:
        enc = encrypt_secret(api_key)
    except ValueError as e:
        logger.exception("VirusTotal API key encryption failed org_id=%s", organization_id)
        return Response({"error": str(e)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

    now = timezone.now()
    defaults = {
        "api_base_url": api_base_url,
        "api_key_encrypted": enc,
        "connected_at": now,
        "verified_at": now,
        "last_error": "",
    }
    if "enabled" in v:
        defaults["enabled"] = v["enabled"]
    if "auto_enrich" in v:
        defaults["auto_enrich"] = v["auto_enrich"]
    integration, _created = OrganizationVirusTotalIntegration.objects.update_or_create(
        organization=org,
        defaults=defaults,
    )
    return Response(_status_payload(integration))


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def organization_virustotal_test_credentials(request, organization_id):
    if denied := check_org_access(
        request, organization_id, "organization_virustotal_test_credentials"
    ):
        return denied
    try:
        org = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    write_ser = OrganizationVirusTotalIntegrationWriteSerializer(
        data=request.data or {}, partial=True
    )
    write_ser.is_valid(raise_exception=True)
    creds, cred_err = _resolve_vt_credentials(org, write_ser.validated_data)
    if cred_err:
        return Response({"error": cred_err, "ok": False}, status=status.HTTP_400_BAD_REQUEST)
    api_base_url, api_key = creds
    ok, detail = verify_api_key(api_key, api_base_url)
    if not ok:
        return Response({"error": detail, "ok": False}, status=status.HTTP_400_BAD_REQUEST)
    return Response({"ok": True, "detail": detail})
