"""DRF views for CrowdStrike Falcon case integrations."""

from __future__ import annotations

import logging

from django.conf import settings
from django.db import DatabaseError
from django.utils import timezone
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from .crowdstrike_sync import sync_falcon_hosts
from .edr_connectors.crowdstrike import CrowdStrikeConnector
from .falcon_capabilities import build_capabilities_payload, refresh_and_store_capabilities
from .falcon_crypto import decrypt_secret, encrypt_secret
from .falcon_regions import (
    FALCON_REGION_CUSTOM,
    normalize_falcon_base_url,
    region_code_from_base_url,
    region_label,
    resolve_falcon_base_url,
)
from .integration_crypto import apply_encrypted_secret_last_error
from .models import Organization, OrganizationFalconIntegration
from .serializers import (
    OrganizationFalconIntegrationReadSerializer,
    OrganizationFalconIntegrationWriteSerializer,
)
from .tenant_permissions import check_org_access, check_staff_to_mutate_org_integration

logger = logging.getLogger(__name__)

_SUCCESS_DETAIL = "OAuth succeeded and Hosts API query succeeded (Hosts — Read is OK for sync)."


def _normalize_base_url(url: str) -> str:
    return normalize_falcon_base_url(url)


def _resolve_falcon_credentials(
    case: Organization, v: dict
) -> tuple[tuple[str, str, str, str] | None, str | None]:
    """
    Merge request body with saved integration (when present).

    Returns (api_region, api_base_url, client_id, secret_plain) on success,
    or None, error_message on validation failure.
    """
    integration = OrganizationFalconIntegration.objects.filter(organization=case).first()

    requested_region = (v.get("api_region") or "").strip().lower() or None
    requested_url = _normalize_base_url(v.get("api_base_url") or "")

    if not requested_region and not requested_url and integration:
        api_region = (integration.api_region or "").strip().lower() or region_code_from_base_url(
            integration.api_base_url
        )
        api_base_url = _normalize_base_url(integration.api_base_url)
    else:
        try:
            # Prefer explicit region; otherwise infer from URL or fall back to saved.
            region_arg = requested_region
            url_arg = requested_url
            if not region_arg and not url_arg and integration:
                region_arg = integration.api_region
                url_arg = integration.api_base_url
            elif not region_arg and url_arg:
                region_arg = None  # infer from URL
            elif region_arg == FALCON_REGION_CUSTOM and not url_arg and integration:
                url_arg = integration.api_base_url
            api_region, api_base_url = resolve_falcon_base_url(
                api_region=region_arg,
                api_base_url=url_arg,
            )
        except ValueError as e:
            return None, str(e)

    client_id = (v.get("client_id") or (integration.client_id if integration else "")).strip()
    if "client_secret" in v:
        secret_in_body = v["client_secret"] or ""
    else:
        secret_in_body = None

    if not api_base_url or not client_id:
        return None, "api_region (or api_base_url) and client_id are required."

    if not integration:
        if secret_in_body is None or not str(secret_in_body).strip():
            return None, "client_secret is required when creating a new integration."
        secret_plain = str(secret_in_body).strip()
    else:
        if secret_in_body is None or str(secret_in_body).strip() == "":
            saved_base_url = _normalize_base_url(integration.api_base_url)
            saved_client_id = (integration.client_id or "").strip()
            if api_base_url != saved_base_url or client_id != saved_client_id:
                return (
                    None,
                    (
                        "client_secret is required when changing api_region, "
                        "api_base_url, or client_id for an existing integration."
                    ),
                )
            try:
                secret_plain = decrypt_secret(integration.client_secret_encrypted)
            except ValueError as e:
                return None, str(e)
        else:
            secret_plain = str(secret_in_body).strip()

    return (api_region, api_base_url, client_id, secret_plain), None


def _queue_falcon_host_sync_after_save(organization_id: int) -> None:
    """
    Queue background host inventory sync after credentials are saved.
    Falls back to synchronous sync in DEBUG if the broker queue is unavailable.
    """
    try:
        from .tasks import sync_falcon_hosts_for_case

        sync_falcon_hosts_for_case.delay(organization_id)
        logger.info("Queued Falcon host sync for case %s", organization_id)
    except Exception as e:
        logger.warning(
            "Could not queue Falcon host sync for case %s: %s",
            organization_id,
            e,
        )
        if not settings.DEBUG:
            return
        try:
            from .crowdstrike_sync import sync_falcon_hosts
            from .models import Organization, OrganizationFalconIntegration

            case = Organization.objects.filter(id=organization_id).first()
            integration = OrganizationFalconIntegration.objects.filter(
                organization_id=organization_id
            ).first()
            if case and integration:
                sync_falcon_hosts(case, integration)
                logger.info(
                    "DEBUG: synchronous Falcon host sync finished for case %s", organization_id
                )
        except Exception:
            logger.exception("DEBUG fallback Falcon host sync failed for case %s", organization_id)


def _falcon_oauth_and_hosts_check(
    api_base_url: str, client_id: str, secret_plain: str
) -> tuple[bool, str, CrowdStrikeConnector]:
    """
    Live OAuth + Hosts API read probe.

    Returns (ok, detail, connector). Connector always reflects the final
    base_url / detected_region after any cloud redirect handling.
    """
    connector = CrowdStrikeConnector(
        api_base_url, {"client_id": client_id, "client_secret": secret_plain}
    )
    if not connector.authenticate():
        detail = getattr(connector, "last_auth_error", None) or ""
        msg = (
            "Could not authenticate to CrowdStrike Falcon. "
            "Check cloud region, client ID, and client secret."
        )
        if detail:
            msg = f"{msg} {detail}"
        return False, msg, connector

    hosts_ok, hosts_err = connector.verify_hosts_read_access()
    if not hosts_ok:
        return False, hosts_err or "Hosts API permission check failed.", connector

    detail = _SUCCESS_DETAIL
    if connector.region_switched and connector.detected_region:
        detail = (
            f"{_SUCCESS_DETAIL} Detected Falcon cloud "
            f"{region_label(connector.detected_region)} "
            f"({connector.base_url})."
        )
    return True, detail, connector


def _region_payload_from_connector(connector: CrowdStrikeConnector, fallback_region: str) -> dict:
    """Build region fields from the connector's final base URL after OAuth."""
    region = region_code_from_base_url(connector.base_url)
    if (
        region == FALCON_REGION_CUSTOM
        and connector.detected_region
        and connector.detected_region != FALCON_REGION_CUSTOM
    ):
        region = connector.detected_region
    elif region == FALCON_REGION_CUSTOM and fallback_region == FALCON_REGION_CUSTOM:
        region = FALCON_REGION_CUSTOM
    return {
        "api_region": region,
        "api_base_url": _normalize_base_url(connector.base_url),
        "region_switched": bool(connector.region_switched),
        "region_label": region_label(region),
    }


@api_view(["GET", "PUT", "PATCH", "DELETE"])
@permission_classes([IsAuthenticated])
def organization_falcon_integration(request, organization_id):
    """
    GET: integration status (never returns raw secret).
    PUT/PATCH: save credentials after a live OAuth test against Falcon.
    DELETE: remove stored integration.
    """
    if denied := check_org_access(request, organization_id, "organization_falcon_integration"):
        return denied
    try:
        case = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    try:
        configured = OrganizationFalconIntegration.objects.filter(organization=case).exists()
        if denied := check_staff_to_mutate_org_integration(
            request,
            "organization_falcon_integration",
            configured=configured,
        ):
            return denied

        if request.method == "GET":
            integration = OrganizationFalconIntegration.objects.filter(organization=case).first()
            if not integration:
                return Response({"configured": False})
            data = OrganizationFalconIntegrationReadSerializer(integration).data
            data["configured"] = True
            apply_encrypted_secret_last_error(data, integration.client_secret_encrypted)
            return Response(data)

        if request.method == "DELETE":
            OrganizationFalconIntegration.objects.filter(organization=case).delete()
            return Response(status=status.HTTP_204_NO_CONTENT)

        partial = request.method == "PATCH"
        write_ser = OrganizationFalconIntegrationWriteSerializer(data=request.data, partial=partial)
        write_ser.is_valid(raise_exception=True)
        v = write_ser.validated_data

        creds, cred_err = _resolve_falcon_credentials(case, v)
        if cred_err:
            return Response({"error": cred_err}, status=status.HTTP_400_BAD_REQUEST)
        api_region, api_base_url, client_id, secret_plain = creds

        live_ok, live_detail, connector = _falcon_oauth_and_hosts_check(
            api_base_url, client_id, secret_plain
        )
        if not live_ok:
            return Response({"error": live_detail}, status=status.HTTP_400_BAD_REQUEST)

        region_info = _region_payload_from_connector(connector, api_region)
        api_region = region_info["api_region"]
        api_base_url = region_info["api_base_url"]

        integration = OrganizationFalconIntegration.objects.filter(organization=case).first()

        try:
            enc_secret = encrypt_secret(secret_plain)
        except ValueError as e:
            logger.exception("Falcon client secret encryption failed for case %s", organization_id)
            return Response(
                {
                    "error": str(e)
                    or "Could not encrypt credentials for storage. Check server configuration "
                    "(INTEGRATION_CREDENTIALS_KEY)."
                },
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )
        now = timezone.now()
        if integration:
            integration.api_region = api_region
            integration.api_base_url = api_base_url
            integration.client_id = client_id
            integration.client_secret_encrypted = enc_secret
            integration.connected_at = now
            integration.last_error = ""
            integration.save()
        else:
            integration = OrganizationFalconIntegration.objects.create(
                organization=case,
                api_region=api_region,
                api_base_url=api_base_url,
                client_id=client_id,
                client_secret_encrypted=enc_secret,
                connected_at=now,
                last_error="",
            )

        data = OrganizationFalconIntegrationReadSerializer(integration).data
        data["configured"] = True
        data["verification"] = {
            "hosts_read": True,
            "detail": live_detail,
        }
        data["host_sync_queued"] = True
        data["region_switched"] = region_info["region_switched"]
        data["region_label"] = region_info["region_label"]
        _queue_falcon_host_sync_after_save(case.id)
        try:
            refresh_and_store_capabilities(integration)
        except Exception:
            logger.exception(
                "Falcon capability probe failed after save for org %s", organization_id
            )
        return Response(data, status=status.HTTP_200_OK)

    except DatabaseError as e:
        logger.exception("Falcon integration database error for case %s", organization_id)
        return Response(
            {
                "error": (
                    "Database error while accessing CrowdStrike integration storage. "
                    "On the API server run: python manage.py migrate"
                ),
                "detail": str(e),
            },
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def organization_falcon_test_credentials(request, organization_id):
    """
    OAuth + Hosts API probe from the request body. Merges with saved secret when
    configured and client_secret is omitted. Does not persist credentials.
    """
    if denied := check_org_access(request, organization_id, "organization_falcon_test_credentials"):
        return denied
    try:
        case = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    try:
        write_ser = OrganizationFalconIntegrationWriteSerializer(data=request.data, partial=True)
        write_ser.is_valid(raise_exception=True)
        v = write_ser.validated_data

        creds, cred_err = _resolve_falcon_credentials(case, v)
        if cred_err:
            return Response(
                {"ok": False, "error": cred_err},
                status=status.HTTP_400_BAD_REQUEST,
            )
        api_region, api_base_url, client_id, secret_plain = creds

        live_ok, live_detail, connector = _falcon_oauth_and_hosts_check(
            api_base_url, client_id, secret_plain
        )
        if not live_ok:
            return Response(
                {"ok": False, "error": live_detail},
                status=status.HTTP_400_BAD_REQUEST,
            )
        region_info = _region_payload_from_connector(connector, api_region)
        return Response(
            {
                "ok": True,
                "hosts_read": True,
                "detail": live_detail,
                **region_info,
            }
        )
    except DatabaseError as e:
        logger.exception("Falcon test-credentials database error for case %s", organization_id)
        return Response(
            {
                "ok": False,
                "error": (
                    "Database error while accessing CrowdStrike integration storage. "
                    "On the API server run: python manage.py migrate"
                ),
                "detail": str(e),
            },
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def organization_falcon_verify(request, organization_id):
    """
    Re-check saved credentials: OAuth token + minimal Hosts API call (Hosts Read).
    """
    if denied := check_org_access(request, organization_id, "organization_falcon_verify"):
        return denied
    try:
        case = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    integration = OrganizationFalconIntegration.objects.filter(organization=case).first()
    if not integration:
        return Response(
            {"ok": False, "error": "Falcon integration is not configured for this case."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    try:
        secret_plain = decrypt_secret(integration.client_secret_encrypted)
    except ValueError as e:
        return Response({"ok": False, "error": str(e)}, status=status.HTTP_400_BAD_REQUEST)

    live_ok, live_detail, connector = _falcon_oauth_and_hosts_check(
        integration.api_base_url, integration.client_id, secret_plain
    )
    if not live_ok:
        return Response(
            {"ok": False, "error": live_detail},
            status=status.HTTP_400_BAD_REQUEST,
        )

    region_info = _region_payload_from_connector(
        connector,
        (integration.api_region or "").strip().lower()
        or region_code_from_base_url(integration.api_base_url),
    )
    if region_info["api_base_url"] != _normalize_base_url(integration.api_base_url) or region_info[
        "api_region"
    ] != (integration.api_region or ""):
        integration.api_region = region_info["api_region"]
        integration.api_base_url = region_info["api_base_url"]
        integration.save(update_fields=["api_region", "api_base_url", "updated_at"])

    try:
        refresh_and_store_capabilities(integration)
    except Exception:
        logger.exception("Falcon capability probe failed after verify for org %s", organization_id)

    return Response(
        {
            "ok": True,
            "hosts_read": True,
            "detail": (
                "Saved API client can obtain a token and call the Hosts API "
                "(Phase 1 permissions are sufficient)."
            ),
            **region_info,
        }
    )


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def organization_falcon_sync_hosts(request, organization_id):
    """Pull Falcon host inventory and upsert Systems for this case."""
    if denied := check_org_access(request, organization_id, "organization_falcon_sync_hosts"):
        return denied
    try:
        case = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    integration = OrganizationFalconIntegration.objects.filter(organization=case).first()
    if not integration:
        return Response(
            {"error": "Falcon integration is not configured for this case."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    try:
        stats = sync_falcon_hosts(case, integration)
    except Exception as e:
        logger.exception("Falcon host sync failed for case %s", organization_id)
        integration.last_error = str(e)[:8000]
        integration.save(update_fields=["last_error"])
        return Response({"error": str(e)}, status=status.HTTP_502_BAD_GATEWAY)

    integration.last_sync_at = timezone.now()
    integration.last_error = ""
    integration.save(update_fields=["last_sync_at", "last_error"])
    stats["last_sync_at"] = integration.last_sync_at.isoformat()
    return Response(stats)


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def organization_falcon_capabilities(request, organization_id):
    """
    GET capability snapshot for a configured Falcon integration.

    Query ?refresh=1 to re-run live API probes (otherwise returns cache when available).
    """
    if denied := check_org_access(request, organization_id, "organization_falcon_capabilities"):
        return denied
    try:
        case = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    integration = OrganizationFalconIntegration.objects.filter(organization=case).first()
    if not integration:
        return Response(
            {"error": "Falcon integration is not configured for this organization."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    refresh = request.query_params.get("refresh") in ("1", "true", "yes")
    try:
        if refresh:
            payload = refresh_and_store_capabilities(integration)
        else:
            payload = build_capabilities_payload(integration, probe_live=False)
            if not integration.capabilities_snapshot:
                payload = refresh_and_store_capabilities(integration)
    except ValueError as exc:
        return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
    except Exception as exc:
        logger.exception("Falcon capabilities failed for org %s", organization_id)
        return Response({"error": str(exc)}, status=status.HTTP_502_BAD_GATEWAY)

    payload["configured"] = True
    return Response(payload)
