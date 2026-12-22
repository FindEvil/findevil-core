"""DRF views for SentinelOne organization integrations."""

from __future__ import annotations

import logging

from django.conf import settings
from django.db import DatabaseError
from django.utils import timezone
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from .edr_connectors.sentinelone import SentinelOneConnector
from .integration_crypto import (
    apply_encrypted_secret_last_error,
    decrypt_secret,
    encrypt_secret,
)
from .models import Organization, OrganizationSentinelOneIntegration
from .sentinelone_capabilities import (
    EXPIRY_EXPIRED,
    EXPIRY_UNKNOWN,
    apply_token_details,
    expiry_status_from_dates,
    refresh_and_store_capabilities,
    sync_sentinelone_capabilities,
)
from .sentinelone_hosts import (
    SENTINELONE_SELECTION_CUSTOM,
    region_prefix_from_host,
    resolve_sentinelone_console_url,
    selection_label,
)
from .serializers import (
    OrganizationSentinelOneIntegrationReadSerializer,
    OrganizationSentinelOneIntegrationWriteSerializer,
)
from .tenant_permissions import (
    check_org_access,
    check_staff_to_mutate_org_integration,
    is_staff_user,
)

logger = logging.getLogger(__name__)


def _queue_sentinelone_capability_refresh(organization_id: int) -> None:
    """Queue capability + expiry refresh after save (DEBUG sync fallback)."""
    try:
        from .tasks import refresh_sentinelone_capabilities_for_org

        refresh_sentinelone_capabilities_for_org.delay(organization_id)
        logger.info("Queued SentinelOne capability refresh for org %s", organization_id)
    except Exception as exc:
        logger.warning(
            "Could not queue SentinelOne capability refresh for org %s: %s",
            organization_id,
            exc,
        )
        if not settings.DEBUG:
            return
        try:
            integration = OrganizationSentinelOneIntegration.objects.filter(
                organization_id=organization_id
            ).first()
            if integration:
                sync_sentinelone_capabilities(integration)
        except Exception:
            logger.exception(
                "DEBUG fallback SentinelOne capability refresh failed for org %s",
                organization_id,
            )


def _queue_sentinelone_host_sync(organization_id: int) -> None:
    """
    Queue background agent inventory sync (AC 14).

    Falls back to synchronous sync in DEBUG if the broker queue is unavailable.
    """
    try:
        from .tasks import sync_sentinelone_hosts_for_org

        sync_sentinelone_hosts_for_org.delay(organization_id)
        logger.info("Queued SentinelOne host sync for org %s", organization_id)
    except Exception as exc:
        logger.warning(
            "Could not queue SentinelOne host sync for org %s: %s",
            organization_id,
            exc,
        )
        if not settings.DEBUG:
            return
        try:
            from .models import Organization
            from .sentinelone_sync import sync_sentinelone_hosts

            case = Organization.objects.filter(id=organization_id).first()
            integration = OrganizationSentinelOneIntegration.objects.filter(
                organization_id=organization_id
            ).first()
            if case and integration:
                sync_sentinelone_hosts(case, integration)
                logger.info(
                    "DEBUG: synchronous SentinelOne host sync finished for org %s",
                    organization_id,
                )
        except Exception:
            logger.exception(
                "DEBUG fallback SentinelOne host sync failed for org %s", organization_id
            )


def _resolve_sentinelone_credentials(
    case: Organization,
    v: dict,
    *,
    is_admin: bool,
) -> tuple[tuple[str, str, str, str, str] | None, str | None]:
    """
    Merge request body with saved integration.

    Returns (selection, console_url, site_id, site_name, token_plain) or None, error.
    Empty token keeps the existing one only when host and site are unchanged.
    """
    integration = OrganizationSentinelOneIntegration.objects.filter(organization=case).first()

    requested_selection = (v.get("selection") or "").strip().lower() or None
    requested_url = (v.get("console_url") or "").strip()
    requested_site = (v.get("site_id") or "").strip()
    requested_site_name = (v.get("site_name") or "").strip()

    if not requested_selection and not requested_url and integration:
        selection = integration.selection
        console_url = integration.console_url
    else:
        try:
            selection, console_url = resolve_sentinelone_console_url(
                selection=requested_selection
                or (integration.selection if integration and not requested_url else None),
                console_url=requested_url or (integration.console_url if integration else None),
                is_admin=is_admin,
            )
        except ValueError as exc:
            return None, str(exc)

    if not requested_site and integration:
        site_id = integration.site_id
        site_name = requested_site_name or integration.site_name or ""
    else:
        site_id = requested_site
        site_name = requested_site_name

    if not console_url:
        return None, "console_url is required."
    if not site_id:
        return None, "site_id is required."
    if not str(site_id).isdigit():
        return None, "site_id must be numeric."

    if "api_token" in v:
        token_in_body = v["api_token"] or ""
    else:
        token_in_body = None

    if not integration:
        if token_in_body is None or not str(token_in_body).strip():
            return None, "api_token is required when creating a new integration."
        token_plain = str(token_in_body).strip()
    else:
        if token_in_body is None or str(token_in_body).strip() == "":
            saved_url = (integration.console_url or "").rstrip("/")
            saved_site = (integration.site_id or "").strip()
            if console_url.rstrip("/") != saved_url or str(site_id) != saved_site:
                return (
                    None,
                    "api_token is required when changing console host or site for an "
                    "existing integration.",
                )
            try:
                token_plain = decrypt_secret(integration.api_token_encrypted)
            except ValueError as exc:
                return None, str(exc)
        else:
            token_plain = str(token_in_body).strip()

    return (selection, console_url, str(site_id), site_name, token_plain), None


def _live_connect_check(
    console_url: str,
    token_plain: str,
    site_id: str,
) -> tuple[bool, str, SentinelOneConnector, dict]:
    """
    Test connection + site binding + token expiry read.

    Returns (ok, detail, connector, extras).
    """
    connector = SentinelOneConnector(console_url, {"api_token": token_plain}, site_id=site_id)
    test = connector.test_connection()
    if not test.get("ok"):
        return False, test.get("detail") or "Could not connect.", connector, {"test": test}

    sites = connector.list_sites()
    if not sites.get("ok"):
        return False, sites.get("error") or "Could not list sites.", connector, {"sites": sites}

    site_ids = {str(s["id"]) for s in sites.get("sites") or []}
    if str(site_id) not in site_ids:
        return (
            False,
            f"Site {site_id} is not visible to this token. Choose a site the token can access.",
            connector,
            {"sites": sites},
        )

    details = connector.fetch_token_details()
    extras = {
        "test": test,
        "sites": sites,
        "token_details": details,
        "token_expiry_status": (
            expiry_status_from_dates(details.get("token_expires_at"))
            if details.get("ok")
            else EXPIRY_UNKNOWN
        ),
    }
    return True, "connected", connector, extras


@api_view(["GET", "PUT", "PATCH", "DELETE"])
@permission_classes([IsAuthenticated])
def organization_sentinelone_integration(request, organization_id):
    """
    GET: integration status (never returns the API token).
    PUT/PATCH: save after live connect + site binding.
    DELETE: disconnect — erase token, expiry dates, and capability snapshot.
    """
    if denied := check_org_access(request, organization_id, "organization_sentinelone_integration"):
        return denied
    try:
        case = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    try:
        configured = OrganizationSentinelOneIntegration.objects.filter(organization=case).exists()
        if denied := check_staff_to_mutate_org_integration(
            request,
            "organization_sentinelone_integration",
            configured=configured,
        ):
            return denied

        if request.method == "GET":
            integration = OrganizationSentinelOneIntegration.objects.filter(
                organization=case
            ).first()
            if not integration:
                return Response({"configured": False})
            data = OrganizationSentinelOneIntegrationReadSerializer(integration).data
            data["configured"] = True
            data["region_prefix"] = region_prefix_from_host(integration.console_url)
            data["selection_label"] = selection_label(integration.selection)
            data["token_expiry_status"] = expiry_status_from_dates(integration.token_expires_at)
            data["token_saved"] = True
            apply_encrypted_secret_last_error(data, integration.api_token_encrypted)
            return Response(data)

        if request.method == "DELETE":
            # Erase token ciphertext, expiry dates, and capability snapshot by
            # deleting the row. Synced Systems / indexed alerts remain.
            OrganizationSentinelOneIntegration.objects.filter(organization=case).delete()
            return Response(status=status.HTTP_204_NO_CONTENT)

        partial = request.method == "PATCH"
        write_ser = OrganizationSentinelOneIntegrationWriteSerializer(
            data=request.data, partial=partial
        )
        write_ser.is_valid(raise_exception=True)
        v = write_ser.validated_data

        creds, cred_err = _resolve_sentinelone_credentials(
            case, v, is_admin=is_staff_user(request.user)
        )
        if cred_err:
            return Response({"error": cred_err}, status=status.HTTP_400_BAD_REQUEST)
        selection, console_url, site_id, site_name, token_plain = creds

        live_ok, live_detail, _connector, extras = _live_connect_check(
            console_url, token_plain, site_id
        )
        if not live_ok:
            return Response({"error": live_detail}, status=status.HTTP_400_BAD_REQUEST)

        # Prefer vendor site name when not provided.
        if not site_name:
            for site in (extras.get("sites") or {}).get("sites") or []:
                if str(site.get("id")) == str(site_id):
                    site_name = site.get("name") or ""
                    break

        try:
            enc_token = encrypt_secret(token_plain)
        except ValueError as exc:
            logger.exception("SentinelOne token encryption failed for org %s", organization_id)
            return Response(
                {
                    "error": str(exc)
                    or "Could not encrypt credentials for storage. Check server configuration "
                    "(INTEGRATION_CREDENTIALS_KEY)."
                },
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

        now = timezone.now()
        integration = OrganizationSentinelOneIntegration.objects.filter(organization=case).first()
        if integration:
            integration.selection = selection
            integration.console_url = console_url
            integration.site_id = site_id
            integration.site_name = site_name or ""
            integration.api_token_encrypted = enc_token
            integration.connected_at = now
            integration.last_error = ""
            integration.save()
        else:
            integration = OrganizationSentinelOneIntegration.objects.create(
                organization=case,
                selection=selection,
                console_url=console_url,
                site_id=site_id,
                site_name=site_name or "",
                api_token_encrypted=enc_token,
                connected_at=now,
                last_error="",
            )

        apply_token_details(integration, extras.get("token_details") or {})
        integration.refresh_from_db()

        try:
            refresh_and_store_capabilities(integration, refresh_expiry=False)
        except Exception:
            logger.exception(
                "SentinelOne capability probe failed after save for org %s", organization_id
            )

        data = OrganizationSentinelOneIntegrationReadSerializer(integration).data
        data["configured"] = True
        data["region_prefix"] = region_prefix_from_host(integration.console_url)
        data["selection_label"] = selection_label(integration.selection)
        data["token_expiry_status"] = expiry_status_from_dates(integration.token_expires_at)
        data["token_saved"] = True
        data["verification"] = {
            "connected": True,
            "detail": live_detail,
            "via": (extras.get("test") or {}).get("via"),
        }
        data["capability_refresh_queued"] = True
        data["host_sync_queued"] = True
        _queue_sentinelone_capability_refresh(case.id)
        _queue_sentinelone_host_sync(case.id)
        return Response(data, status=status.HTTP_200_OK)

    except DatabaseError as exc:
        logger.exception("SentinelOne integration database error for org %s", organization_id)
        return Response(
            {
                "error": (
                    "Database error while accessing SentinelOne integration storage. "
                    "On the API server run: python manage.py migrate"
                ),
                "detail": str(exc),
            },
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def organization_sentinelone_test_credentials(request, organization_id):
    """
    Live connect probe from the request body. Does not persist credentials.

    When site_id is omitted and the token sees multiple sites, returns the site
    list so the UI can bind one before save.
    """
    if denied := check_org_access(
        request, organization_id, "organization_sentinelone_test_credentials"
    ):
        return denied
    try:
        case = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    try:
        write_ser = OrganizationSentinelOneIntegrationWriteSerializer(
            data=request.data, partial=True
        )
        write_ser.is_valid(raise_exception=True)
        v = dict(write_ser.validated_data)

        # Test may omit site_id to discover sites first.
        site_id = (v.get("site_id") or "").strip()
        is_admin = is_staff_user(request.user)
        integration = OrganizationSentinelOneIntegration.objects.filter(organization=case).first()

        try:
            selection, console_url = resolve_sentinelone_console_url(
                selection=(v.get("selection") or "").strip().lower() or None,
                console_url=(v.get("console_url") or "").strip()
                or (integration.console_url if integration else None),
                is_admin=is_admin,
            )
        except ValueError as exc:
            return Response({"ok": False, "error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

        if "api_token" in v and str(v.get("api_token") or "").strip():
            token_plain = str(v["api_token"]).strip()
        elif integration:
            try:
                # Empty token on test keeps saved token only when host+site match,
                # or when discovering sites for the same host.
                token_plain = decrypt_secret(integration.api_token_encrypted)
            except ValueError as exc:
                return Response(
                    {"ok": False, "error": str(exc)}, status=status.HTTP_400_BAD_REQUEST
                )
        else:
            return Response(
                {"ok": False, "error": "api_token is required."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        connector = SentinelOneConnector(
            console_url, {"api_token": token_plain}, site_id=site_id or None
        )
        test = connector.test_connection()
        if not test.get("ok"):
            return Response(
                {
                    "ok": False,
                    "error": test.get("detail") or "Could not connect.",
                    "status": test.get("status"),
                },
                status=status.HTTP_400_BAD_REQUEST,
            )

        sites_result = connector.list_sites()
        if not sites_result.get("ok"):
            return Response(
                {"ok": False, "error": sites_result.get("error") or "Could not list sites."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        sites = sites_result.get("sites") or []

        details = connector.fetch_token_details()
        expiry_status = (
            expiry_status_from_dates(details.get("token_expires_at"))
            if details.get("ok")
            else EXPIRY_UNKNOWN
        )

        needs_site_choice = not site_id and len(sites) > 1
        if site_id:
            if str(site_id) not in {str(s["id"]) for s in sites}:
                return Response(
                    {
                        "ok": False,
                        "error": (
                            f"Site {site_id} is not visible to this token. "
                            "Choose a site the token can access."
                        ),
                        "sites": sites,
                    },
                    status=status.HTTP_400_BAD_REQUEST,
                )

        return Response(
            {
                "ok": True,
                "status": "connected",
                "detail": "connected",
                "via": test.get("via"),
                "selection": selection,
                "console_url": console_url,
                "region_prefix": region_prefix_from_host(console_url),
                "selection_label": selection_label(selection),
                "sites": sites,
                "needs_site_choice": needs_site_choice,
                "site_id": site_id or (sites[0]["id"] if len(sites) == 1 else None),
                "token_created_at": (
                    details["token_created_at"].isoformat()
                    if details.get("token_created_at")
                    else None
                ),
                "token_expires_at": (
                    details["token_expires_at"].isoformat()
                    if details.get("token_expires_at")
                    else None
                ),
                "token_expiry_status": expiry_status,
                "custom": selection == SENTINELONE_SELECTION_CUSTOM,
            }
        )
    except DatabaseError as exc:
        logger.exception("SentinelOne test-credentials database error for org %s", organization_id)
        return Response(
            {
                "ok": False,
                "error": (
                    "Database error while accessing SentinelOne integration storage. "
                    "On the API server run: python manage.py migrate"
                ),
                "detail": str(exc),
            },
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def organization_sentinelone_verify(request, organization_id):
    """Re-check saved credentials and refresh capabilities + expiry."""
    if denied := check_org_access(request, organization_id, "organization_sentinelone_verify"):
        return denied
    try:
        case = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    integration = OrganizationSentinelOneIntegration.objects.filter(organization=case).first()
    if not integration:
        return Response(
            {
                "ok": False,
                "error": "SentinelOne integration is not configured for this organization.",
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    try:
        token_plain = decrypt_secret(integration.api_token_encrypted)
    except ValueError as exc:
        return Response({"ok": False, "error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

    live_ok, live_detail, _connector, extras = _live_connect_check(
        integration.console_url, token_plain, integration.site_id
    )
    if not live_ok:
        return Response(
            {"ok": False, "error": live_detail},
            status=status.HTTP_400_BAD_REQUEST,
        )

    apply_token_details(integration, extras.get("token_details") or {})
    try:
        refresh_and_store_capabilities(integration, refresh_expiry=False)
    except Exception:
        logger.exception(
            "SentinelOne capability probe failed after verify for org %s", organization_id
        )

    return Response(
        {
            "ok": True,
            "status": "connected",
            "detail": live_detail,
            "token_expiry_status": expiry_status_from_dates(integration.token_expires_at),
            "console_url": integration.console_url,
            "site_id": integration.site_id,
        }
    )


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def organization_sentinelone_sync(request, organization_id):
    """Sync now: queue inventory + threats/alerts sync (AC 14–16)."""
    if denied := check_org_access(request, organization_id, "organization_sentinelone_sync"):
        return denied
    try:
        case = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    integration = OrganizationSentinelOneIntegration.objects.filter(organization=case).first()
    if not integration:
        return Response(
            {"error": "SentinelOne integration is not configured for this organization."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    if expiry_status_from_dates(integration.token_expires_at) == EXPIRY_EXPIRED:
        integration.last_error = "token expired"
        integration.save(update_fields=["last_error", "updated_at"])
        return Response(
            {"ok": False, "error": "token expired", "token_expiry_status": EXPIRY_EXPIRED},
            status=status.HTTP_400_BAD_REQUEST,
        )

    _queue_sentinelone_host_sync(case.id)
    return Response(
        {
            "ok": True,
            "host_sync_queued": True,
            "token_expiry_status": expiry_status_from_dates(integration.token_expires_at),
            "last_sync_at": (
                integration.last_sync_at.isoformat() if integration.last_sync_at else None
            ),
        }
    )


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def organization_sentinelone_capabilities(request, organization_id):
    """GET capability snapshot; ?refresh=1 re-runs expiry + GET-only preflight."""
    if denied := check_org_access(
        request, organization_id, "organization_sentinelone_capabilities"
    ):
        return denied
    try:
        case = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    integration = OrganizationSentinelOneIntegration.objects.filter(organization=case).first()
    if not integration:
        return Response(
            {"error": "SentinelOne integration is not configured for this organization."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    refresh = request.query_params.get("refresh") in ("1", "true", "yes")
    try:
        if refresh:
            payload = refresh_and_store_capabilities(integration, refresh_expiry=True)
        else:
            from .sentinelone_capabilities import build_capabilities_payload

            payload = build_capabilities_payload(integration, probe_live=False)
            if not integration.capabilities_snapshot:
                payload = refresh_and_store_capabilities(integration, refresh_expiry=True)
    except ValueError as exc:
        return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
    except Exception as exc:
        logger.exception("SentinelOne capabilities failed for org %s", organization_id)
        return Response({"error": str(exc)}, status=status.HTTP_502_BAD_GATEWAY)

    payload["configured"] = True
    return Response(payload)
