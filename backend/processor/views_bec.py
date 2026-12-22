"""DRF views for Microsoft 365 and Google Workspace BEC connectors."""

from __future__ import annotations

import logging
import secrets

from django.conf import settings
from django.http import HttpResponseRedirect
from django.utils import timezone
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response

from .bec_connectors.gaps import overall_connection_status
from .bec_connectors.google_workspace.collection import collect_google_bec, probe_google_sources
from .bec_connectors.google_workspace.scopes import (
    GOOGLE_ADMIN_CONSOLE_DWD_URL,
    GOOGLE_BEC_SCOPES,
)
from .bec_connectors.m365.collection import collect_m365_bec, probe_m365_sources
from .bec_connectors.m365.regions import (
    admin_consent_url,
    entra_app_registration_console_url,
    region_label,
)
from .models import (
    Organization,
    OrganizationGoogleWorkspaceBecIntegration,
    OrganizationMicrosoft365BecIntegration,
)
from .serializers import (
    OrganizationGoogleWorkspaceBecIntegrationReadSerializer,
    OrganizationGoogleWorkspaceBecIntegrationWriteSerializer,
    OrganizationMicrosoft365BecIntegrationReadSerializer,
    OrganizationMicrosoft365BecIntegrationWriteSerializer,
)
from .tenant_permissions import check_org_access, check_staff_to_mutate_org_integration

logger = logging.getLogger(__name__)


def _m365_consent_frontend_redirect(
    integration: OrganizationMicrosoft365BecIntegration, *, ok: bool
):
    template = (
        getattr(settings, "M365_BEC_ADMIN_CONSENT_SUCCESS_PATH", "")
        if ok
        else getattr(settings, "M365_BEC_ADMIN_CONSENT_ERROR_PATH", "")
    )
    path = template.format(organization_id=integration.organization_id)
    base = getattr(settings, "M365_BEC_FRONTEND_BASE_URL", "").rstrip("/")
    return HttpResponseRedirect(f"{base}{path}")


def _queue_m365_collection(organization_id: int) -> None:
    try:
        from .tasks import collect_microsoft365_bec_for_org

        collect_microsoft365_bec_for_org.delay(organization_id)
    except Exception as exc:
        logger.warning("Could not queue M365 BEC collection for org %s: %s", organization_id, exc)


def _queue_google_collection(organization_id: int) -> None:
    try:
        from .tasks import collect_google_workspace_bec_for_org

        collect_google_workspace_bec_for_org.delay(organization_id)
    except Exception as exc:
        logger.warning("Could not queue Google BEC collection for org %s: %s", organization_id, exc)


@api_view(["GET", "PUT", "DELETE"])
@permission_classes([IsAuthenticated])
def organization_microsoft365_bec_integration(request, organization_id):
    if denied := check_org_access(request, organization_id, "organization_microsoft365_bec"):
        return denied

    case = Organization.objects.filter(id=organization_id).first()
    if not case:
        return Response({"detail": "Not found."}, status=status.HTTP_404_NOT_FOUND)

    integration = OrganizationMicrosoft365BecIntegration.objects.filter(organization=case).first()

    if request.method == "GET":
        if not integration:
            return Response({"configured": False})
        data = OrganizationMicrosoft365BecIntegrationReadSerializer(integration).data
        data["configured"] = True
        return Response(data)

    configured = integration is not None
    if denied := check_staff_to_mutate_org_integration(
        request,
        "organization_microsoft365_bec",
        configured=configured,
    ):
        return denied

    if request.method == "DELETE":
        if integration:
            integration.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)

    ser = OrganizationMicrosoft365BecIntegrationWriteSerializer(data=request.data)
    ser.is_valid(raise_exception=True)
    v = ser.validated_data
    row = integration or OrganizationMicrosoft365BecIntegration(organization=case)
    if "cloud_region" in v:
        row.cloud_region = v["cloud_region"] or row.cloud_region
    for field in ("custom_login_url", "custom_graph_url", "custom_manage_url", "tenant_id"):
        if field in v:
            setattr(row, field, v.get(field) or "")
    if "scheduled_collection_enabled" in v:
        row.scheduled_collection_enabled = bool(v["scheduled_collection_enabled"])
    row.save()
    out = OrganizationMicrosoft365BecIntegrationReadSerializer(row).data
    out["configured"] = True
    return Response(out)


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def organization_microsoft365_bec_admin_consent_link(request, organization_id):
    if denied := check_org_access(
        request, organization_id, "organization_microsoft365_bec_consent"
    ):
        return denied
    configured = OrganizationMicrosoft365BecIntegration.objects.filter(
        organization_id=organization_id
    ).exists()
    if denied := check_staff_to_mutate_org_integration(
        request,
        "organization_microsoft365_bec_consent",
        configured=configured,
    ):
        return denied

    client_id = (getattr(settings, "M365_BEC_APP_CLIENT_ID", None) or "").strip()
    if not client_id:
        return Response(
            {"detail": "Microsoft 365 BEC app is not configured on this deployment."},
            status=status.HTTP_503_SERVICE_UNAVAILABLE,
        )

    case = Organization.objects.get(id=organization_id)
    integration, _ = OrganizationMicrosoft365BecIntegration.objects.get_or_create(organization=case)
    state = secrets.token_urlsafe(32)
    integration.admin_consent_state = state
    integration.consent_status = "awaiting_admin"
    integration.connection_status = "awaiting_admin"
    integration.save(
        update_fields=["admin_consent_state", "consent_status", "connection_status", "updated_at"]
    )

    redirect_path = getattr(settings, "M365_BEC_ADMIN_CONSENT_REDIRECT_PATH", "")
    redirect_uri = request.build_absolute_uri(redirect_path)
    tenant = (request.data.get("tenant") or "organizations").strip()
    url = admin_consent_url(
        cloud=integration.cloud_region,
        tenant=tenant,
        client_id=client_id,
        redirect_uri=redirect_uri,
        state=state,
    )
    return Response(
        {
            "admin_consent_url": url,
            "state": state,
            "console_deep_link": entra_app_registration_console_url(integration.cloud_region),
            "cloud_label": region_label(integration.cloud_region),
        }
    )


@api_view(["GET"])
@permission_classes([AllowAny])
def microsoft365_bec_admin_consent_callback(request):
    """Public redirect target for Microsoft admin consent (#831, #830)."""
    state = (request.GET.get("state") or "").strip()
    tenant = (request.GET.get("tenant") or "").strip()
    error = (request.GET.get("error") or "").strip()
    integration = OrganizationMicrosoft365BecIntegration.objects.filter(
        admin_consent_state=state
    ).first()
    if not integration or not state:
        return Response(
            {"detail": "Invalid or expired consent state."}, status=status.HTTP_400_BAD_REQUEST
        )
    if error:
        integration.consent_status = "declined"
        integration.connection_status = "not_connected"
        integration.last_error = error
        integration.save(
            update_fields=["consent_status", "connection_status", "last_error", "updated_at"]
        )
        return _m365_consent_frontend_redirect(integration, ok=False)

    integration.tenant_id = tenant or integration.tenant_id
    integration.consent_status = "granted"
    integration.consent_at = timezone.now()
    integration.connected_at = integration.connected_at or timezone.now()
    integration.connection_status = "connected"
    integration.admin_consent_state = ""
    integration.last_error = ""
    integration.save(
        update_fields=[
            "tenant_id",
            "consent_status",
            "consent_at",
            "connected_at",
            "connection_status",
            "admin_consent_state",
            "last_error",
            "updated_at",
        ]
    )
    try:
        probe_m365_sources(integration.organization, integration)
        integration.connection_status = overall_connection_status(integration.source_gaps or {})
        integration.last_connection_test_at = timezone.now()
        integration.save(
            update_fields=["connection_status", "last_connection_test_at", "source_gaps"]
        )
        _queue_m365_collection(integration.organization_id)
    except Exception as exc:
        integration.last_error = str(exc)
        integration.save(update_fields=["last_error", "updated_at"])
    return _m365_consent_frontend_redirect(integration, ok=True)


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def organization_microsoft365_bec_connection_test(request, organization_id):
    if denied := check_org_access(request, organization_id, "organization_microsoft365_bec_test"):
        return denied
    integration = OrganizationMicrosoft365BecIntegration.objects.filter(
        organization_id=organization_id
    ).first()
    if not integration or not integration.tenant_id:
        return Response(
            {"detail": "Microsoft 365 is not connected."}, status=status.HTTP_400_BAD_REQUEST
        )
    results = probe_m365_sources(integration.organization, integration)
    integration.connection_status = overall_connection_status(integration.source_gaps or {})
    integration.last_connection_test_at = timezone.now()
    integration.save(update_fields=["connection_status", "last_connection_test_at", "source_gaps"])
    return Response(
        {
            "connection_status": integration.connection_status,
            "source_gaps": integration.source_gaps,
            "results": [r.to_dict() for r in results],
        }
    )


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def organization_microsoft365_bec_collect(request, organization_id):
    if denied := check_org_access(
        request, organization_id, "organization_microsoft365_bec_collect"
    ):
        return denied
    integration = OrganizationMicrosoft365BecIntegration.objects.filter(
        organization_id=organization_id
    ).first()
    if not integration or not integration.tenant_id:
        return Response(
            {"detail": "Microsoft 365 is not connected."}, status=status.HTTP_400_BAD_REQUEST
        )
    stats = collect_m365_bec(integration.organization, integration)
    return Response({"stats": stats})


@api_view(["GET", "PUT", "DELETE"])
@permission_classes([IsAuthenticated])
def organization_google_workspace_bec_integration(request, organization_id):
    if denied := check_org_access(request, organization_id, "organization_google_workspace_bec"):
        return denied

    case = Organization.objects.filter(id=organization_id).first()
    if not case:
        return Response({"detail": "Not found."}, status=status.HTTP_404_NOT_FOUND)

    integration = OrganizationGoogleWorkspaceBecIntegration.objects.filter(
        organization=case
    ).first()

    if request.method == "GET":
        if not integration:
            client_id = (
                getattr(settings, "GOOGLE_BEC_SERVICE_ACCOUNT_CLIENT_ID", None) or ""
            ).strip()
            return Response(
                {
                    "configured": False,
                    "service_account_client_id": client_id,
                    "scopes": list(GOOGLE_BEC_SCOPES),
                    "domain_wide_delegation_console_url": GOOGLE_ADMIN_CONSOLE_DWD_URL,
                }
            )
        data = OrganizationGoogleWorkspaceBecIntegrationReadSerializer(integration).data
        data["configured"] = True
        data["scopes"] = list(GOOGLE_BEC_SCOPES)
        data["domain_wide_delegation_console_url"] = GOOGLE_ADMIN_CONSOLE_DWD_URL
        return Response(data)

    configured = integration is not None
    if denied := check_staff_to_mutate_org_integration(
        request,
        "organization_google_workspace_bec",
        configured=configured,
    ):
        return denied

    if request.method == "DELETE":
        if integration:
            integration.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)

    ser = OrganizationGoogleWorkspaceBecIntegrationWriteSerializer(data=request.data)
    ser.is_valid(raise_exception=True)
    v = ser.validated_data
    row = integration or OrganizationGoogleWorkspaceBecIntegration(organization=case)
    for field in ("primary_domain", "customer_id", "impersonate_admin"):
        if field in v:
            setattr(row, field, v.get(field) or "")
    if "scheduled_collection_enabled" in v:
        row.scheduled_collection_enabled = bool(v["scheduled_collection_enabled"])
    client_id = (getattr(settings, "GOOGLE_BEC_SERVICE_ACCOUNT_CLIENT_ID", None) or "").strip()
    row.service_account_client_id = client_id
    if row.impersonate_admin and row.primary_domain:
        row.authorization_status = "authorized"
        row.connected_at = row.connected_at or timezone.now()
        row.connection_status = "awaiting_admin"
    row.save()
    out = OrganizationGoogleWorkspaceBecIntegrationReadSerializer(row).data
    out["configured"] = True
    return Response(out)


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def organization_google_workspace_bec_connection_test(request, organization_id):
    if denied := check_org_access(
        request, organization_id, "organization_google_workspace_bec_test"
    ):
        return denied
    integration = OrganizationGoogleWorkspaceBecIntegration.objects.filter(
        organization_id=organization_id
    ).first()
    if not integration or not integration.impersonate_admin:
        return Response(
            {"detail": "Google Workspace is not configured."}, status=status.HTTP_400_BAD_REQUEST
        )
    results = probe_google_sources(integration.organization, integration)
    integration.connection_status = overall_connection_status(integration.source_gaps or {})
    integration.last_connection_test_at = timezone.now()
    integration.authorization_status = "authorized"
    integration.save(
        update_fields=[
            "connection_status",
            "last_connection_test_at",
            "authorization_status",
            "source_gaps",
        ]
    )
    return Response(
        {
            "connection_status": integration.connection_status,
            "source_gaps": integration.source_gaps,
            "results": [r.to_dict() for r in results],
        }
    )


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def organization_google_workspace_bec_collect(request, organization_id):
    if denied := check_org_access(
        request, organization_id, "organization_google_workspace_bec_collect"
    ):
        return denied
    integration = OrganizationGoogleWorkspaceBecIntegration.objects.filter(
        organization_id=organization_id
    ).first()
    if not integration or not integration.impersonate_admin:
        return Response(
            {"detail": "Google Workspace is not configured."}, status=status.HTTP_400_BAD_REQUEST
        )
    stats = collect_google_bec(integration.organization, integration)
    return Response({"stats": stats})
