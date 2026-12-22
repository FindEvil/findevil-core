"""DRF views for organization guided setup completion."""

from __future__ import annotations

import logging

from django.utils import timezone
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from .models import (
    Organization,
    OrganizationFalconIntegration,
    OrganizationSentinelOneIntegration,
    OrganizationStorageBackend,
)
from .serializers import OrganizationSetupSerializer
from .tenant_permissions import check_org_access

logger = logging.getLogger(__name__)


@api_view(["GET", "PATCH"])
@permission_classes([IsAuthenticated])
def organization_setup(request, organization_id):
    if denied := check_org_access(request, organization_id, "organization_setup"):
        return denied
    try:
        case = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    if request.method == "GET":
        return Response(_setup_summary(case))

    ser = OrganizationSetupSerializer(data=request.data, partial=True)
    ser.is_valid(raise_exception=True)
    v = ser.validated_data

    setup_state = dict(case.setup_state or {})
    if "integrations_skipped" in v:
        setup_state["integrations_skipped"] = v["integrations_skipped"]
    if "storage_skipped" in v:
        setup_state["storage_skipped"] = v["storage_skipped"]
    if "storage_provider" in v:
        setup_state["storage_provider"] = v["storage_provider"]
    if "connected_integrations" in v:
        setup_state["connected_integrations"] = v["connected_integrations"]

    case.setup_state = setup_state
    if v.get("complete"):
        case.setup_completed_at = timezone.now()
    case.save(update_fields=["setup_state", "setup_completed_at", "last_updated"])

    return Response(_setup_summary(case))


def _setup_summary(case: Organization) -> dict:
    falcon = OrganizationFalconIntegration.objects.filter(organization=case).first()
    sentinelone = OrganizationSentinelOneIntegration.objects.filter(organization=case).first()
    storage = OrganizationStorageBackend.objects.filter(organization=case).first()
    setup_state = case.setup_state or {}
    return {
        "organization_id": case.id,
        "name": case.name,
        "setup_completed_at": case.setup_completed_at.isoformat()
        if case.setup_completed_at
        else None,
        "setup_state": setup_state,
        "falcon_configured": falcon is not None,
        "sentinelone_configured": sentinelone is not None,
        "storage_configured": storage is not None,
        "storage_provider": storage.provider if storage else None,
        "storage_provider_display": storage.get_provider_display() if storage else None,
    }
