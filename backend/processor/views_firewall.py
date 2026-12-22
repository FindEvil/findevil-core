"""System-scoped Windows Firewall rules inventory API."""

from __future__ import annotations

import logging

from rest_framework import status
from rest_framework.decorators import api_view
from rest_framework.response import Response

from .firewall_inventory import (
    build_firewall_inventory,
    resolve_case_names_for_es,
    resolve_system_names_for_es,
)
from .identity_artifacts import get_es_client
from .models import System
from .tenant_permissions import check_system_access

logger = logging.getLogger(__name__)


@api_view(["GET"])
def system_firewall_rules(request, system_id):
    """GET /api/systems/{id}/firewall-rules/ — registry inventory + EVTX recent changes."""
    if denied := check_system_access(request, system_id, "system_firewall_rules"):
        return denied
    try:
        system = System.objects.select_related("organization").get(id=system_id)
    except System.DoesNotExist:
        return Response({"error": "System not found"}, status=status.HTTP_404_NOT_FOUND)

    case_names = resolve_case_names_for_es(system.organization)
    system_names = resolve_system_names_for_es(system)
    try:
        es = get_es_client()
        payload = build_firewall_inventory(es, case_names, system_names)
    except Exception as e:
        logger.exception("system_firewall_rules: aggregation failed")
        return Response({"error": str(e)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
    return Response(payload)
