"""Read-only OCSF field catalog HTTP API."""

from __future__ import annotations

from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from .ocsf_catalog import CatalogError, get_catalog_document, list_catalog_summaries


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def ocsf_catalog_list(request):
    """GET /api/ocsf-catalog/ — list OCSF field catalog summaries."""
    results = list_catalog_summaries()
    return Response({"count": len(results), "results": results})


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def ocsf_catalog_detail(request, artifact_type: str):
    """GET /api/ocsf-catalog/{artifact_type}/ — full catalog document."""
    try:
        document = get_catalog_document(artifact_type)
    except CatalogError as exc:
        if exc.code == "artifact_not_found":
            return Response(exc.as_dict(), status=status.HTTP_404_NOT_FOUND)
        return Response(exc.as_dict(), status=status.HTTP_503_SERVICE_UNAVAILABLE)
    return Response(document)
