"""Paged disk-image file listing API (#513 / Spec v3.1).

No CSV download in v1 (Ryan). Tenant isolation via System + Organization scope.
"""

from __future__ import annotations

from django.utils.dateparse import parse_datetime
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from processor.models import DiskImageFileListing, System
from processor.tenant_permissions import check_system_access

DEFAULT_PAGE_SIZE = 50
MAX_PAGE_SIZE = 200


def _iso(value) -> str | None:
    if value is None:
        return None
    if hasattr(value, "isoformat"):
        return value.isoformat().replace("+00:00", "Z")
    parsed = parse_datetime(str(value))
    if parsed is None:
        return str(value)
    return parsed.isoformat().replace("+00:00", "Z")


def _serialize_row(row: DiskImageFileListing) -> dict:
    return {
        "id": row.id,
        "organization_id": row.organization_id,
        "system_id": row.system_id,
        "image_id": row.image_id,
        "partition_index": row.partition_index,
        "entry_number": row.entry_number,
        "sequence": row.sequence,
        "full_path": row.full_path,
        "name": row.name,
        "type": row.type,
        "size": row.size,
        "is_deleted": row.is_deleted,
        "created": _iso(row.created),
        "modified": _iso(row.modified),
        "accessed": _iso(row.accessed),
        "mft_modified": _iso(row.mft_modified),
        "source": row.source,
    }


def _parse_bool(raw: str | None) -> bool:
    if raw is None:
        return False
    return str(raw).strip().lower() in {"1", "true", "yes", "on"}


def _paginate(request, queryset):
    try:
        page = max(1, int(request.GET.get("page", 1)))
    except (TypeError, ValueError):
        page = 1
    try:
        page_size = int(request.GET.get("page_size", DEFAULT_PAGE_SIZE))
    except (TypeError, ValueError):
        page_size = DEFAULT_PAGE_SIZE
    page_size = min(max(1, page_size), MAX_PAGE_SIZE)

    total = queryset.count()
    start = (page - 1) * page_size
    end = start + page_size
    rows = list(queryset[start:end])

    base_path = request.path
    query = request.GET.copy()
    next_url = None
    previous_url = None
    if end < total:
        query["page"] = str(page + 1)
        next_url = f"{base_path}?{query.urlencode()}"
    if page > 1:
        query["page"] = str(page - 1)
        previous_url = f"{base_path}?{query.urlencode()}"

    return rows, {
        "count": total,
        "next": next_url,
        "previous": previous_url,
        "page": page,
        "page_size": page_size,
    }


def _listing_queryset(system: System, request):
    # Always pin both organization and system so cross-tenant leakage is impossible.
    qs = DiskImageFileListing.objects.filter(
        system_id=system.id,
        organization_id=system.organization_id,
    ).order_by("partition_index", "full_path", "entry_number", "sequence", "id")

    partition = request.GET.get("partition")
    if partition is not None and str(partition).strip() != "":
        try:
            qs = qs.filter(partition_index=int(partition))
        except (TypeError, ValueError):
            qs = qs.none()

    path_prefix = (request.GET.get("path_prefix") or "").strip()
    if path_prefix:
        qs = qs.filter(full_path__istartswith=path_prefix)

    name = (request.GET.get("name") or "").strip()
    if name:
        qs = qs.filter(name__icontains=name)

    if _parse_bool(request.GET.get("deleted_only")):
        qs = qs.filter(is_deleted=True)

    return qs


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def system_file_listing(request, system_id):
    """GET /api/systems/<id>/file-listing/ — paged/filtered listing (no CSV)."""
    if denied := check_system_access(request, system_id, "system_file_listing"):
        return denied
    try:
        system = System.objects.get(id=system_id)
    except System.DoesNotExist:
        return Response({"error": "System not found"}, status=status.HTTP_404_NOT_FOUND)

    qs = _listing_queryset(system, request)
    rows, page_meta = _paginate(request, qs)
    has_any = DiskImageFileListing.objects.filter(
        system_id=system.id,
        organization_id=system.organization_id,
    ).exists()

    return Response(
        {
            **page_meta,
            "results": [_serialize_row(row) for row in rows],
            "has_file_listing": has_any,
        }
    )
