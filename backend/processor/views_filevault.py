"""Organization-scoped FileVault API views."""

from __future__ import annotations

import logging

from django.conf import settings
from django.core.cache import cache
from django.db import transaction
from django.db.models import Count, F, Q
from django.http import StreamingHttpResponse
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from .filevault_tasks import (
    filevault_acquire_sentinelone_threat_task,
    filevault_recover_4104_task,
    filevault_scan_mft_task,
)
from .models import FileVaultFile, Organization, System
from .storage_backends.filevault import build_filevault_preview_payload, iter_filevault_object
from .tenant_permissions import check_org_access, check_system_access

logger = logging.getLogger(__name__)

DEFAULT_PAGE_SIZE = 50
MAX_PAGE_SIZE = 200
EDR_FILEVAULT_SOURCES = ("edr", "sentinelone", "falcon", "crowdstrike", "velociraptor")

_RECOVER_4104_CACHE_PREFIX = "filevault_recover_4104_system:"
_RECOVER_4104_CACHE_TTL_SECONDS = 86_400


def _recover_4104_cache_key(system_id: int) -> str:
    return f"{_RECOVER_4104_CACHE_PREFIX}{int(system_id)}"


def _bind_recover_4104_task(system_id: int, task_id: str) -> bool:
    """Reserve a per-system 4104 recovery slot; return False when already in flight."""
    return cache.add(
        _recover_4104_cache_key(system_id),
        str(task_id),
        timeout=_RECOVER_4104_CACHE_TTL_SECONDS,
    )


def release_recover_4104_lock(system_id: int) -> None:
    """Clear the per-system 4104 recovery guard after the Celery task finishes."""
    cache.delete(_recover_4104_cache_key(system_id))


def _serialize_filevault_settings(org: Organization) -> dict:
    return {
        "filevault_enabled": org.filevault_enabled,
        "filevault_last_scan_at": org.filevault_last_scan_at,
        "scan_status": org.filevault_scan_status,
        "scan_progress": org.filevault_scan_progress,
        "storage_used_bytes": org.storage_used_bytes,
        "storage_limit_bytes": org.storage_limit_bytes,
    }


def _serialize_filevault_file(row: FileVaultFile, *, include_metadata: bool = False) -> dict:
    from .identity_artifacts import get_system_name_for_es
    from .storage_backends.filevault import (
        filevault_list_filename,
        filevault_list_original_path,
        humanize_mft_sanitized_path,
        mft_provenance_from_scratch_name,
    )

    system = row.system
    host_name = (system.hostname or system.name or "").strip()
    search_system_name = get_system_name_for_es(system)
    meta = dict(row.metadata or {})

    # Backfill path/provenance for older MFT rows that stored vault leaf names.
    if row.source == "mft":
        scratch = (
            (meta.get("scratch_name") if isinstance(meta.get("scratch_name"), str) else None)
            or row.filename
            or ""
        )
        prov = mft_provenance_from_scratch_name(scratch)
        for key, value in prov.items():
            meta.setdefault(key, value)
        if not meta.get("approx_host_path") and row.original_path:
            meta["approx_host_path"] = humanize_mft_sanitized_path(str(row.original_path))

    display_name = filevault_list_filename(row, meta)
    original_path = filevault_list_original_path(row, meta)

    payload = {
        "id": row.id,
        "filename": display_name,
        "original_path": original_path,
        "size": row.size,
        "source": row.source,
        "host_name": host_name,
        "system_name": search_system_name,
        "system_id": row.system_id,
        "hash_md5": row.hash_md5,
        "hash_sha256": row.hash_sha256,
        "collected_at": row.collected_at,
        "status": row.status,
    }
    if include_metadata:
        payload["metadata"] = meta
        payload["cloud_object_key"] = row.cloud_object_key
        payload["storage_provider"] = row.storage_provider
    return payload


def _get_filevault_file_for_org(
    organization_id: int, file_id: int
) -> tuple[Organization, FileVaultFile]:
    org = Organization.objects.get(id=organization_id)
    row = FileVaultFile.objects.select_related("system").get(
        id=file_id,
        system__organization_id=organization_id,
    )
    return org, row


def _serialize_filevault_file_legacy(row: FileVaultFile) -> dict:
    return {
        "id": row.id,
        "filename": row.filename,
        "size": row.size,
        "source": row.source,
        "md5": row.hash_md5,
    }


def _paginate_queryset(request, queryset):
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
    }


def _filevault_order_by(sort_param: str) -> tuple:
    key = (sort_param or "").strip().lower()
    if key == "collected_at":
        return (F("collected_at").asc(nulls_last=True), "-created_at")
    if key == "filename":
        return ("filename", "-id")
    if key == "-filename":
        return ("-filename", "-id")
    if key == "size":
        return ("size", "-id")
    if key == "-size":
        return ("-size", "-id")
    if key == "host":
        return ("system__hostname", "system__name", "-id")
    if key == "-host":
        return ("-system__hostname", "-system__name", "-id")
    if key == "source":
        return ("source", "-id")
    if key == "-source":
        return ("-source", "-id")
    return (F("collected_at").desc(nulls_last=True), "-created_at")


def _filevault_summary(org_id: int, *, system_id: int | None = None) -> dict:
    base_qs = FileVaultFile.objects.filter(system__organization_id=org_id)
    if system_id is not None:
        base_qs = base_qs.filter(system_id=system_id)
    by_source: dict[str, int] = {"mft": 0, "4104": 0, "edr": 0, "sentinelone": 0}
    total = 0
    for row in base_qs.values("source").annotate(c=Count("id")):
        src = str(row["source"] or "").strip()
        cnt = int(row["c"] or 0)
        by_source[src] = by_source.get(src, 0) + cnt
        total += cnt
    edr_count = sum(by_source.get(src, 0) for src in EDR_FILEVAULT_SOURCES)
    host_rows = (
        base_qs.values("system_id", "system__hostname", "system__name")
        .annotate(c=Count("id"))
        .order_by("system__hostname", "system__name")
    )
    hosts = [
        {
            "id": row["system_id"],
            "name": (row["system__hostname"] or row["system__name"] or "").strip(),
            "count": int(row["c"] or 0),
        }
        for row in host_rows
    ]
    return {
        "total_count": total,
        "edr_count": edr_count,
        "by_source": by_source,
        "hosts": hosts,
    }


def _filevault_files_queryset(org_id: int, request, *, system_id: int | None = None):
    qs = FileVaultFile.objects.filter(system__organization_id=org_id).select_related("system")
    if system_id is not None:
        qs = qs.filter(system_id=system_id)
    source = (request.GET.get("source") or "").strip()
    if source == "edr_acquired":
        qs = qs.filter(source__in=EDR_FILEVAULT_SOURCES)
    elif source:
        qs = qs.filter(source=source)
    q = (request.GET.get("q") or "").strip()
    if q:
        qs = qs.filter(
            Q(filename__icontains=q)
            | Q(original_path__icontains=q)
            | Q(hash_md5__icontains=q)
            | Q(hash_sha256__icontains=q)
            | Q(system__hostname__icontains=q)
            | Q(system__name__icontains=q)
        )
    return qs.order_by(*_filevault_order_by(request.GET.get("sort") or ""))


@api_view(["GET", "PATCH"])
@permission_classes([IsAuthenticated])
def organization_filevault(request, organization_id):
    if denied := check_org_access(request, organization_id, "organization_filevault"):
        return denied
    try:
        org = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    if request.method == "GET":
        return Response(_serialize_filevault_settings(org))

    enabled = request.data.get("filevault_enabled")
    if enabled is None:
        return Response(
            {"error": "filevault_enabled is required"}, status=status.HTTP_400_BAD_REQUEST
        )

    was_enabled = org.filevault_enabled
    org.filevault_enabled = bool(enabled)
    org.save(update_fields=["filevault_enabled"])

    if org.filevault_enabled and not was_enabled:
        if org.filevault_scan_status != Organization.FILEVAULT_SCAN_SCANNING:
            filevault_scan_mft_task.delay(org.id)

    org.refresh_from_db()
    return Response(_serialize_filevault_settings(org))


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def organization_filevault_scan(request, organization_id):
    if denied := check_org_access(request, organization_id, "organization_filevault_scan"):
        return denied
    try:
        org = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    if not org.filevault_enabled:
        return Response(
            {"error": "FileVault is disabled for this organization"},
            status=status.HTTP_400_BAD_REQUEST,
        )

    with transaction.atomic():
        org = Organization.objects.select_for_update().get(id=organization_id)
        if org.filevault_scan_status == Organization.FILEVAULT_SCAN_SCANNING:
            return Response(
                {"error": "FileVault scan already in progress"},
                status=status.HTTP_409_CONFLICT,
            )
        org.filevault_scan_status = Organization.FILEVAULT_SCAN_SCANNING
        org.save(update_fields=["filevault_scan_status"])

    task = filevault_scan_mft_task.delay(org.id)

    return Response(
        {
            "message": "FileVault MFT scan queued",
            "celery_task_id": task.id,
            "scan_status": org.filevault_scan_status,
        },
        status=status.HTTP_202_ACCEPTED,
    )


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def organization_filevault_files(request, organization_id):
    if denied := check_org_access(request, organization_id, "organization_filevault_files"):
        return denied
    try:
        Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    system_id = request.GET.get("system_id")
    parsed_system_id = None
    if system_id is not None and str(system_id).strip():
        try:
            parsed_system_id = int(system_id)
        except (TypeError, ValueError):
            return Response({"error": "Invalid system_id"}, status=status.HTTP_400_BAD_REQUEST)
        if not System.objects.filter(id=parsed_system_id, organization_id=organization_id).exists():
            return Response({"error": "System not found"}, status=status.HTTP_404_NOT_FOUND)

    qs = _filevault_files_queryset(organization_id, request, system_id=parsed_system_id)
    rows, pagination = _paginate_queryset(request, qs)
    # Keep summary org-wide so KPI totals and the host filter dropdown remain stable while filtering.
    summary = _filevault_summary(organization_id)
    payload = {
        "files": [_serialize_filevault_file(row) for row in rows],
        "pagination": pagination,
        "summary": summary,
    }
    if parsed_system_id is not None:
        payload["host_summary"] = _filevault_summary(organization_id, system_id=parsed_system_id)
    return Response(payload)


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def organization_filevault_file_detail(request, organization_id, file_id):
    if denied := check_org_access(request, organization_id, "organization_filevault_file_detail"):
        return denied
    try:
        _org, row = _get_filevault_file_for_org(organization_id, file_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)
    except FileVaultFile.DoesNotExist:
        return Response({"error": "File not found"}, status=status.HTTP_404_NOT_FOUND)

    return Response(_serialize_filevault_file(row, include_metadata=True))


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def organization_filevault_file_preview(request, organization_id, file_id):
    if denied := check_org_access(request, organization_id, "organization_filevault_file_preview"):
        return denied
    try:
        org, row = _get_filevault_file_for_org(organization_id, file_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)
    except FileVaultFile.DoesNotExist:
        return Response({"error": "File not found"}, status=status.HTTP_404_NOT_FOUND)

    try:
        limit = int(request.GET.get("limit", settings.FILEVAULT_PREVIEW_DEFAULT_LIMIT))
    except (TypeError, ValueError):
        return Response({"error": "Invalid limit"}, status=status.HTTP_400_BAD_REQUEST)

    if limit < 1 or limit > settings.FILEVAULT_PREVIEW_MAX_LIMIT:
        return Response(
            {
                "error": f"limit must be between 1 and {settings.FILEVAULT_PREVIEW_MAX_LIMIT}",
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    try:
        payload = build_filevault_preview_payload(org, row, limit=limit)
    except FileNotFoundError:
        return Response({"error": "File not found"}, status=status.HTTP_404_NOT_FOUND)
    except Exception as exc:
        logger.error("FileVault preview failed for file %s: %s", file_id, exc)
        return Response({"error": "Preview failed"}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

    return Response(payload)


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def organization_filevault_file_download(request, organization_id, file_id):
    if denied := check_org_access(request, organization_id, "organization_filevault_file_download"):
        return denied
    try:
        org, row = _get_filevault_file_for_org(organization_id, file_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)
    except FileVaultFile.DoesNotExist:
        return Response({"error": "File not found"}, status=status.HTTP_404_NOT_FOUND)

    if row.status != FileVaultFile.STATUS_AVAILABLE or not row.cloud_object_key:
        return Response({"error": "File not available"}, status=status.HTTP_404_NOT_FOUND)

    try:
        chunk_iter, safe_name = iter_filevault_object(org, row)
    except FileNotFoundError:
        return Response({"error": "File not found"}, status=status.HTTP_404_NOT_FOUND)
    except Exception as exc:
        logger.error("FileVault download failed for file %s: %s", file_id, exc)
        return Response({"error": "Download failed"}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

    response = StreamingHttpResponse(chunk_iter, content_type="application/octet-stream")
    response["Content-Disposition"] = f'attachment; filename="{safe_name}"'
    return response


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def get_filevault_files(request, system_id):
    """Deprecated: list FileVault files for a system."""
    if denied := check_system_access(request, system_id, "get_filevault_files"):
        return denied
    try:
        system = System.objects.get(id=system_id)
    except System.DoesNotExist:
        return Response({"error": "System not found"}, status=status.HTTP_404_NOT_FOUND)

    qs = _filevault_files_queryset(system.organization_id, request, system_id=system.id)
    rows = list(qs[:500])
    return Response({"files": [_serialize_filevault_file_legacy(row) for row in rows]})


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def download_filevault_file(request, system_id, file_id):
    """Deprecated: download a FileVault file scoped to a system."""
    if denied := check_system_access(request, system_id, "download_filevault_file"):
        return denied
    try:
        system = System.objects.get(id=system_id)
        FileVaultFile.objects.get(id=file_id, system=system)
    except System.DoesNotExist:
        return Response({"error": "System not found"}, status=status.HTTP_404_NOT_FOUND)
    except FileVaultFile.DoesNotExist:
        return Response({"error": "File not found"}, status=status.HTTP_404_NOT_FOUND)

    return organization_filevault_file_download(request, system.organization_id, file_id)


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def post_system_filevault_acquire(request, system_id):
    """
    EDR → FileVault acquire.

    SentinelOne threat file fetch (``source=sentinelone``) is implemented (#470).
    Other EDR sources remain phase 2 (501). Staff-only with explicit confirmation.
    """
    from .tenant_permissions import is_staff_user

    if denied := check_system_access(request, system_id, "post_system_filevault_acquire"):
        return denied

    body = request.data if isinstance(request.data, dict) else {}
    source = str(body.get("source") or "").strip().lower()
    confirmed = body.get("confirmed") is True

    # Unimplemented EDR sources stay 501 for all callers (legacy phase-2 contract).
    if source != "sentinelone":
        return Response(
            {"error": "EDR FileVault acquisition is not implemented (phase 2)"},
            status=status.HTTP_501_NOT_IMPLEMENTED,
        )

    if not is_staff_user(request.user):
        return Response(
            {"error": "Only staff can acquire EDR files into FileVault."},
            status=status.HTTP_403_FORBIDDEN,
        )

    if not confirmed:
        return Response(
            {
                "error": (
                    "Confirmation required. Set confirmed=true after the analyst "
                    "acknowledges the FileVault threat-file fetch."
                )
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    threat_id = str(body.get("threat_id") or "").strip()
    if not threat_id:
        return Response(
            {"error": "threat_id is required for source=sentinelone."},
            status=status.HTTP_400_BAD_REQUEST,
        )
    if len(threat_id) > 128 or any(ch in threat_id for ch in ("/", "\\", " ", "\n", "\r")):
        return Response(
            {"error": "threat_id is invalid."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    try:
        system = System.objects.select_related("organization").get(id=system_id)
    except System.DoesNotExist:
        return Response({"error": "System not found"}, status=status.HTTP_404_NOT_FOUND)

    org = system.organization
    if not org.filevault_enabled:
        return Response(
            {"error": "FileVault is disabled for this organization"},
            status=status.HTTP_400_BAD_REQUEST,
        )

    from .models import OrganizationSentinelOneIntegration
    from .sentinelone_threat_file import file_fetch_unavailable_reason

    integration = OrganizationSentinelOneIntegration.objects.filter(organization=org).first()
    if not integration:
        return Response(
            {"error": "SentinelOne is not configured for this organization."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    unavailable = file_fetch_unavailable_reason(integration)
    if unavailable:
        return Response(
            {"error": unavailable, "code": "feature_unavailable"},
            status=status.HTTP_403_FORBIDDEN,
        )

    meta = system.system_metadata or {}
    if meta.get("edr_platform") not in ("SentinelOne", "SentinelOneConnector"):
        return Response(
            {"error": "This system is not linked to a SentinelOne agent."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    async_result = filevault_acquire_sentinelone_threat_task.delay(system.id, threat_id)
    # Bind task → system for status polling (staff-only acquire).
    cache.set(
        f"filevault_acquire_task_system:{async_result.id}",
        int(system.id),
        timeout=86_400,
    )
    return Response(
        {
            "message": "SentinelOne threat file fetch queued",
            "celery_task_id": async_result.id,
            "source": "sentinelone",
            "threat_id": threat_id,
            "system_id": system.id,
        },
        status=status.HTTP_202_ACCEPTED,
    )


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def get_system_filevault_acquire_status(request, system_id, task_id):
    """Poll Celery status for a FileVault EDR acquire task (staff-only)."""
    from celery.result import AsyncResult

    from .tenant_permissions import is_staff_user

    if denied := check_system_access(request, system_id, "get_system_filevault_acquire_status"):
        return denied
    if not is_staff_user(request.user):
        return Response(
            {"error": "Only staff can view EDR FileVault acquire status."},
            status=status.HTTP_403_FORBIDDEN,
        )

    owner = cache.get(f"filevault_acquire_task_system:{task_id}")
    try:
        owner_ok = owner is not None and int(owner) == int(system_id)
    except (TypeError, ValueError):
        owner_ok = False
    if not owner_ok:
        return Response({"error": "Acquisition task not found"}, status=status.HTTP_404_NOT_FOUND)

    result = AsyncResult(str(task_id))
    state = (result.state or "PENDING").upper()
    payload: dict = {"celery_task_id": str(task_id), "state": state, "system_id": int(system_id)}
    if state == "PROGRESS" and isinstance(result.info, dict):
        payload["phase"] = result.info.get("phase")
        payload["message"] = result.info.get("message")
    elif state == "SUCCESS" and isinstance(result.result, dict):
        payload.update(result.result)
        payload["state"] = "SUCCESS"
    elif state == "FAILURE":
        payload["success"] = False
        payload["error"] = "Acquisition failed."
    return Response(payload)


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def post_system_filevault_recover_4104(request, system_id):
    """Recover PowerShell 4104 scripts into FileVault (REQ-FV-021)."""
    if denied := check_system_access(request, system_id, "post_system_filevault_recover_4104"):
        return denied

    try:
        system = System.objects.select_related("organization").get(id=system_id)
    except System.DoesNotExist:
        return Response({"error": "System not found"}, status=status.HTTP_404_NOT_FOUND)

    org = system.organization
    if not org.filevault_enabled:
        return Response(
            {"error": "FileVault is disabled for this organization"},
            status=status.HTTP_400_BAD_REQUEST,
        )

    body = request.data if isinstance(request.data, dict) else {}
    script_id = body.get("script_id") or None
    time_range_start = body.get("time_range_start") or None
    time_range_end = body.get("time_range_end") or None

    if not _bind_recover_4104_task(system.id, "pending"):
        return Response(
            {"error": "4104 FileVault recovery already in progress for this system"},
            status=status.HTTP_409_CONFLICT,
        )

    try:
        task = filevault_recover_4104_task.delay(
            system.id,
            script_id=script_id,
            time_range_start=time_range_start,
            time_range_end=time_range_end,
        )
    except Exception:
        release_recover_4104_lock(system.id)
        raise

    cache.set(
        _recover_4104_cache_key(system.id),
        str(task.id),
        timeout=_RECOVER_4104_CACHE_TTL_SECONDS,
    )
    return Response(
        {
            "message": "4104 FileVault recovery queued",
            "celery_task_id": task.id,
            "files_recovered": None,
        },
        status=status.HTTP_202_ACCEPTED,
    )


_MAX_RESIDENT_PRESENCE_LOOKUPS = 200


def _filevault_resident_presence_key(host: str, reference_number: str) -> str:
    return f"{host.strip().lower()}::{reference_number.strip()}"


def _resolve_org_systems_by_host(organization_id: int, hosts: set[str]) -> dict[str, list[int]]:
    """Map lowercased host label → system ids (hostname, name, or folder_path)."""
    if not hosts:
        return {}
    systems = System.objects.filter(organization_id=organization_id).only(
        "id", "hostname", "name", "folder_path", "es_system_name"
    )
    out: dict[str, list[int]] = {}
    for system in systems:
        labels = {
            (system.hostname or "").strip().lower(),
            (system.name or "").strip().lower(),
            (system.folder_path or "").strip().lower(),
            (system.es_system_name or "").strip().lower(),
        }
        labels.discard("")
        for label in labels:
            if label in hosts:
                out.setdefault(label, []).append(system.id)
    return out


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def organization_filevault_resident_presence(request, organization_id):
    """Batch presence of available MFT resident FileVault files by reference_number."""
    if denied := check_org_access(
        request, organization_id, "organization_filevault_resident_presence"
    ):
        return denied
    try:
        Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    body = request.data if isinstance(request.data, dict) else {}
    lookups = body.get("lookups")
    if not isinstance(lookups, list):
        return Response({"error": "lookups must be a list"}, status=status.HTTP_400_BAD_REQUEST)
    if len(lookups) > _MAX_RESIDENT_PRESENCE_LOOKUPS:
        return Response(
            {"error": f"At most {_MAX_RESIDENT_PRESENCE_LOOKUPS} lookups allowed"},
            status=status.HTTP_400_BAD_REQUEST,
        )

    normalized: list[tuple[str, str]] = []
    hosts: set[str] = set()
    refs: set[str] = set()
    for item in lookups:
        if not isinstance(item, dict):
            continue
        host = str(item.get("host") or item.get("system_name") or "").strip()
        ref = str(item.get("reference_number") or "").strip()
        if not host or not ref:
            continue
        host_key = host.lower()
        normalized.append((host_key, ref))
        hosts.add(host_key)
        refs.add(ref)

    if not normalized:
        return Response({"presence": {}})

    host_to_system_ids = _resolve_org_systems_by_host(organization_id, hosts)
    system_ids = {sid for ids in host_to_system_ids.values() for sid in ids}
    if not system_ids:
        return Response({"presence": {}})

    rows = (
        FileVaultFile.objects.filter(
            system_id__in=system_ids,
            source="mft",
            status=FileVaultFile.STATUS_AVAILABLE,
            metadata__reference_number__in=list(refs),
        )
        .select_related("system")
        .only(
            "id",
            "filename",
            "status",
            "metadata",
            "system_id",
            "system__hostname",
            "system__name",
            "system__folder_path",
        )
        .order_by("id")
    )

    # Build reverse: system_id → host labels for keying response the way the client asked.
    system_labels: dict[int, set[str]] = {}
    for host_key, ids in host_to_system_ids.items():
        for sid in ids:
            system_labels.setdefault(sid, set()).add(host_key)

    by_system_ref: dict[tuple[int, str], FileVaultFile] = {}
    for row in rows:
        meta = row.metadata if isinstance(row.metadata, dict) else {}
        ref = str(meta.get("reference_number") or "").strip()
        if not ref:
            continue
        key = (row.system_id, ref)
        # Prefer the first (lowest id) representative when multiple ADS streams share a ref.
        by_system_ref.setdefault(key, row)

    presence: dict[str, dict] = {}
    for host_key, ref in normalized:
        presence_key = _filevault_resident_presence_key(host_key, ref)
        if presence_key in presence:
            continue
        for sid in host_to_system_ids.get(host_key, []):
            row = by_system_ref.get((sid, ref))
            if row is None:
                continue
            presence[presence_key] = {
                "available": True,
                "file_id": row.id,
                "system_id": row.system_id,
                "filename": row.filename,
                "status": row.status,
            }
            break

    return Response({"presence": presence})
