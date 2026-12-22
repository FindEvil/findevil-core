"""Presigned and cloud-complete upload endpoints for pilot storage ingest."""

from __future__ import annotations

import logging
import os
import re
from datetime import timedelta

from django.conf import settings
from django.utils import timezone
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from .models import CompressedFile, System
from .serializers import CompressedFileSerializer
from .storage_backends.key_policy import ObjectKeyPolicyError, assert_object_key_for_system
from .storage_backends.quota import (
    QuotaExceededError,
    assert_quota,
    finalize_presign_quota,
    increment_storage_used,
    reserve_presign_quota,
)
from .storage_backends.resolver import StorageNotConfiguredError, resolve_storage_for_organization
from .storage_backends.upload import (
    generate_presigned_upload,
    head_resolved_object_size,
    presigned_put_upload_headers,
    raw_collection_object_key,
    stream_upload_file,
)
from .tenant_permissions import check_system_access

logger = logging.getLogger(__name__)

_SAFE_FILENAME = re.compile(r"[^A-Za-z0-9._-]+")


def _sanitize_filename(filename: str) -> str:
    base = os.path.basename((filename or "").strip())
    if not base:
        return "collection.zip"
    cleaned = _SAFE_FILENAME.sub("_", base)
    return cleaned or "collection.zip"


def _quota_error_response(exc: QuotaExceededError) -> Response:
    return Response(
        {
            "error": "Storage quota exceeded for this organization.",
            "code": "storage_quota_exceeded",
            "storage_used_bytes": exc.used,
            "storage_limit_bytes": exc.limit,
        },
        status=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
    )


def _parse_bool(value) -> bool:
    return str(value or "").lower() in ("true", "1", "yes")


def _enqueue_ingest(compressed_file_id: int, *, defer_parsing: bool) -> None:
    from .tasks import ingest_from_cloud_task

    if defer_parsing:
        ingest_from_cloud_task.delay(compressed_file_id, defer_parsing=True)
    else:
        ingest_from_cloud_task.delay(compressed_file_id)


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def system_upload_presign(request, system_id):
    denied = check_system_access(request, system_id, "system_upload_presign")
    if denied is not None:
        return denied

    try:
        system = System.objects.select_related("organization").get(id=system_id)
    except System.DoesNotExist:
        return Response({"error": "System not found"}, status=status.HTTP_404_NOT_FOUND)

    payload = request.data if isinstance(request.data, dict) else {}
    filename = _sanitize_filename(str(payload.get("filename") or "collection.zip"))
    content_type = str(payload.get("content_type") or "application/zip").strip()
    try:
        size_bytes = int(payload.get("size_bytes") or 0)
    except (TypeError, ValueError):
        return Response(
            {"error": "size_bytes must be an integer"}, status=status.HTTP_400_BAD_REQUEST
        )

    if size_bytes <= 0:
        return Response(
            {"error": "size_bytes must be positive"}, status=status.HTTP_400_BAD_REQUEST
        )

    org = system.organization
    try:
        resolved = resolve_storage_for_organization(org)
    except StorageNotConfiguredError as exc:
        return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

    object_key = raw_collection_object_key(org, system, filename)
    try:
        assert_object_key_for_system(org, system, object_key)
    except ObjectKeyPolicyError as exc:
        return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

    try:
        reserve_presign_quota(org, object_key, size_bytes)
    except QuotaExceededError as exc:
        return _quota_error_response(exc)

    expires_in = settings.PRESIGNED_UPLOAD_EXPIRY_SECONDS
    try:
        url = generate_presigned_upload(
            resolved,
            object_key,
            content_type=content_type,
            expires_in=expires_in,
            max_content_length=size_bytes,
        )
    except Exception as exc:
        from .storage_backends.quota import release_presign_quota

        release_presign_quota(org, object_key)
        logger.exception("Presign failed for system %s: %s", system_id, exc)
        return Response({"error": "Could not generate presigned upload URL."}, status=500)

    expires_at = timezone.now() + timedelta(seconds=expires_in)
    return Response(
        {
            "upload_method": "presigned_put",
            "object_key": object_key,
            "url": url,
            "headers": presigned_put_upload_headers(resolved.provider, content_type),
            "expires_at": expires_at.isoformat().replace("+00:00", "Z"),
        }
    )


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def system_upload_complete(request, system_id):
    denied = check_system_access(request, system_id, "system_upload_complete")
    if denied is not None:
        return denied

    try:
        system = System.objects.select_related("organization").get(id=system_id)
    except System.DoesNotExist:
        return Response({"error": "System not found"}, status=status.HTTP_404_NOT_FOUND)

    payload = request.data if isinstance(request.data, dict) else {}
    object_key = str(payload.get("object_key") or "").strip()
    try:
        size_bytes = int(payload.get("size_bytes") or 0)
    except (TypeError, ValueError):
        return Response(
            {"error": "size_bytes must be an integer"}, status=status.HTTP_400_BAD_REQUEST
        )

    if not object_key or size_bytes <= 0:
        return Response(
            {"error": "object_key and positive size_bytes are required"},
            status=status.HTTP_400_BAD_REQUEST,
        )

    org = system.organization
    try:
        assert_object_key_for_system(org, system, object_key)
        resolved = resolve_storage_for_organization(org)
    except ObjectKeyPolicyError as exc:
        return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
    except StorageNotConfiguredError as exc:
        return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

    try:
        actual_size_bytes = head_resolved_object_size(resolved, object_key)
    except Exception as exc:
        logger.warning("Could not verify completed upload %s: %s", object_key, exc)
        return Response(
            {"error": "Uploaded object could not be verified."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    if actual_size_bytes <= 0:
        return Response(
            {"error": "Uploaded object is empty or missing."},
            status=status.HTTP_400_BAD_REQUEST,
        )
    if actual_size_bytes != size_bytes:
        return Response(
            {"error": "size_bytes does not match uploaded object size."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    try:
        assert_quota(org, actual_size_bytes)
    except QuotaExceededError as exc:
        return _quota_error_response(exc)

    defer_parsing = _parse_bool(payload.get("defer_parsing"))
    sha256 = str(payload.get("sha256") or "").strip()

    compressed_file = CompressedFile.objects.create(
        organization=org,
        system=system,
        status="Uploaded",
        cloud_object_key=object_key,
        size_bytes=actual_size_bytes,
        sha256=sha256,
        storage_provider=resolved.storage_provider,
    )
    finalize_presign_quota(org, object_key, actual_size_bytes)

    if defer_parsing:
        from .offline_ingest import mark_ingest_queued

        mark_ingest_queued(system)
    else:
        system.status = "Pending"
        system.save(update_fields=["status"])

    _enqueue_ingest(compressed_file.id, defer_parsing=defer_parsing)

    return Response(
        {
            "compressed_file_id": compressed_file.id,
            "compressed_file": CompressedFileSerializer(compressed_file).data,
        },
        status=status.HTTP_201_CREATED,
    )


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def system_upload_reingest(request, system_id):
    denied = check_system_access(request, system_id, "system_upload_reingest")
    if denied is not None:
        return denied

    try:
        system = System.objects.select_related("organization").get(id=system_id)
    except System.DoesNotExist:
        return Response({"error": "System not found"}, status=status.HTTP_404_NOT_FOUND)

    payload = request.data if isinstance(request.data, dict) else {}
    try:
        compressed_file_id = int(payload.get("compressed_file_id"))
    except (TypeError, ValueError):
        return Response(
            {"error": "compressed_file_id is required"},
            status=status.HTTP_400_BAD_REQUEST,
        )

    try:
        compressed_file = CompressedFile.objects.get(id=compressed_file_id, system=system)
    except CompressedFile.DoesNotExist:
        return Response({"error": "Compressed file not found"}, status=status.HTTP_404_NOT_FOUND)

    if not compressed_file.cloud_object_key:
        return Response(
            {"error": "No cloud_object_key on this upload; re-upload required."},
            status=status.HTTP_409_CONFLICT,
        )

    try:
        assert_object_key_for_system(system.organization, system, compressed_file.cloud_object_key)
    except ObjectKeyPolicyError as exc:
        return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

    defer_parsing = _parse_bool(payload.get("defer_parsing"))
    compressed_file.status = "Uploaded"
    compressed_file.save(update_fields=["status"])
    if defer_parsing:
        from .offline_ingest import mark_ingest_queued

        mark_ingest_queued(system)
    _enqueue_ingest(compressed_file.id, defer_parsing=defer_parsing)

    return Response(
        {
            "compressed_file_id": compressed_file.id,
            "message": "Ingest re-queued from cloud object.",
        }
    )


def upload_system_file_to_cloud(request, system: System, uploaded_file) -> Response:
    """Shared cloud-first upload for direct POST (files within nginx limit)."""
    org = system.organization
    size_bytes = int(getattr(uploaded_file, "size", 0) or 0)
    if size_bytes <= 0:
        return Response({"error": "Empty file"}, status=status.HTTP_400_BAD_REQUEST)

    if size_bytes > settings.DIRECT_UPLOAD_MAX_BYTES:
        return Response(
            {
                "error": (
                    f"File exceeds direct upload limit ({settings.DIRECT_UPLOAD_MAX_BYTES} bytes). "
                    "Use the presigned upload flow."
                ),
                "code": "presigned_upload_required",
            },
            status=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
        )

    try:
        assert_quota(org, size_bytes)
        resolved = resolve_storage_for_organization(org)
    except QuotaExceededError as exc:
        return _quota_error_response(exc)
    except StorageNotConfiguredError as exc:
        return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

    filename = _sanitize_filename(getattr(uploaded_file, "name", "collection.zip"))
    object_key = raw_collection_object_key(org, system, filename)
    try:
        assert_object_key_for_system(org, system, object_key)
    except ObjectKeyPolicyError as exc:
        return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

    content_type = getattr(uploaded_file, "content_type", None) or "application/zip"
    try:
        sha256, uploaded_size = stream_upload_file(
            resolved,
            uploaded_file,
            object_key,
            content_type=content_type,
        )
    except Exception as exc:
        logger.exception("Cloud upload failed for system %s: %s", system.id, exc)
        return Response({"error": "Failed to upload to object storage."}, status=500)

    defer_parsing = _parse_bool(request.data.get("defer_parsing"))
    compressed_file = CompressedFile.objects.create(
        organization=org,
        system=system,
        status="Uploaded",
        cloud_object_key=object_key,
        size_bytes=uploaded_size,
        sha256=sha256,
        storage_provider=resolved.storage_provider,
    )
    increment_storage_used(org, uploaded_size)

    if defer_parsing:
        from .offline_ingest import mark_ingest_queued

        mark_ingest_queued(system)
    else:
        system.status = "Pending"
        system.save(update_fields=["status"])

    _enqueue_ingest(compressed_file.id, defer_parsing=defer_parsing)

    serializer = CompressedFileSerializer(compressed_file)
    return Response(serializer.data, status=status.HTTP_201_CREATED)
