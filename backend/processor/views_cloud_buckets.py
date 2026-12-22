"""Unified organization cloud bucket API (storage + Acquire import)."""

from __future__ import annotations

import json
import logging

from django.db import DatabaseError, transaction
from django.utils import timezone
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from .integration_crypto import apply_encrypted_secret_last_error, decrypt_secret, encrypt_secret
from .models import Organization, OrganizationCloudBucket, OrganizationStorageBackend
from .serializers import CloudBucketReadSerializer, CloudBucketWriteSerializer
from .storage_backends.cloud_buckets import (
    ensure_cloud_buckets_from_legacy_intake,
    set_active_storage_bucket,
    sync_legacy_storage_backend_from_cloud_bucket,
    test_cloud_bucket_roles,
)
from .storage_backends.intake import INTAKE_READ_ONLY_NOTE
from .storage_backends.s3_client import sanitize_user_storage_config
from .tenant_permissions import check_org_access, check_staff_access

logger = logging.getLogger(__name__)


def _serialize_cloud_bucket(bucket: OrganizationCloudBucket) -> dict:
    data = CloudBucketReadSerializer(bucket).data
    if bucket.allow_intake:
        data["read_only_note"] = INTAKE_READ_ONLY_NOTE
    apply_encrypted_secret_last_error(data, bucket.credentials_encrypted)
    return data


def _resolve_credentials(
    bucket: OrganizationCloudBucket | None,
    creds_in: dict | None,
    *,
    require: bool,
) -> tuple[dict[str, str] | None, str | None]:
    credentials: dict[str, str] = {}
    if bucket and bucket.credentials_encrypted:
        try:
            credentials = json.loads(decrypt_secret(bucket.credentials_encrypted))
        except (ValueError, json.JSONDecodeError) as exc:
            return None, str(exc)
    if creds_in is not None:
        for key, val in creds_in.items():
            if val is not None and str(val).strip():
                credentials[key] = str(val).strip()
    if require and not credentials:
        return None, "credentials are required."
    return credentials, None


def _resolved_roles(v: dict, bucket: OrganizationCloudBucket | None) -> tuple[bool, bool, bool]:
    allow_storage = (
        v.get("allow_storage")
        if "allow_storage" in v
        else (bucket.allow_storage if bucket else False)
    )
    allow_intake = (
        v.get("allow_intake") if "allow_intake" in v else (bucket.allow_intake if bucket else False)
    )
    is_active = (
        v.get("is_active_storage")
        if "is_active_storage" in v
        else (bucket.is_active_storage if bucket else False)
    )
    return bool(allow_storage), bool(allow_intake), bool(is_active)


@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated])
def organization_cloud_buckets(request, organization_id):
    if denied := check_org_access(request, organization_id, "organization_cloud_buckets"):
        return denied
    try:
        org = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    try:
        if request.method == "GET":
            from .storage_backends.cloud_buckets import ensure_cloud_bucket_from_legacy_storage

            ensure_cloud_bucket_from_legacy_storage(org)
            ensure_cloud_buckets_from_legacy_intake(org)
            rows = OrganizationCloudBucket.objects.filter(organization=org)
            return Response({"results": [_serialize_cloud_bucket(b) for b in rows]})

        if denied := check_staff_access(request, "organization_cloud_buckets"):
            return denied

        write_ser = CloudBucketWriteSerializer(data=request.data)
        write_ser.is_valid(raise_exception=True)
        v = write_ser.validated_data
        provider = (v.get("provider") or "").strip()
        if not provider:
            return Response({"error": "provider is required."}, status=status.HTTP_400_BAD_REQUEST)

        allow_storage, allow_intake, is_active_storage = _resolved_roles(v, None)
        if not allow_storage and not allow_intake:
            return Response(
                {"error": "Enable storage and/or Acquire import for this bucket."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if is_active_storage and not allow_storage:
            return Response(
                {"error": "Only storage-capable buckets can be the active write destination."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        config = sanitize_user_storage_config(v.get("config") or {})
        credentials, err = _resolve_credentials(None, v.get("credentials"), require=True)
        if err:
            return Response({"error": err}, status=status.HTTP_400_BAD_REQUEST)
        assert credentials is not None

        live_ok, live_detail = test_cloud_bucket_roles(
            provider,
            config,
            credentials,
            allow_storage=allow_storage,
            allow_intake=allow_intake,
        )
        if not live_ok:
            return Response({"error": live_detail}, status=status.HTTP_400_BAD_REQUEST)

        try:
            enc = encrypt_secret(json.dumps(credentials))
        except ValueError as exc:
            return Response({"error": str(exc)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

        now = timezone.now()
        with transaction.atomic():
            bucket = OrganizationCloudBucket.objects.create(
                organization=org,
                name=(v.get("name") or "").strip(),
                provider=provider,
                config=config,
                credentials_encrypted=enc,
                allow_storage=allow_storage,
                allow_intake=allow_intake,
                is_active_storage=False,
                verified_at=now,
                last_test_at=now,
                last_error="",
            )
            if is_active_storage:
                set_active_storage_bucket(org, bucket)
            sync_legacy_storage_backend_from_cloud_bucket(
                OrganizationCloudBucket.objects.get(pk=bucket.pk)
            )

        bucket.refresh_from_db()
        data = _serialize_cloud_bucket(bucket)
        data["detail"] = live_detail
        return Response(data, status=status.HTTP_201_CREATED)
    except DatabaseError:
        logger.exception("Cloud bucket database error for org_id=%s", organization_id)
        return Response(
            {"error": "Database error while accessing cloud bucket configuration."},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )


@api_view(["GET", "PATCH", "DELETE"])
@permission_classes([IsAuthenticated])
def organization_cloud_bucket_detail(request, organization_id, bucket_id):
    if denied := check_org_access(request, organization_id, "organization_cloud_bucket_detail"):
        return denied
    try:
        org = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    try:
        bucket = OrganizationCloudBucket.objects.get(id=bucket_id, organization=org)
    except OrganizationCloudBucket.DoesNotExist:
        return Response({"error": "Cloud bucket not found"}, status=status.HTTP_404_NOT_FOUND)

    try:
        if request.method == "GET":
            return Response(_serialize_cloud_bucket(bucket))

        if denied := check_staff_access(request, "organization_cloud_bucket_detail"):
            return denied

        if request.method == "DELETE":
            was_active = bucket.is_active_storage
            bucket.delete()
            if was_active:
                OrganizationStorageBackend.objects.filter(organization=org).delete()
            return Response(status=status.HTTP_204_NO_CONTENT)

        write_ser = CloudBucketWriteSerializer(data=request.data, partial=True)
        write_ser.is_valid(raise_exception=True)
        v = write_ser.validated_data
        provider = (v.get("provider") or bucket.provider).strip()
        config = dict(bucket.config or {})
        if "config" in v:
            config.update(sanitize_user_storage_config(v.get("config") or {}))
        config = sanitize_user_storage_config(config)

        allow_storage, allow_intake, is_active_storage = _resolved_roles(v, bucket)
        if not allow_storage and not allow_intake:
            return Response(
                {"error": "Enable storage and/or Acquire import for this bucket."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if is_active_storage and not allow_storage:
            return Response(
                {"error": "Only storage-capable buckets can be the active write destination."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        credentials, err = _resolve_credentials(
            bucket, v.get("credentials") if "credentials" in v else None, require=True
        )
        if err:
            return Response({"error": err}, status=status.HTTP_400_BAD_REQUEST)
        assert credentials is not None

        live_ok, live_detail = test_cloud_bucket_roles(
            provider,
            config,
            credentials,
            allow_storage=allow_storage,
            allow_intake=allow_intake,
        )
        if not live_ok:
            return Response({"error": live_detail}, status=status.HTTP_400_BAD_REQUEST)

        try:
            enc = encrypt_secret(json.dumps(credentials))
        except ValueError as exc:
            return Response({"error": str(exc)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

        now = timezone.now()
        with transaction.atomic():
            if "name" in v:
                bucket.name = (v.get("name") or "").strip()
            bucket.provider = provider
            bucket.config = config
            bucket.credentials_encrypted = enc
            bucket.allow_storage = allow_storage
            bucket.allow_intake = allow_intake
            bucket.verified_at = now
            bucket.last_test_at = now
            bucket.last_error = ""
            if is_active_storage:
                bucket.is_active_storage = True
            elif "is_active_storage" in v and not v.get("is_active_storage"):
                bucket.is_active_storage = False
            bucket.save()
            if bucket.is_active_storage:
                set_active_storage_bucket(org, bucket)
            sync_legacy_storage_backend_from_cloud_bucket(bucket)

        data = _serialize_cloud_bucket(bucket)
        data["detail"] = live_detail
        return Response(data)
    except DatabaseError:
        logger.exception(
            "Cloud bucket detail database error org_id=%s bucket_id=%s",
            organization_id,
            bucket_id,
        )
        return Response(
            {"error": "Database error while accessing cloud bucket configuration."},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def organization_cloud_bucket_test(request, organization_id):
    if denied := check_org_access(request, organization_id, "organization_cloud_bucket_test"):
        return denied
    try:
        Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    write_ser = CloudBucketWriteSerializer(data=request.data, partial=True)
    write_ser.is_valid(raise_exception=True)
    v = write_ser.validated_data
    provider = (v.get("provider") or "").strip()
    if not provider:
        return Response(
            {"ok": False, "error": "provider is required."}, status=status.HTTP_400_BAD_REQUEST
        )

    allow_storage, allow_intake, _ = _resolved_roles(v, None)
    if not allow_storage and not allow_intake:
        return Response(
            {"ok": False, "error": "Enable storage and/or Acquire import."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    config = sanitize_user_storage_config(v.get("config") or {})
    credentials, err = _resolve_credentials(None, v.get("credentials"), require=True)
    if err:
        return Response({"ok": False, "error": err}, status=status.HTTP_400_BAD_REQUEST)
    assert credentials is not None

    live_ok, live_detail = test_cloud_bucket_roles(
        provider,
        config,
        credentials,
        allow_storage=allow_storage,
        allow_intake=allow_intake,
    )
    if not live_ok:
        return Response(
            {"ok": False, "error": live_detail},
            status=status.HTTP_400_BAD_REQUEST,
        )
    payload = {"ok": True, "detail": live_detail}
    if allow_intake:
        payload["read_only_note"] = INTAKE_READ_ONLY_NOTE
    return Response(payload)


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def organization_cloud_bucket_set_active_storage(request, organization_id, bucket_id):
    if denied := check_org_access(request, organization_id, "organization_cloud_bucket_set_active"):
        return denied
    try:
        org = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    if denied := check_staff_access(request, "organization_cloud_bucket_set_active"):
        return denied

    try:
        bucket = OrganizationCloudBucket.objects.get(id=bucket_id, organization=org)
    except OrganizationCloudBucket.DoesNotExist:
        return Response({"error": "Cloud bucket not found"}, status=status.HTTP_404_NOT_FOUND)

    try:
        with transaction.atomic():
            set_active_storage_bucket(org, bucket)
            sync_legacy_storage_backend_from_cloud_bucket(bucket)
    except ValueError as exc:
        return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

    return Response(_serialize_cloud_bucket(bucket))
