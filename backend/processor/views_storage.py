"""DRF views for organization cloud storage backends."""

from __future__ import annotations

import json
import logging

from django.db import DatabaseError
from django.utils import timezone
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from .integration_crypto import (
    apply_encrypted_secret_last_error,
    decrypt_secret,
    encrypt_secret,
)
from .models import Organization, OrganizationCloudBucket, OrganizationStorageBackend
from .serializers import (
    CloudBucketReadSerializer,
    OrganizationStorageBackendReadSerializer,
    OrganizationStorageBackendWriteSerializer,
)
from .storage_backends.cloud_buckets import (
    active_storage_bucket_for_organization,
    ensure_cloud_bucket_from_legacy_storage,
    set_active_storage_bucket,
    sync_legacy_storage_backend_from_cloud_bucket,
    test_cloud_bucket_roles,
)
from .storage_backends.s3_client import sanitize_user_storage_config
from .tenant_permissions import check_org_access, check_staff_to_mutate_org_integration

logger = logging.getLogger(__name__)


def _resolve_storage_payload(
    case: Organization, provider: str, v: dict, partial: bool
) -> tuple[dict | None, dict | None, str | None]:
    """Merge request with saved storage backend. Returns config, credentials, error."""
    backend = OrganizationStorageBackend.objects.filter(organization=case).first()

    if not partial and not provider:
        return None, None, "provider is required."

    resolved_provider = provider or (backend.provider if backend else "")
    if not resolved_provider:
        return None, None, "provider is required."

    config_in = v.get("config") if "config" in v else None
    creds_in = v.get("credentials") if "credentials" in v else None

    if backend:
        config = dict(backend.config or {})
        if config_in is not None:
            config.update(sanitize_user_storage_config(config_in))
    else:
        config = sanitize_user_storage_config(config_in or {})

    credentials: dict[str, str] = {}
    if backend and backend.credentials_encrypted:
        try:
            credentials = json.loads(decrypt_secret(backend.credentials_encrypted))
        except (ValueError, json.JSONDecodeError) as e:
            return None, None, str(e)

    if creds_in is not None:
        for key, val in creds_in.items():
            if val is not None and str(val).strip():
                credentials[key] = str(val).strip()

    if not credentials:
        return None, None, "credentials are required."

    return {"provider": resolved_provider, "config": config}, credentials, None


@api_view(["GET", "PUT", "PATCH", "DELETE"])
@permission_classes([IsAuthenticated])
def organization_storage_backend(request, organization_id):
    if denied := check_org_access(request, organization_id, "organization_storage_backend"):
        return denied
    try:
        case = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    try:
        configured = (
            OrganizationCloudBucket.objects.filter(
                organization=case, allow_storage=True, is_active_storage=True
            ).exists()
            or OrganizationStorageBackend.objects.filter(organization=case).exists()
        )
        if denied := check_staff_to_mutate_org_integration(
            request,
            "organization_storage_backend",
            configured=configured,
        ):
            return denied

        if request.method == "GET":
            bucket = active_storage_bucket_for_organization(case)
            if bucket is None:
                ensure_cloud_bucket_from_legacy_storage(case)
                bucket = active_storage_bucket_for_organization(case)
            if bucket is not None:
                data = CloudBucketReadSerializer(bucket).data
                data["configured"] = True
                apply_encrypted_secret_last_error(data, bucket.credentials_encrypted)
                return Response(data)
            backend = OrganizationStorageBackend.objects.filter(organization=case).first()
            if not backend:
                return Response({"configured": False})
            data = OrganizationStorageBackendReadSerializer(backend).data
            data["configured"] = True
            apply_encrypted_secret_last_error(data, backend.credentials_encrypted)
            return Response(data)

        if request.method == "DELETE":
            OrganizationCloudBucket.objects.filter(
                organization=case, allow_storage=True, is_active_storage=True
            ).update(is_active_storage=False)
            OrganizationStorageBackend.objects.filter(organization=case).delete()
            return Response(status=status.HTTP_204_NO_CONTENT)

        partial = request.method == "PATCH"
        write_ser = OrganizationStorageBackendWriteSerializer(data=request.data, partial=partial)
        write_ser.is_valid(raise_exception=True)
        v = write_ser.validated_data
        provider = v.get("provider", "")

        resolved, credentials, err = _resolve_storage_payload(case, provider, v, partial)
        if err:
            return Response({"error": err}, status=status.HTTP_400_BAD_REQUEST)
        assert resolved is not None

        live_ok, live_detail = test_cloud_bucket_roles(
            resolved["provider"],
            resolved["config"],
            credentials,
            allow_storage=True,
            allow_intake=False,
        )
        if not live_ok:
            return Response({"error": live_detail}, status=status.HTTP_400_BAD_REQUEST)

        try:
            enc = encrypt_secret(json.dumps(credentials))
        except ValueError as e:
            return Response({"error": str(e)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

        now = timezone.now()
        bucket = active_storage_bucket_for_organization(case)
        if bucket is None:
            bucket = OrganizationCloudBucket.objects.filter(
                organization=case, allow_storage=True
            ).first()
        if bucket:
            bucket.provider = resolved["provider"]
            bucket.config = sanitize_user_storage_config(resolved["config"])
            bucket.credentials_encrypted = enc
            bucket.allow_storage = True
            bucket.verified_at = now
            bucket.last_test_at = now
            bucket.last_error = ""
            bucket.save()
        else:
            bucket = OrganizationCloudBucket.objects.create(
                organization=case,
                name="Evidence storage",
                provider=resolved["provider"],
                config=sanitize_user_storage_config(resolved["config"]),
                credentials_encrypted=enc,
                allow_storage=True,
                allow_intake=False,
                is_active_storage=False,
                verified_at=now,
                last_test_at=now,
                last_error="",
            )
        set_active_storage_bucket(case, bucket)
        sync_legacy_storage_backend_from_cloud_bucket(bucket)

        data = CloudBucketReadSerializer(bucket).data
        data["configured"] = True
        data["detail"] = live_detail
        return Response(data, status=status.HTTP_200_OK)

    except DatabaseError as e:
        logger.exception("Storage backend database error for org %s", organization_id)
        return Response(
            {
                "error": (
                    "Database error while accessing storage configuration. "
                    "On the API server run: python manage.py migrate"
                ),
                "detail": str(e),
            },
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def organization_storage_test(request, organization_id):
    """Probe storage credentials from request body without persisting."""
    if denied := check_org_access(request, organization_id, "organization_storage_test"):
        return denied
    try:
        case = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    try:
        write_ser = OrganizationStorageBackendWriteSerializer(data=request.data, partial=True)
        write_ser.is_valid(raise_exception=True)
        v = write_ser.validated_data
        provider = v.get("provider", "")

        resolved, credentials, err = _resolve_storage_payload(case, provider, v, partial=True)
        if err:
            return Response({"ok": False, "error": err}, status=status.HTTP_400_BAD_REQUEST)
        assert resolved is not None

        live_ok, live_detail = test_cloud_bucket_roles(
            resolved["provider"],
            resolved["config"],
            credentials,
            allow_storage=True,
            allow_intake=False,
        )
        if not live_ok:
            return Response(
                {"ok": False, "error": live_detail},
                status=status.HTTP_400_BAD_REQUEST,
            )
        return Response({"ok": True, "detail": live_detail})
    except DatabaseError as e:
        logger.exception("Storage test database error for org %s", organization_id)
        return Response(
            {"ok": False, "error": str(e)},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )
