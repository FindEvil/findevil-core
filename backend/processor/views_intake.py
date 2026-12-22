"""DRF views for cloud-bucket intake (issue #481)."""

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
from .models import IntakePull, Organization, OrganizationCloudBucket, System
from .serializers import (
    IntakeBucketReadSerializer,
    IntakeBucketWriteSerializer,
    IntakePullReadSerializer,
    IntakePullWriteSerializer,
)
from .storage_backends.cloud_buckets import ensure_cloud_buckets_from_legacy_intake
from .storage_backends.intake import (
    INTAKE_READ_ONLY_NOTE,
    IntakeError,
    browse_intake_bucket,
    decrypt_intake_credentials,
    resolve_relative_intake_key,
    test_intake_connection,
)
from .storage_backends.s3_client import sanitize_user_storage_config
from .tenant_permissions import (
    check_org_access,
    check_staff_access,
    check_system_access,
)

logger = logging.getLogger(__name__)


def _serialize_bucket(bucket: OrganizationCloudBucket) -> dict:
    data = IntakeBucketReadSerializer(bucket).data
    data["read_only_note"] = INTAKE_READ_ONLY_NOTE
    apply_encrypted_secret_last_error(data, bucket.credentials_encrypted)
    return data


def _resolve_intake_credentials(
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


@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated])
def organization_intake_buckets(request, organization_id):
    if denied := check_org_access(request, organization_id, "organization_intake_buckets"):
        return denied
    try:
        org = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    try:
        if request.method == "GET":
            ensure_cloud_buckets_from_legacy_intake(org)
            rows = OrganizationCloudBucket.objects.filter(organization=org, allow_intake=True)
            return Response({"results": [_serialize_bucket(b) for b in rows]})

        if denied := check_staff_access(request, "organization_intake_buckets"):
            return denied

        write_ser = IntakeBucketWriteSerializer(data=request.data)
        write_ser.is_valid(raise_exception=True)
        v = write_ser.validated_data
        provider = v.get("provider") or ""
        if not provider:
            return Response({"error": "provider is required."}, status=status.HTTP_400_BAD_REQUEST)

        config = sanitize_user_storage_config(v.get("config") or {})
        credentials, err = _resolve_intake_credentials(None, v.get("credentials"), require=True)
        if err:
            return Response({"error": err}, status=status.HTTP_400_BAD_REQUEST)
        assert credentials is not None

        live_ok, live_detail = test_intake_connection(provider, config, credentials)
        if not live_ok:
            return Response({"error": live_detail}, status=status.HTTP_400_BAD_REQUEST)

        try:
            enc = encrypt_secret(json.dumps(credentials))
        except ValueError as exc:
            return Response({"error": str(exc)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

        now = timezone.now()
        bucket = OrganizationCloudBucket.objects.create(
            organization=org,
            name=(v.get("name") or "").strip(),
            provider=provider,
            config=config,
            credentials_encrypted=enc,
            allow_storage=False,
            allow_intake=True,
            is_active_storage=False,
            verified_at=now,
            last_test_at=now,
            last_error="",
        )
        data = _serialize_bucket(bucket)
        data["detail"] = live_detail
        return Response(data, status=status.HTTP_201_CREATED)
    except DatabaseError:
        logger.exception("Intake bucket database error for org_id=%s", organization_id)
        return Response(
            {"error": "Database error while accessing intake configuration."},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )


@api_view(["GET", "PATCH", "DELETE"])
@permission_classes([IsAuthenticated])
def organization_intake_bucket_detail(request, organization_id, bucket_id):
    if denied := check_org_access(request, organization_id, "organization_intake_bucket_detail"):
        return denied
    try:
        org = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    try:
        bucket = OrganizationCloudBucket.objects.get(
            id=bucket_id, organization=org, allow_intake=True
        )
    except OrganizationCloudBucket.DoesNotExist:
        return Response({"error": "Intake bucket not found"}, status=status.HTTP_404_NOT_FOUND)

    try:
        if request.method == "GET":
            return Response(_serialize_bucket(bucket))

        if denied := check_staff_access(request, "organization_intake_bucket_detail"):
            return denied

        if request.method == "DELETE":
            bucket.delete()
            return Response(status=status.HTTP_204_NO_CONTENT)

        write_ser = IntakeBucketWriteSerializer(data=request.data, partial=True)
        write_ser.is_valid(raise_exception=True)
        v = write_ser.validated_data
        provider = v.get("provider") or bucket.provider
        config = dict(bucket.config or {})
        if "config" in v:
            config.update(sanitize_user_storage_config(v.get("config") or {}))
        config = sanitize_user_storage_config(config)

        credentials, err = _resolve_intake_credentials(
            bucket, v.get("credentials") if "credentials" in v else None, require=True
        )
        if err:
            return Response({"error": err}, status=status.HTTP_400_BAD_REQUEST)
        assert credentials is not None

        live_ok, live_detail = test_intake_connection(provider, config, credentials)
        if not live_ok:
            return Response({"error": live_detail}, status=status.HTTP_400_BAD_REQUEST)

        try:
            enc = encrypt_secret(json.dumps(credentials))
        except ValueError as exc:
            return Response({"error": str(exc)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

        now = timezone.now()
        if "name" in v:
            bucket.name = (v.get("name") or "").strip()
        bucket.provider = provider
        bucket.config = config
        bucket.credentials_encrypted = enc
        bucket.verified_at = now
        bucket.last_test_at = now
        bucket.last_error = ""
        bucket.save()
        data = _serialize_bucket(bucket)
        data["detail"] = live_detail
        return Response(data)
    except DatabaseError:
        logger.exception(
            "Intake bucket detail database error org_id=%s bucket_id=%s",
            organization_id,
            bucket_id,
        )
        return Response(
            {"error": "Database error while accessing intake configuration."},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def organization_intake_bucket_test(request, organization_id):
    if denied := check_org_access(request, organization_id, "organization_intake_bucket_test"):
        return denied
    try:
        Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    write_ser = IntakeBucketWriteSerializer(data=request.data, partial=True)
    write_ser.is_valid(raise_exception=True)
    v = write_ser.validated_data
    provider = v.get("provider") or ""
    if not provider:
        return Response(
            {"ok": False, "error": "provider is required."},
            status=status.HTTP_400_BAD_REQUEST,
        )
    config = sanitize_user_storage_config(v.get("config") or {})
    credentials, err = _resolve_intake_credentials(None, v.get("credentials"), require=True)
    if err:
        return Response({"ok": False, "error": err}, status=status.HTTP_400_BAD_REQUEST)
    assert credentials is not None

    live_ok, live_detail = test_intake_connection(provider, config, credentials)
    if not live_ok:
        return Response(
            {"ok": False, "error": live_detail},
            status=status.HTTP_400_BAD_REQUEST,
        )
    return Response({"ok": True, "detail": live_detail, "read_only_note": INTAKE_READ_ONLY_NOTE})


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def organization_intake_bucket_objects(request, organization_id, bucket_id):
    """Read-only folder/object listing for the Acquire cloud-bucket browser."""
    if denied := check_org_access(request, organization_id, "organization_intake_bucket_objects"):
        return denied
    try:
        org = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    try:
        bucket = OrganizationCloudBucket.objects.get(
            id=bucket_id, organization=org, allow_intake=True
        )
    except OrganizationCloudBucket.DoesNotExist:
        return Response({"error": "Intake bucket not found"}, status=status.HTTP_404_NOT_FOUND)

    prefix = str(request.query_params.get("prefix") or "")
    continuation_token = (request.query_params.get("continuation_token") or "").strip() or None
    max_keys_raw = request.query_params.get("max_keys")
    try:
        max_keys = int(max_keys_raw) if max_keys_raw is not None else 200
    except (TypeError, ValueError):
        return Response(
            {"error": "max_keys must be an integer."}, status=status.HTTP_400_BAD_REQUEST
        )

    try:
        credentials = decrypt_intake_credentials(bucket)
    except (ValueError, json.JSONDecodeError) as exc:
        return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

    try:
        listing = browse_intake_bucket(
            bucket,
            credentials,
            prefix=prefix,
            continuation_token=continuation_token,
            max_keys=max_keys,
        )
        return Response(listing)
    except IntakeError as exc:
        return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
    except DatabaseError:
        logger.exception(
            "Intake browse database error org_id=%s bucket_id=%s",
            organization_id,
            bucket_id,
        )
        return Response(
            {"error": "Database error while browsing intake bucket."},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )
    except Exception:
        logger.warning(
            "Intake browse failed org_id=%s bucket_id=%s",
            organization_id,
            bucket_id,
        )
        return Response(
            {"error": "Could not list objects in intake bucket."},
            status=status.HTTP_400_BAD_REQUEST,
        )


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def organization_intake_pulls(request, organization_id):
    """Start a pull from an intake bucket into a System."""
    if denied := check_org_access(request, organization_id, "organization_intake_pulls"):
        return denied
    try:
        org = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    write_ser = IntakePullWriteSerializer(data=request.data)
    write_ser.is_valid(raise_exception=True)
    v = write_ser.validated_data
    system_id = int(v["system_id"])
    intake_bucket_id = int(v["intake_bucket_id"])
    rel_object_key = (v.get("object_key") or "").strip()

    if not rel_object_key:
        if denied := check_staff_access(request, "organization_intake_pulls"):
            return denied

    if denied := check_system_access(request, system_id, "organization_intake_pulls"):
        return denied

    try:
        system = System.objects.get(id=system_id, organization=org)
    except System.DoesNotExist:
        return Response({"error": "System not found"}, status=status.HTTP_404_NOT_FOUND)

    try:
        bucket = OrganizationCloudBucket.objects.get(
            id=intake_bucket_id, organization=org, allow_intake=True
        )
    except OrganizationCloudBucket.DoesNotExist:
        return Response({"error": "Intake bucket not found"}, status=status.HTTP_404_NOT_FOUND)

    full_key = ""
    if rel_object_key:
        root_prefix = ((bucket.config or {}).get("prefix") or "").strip()
        try:
            full_key = resolve_relative_intake_key(root_prefix, rel_object_key)
        except IntakeError as exc:
            return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
        if not full_key or full_key.endswith("/"):
            return Response({"error": "Invalid object path."}, status=status.HTTP_400_BAD_REQUEST)
        defer_parsing = bool(v["defer_parsing"]) if "defer_parsing" in v else True
    else:
        defer_parsing = bool(v.get("defer_parsing", False))

    pull = IntakePull.objects.create(
        organization=org,
        system=system,
        cloud_bucket=bucket,
        initiated_by=request.user,
        object_key=full_key,
        defer_parsing=defer_parsing,
        status=IntakePull.STATUS_QUEUED,
    )

    from .tasks import run_intake_pull_task

    async_result = run_intake_pull_task.delay(pull.id)
    pull.celery_task_id = async_result.id or ""
    pull.save(update_fields=["celery_task_id"])

    data = IntakePullReadSerializer(pull).data
    data["idempotent"] = False
    return Response(data, status=status.HTTP_202_ACCEPTED)


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def organization_intake_pull_detail(request, organization_id, pull_id):
    """Fetch status of a single intake pull (content-free)."""
    if denied := check_org_access(request, organization_id, "organization_intake_pull_detail"):
        return denied
    try:
        pull = IntakePull.objects.select_related("system", "cloud_bucket").get(
            id=pull_id,
            organization_id=organization_id,
        )
    except IntakePull.DoesNotExist:
        return Response({"error": "Intake pull not found"}, status=status.HTTP_404_NOT_FOUND)

    if denied := check_system_access(request, pull.system_id, "organization_intake_pull_detail"):
        return denied

    return Response(IntakePullReadSerializer(pull).data)
