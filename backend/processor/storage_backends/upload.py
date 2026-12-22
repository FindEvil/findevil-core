"""Upload helpers for organization cloud storage backends."""

from __future__ import annotations

import hashlib
import logging
import os
from typing import Any

from ..models import Organization, OrganizationStorageBackend, System
from .download_hashes import HashingWriteThrough, StreamingDownloadHashes
from .edr_paths import (
    DEFAULT_ACQUISITION_EDR,
    OFFLINE_ACQUISITION_SOURCE,
    acquisition_edr_folder,
)
from .s3_client import (
    app_storage_prefix,
    build_object_client,
    build_object_key,
    download_object_to_fileobj,
    get_bucket_name,
    head_object_size,
    presign_put_url,
    sum_prefix_bytes_for_provider,
)

logger = logging.getLogger(__name__)


def presigned_put_upload_headers(provider: str, content_type: str) -> dict[str, str]:
    """HTTP headers the browser must send with a presigned PUT upload."""
    headers = {"Content-Type": content_type}
    if provider == OrganizationStorageBackend.PROVIDER_AZURE_BLOB:
        headers["x-ms-blob-type"] = "BlockBlob"
    return headers


def raw_collection_object_key(org: Organization, system: System, filename: str) -> str:
    """Build canonical object key for an offline collection ZIP."""
    return build_object_key(
        app_storage_prefix(),
        org.folder_path,
        system.folder_path,
        "raw",
        filename,
    )


def _s3_client_for_resolved(resolved) -> tuple[Any, str]:
    from .resolver import ResolvedStorage

    if not isinstance(resolved, ResolvedStorage):
        raise TypeError("resolved must be a ResolvedStorage instance")
    client = build_object_client(resolved.provider, resolved.config, resolved.credentials)
    bucket = get_bucket_name(resolved.provider, resolved.config)
    return client, bucket


def stream_upload_file(
    resolved,
    file_obj,
    object_key: str,
    *,
    content_type: str = "application/zip",
) -> tuple[str, int]:
    """
    Stream an uploaded file to object storage.

    Returns (sha256_hex, size_bytes).
    """
    client, bucket = _s3_client_for_resolved(resolved)
    digest = hashlib.sha256()
    size_bytes = 0

    class _DigestReader:
        def read(self, amt: int = -1) -> bytes:
            nonlocal size_bytes
            chunk = file_obj.read(amt)
            if chunk:
                digest.update(chunk)
                size_bytes += len(chunk)
            return chunk

    client.upload_fileobj(
        _DigestReader(),
        bucket,
        object_key,
        ExtraArgs={"ContentType": content_type},
    )
    return digest.hexdigest(), size_bytes


def generate_presigned_upload(
    resolved,
    object_key: str,
    *,
    content_type: str,
    expires_in: int,
    max_content_length: int | None = None,
) -> str:
    client, bucket = _s3_client_for_resolved(resolved)
    return presign_put_url(
        client,
        bucket=bucket,
        object_key=object_key,
        content_type=content_type,
        expires_in=expires_in,
        max_content_length=max_content_length,
    )


def download_resolved_object(
    resolved,
    object_key: str,
    dest_path: str,
    on_progress=None,
) -> StreamingDownloadHashes:
    """Download to ``dest_path`` and compute MD5 + SHA-256 in the same pass (#538)."""
    client, bucket = _s3_client_for_resolved(resolved)
    writer = HashingWriteThrough(dest_path)
    try:
        download_object_to_fileobj(
            client,
            bucket=bucket,
            object_key=object_key,
            fileobj=writer,
            on_progress=on_progress,
        )
    finally:
        writer.close()
    return writer.digests()


def head_resolved_object_size(resolved, object_key: str) -> int:
    client, bucket = _s3_client_for_resolved(resolved)
    return head_object_size(client, bucket=bucket, object_key=object_key)


def refresh_org_storage_used_bytes(org: Organization) -> int:
    from .key_policy import org_storage_prefix
    from .quota import set_storage_used_bytes
    from .resolver import resolve_storage_for_organization

    resolved = resolve_storage_for_organization(org)
    client, bucket = _s3_client_for_resolved(resolved)
    prefix = org_storage_prefix(org)
    used = sum_prefix_bytes_for_provider(
        resolved.provider,
        resolved.config,
        resolved.credentials,
        bucket=bucket,
        prefix=prefix,
    )
    set_storage_used_bytes(org, used)
    return used


def acquisition_object_key(
    org: Organization,
    system: System,
    filename: str,
    *,
    edr_provider: str = DEFAULT_ACQUISITION_EDR,
    job_folder: str | None = None,
) -> str:
    """Build the object key for an acquisition archive in org cloud storage."""
    edr_folder = acquisition_edr_folder(edr_provider)
    parts = [
        app_storage_prefix(),
        org.folder_path,
        system.folder_path,
        "acquisitions",
        edr_folder,
    ]
    if job_folder:
        parts.append(job_folder)
    parts.append(filename)
    return build_object_key(*parts)


def upload_local_file(
    provider: str,
    config: dict,
    credentials: dict,
    local_path: str,
    object_key: str,
) -> tuple[bool, str]:
    """Upload a local file to the configured object storage backend."""
    if not os.path.isfile(local_path):
        return False, f"Local file not found: {local_path}"

    if provider == OrganizationStorageBackend.PROVIDER_AZURE_BLOB:
        try:
            client = build_object_client(provider, config, credentials)
            bucket = get_bucket_name(provider, config)
            with open(local_path, "rb") as handle:
                client.put_object(Bucket=bucket, Key=object_key, Body=handle)
            return True, f"Uploaded to azure://{config.get('account_name')}/{bucket}/{object_key}"
        except (ValueError, OSError) as exc:
            logger.warning("Cloud upload failed for %s: %s", object_key, exc)
            return False, str(exc)
        except Exception as exc:  # noqa: BLE001 — Azure SDK errors
            logger.warning("Cloud upload failed for %s: %s", object_key, exc)
            return False, str(exc)

    try:
        import boto3  # noqa: F401
        from botocore.exceptions import BotoCoreError, ClientError
    except ImportError:
        return False, "boto3 is not installed on the server."

    try:
        client = build_object_client(provider, config, credentials)
        bucket = get_bucket_name(provider, config)
        with open(local_path, "rb") as handle:
            client.put_object(Bucket=bucket, Key=object_key, Body=handle)
        return True, f"Uploaded to s3://{bucket}/{object_key}"
    except (ValueError, ClientError, BotoCoreError, OSError) as exc:
        logger.warning("Cloud upload failed for %s: %s", object_key, exc)
        return False, str(exc)


def upload_acquisition_for_organization(
    org: Organization,
    system: System,
    local_path: str,
    filename: str,
    storage_record: OrganizationStorageBackend,
    credentials: dict[str, str],
    *,
    edr_provider: str = DEFAULT_ACQUISITION_EDR,
    job_folder: str | None = None,
) -> tuple[bool, str, str]:
    """
    Upload an acquisition archive using org storage config.

    Returns (ok, detail_or_error, object_key).
    """
    object_key = acquisition_object_key(
        org,
        system,
        filename,
        edr_provider=edr_provider,
        job_folder=job_folder,
    )
    ok, detail = upload_local_file(
        storage_record.provider,
        storage_record.config or {},
        credentials,
        local_path,
        object_key,
    )
    return ok, detail, object_key


def persist_and_upload_acquisition(
    system: System,
    *,
    remote_path: str,
    saved_path: str,
    saved_filename: str,
    sha256: str,
    size_bytes: int,
    edr_provider: str = DEFAULT_ACQUISITION_EDR,
    on_progress=None,
    job=None,
    initiated_by=None,
    status: str | None = None,
) -> dict:
    """
    Create SystemAcquisition row and optionally upload archive to org cloud storage.

    Returns cloud upload fields for the Celery task payload.
    """
    from django.utils import timezone

    from ..models import SystemAcquisition
    from .resolver import get_storage_record_for_organization

    acquisition = SystemAcquisition.objects.create(
        system=system,
        organization=system.organization,
        job=job,
        initiated_by=initiated_by,
        remote_path=remote_path,
        local_filename=saved_filename,
        local_path=saved_path,
        sha256=sha256 or "",
        size_bytes=size_bytes or 0,
        status=status or SystemAcquisition.STATUS_SUCCESS,
    )

    cloud_uploaded = False
    cloud_object_key = None
    cloud_upload_error = None

    storage = get_storage_record_for_organization(system.organization)
    if not storage:
        return {
            "cloud_uploaded": cloud_uploaded,
            "cloud_object_key": cloud_object_key,
            "cloud_upload_error": cloud_upload_error,
            "acquisition_id": acquisition.id,
        }

    if on_progress:
        on_progress(
            "cloud_upload",
            "Uploading acquisition to organization storage",
        )

    record, credentials = storage
    ok, detail, object_key = upload_acquisition_for_organization(
        system.organization,
        system,
        saved_path,
        saved_filename,
        record,
        credentials,
        edr_provider=edr_provider,
        job_folder=getattr(job, "storage_folder", "") or None,
    )
    if ok:
        acquisition.cloud_object_key = object_key
        acquisition.cloud_uploaded_at = timezone.now()
        acquisition.cloud_upload_error = ""
        acquisition.save(
            update_fields=["cloud_object_key", "cloud_uploaded_at", "cloud_upload_error"]
        )
        cloud_uploaded = True
        cloud_object_key = object_key
    else:
        acquisition.cloud_upload_error = detail
        acquisition.save(update_fields=["cloud_upload_error"])
        cloud_upload_error = detail

    return {
        "cloud_uploaded": cloud_uploaded,
        "cloud_object_key": cloud_object_key,
        "cloud_upload_error": cloud_upload_error,
        "acquisition_id": acquisition.id,
    }


def _local_file_digest(local_path: str) -> tuple[str, int]:
    """Return (sha256_hex, size_bytes) for a file on disk."""
    digest = hashlib.sha256()
    size_bytes = 0
    with open(local_path, "rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            digest.update(chunk)
            size_bytes += len(chunk)
    return digest.hexdigest(), size_bytes


def upload_offline_collection_zip(
    system: System,
    *,
    local_path: str,
    filename: str,
    job=None,
    initiated_by=None,
    remote_path: str = "",
) -> dict:
    """
    Upload an offline evidence zip to org cloud storage under acquisitions/offline-collection/.

    Returns cloud upload fields (same shape as persist_and_upload_acquisition).
    """
    if not local_path or not os.path.isfile(local_path):
        return {
            "cloud_uploaded": False,
            "cloud_object_key": None,
            "cloud_upload_error": f"Local file not found: {local_path}",
            "acquisition_id": None,
        }

    sha256, size_bytes = _local_file_digest(local_path)
    return persist_and_upload_acquisition(
        system,
        remote_path=remote_path or filename,
        saved_path=local_path,
        saved_filename=filename,
        sha256=sha256,
        size_bytes=size_bytes,
        edr_provider=OFFLINE_ACQUISITION_SOURCE,
        job=job,
        initiated_by=initiated_by,
    )
