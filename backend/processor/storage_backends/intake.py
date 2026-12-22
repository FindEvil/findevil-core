"""Cloud-bucket intake: read-only list/head/get pull with manifest verification."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from django.conf import settings
from django.utils import timezone

from ..models import (
    AcquisitionJob,
    CompressedFile,
    IntakePull,
    OrganizationCloudBucket,
    OrganizationStorageBackend,
    System,
    SystemAcquisition,
)
from .edr_paths import CLOUD_INTAKE_ACQUISITION_SOURCE, acquisition_edr_folder
from .quota import QuotaExceededError, assert_quota, increment_storage_used
from .s3_client import (
    build_object_client,
    build_s3_client,
    get_bucket_name,
    normalize_prefix,
    sanitize_user_storage_config,
)

logger = logging.getLogger(__name__)

MANIFEST_BASENAME = "manifest.json"
_READ_ONLY_METHODS = frozenset(
    {
        "list_objects_v2",
        "head_object",
        "head_bucket",
        "get_object",
        "download_file",
        "download_fileobj",
    }
)
_WRITE_METHODS = frozenset(
    {
        "put_object",
        "upload_file",
        "upload_fileobj",
        "delete_object",
        "delete_objects",
        "copy_object",
        "create_multipart_upload",
        "upload_part",
        "complete_multipart_upload",
        "abort_multipart_upload",
    }
)

INTAKE_READ_ONLY_NOTE = (
    "Find Evil needs read access only (list, head, and get). Do not grant write."
)


class IntakeError(Exception):
    """User-facing intake failure (safe message; no object keys)."""


class ReadOnlyS3Client:
    """Proxy that allows only list/head/get-style S3 calls (AC 22)."""

    def __init__(self, client):
        self._client = client
        self.calls: list[str] = []

    def __getattr__(self, name: str):
        if name in _WRITE_METHODS:
            raise RuntimeError(f"Intake path must not call write method: {name}")
        attr = getattr(self._client, name)
        if callable(attr):

            def _wrapped(*args, **kwargs):
                self.calls.append(name)
                if name not in _READ_ONLY_METHODS and not name.startswith("_"):
                    # Allow benign client attrs (meta, etc.); block unexpected ops.
                    if name in (
                        "generate_presigned_url",
                        "generate_presigned_post",
                    ):
                        raise RuntimeError(f"Intake path must not call: {name}")
                return attr(*args, **kwargs)

            return _wrapped
        return attr


@dataclass
class ManifestArchive:
    name: str
    size_bytes: int
    sha256: str


@dataclass
class PullResult:
    acquisition_ids: list[int] = field(default_factory=list)
    created_count: int = 0
    skipped_non_zip: int = 0
    rejected_count: int = 0
    total_bytes: int = 0
    hashes: list[str] = field(default_factory=list)
    idempotent: bool = False


def intake_archive_max_bytes() -> int:
    return int(getattr(settings, "INTAKE_ARCHIVE_MAX_BYTES", 200 * 1024**3))


def intake_pull_max_bytes() -> int:
    return int(getattr(settings, "INTAKE_PULL_MAX_BYTES", 200 * 1024**3))


def decrypt_intake_credentials(bucket: OrganizationCloudBucket) -> dict[str, str]:
    from .cloud_buckets import decrypt_cloud_bucket_credentials

    return decrypt_cloud_bucket_credentials(bucket)


def _build_raw_intake_client(provider: str, config: dict[str, Any], credentials: dict[str, str]):
    if provider == OrganizationStorageBackend.PROVIDER_AZURE_BLOB:
        return build_object_client(provider, config, credentials)
    return build_s3_client(provider, config, credentials)


def build_intake_client(bucket: OrganizationCloudBucket, credentials: dict[str, str]):
    config = sanitize_user_storage_config(bucket.config or {})
    client = _build_raw_intake_client(bucket.provider, config, credentials)
    return ReadOnlyS3Client(client), get_bucket_name(bucket.provider, config), config


def test_intake_connection(
    provider: str, config: dict[str, Any], credentials: dict[str, str]
) -> tuple[bool, str]:
    """Probe with list/head only — never put/delete."""
    try:
        cleaned = sanitize_user_storage_config(config)
        raw_client = _build_raw_intake_client(provider, cleaned, credentials)
        client = ReadOnlyS3Client(raw_client)
        bucket_name = get_bucket_name(provider, cleaned)
        client.head_bucket(Bucket=bucket_name)
        prefix = normalize_prefix((cleaned.get("prefix") or "").strip())
        client.list_objects_v2(Bucket=bucket_name, Prefix=prefix, MaxKeys=1)
        return True, f"Successfully connected (read-only) to bucket '{bucket_name}'."
    except Exception as exc:  # noqa: BLE001 — surface probe errors to admin
        logger.warning("Intake connection test failed for provider=%s", provider)
        return False, str(exc)


def _list_object_summaries(client: ReadOnlyS3Client, bucket_name: str, prefix: str) -> list[dict]:
    items: list[dict] = []
    continuation: str | None = None
    list_prefix = normalize_prefix(prefix)
    while True:
        kwargs: dict[str, Any] = {"Bucket": bucket_name, "Prefix": list_prefix}
        if continuation:
            kwargs["ContinuationToken"] = continuation
        response = client.list_objects_v2(**kwargs)
        for item in response.get("Contents") or []:
            key = item.get("Key") or ""
            if key.endswith("/"):
                continue
            items.append(
                {
                    "key": key,
                    "size": int(item.get("Size") or 0),
                }
            )
        if not response.get("IsTruncated"):
            break
        continuation = response.get("NextContinuationToken")
    return items


def _basename(key: str) -> str:
    return key.rsplit("/", 1)[-1]


_ARCHIVE_EXTENSIONS = (".zip", ".7z", ".tar", ".rar")
# Keep in sync with processor.disk_images.constants.DISK_IMAGE_EXTENSIONS.
_DISK_IMAGE_EXTENSIONS = (
    ".e01",
    ".ex01",
    ".s01",
    ".l01",
    ".lx01",
    ".dd",
    ".raw",
    ".img",
    ".001",
    ".vhd",
    ".vhdx",
    ".vmdk",
)
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def classify_intake_object(name: str) -> tuple[str, bool]:
    """Return (kind, importable) for an object basename in an intake bucket."""
    lower = (name or "").strip().lower()
    if lower == MANIFEST_BASENAME:
        return "manifest", False
    if any(lower.endswith(ext) for ext in _ARCHIVE_EXTENSIONS):
        return "archive", True
    if any(lower.endswith(ext) for ext in _DISK_IMAGE_EXTENSIONS):
        return "disk_image", True
    return "other", False


def resolve_relative_intake_key(
    base_prefix: str,
    rel_path: str,
    *,
    allow_trailing_slash: bool = False,
) -> str:
    """Resolve a browse prefix or object path safely under the bucket's configured prefix."""
    root_prefix = normalize_prefix(base_prefix)
    raw = (rel_path or "").strip()
    if "\\" in raw or any(ord(ch) < 32 for ch in raw):
        raise IntakeError("Invalid object path.")
    cleaned = raw.lstrip("/")
    if not cleaned:
        return root_prefix
    trailing = cleaned.endswith("/")
    trimmed = cleaned.rstrip("/") if allow_trailing_slash else cleaned
    if not trimmed:
        return root_prefix
    segments = trimmed.split("/")
    for seg in segments:
        if not seg or seg in (".", ".."):
            raise IntakeError("Invalid object path.")
    joined = "/".join(segments)
    if allow_trailing_slash and trailing:
        joined += "/"
    full_key = f"{root_prefix}{joined}"
    if root_prefix and not full_key.startswith(root_prefix):
        raise IntakeError("Invalid object path.")
    return full_key


def validate_full_intake_key(base_prefix: str, full_key: str) -> str:
    """Validate an already-resolved full S3 key against the bucket's configured prefix."""
    root_prefix = normalize_prefix(base_prefix)
    raw = (full_key or "").strip()
    if "\\" in raw or any(ord(ch) < 32 for ch in raw):
        raise IntakeError("Invalid object path.")
    cleaned = raw.lstrip("/")
    if not cleaned or cleaned.endswith("/"):
        raise IntakeError("An object key is required for direct bucket intake.")
    for seg in cleaned.split("/"):
        if not seg or seg in (".", ".."):
            raise IntakeError("Invalid object path.")
    if root_prefix and not cleaned.startswith(root_prefix):
        raise IntakeError("Invalid object path.")
    return cleaned


def _relative_to_root(root_prefix: str, full_key: str) -> str:
    if root_prefix and full_key.startswith(root_prefix):
        return full_key[len(root_prefix) :]
    return full_key.lstrip("/")


def _safe_local_filename(key: str) -> str:
    base = _basename(key).strip()
    cleaned = _SAFE_FILENAME_RE.sub("_", base)
    if not cleaned or cleaned in (".", ".."):
        return "collection.zip"
    return cleaned


def browse_intake_bucket(
    bucket: OrganizationCloudBucket,
    credentials: dict[str, str],
    *,
    prefix: str = "",
    continuation_token: str | None = None,
    max_keys: int = 200,
) -> dict[str, Any]:
    """List folders and objects (read-only) under a bucket prefix for the Acquire browser."""
    config = sanitize_user_storage_config(bucket.config or {})
    root_prefix = normalize_prefix((config.get("prefix") or "").strip())
    effective_prefix = resolve_relative_intake_key(root_prefix, prefix, allow_trailing_slash=True)
    if effective_prefix and not effective_prefix.endswith("/"):
        effective_prefix += "/"

    client, bucket_name, _ = build_intake_client(bucket, credentials)
    clamped_max_keys = max(1, min(int(max_keys or 200), 500))
    kwargs: dict[str, Any] = {
        "Bucket": bucket_name,
        "Prefix": effective_prefix,
        "Delimiter": "/",
        "MaxKeys": clamped_max_keys,
    }
    if continuation_token:
        kwargs["ContinuationToken"] = continuation_token

    response = client.list_objects_v2(**kwargs)

    for call in client.calls:
        if call in _WRITE_METHODS:
            raise RuntimeError(f"Unexpected write call during intake browse: {call}")

    folders: list[dict[str, str]] = []
    for cp in response.get("CommonPrefixes") or []:
        cp_prefix = cp.get("Prefix") or ""
        if not cp_prefix:
            continue
        rel = _relative_to_root(root_prefix, cp_prefix)
        name = rel.rstrip("/").rsplit("/", 1)[-1]
        if name:
            folders.append({"prefix": rel, "name": name})

    raw_objects: list[dict[str, Any]] = []
    full_keys: list[str] = []
    archive_cap = intake_archive_max_bytes()
    for item in response.get("Contents") or []:
        key = item.get("Key") or ""
        if not key or key.endswith("/") or key == effective_prefix:
            continue
        rel_key = _relative_to_root(root_prefix, key)
        name = _basename(key)
        size_bytes = int(item.get("Size") or 0)
        etag = str(item.get("ETag") or "").strip('"')
        last_mod = item.get("LastModified")
        if hasattr(last_mod, "isoformat"):
            last_modified = last_mod.isoformat()
        elif last_mod:
            last_modified = str(last_mod)
        else:
            last_modified = None
        kind, importable = classify_intake_object(name)
        exceeds_cap = bool(importable and size_bytes > archive_cap)
        full_keys.append(key)
        raw_objects.append(
            {
                "key": rel_key,
                "_full_key": key,
                "name": name,
                "size_bytes": size_bytes,
                "last_modified": last_modified,
                "etag": etag,
                "kind": kind,
                "importable": importable,
                "exceeds_cap": exceeds_cap,
            }
        )

    imported_by_key: dict[str, list[tuple[str, int]]] = {}
    if full_keys:
        rows = IntakePull.objects.filter(
            cloud_bucket=bucket,
            status=IntakePull.STATUS_COMPLETE,
            object_key__in=full_keys,
        ).values_list("object_key", "object_etag", "system_id")
        for obj_key, obj_etag, sys_id in rows:
            imported_by_key.setdefault(obj_key, []).append((obj_etag or "", int(sys_id)))

    objects: list[dict[str, Any]] = []
    for entry in raw_objects:
        full_key = entry.pop("_full_key")
        etag = entry["etag"]
        matches = imported_by_key.get(full_key) or []
        matching_systems = sorted(
            {
                sys_id
                for prev_etag, sys_id in matches
                if not etag or not prev_etag or prev_etag == etag
            }
        )
        entry["already_imported"] = bool(matching_systems)
        entry["imported_system_ids"] = matching_systems
        objects.append(entry)

    logger.info(
        "intake_browse bucket_id=%s folder_count=%s object_count=%s",
        bucket.id,
        len(folders),
        len(objects),
    )
    return {
        "bucket_id": bucket.id,
        "prefix": _relative_to_root(root_prefix, effective_prefix),
        "folders": folders,
        "objects": objects,
        "is_truncated": bool(response.get("IsTruncated")),
        "next_continuation_token": response.get("NextContinuationToken") or None,
        "archive_max_bytes": archive_cap,
    }


def parse_manifest(body: bytes) -> tuple[list[ManifestArchive], str]:
    digest = hashlib.sha256(body).hexdigest()
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IntakeError("manifest.json is not valid JSON.") from exc
    if not isinstance(payload, dict):
        raise IntakeError("manifest.json must be a JSON object.")
    rows = payload.get("archives")
    if not isinstance(rows, list) or not rows:
        raise IntakeError("manifest.json must include a non-empty archives list.")
    archives: list[ManifestArchive] = []
    for row in rows:
        if not isinstance(row, dict):
            raise IntakeError("manifest archives entries must be objects.")
        name = str(row.get("name") or "").strip()
        try:
            size_bytes = int(row.get("size_bytes"))
        except (TypeError, ValueError) as exc:
            raise IntakeError("manifest archive size_bytes must be an integer.") from exc
        sha256 = str(row.get("sha256") or "").strip().lower()
        if not name or size_bytes < 0 or not re.fullmatch(r"[0-9a-f]{64}", sha256):
            raise IntakeError("manifest archive entries need name, size_bytes, and sha256.")
        if not name.lower().endswith(".zip"):
            raise IntakeError("manifest archives must be .zip files.")
        if "/" in name or "\\" in name or name in (".", ".."):
            raise IntakeError("manifest archive names must be basenames only.")
        archives.append(ManifestArchive(name=name, size_bytes=size_bytes, sha256=sha256))
    return archives, digest


def _local_acquisition_dir(system: System) -> str:
    folder = acquisition_edr_folder(CLOUD_INTAKE_ACQUISITION_SOURCE)
    path = os.path.join(
        settings.MEDIA_ROOT,
        system.organization.folder_path,
        system.folder_path,
        "acquisitions",
        folder,
    )
    os.makedirs(path, exist_ok=True)
    return path


def _stream_download_with_hash(
    client: ReadOnlyS3Client,
    *,
    bucket_name: str,
    object_key: str,
    dest_path: str,
    expected_size: int,
    max_bytes: int,
    on_progress=None,
) -> tuple[str, int]:
    """Download via get_object, hashing while streaming. Returns (sha256, size)."""
    response = client.get_object(Bucket=bucket_name, Key=object_key)
    body = response["Body"]
    digest = hashlib.sha256()
    size = 0
    last_reported = 0
    last_report_at = time.monotonic()
    os.makedirs(os.path.dirname(dest_path) or ".", exist_ok=True)
    with open(dest_path, "wb") as handle:
        while True:
            chunk = body.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if size > max_bytes:
                raise IntakeError("Archive exceeded size cap while streaming.")
            if expected_size and size > expected_size:
                raise IntakeError("Archive size exceeded manifest size while streaming.")
            digest.update(chunk)
            handle.write(chunk)
            if on_progress is not None:
                now = time.monotonic()
                if size - last_reported >= 4 * 1024 * 1024 or (now - last_report_at) >= 0.5:
                    on_progress(size, expected_size or size)
                    last_reported = size
                    last_report_at = now
    if on_progress is not None:
        on_progress(size, expected_size or size)
    return digest.hexdigest(), size


def _is_missing_object_error(exc: Exception) -> bool:
    if isinstance(exc, (FileNotFoundError, KeyError)):
        return True
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        code = str((response.get("Error") or {}).get("Code") or "")
        if code in ("NoSuchKey", "404", "NotFound", "AccessDenied"):
            return True
    return False


def _try_sibling_manifest_entry(
    client: ReadOnlyS3Client,
    bucket_name: str,
    full_key: str,
    basename: str,
) -> tuple[ManifestArchive | None, str]:
    folder = full_key.rsplit("/", 1)[0] + "/" if "/" in full_key else ""
    manifest_key = f"{folder}{MANIFEST_BASENAME}"
    try:
        obj = client.get_object(Bucket=bucket_name, Key=manifest_key)
    except Exception as exc:  # noqa: BLE001 — optional manifest lookup
        if _is_missing_object_error(exc):
            return None, ""
        raise
    body = obj["Body"].read()
    archives, digest = parse_manifest(body)
    for entry in archives:
        if entry.name == basename:
            return entry, digest
    return None, digest


def execute_intake_object_pull(pull: IntakePull) -> PullResult:
    """
    Pull one selected object from an intake bucket (no mandatory manifest).

    Supports triage archives and disk images; when defer_parsing=True, stops at
    Awaiting Confirmation so the analyst can review host details in AcquireWizard.
    Logs only ids, counts, sizes, hashes (AC 26).
    """
    from django.db import transaction

    from processor.disk_images.ingest import (
        DiskImageIngestError,
        run_extracting_image_phase,
        should_attempt_disk_image_ingest,
    )
    from processor.veeam_backups.ingest import (
        VeeamIngestError,
        fail_vbk_in_package,
        refuse_vbk_inside_package,
        run_veeam_extracting_image_phase,
        should_attempt_veeam_ingest,
    )

    from ..offline_ingest import (
        PHASE_FAILED,
        PHASE_PREPARING_ARCHIVE,
        PHASE_READING_HOST_DETAILS,
        PHASE_READY,
        PHASE_UNZIPPING,
        release_unzip_lock,
        set_ingest_progress,
        wait_for_unzip_lock,
    )
    from ..storage_backends.scratch import cleanup_scratch_dir, scratch_job_dir
    from ..tasks import (
        SYSTEM_STATUS_AWAITING_CONFIRMATION,
        _extract_system_info_from_raw,
        _get_system_raw_folder,
        scan_and_parse_system_task,
    )
    from ..utils import extract_files

    result = PullResult()
    pull.status = IntakePull.STATUS_RUNNING
    pull.started_at = timezone.now()
    pull.save(update_fields=["status", "started_at"])

    bucket = pull.cloud_bucket
    system = pull.system
    org = pull.organization
    dest = ""
    lock_held = False

    try:
        credentials = decrypt_intake_credentials(bucket)
        client, bucket_name, config = build_intake_client(bucket, credentials)
        root_prefix = normalize_prefix((config.get("prefix") or "").strip())
        full_key = validate_full_intake_key(root_prefix, pull.object_key)

        safe_name = _safe_local_filename(full_key)
        kind, importable = classify_intake_object(safe_name)
        if not importable:
            raise IntakeError("Selected object type is not supported for intake.")

        head = client.head_object(Bucket=bucket_name, Key=full_key)
        expected_size = int(head.get("ContentLength") or 0)
        etag = str(head.get("ETag") or "").strip('"')

        archive_cap = intake_archive_max_bytes()
        if expected_size > archive_cap:
            raise IntakeError("Object exceeds the configured per-archive size cap.")
        assert_quota(org, expected_size)

        manifest_entry, _manifest_digest = _try_sibling_manifest_entry(
            client, bucket_name, full_key, _basename(full_key)
        )
        if (
            manifest_entry is not None
            and expected_size
            and expected_size != manifest_entry.size_bytes
        ):
            raise IntakeError("Object size does not match sibling manifest.json.")

        if pull.defer_parsing:
            set_ingest_progress(
                system,
                phase=PHASE_PREPARING_ARCHIVE,
                bytes_done=0,
                bytes_total=expected_size,
                status="Extracting",
            )
        else:
            system.status = "Extracting"
            system.save(update_fields=["status"])

        save_dir = _local_acquisition_dir(system)
        dest = os.path.join(save_dir, safe_name)

        def on_download(done: int, total: int) -> None:
            if pull.defer_parsing:
                set_ingest_progress(
                    system,
                    phase=PHASE_PREPARING_ARCHIVE,
                    bytes_done=done,
                    bytes_total=total or expected_size,
                )

        computed, size = _stream_download_with_hash(
            client,
            bucket_name=bucket_name,
            object_key=full_key,
            dest_path=dest,
            expected_size=manifest_entry.size_bytes if manifest_entry else expected_size,
            max_bytes=archive_cap,
            on_progress=on_download if pull.defer_parsing else None,
        )

        if manifest_entry is not None and (
            computed != manifest_entry.sha256 or size != manifest_entry.size_bytes
        ):
            raise IntakeError("Object failed sibling manifest SHA-256 verification.")

        if size > archive_cap:
            raise IntakeError("Object exceeds the configured per-archive size cap.")
        assert_quota(org, size)

        with transaction.atomic():
            acquisition = SystemAcquisition.objects.create(
                system=system,
                organization=org,
                initiated_by=pull.initiated_by,
                remote_path=f"intake:{computed}",
                local_filename=safe_name,
                local_path=dest,
                sha256=computed,
                size_bytes=size,
                status=SystemAcquisition.STATUS_SUCCESS,
            )
            compressed_file = CompressedFile.objects.create(
                system=system,
                organization=org,
                file="",
                cloud_object_key="",
                size_bytes=size,
                sha256=computed,
                status="Uploaded",
            )

        raw_folder = _get_system_raw_folder(system)
        os.makedirs(raw_folder, exist_ok=True)
        dest_path_obj = Path(dest)
        handled_disk_image = False
        image_parsing_tasks: list[str] = []

        if refuse_vbk_inside_package(dest_path_obj):
            fail_vbk_in_package(system=system, compressed_file=compressed_file)

        if should_attempt_veeam_ingest(dest_path_obj):
            scratch_dir = scratch_job_dir(f"intake-{pull.id}")
            try:
                veeam_result = run_veeam_extracting_image_phase(
                    system=system,
                    compressed_file=compressed_file,
                    archive_path=dest_path_obj,
                    scratch_root=Path(scratch_dir),
                    raw_folder=Path(raw_folder),
                    defer_parsing=pull.defer_parsing,
                )
            except VeeamIngestError:
                raise
            finally:
                cleanup_scratch_dir(scratch_dir)
            if veeam_result.get("handled"):
                handled_disk_image = True
                image_parsing_tasks = list(veeam_result.get("parsing_tasks") or [])

        if not handled_disk_image and should_attempt_disk_image_ingest(dest_path_obj):
            scratch_dir = scratch_job_dir(f"intake-{pull.id}")
            try:
                image_result = run_extracting_image_phase(
                    system=system,
                    compressed_file=compressed_file,
                    archive_path=dest_path_obj,
                    scratch_root=Path(scratch_dir),
                    raw_folder=Path(raw_folder),
                    defer_parsing=pull.defer_parsing,
                )
            finally:
                cleanup_scratch_dir(scratch_dir)
            if image_result.get("handled"):
                handled_disk_image = True
                image_parsing_tasks = list(image_result.get("parsing_tasks") or [])

        if not handled_disk_image:
            wait_for_unzip_lock(system, mark_queued=pull.defer_parsing)
            lock_held = True

            def on_unzip(done: int, total: int) -> None:
                if pull.defer_parsing:
                    set_ingest_progress(
                        system,
                        phase=PHASE_UNZIPPING,
                        bytes_done=done,
                        bytes_total=total,
                    )

            try:
                extract_files(
                    compressed_file,
                    archive_path=dest,
                    raw_folder=raw_folder,
                    progress_start=0,
                    progress_end=80,
                    on_progress=on_unzip if pull.defer_parsing else None,
                )
            finally:
                if lock_held:
                    release_unzip_lock(system.id)
                    lock_held = False

            if pull.defer_parsing:
                set_ingest_progress(
                    system,
                    phase=PHASE_READING_HOST_DETAILS,
                    bytes_done=size,
                    bytes_total=size,
                )
                _extract_system_info_from_raw(system, raw_folder)
                set_ingest_progress(
                    system,
                    phase=PHASE_READY,
                    bytes_done=size,
                    bytes_total=size,
                    status=SYSTEM_STATUS_AWAITING_CONFIRMATION,
                )
            else:
                _extract_system_info_from_raw(system, raw_folder)

        increment_storage_used(org, size)

        job_id = None
        if not pull.defer_parsing:
            job = AcquisitionJob.objects.create(
                organization=org,
                system=system,
                initiated_by=pull.initiated_by,
                source=AcquisitionJob.SOURCE_CLOUD_INTAKE,
                status=AcquisitionJob.STATUS_COMPLETE,
                started_at=pull.started_at,
                completed_at=timezone.now(),
                summary={
                    "intake_pull_id": pull.id,
                    "total": 1,
                    "succeeded": 1,
                    "failed": 0,
                    "skipped": 0,
                    "phase": "parsing",
                },
            )
            acquisition.job = job
            acquisition.save(update_fields=["job"])
            job_id = job.id
            if not handled_disk_image:
                scan_and_parse_system_task.delay(system.id, job.id)
            elif image_parsing_tasks:
                logger.info(
                    "intake_object_pull disk_image_tasks pull_id=%s system_id=%s count=%s",
                    pull.id,
                    system.id,
                    len(image_parsing_tasks),
                )

        for call in client.calls:
            if call in _WRITE_METHODS:
                raise RuntimeError(f"Unexpected write call during intake: {call}")

        result.acquisition_ids.append(acquisition.id)
        result.created_count = 1
        result.total_bytes = size
        result.hashes.append(computed)

        pull.status = IntakePull.STATUS_COMPLETE
        pull.object_key = full_key
        pull.object_etag = etag
        pull.object_sha256 = computed
        pull.manifest_sha256 = ""
        pull.completed_at = timezone.now()
        pull.error = ""
        pull.summary = {
            "created_count": 1,
            "rejected_count": 0,
            "skipped_non_zip": 0,
            "total_bytes": size,
            "hashes": [computed],
            "acquisition_ids": [acquisition.id],
            "job_id": job_id,
            "kind": kind,
            "manifest_verified": manifest_entry is not None,
            "s3_calls": sorted(set(client.calls)),
        }
        pull.save(
            update_fields=[
                "status",
                "object_key",
                "object_etag",
                "object_sha256",
                "manifest_sha256",
                "completed_at",
                "error",
                "summary",
            ]
        )
        logger.info(
            "intake_object_pull complete pull_id=%s system_id=%s bucket_id=%s "
            "size_bytes=%s sha256=%s defer_parsing=%s manifest_verified=%s",
            pull.id,
            system.id,
            bucket.id,
            size,
            computed,
            pull.defer_parsing,
            manifest_entry is not None,
        )
        return result

    except QuotaExceededError as exc:
        if dest and os.path.isfile(dest):
            os.remove(dest)
        pull.status = IntakePull.STATUS_FAILED
        pull.error = "storage_quota_exceeded"
        pull.summary = {
            "used": exc.used,
            "limit": exc.limit,
            "additional": exc.additional,
        }
        pull.completed_at = timezone.now()
        pull.save(update_fields=["status", "error", "summary", "completed_at"])
        if pull.defer_parsing:
            set_ingest_progress(system, phase=PHASE_FAILED, status="Extraction Failed")
        else:
            system.status = "Extraction Failed"
            system.save(update_fields=["status"])
        logger.info(
            "intake_object_pull quota_exceeded pull_id=%s system_id=%s used=%s limit=%s",
            pull.id,
            system.id,
            exc.used,
            exc.limit,
        )
        raise
    except Exception as exc:
        if dest and os.path.isfile(dest):
            os.remove(dest)
        pull.status = IntakePull.STATUS_FAILED
        if isinstance(exc, (IntakeError, DiskImageIngestError, VeeamIngestError)):
            pull.error = str(exc)
        else:
            pull.error = "Intake pull failed."
            logger.exception(
                "intake_object_pull failed pull_id=%s system_id=%s", pull.id, system.id
            )
        pull.completed_at = timezone.now()
        pull.save(update_fields=["status", "error", "completed_at"])
        if not isinstance(exc, (DiskImageIngestError, VeeamIngestError)):
            if pull.defer_parsing:
                set_ingest_progress(system, phase=PHASE_FAILED, status="Extraction Failed")
            else:
                system.status = "Extraction Failed"
                system.save(update_fields=["status"])
        raise
    finally:
        if lock_held:
            release_unzip_lock(system.id)


def execute_intake_pull(pull: IntakePull) -> PullResult:
    """
    Run a pull: direct selected object when object_key is set, or manifest prefix pull.

    Logs only ids, counts, sizes, hashes (AC 26).
    """
    if (pull.object_key or "").strip():
        return execute_intake_object_pull(pull)

    from django.db import IntegrityError, transaction

    from ..tasks import scan_and_parse_system_task
    from ..utils import extract_archive_to_folder

    result = PullResult()
    pull.status = IntakePull.STATUS_RUNNING
    pull.started_at = timezone.now()
    pull.save(update_fields=["status", "started_at"])

    bucket = pull.cloud_bucket
    system = pull.system
    org = pull.organization

    try:
        credentials = decrypt_intake_credentials(bucket)
        client, bucket_name, config = build_intake_client(bucket, credentials)
        prefix = (config.get("prefix") or "").strip()

        summaries = _list_object_summaries(client, bucket_name, prefix)
        by_basename: dict[str, dict] = {}
        for item in summaries:
            base = _basename(item["key"])
            if not base:
                continue
            by_basename[base] = item

        if MANIFEST_BASENAME not in by_basename:
            raise IntakeError("manifest.json was not found under the configured prefix.")

        manifest_key = by_basename[MANIFEST_BASENAME]["key"]
        manifest_obj = client.get_object(Bucket=bucket_name, Key=manifest_key)
        manifest_body = manifest_obj["Body"].read()
        archives, manifest_digest = parse_manifest(manifest_body)

        # Idempotency: same manifest already pulled for this system+bucket.
        existing = (
            IntakePull.objects.filter(
                system=system,
                cloud_bucket=bucket,
                manifest_sha256=manifest_digest,
                status__in=[IntakePull.STATUS_COMPLETE, IntakePull.STATUS_IDEMPOTENT],
            )
            .exclude(pk=pull.pk)
            .first()
        )
        if existing:
            # Leave manifest_sha256 blank so the unique constraint stays on the
            # completed pull; record the digest only in the content-free summary.
            pull.status = IntakePull.STATUS_IDEMPOTENT
            pull.summary = {
                "created_count": 0,
                "rejected_count": 0,
                "skipped_non_zip": 0,
                "total_bytes": 0,
                "hashes": [],
                "idempotent": True,
                "prior_pull_id": existing.id,
                "manifest_sha256": manifest_digest,
            }
            pull.completed_at = timezone.now()
            pull.error = ""
            pull.save(update_fields=["status", "summary", "completed_at", "error"])
            result.idempotent = True
            logger.info(
                "intake_pull idempotent pull_id=%s system_id=%s prior_pull_id=%s "
                "manifest_sha256=%s",
                pull.id,
                system.id,
                existing.id,
                manifest_digest,
            )
            return result

        # Claim this manifest hash before downloading archives (unique when non-empty).
        pull.manifest_sha256 = manifest_digest
        try:
            pull.save(update_fields=["manifest_sha256"])
        except IntegrityError:
            prior = (
                IntakePull.objects.filter(
                    system=system,
                    cloud_bucket=bucket,
                    manifest_sha256=manifest_digest,
                )
                .exclude(pk=pull.pk)
                .first()
            )
            pull.manifest_sha256 = ""
            pull.status = IntakePull.STATUS_IDEMPOTENT
            pull.summary = {
                "created_count": 0,
                "rejected_count": 0,
                "skipped_non_zip": 0,
                "total_bytes": 0,
                "hashes": [],
                "idempotent": True,
                "prior_pull_id": prior.id if prior else None,
                "manifest_sha256": manifest_digest,
            }
            pull.completed_at = timezone.now()
            pull.error = ""
            pull.save(
                update_fields=[
                    "manifest_sha256",
                    "status",
                    "summary",
                    "completed_at",
                    "error",
                ]
            )
            result.idempotent = True
            return result

        archive_cap = intake_archive_max_bytes()
        pull_cap = intake_pull_max_bytes()
        manifest_names = {a.name for a in archives}

        # Non-zip (except manifest) skipped and reported.
        for base, item in by_basename.items():
            if base == MANIFEST_BASENAME:
                continue
            if not base.lower().endswith(".zip"):
                result.skipped_non_zip += 1
                continue
            if base not in manifest_names:
                # Zip present but not in manifest → reject (do not parse).
                result.rejected_count += 1

        planned: list[tuple[ManifestArchive, dict]] = []
        total_planned = 0
        for archive in archives:
            item = by_basename.get(archive.name)
            if item is None:
                result.rejected_count += 1
                continue
            size = int(item["size"])
            if size != archive.size_bytes:
                result.rejected_count += 1
                continue
            if size > archive_cap:
                result.rejected_count += 1
                continue
            total_planned += size
            if total_planned > pull_cap:
                raise IntakeError("Pull total size exceeds the configured per-pull cap.")
            planned.append((archive, item))

        if planned:
            assert_quota(org, total_planned)

        save_dir = _local_acquisition_dir(system)
        raw_folder = os.path.join(
            settings.MEDIA_ROOT,
            org.folder_path,
            system.folder_path,
            "raw",
        )
        os.makedirs(raw_folder, exist_ok=True)

        job = AcquisitionJob.objects.create(
            organization=org,
            system=system,
            initiated_by=pull.initiated_by,
            source=AcquisitionJob.SOURCE_CLOUD_INTAKE,
            status=AcquisitionJob.STATUS_RUNNING,
            started_at=timezone.now(),
            summary={"intake_pull_id": pull.id, "phase": "pulling"},
        )

        for archive, item in planned:
            dest = os.path.join(save_dir, archive.name)
            try:
                computed, size = _stream_download_with_hash(
                    client,
                    bucket_name=bucket_name,
                    object_key=item["key"],
                    dest_path=dest,
                    expected_size=archive.size_bytes,
                    max_bytes=min(archive_cap, archive.size_bytes or archive_cap),
                )
            except IntakeError:
                result.rejected_count += 1
                if os.path.isfile(dest):
                    os.remove(dest)
                continue
            if computed != archive.sha256 or size != archive.size_bytes:
                result.rejected_count += 1
                if os.path.isfile(dest):
                    os.remove(dest)
                continue

            # Skip if this system already has an acquisition with the same hash.
            if SystemAcquisition.objects.filter(system=system, sha256=computed).exists():
                result.hashes.append(computed)
                if os.path.isfile(dest):
                    # Keep file only if we still need it for extract; prefer re-use.
                    pass
                continue

            with transaction.atomic():
                acquisition = SystemAcquisition.objects.create(
                    system=system,
                    organization=org,
                    job=job,
                    initiated_by=pull.initiated_by,
                    remote_path=f"intake:{archive.sha256}",
                    local_filename=archive.name,
                    local_path=dest,
                    sha256=computed,
                    size_bytes=size,
                    status=SystemAcquisition.STATUS_SUCCESS,
                )
            result.acquisition_ids.append(acquisition.id)
            result.created_count += 1
            result.total_bytes += size
            result.hashes.append(computed)

            extract_archive_to_folder(dest, raw_folder, system=system)

        if result.created_count:
            increment_storage_used(org, result.total_bytes)
            job.status = AcquisitionJob.STATUS_COMPLETE
            job.completed_at = timezone.now()
            job.summary = {
                **(job.summary or {}),
                "total": result.created_count,
                "succeeded": result.created_count,
                "failed": result.rejected_count,
                "skipped": result.skipped_non_zip,
                "phase": "parsing",
            }
            job.save(update_fields=["status", "completed_at", "summary"])
            async_result = scan_and_parse_system_task.delay(system.id, job.id)
            logger.info(
                "intake_pull complete pull_id=%s system_id=%s job_id=%s "
                "created=%s rejected=%s skipped_non_zip=%s total_bytes=%s "
                "manifest_sha256=%s parse_task=%s hashes=%s",
                pull.id,
                system.id,
                job.id,
                result.created_count,
                result.rejected_count,
                result.skipped_non_zip,
                result.total_bytes,
                manifest_digest,
                async_result.id,
                result.hashes,
            )
        else:
            job.status = AcquisitionJob.STATUS_FAILED
            job.error = "No archives were accepted for parse."
            job.completed_at = timezone.now()
            job.save(update_fields=["status", "error", "completed_at"])
            logger.info(
                "intake_pull no_archives pull_id=%s system_id=%s rejected=%s "
                "skipped_non_zip=%s manifest_sha256=%s",
                pull.id,
                system.id,
                result.rejected_count,
                result.skipped_non_zip,
                manifest_digest,
            )

        # Ensure write methods were never invoked.
        for call in client.calls:
            if call in _WRITE_METHODS:
                raise RuntimeError(f"Unexpected write call during intake: {call}")

        pull.status = IntakePull.STATUS_COMPLETE
        pull.summary = {
            "created_count": result.created_count,
            "rejected_count": result.rejected_count,
            "skipped_non_zip": result.skipped_non_zip,
            "total_bytes": result.total_bytes,
            "hashes": result.hashes,
            "acquisition_ids": result.acquisition_ids,
            "job_id": job.id,
            "s3_calls": sorted(set(client.calls)),
        }
        pull.completed_at = timezone.now()
        pull.error = ""
        try:
            pull.save(
                update_fields=["status", "summary", "completed_at", "error", "manifest_sha256"]
            )
        except IntegrityError:
            # Another worker finished the same manifest — mark idempotent, no new work claimed.
            pull.status = IntakePull.STATUS_IDEMPOTENT
            pull.summary = {**(pull.summary or {}), "idempotent": True}
            pull.save(update_fields=["status", "summary", "completed_at"])
            result.idempotent = True
        return result

    except QuotaExceededError as exc:
        pull.status = IntakePull.STATUS_FAILED
        pull.error = "storage_quota_exceeded"
        pull.summary = {
            "used": exc.used,
            "limit": exc.limit,
            "additional": exc.additional,
        }
        pull.completed_at = timezone.now()
        pull.save(update_fields=["status", "error", "summary", "completed_at"])
        logger.info(
            "intake_pull quota_exceeded pull_id=%s system_id=%s used=%s limit=%s",
            pull.id,
            system.id,
            exc.used,
            exc.limit,
        )
        raise
    except Exception as exc:
        pull.status = IntakePull.STATUS_FAILED
        # Safe message only — never include object keys or hostnames from exceptions.
        if isinstance(exc, IntakeError):
            pull.error = str(exc)
        else:
            pull.error = "Intake pull failed."
            logger.exception("intake_pull failed pull_id=%s system_id=%s", pull.id, system.id)
        pull.completed_at = timezone.now()
        pull.save(update_fields=["status", "error", "completed_at"])
        raise
