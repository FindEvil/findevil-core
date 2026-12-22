"""
Fetch a SentinelOne threat file into FileVault.

Flow (public Management Console API, confirmed via vendor docs + public
integrations such as Cortex XSOAR SentinelOne-V2):

1. ``POST /web/api/v2.1/threats/fetch-file`` with a one-time archive password
2. Poll ``GET /web/api/v2.1/threats/{id}/timeline`` for ``downloadUrl``
3. Download the zip, extract the threat file with the password
4. Store via ``create_filevault_file_from_local`` with ``source=sentinelone``

The archive password is generated per request, used only in memory for the
vendor call and zip extract, and is never logged or returned in API responses.
"""

from __future__ import annotations

import io
import logging
import os
import secrets
import tempfile
import time
import zipfile
from typing import Any, Optional, Union

from django.utils import timezone

from .edr_connectors.sentinelone import (
    FEATURE_FILE_FETCH,
    MAX_THREAT_ARCHIVE_DOWNLOAD_BYTES,
    SentinelOneConnector,
)
from .filevault_edr_acquire import (
    FileVaultEdrAcquireResult,
    ProgressCallback,
    collect_progress,
    feature_reason_from_snapshot,
)
from .models import FileVaultFile, OrganizationSentinelOneIntegration, System
from .storage_backends.filevault import (
    compute_file_hashes,
    create_filevault_file_from_local,
    sanitize_vault_filename,
)
from .storage_backends.quota import QuotaExceededError
from .utils import _resolved_member_path, _validate_zip_archive_members

logger = logging.getLogger(__name__)

_POLL_INTERVAL_SEC = 3.0
_MAX_POLL_SEC = 300.0
_MAX_EXTRACTED_FILE_BYTES = 512 * 1024 * 1024  # 512 MiB single threat file


def generate_archive_password() -> str:
    """One-time password for the SentinelOne zip; never persist or log."""
    return secrets.token_urlsafe(24)


def extract_threat_bytes_from_zip(
    zip_source: Union[bytes, str],
    password: str,
) -> tuple[str, bytes]:
    """
    Extract the first non-manifest file from a SentinelOne threat zip.

    Raises ValueError on unsafe paths, empty archives, or extraction failure.
    Does not log ``password``.
    """
    if isinstance(zip_source, (bytes, bytearray)):
        if not zip_source:
            raise ValueError("Downloaded threat archive is empty.")
        archive_cm = zipfile.ZipFile(io.BytesIO(zip_source))
    else:
        path = str(zip_source or "")
        if not path or not os.path.isfile(path) or os.path.getsize(path) <= 0:
            raise ValueError("Downloaded threat archive is empty.")
        archive_cm = zipfile.ZipFile(path)
    with archive_cm as zip_ref:
        _validate_zip_archive_members(zip_ref)
        if password:
            zip_ref.setpassword(password.encode("utf-8"))
        members = [
            info
            for info in zip_ref.infolist()
            if not info.is_dir()
            and os.path.basename(info.filename.replace("\\", "/")).lower() != "manifest.json"
        ]
        if not members:
            raise ValueError("No threat file found inside the SentinelOne archive.")
        info = members[0]
        if int(info.file_size or 0) > _MAX_EXTRACTED_FILE_BYTES:
            raise ValueError("Threat file exceeds the maximum allowed size.")
        # Validate path before reading into memory.
        with tempfile.TemporaryDirectory(prefix="s1-fv-") as tmp:
            _resolved_member_path(tmp, info.filename)
        try:
            data = zip_ref.read(info)
        except RuntimeError as exc:
            # Wrong password / encrypted member — never include password in message.
            raise ValueError("Could not decrypt the SentinelOne threat archive.") from exc
        if not data:
            raise ValueError("Extracted threat file is empty.")
        if len(data) > _MAX_EXTRACTED_FILE_BYTES:
            raise ValueError("Threat file exceeds the maximum allowed size.")
        inner_name = os.path.basename(info.filename.replace("\\", "/")) or "threat.bin"
        return inner_name, data


def _threat_file_path(threat: dict[str, Any]) -> str:
    info = threat.get("threatInfo") if isinstance(threat.get("threatInfo"), dict) else {}
    return str(info.get("filePath") or info.get("filePathName") or "").strip()


def _threat_agent_id(threat: dict[str, Any]) -> str:
    for key in ("agentDetectionInfo", "agentRealtimeInfo", "agent"):
        block = threat.get(key)
        if isinstance(block, dict):
            agent_id = str(block.get("agentId") or block.get("id") or "").strip()
            if agent_id:
                return agent_id
    return str(threat.get("agentId") or "").strip()


def file_fetch_unavailable_reason(integration: OrganizationSentinelOneIntegration) -> Optional[str]:
    """Plain reason when threat file fetch must not run, else None."""
    return feature_reason_from_snapshot(integration.capabilities_snapshot, FEATURE_FILE_FETCH)


def acquire_threat_file_into_filevault(
    *,
    system: System,
    integration: OrganizationSentinelOneIntegration,
    connector: SentinelOneConnector,
    threat_id: str,
    on_progress: Optional[ProgressCallback] = None,
    poll_interval_sec: float = _POLL_INTERVAL_SEC,
    max_poll_sec: float = _MAX_POLL_SEC,
    sleep_fn=time.sleep,
) -> FileVaultEdrAcquireResult:
    """
    Request, download, extract, and store a SentinelOne threat file in FileVault.

    Caller must enforce staff + confirmation + capability gates before invoking.
    """
    callbacks = [on_progress] if on_progress else []
    tid = str(threat_id or "").strip()
    if not tid:
        return FileVaultEdrAcquireResult(
            success=False, error="threat_id is required.", source="sentinelone"
        )

    unavailable = file_fetch_unavailable_reason(integration)
    if unavailable:
        return FileVaultEdrAcquireResult(
            success=False,
            error=unavailable,
            error_code="feature_unavailable",
            source="sentinelone",
        )

    org = system.organization
    if not org.filevault_enabled:
        return FileVaultEdrAcquireResult(
            success=False,
            error="FileVault is disabled for this organization.",
            error_code="filevault_disabled",
            source="sentinelone",
        )

    collect_progress(callbacks, "looking_up", "Looking up SentinelOne threat")
    threat_lookup = connector.get_threat(tid)
    if not threat_lookup.get("ok"):
        return FileVaultEdrAcquireResult(
            success=False,
            error=str(threat_lookup.get("error") or "Threat not found."),
            source="sentinelone",
        )
    threat = threat_lookup["threat"]
    original_path = _threat_file_path(threat)
    agent_id = _threat_agent_id(threat)
    system_agent = str((system.system_metadata or {}).get("edr_system_id") or "").strip()
    if agent_id and system_agent and agent_id != system_agent:
        return FileVaultEdrAcquireResult(
            success=False,
            error="This threat belongs to a different SentinelOne agent than the selected system.",
            error_code="agent_mismatch",
            source="sentinelone",
        )

    password = generate_archive_password()
    try:
        collect_progress(callbacks, "requesting", "Requesting threat file from SentinelOne")
        fetch_result = connector.fetch_threat_file(tid, password=password)
        if not fetch_result.get("ok"):
            return FileVaultEdrAcquireResult(
                success=False,
                error=str(fetch_result.get("error") or "Fetch threat file failed."),
                source="sentinelone",
            )

        collect_progress(callbacks, "waiting", "Waiting for SentinelOne to prepare the archive")
        download_url: Optional[str] = None
        deadline = time.monotonic() + max(1.0, float(max_poll_sec))
        while time.monotonic() < deadline:
            timeline = connector.get_threat_timeline(tid)
            if timeline.get("ok"):
                download_url = SentinelOneConnector.extract_threat_file_download_url(
                    timeline.get("events") or []
                )
                if download_url:
                    break
            sleep_fn(max(0.1, float(poll_interval_sec)))

        if not download_url:
            return FileVaultEdrAcquireResult(
                success=False,
                error="Timed out waiting for the SentinelOne threat file download.",
                error_code="timeout",
                source="sentinelone",
            )

        collect_progress(callbacks, "downloading", "Downloading threat archive from SentinelOne")
        with tempfile.TemporaryDirectory(prefix="s1-threat-fv-") as scratch:
            archive_path = os.path.join(scratch, "threat.zip")
            dl = connector.download_threat_file_archive(
                download_url,
                dest_path=archive_path,
                max_bytes=MAX_THREAT_ARCHIVE_DOWNLOAD_BYTES,
            )
            if not dl.get("ok"):
                return FileVaultEdrAcquireResult(
                    success=False,
                    error=str(dl.get("error") or "Download failed."),
                    error_code=str(dl.get("error_code") or "download_failed"),
                    source="sentinelone",
                )

            collect_progress(callbacks, "extracting", "Extracting threat file from archive")
            try:
                inner_name, file_bytes = extract_threat_bytes_from_zip(archive_path, password)
            except ValueError as exc:
                return FileVaultEdrAcquireResult(
                    success=False,
                    error=str(exc),
                    source="sentinelone",
                )

            display_name = (
                os.path.basename((original_path or inner_name).replace("\\", "/")) or inner_name
            )
            safe_leaf = sanitize_vault_filename(display_name)
            local_path = os.path.join(scratch, safe_leaf)
            with open(local_path, "wb") as handle:
                handle.write(file_bytes)
            # Drop extracted bytes from this frame before hashing/store.
            file_bytes = b""

            collect_progress(callbacks, "storing", "Storing threat file in FileVault")
            metadata = {
                "edr_provider": "sentinelone",
                "threat_id": tid,
                "agent_id": agent_id or system_agent,
                "archive_extracted": True,
                # Explicit: password is never stored.
            }
            try:
                row = create_filevault_file_from_local(
                    org,
                    system,
                    local_path,
                    source="sentinelone",
                    filename=display_name,
                    original_path=original_path or None,
                    metadata=metadata,
                    collected_at=timezone.now(),
                )
            except QuotaExceededError as exc:
                return FileVaultEdrAcquireResult(
                    success=False,
                    error="Storage quota exceeded for this organization.",
                    error_code="storage_quota_exceeded",
                    source="sentinelone",
                    metadata={
                        "storage_used_bytes": exc.used,
                        "storage_limit_bytes": exc.limit,
                    },
                )

            if row is None:
                # Duplicate SHA already AVAILABLE — return that hash's row only.
                _md5, sha256_hex = compute_file_hashes(local_path)
                del _md5
                existing = (
                    FileVaultFile.objects.filter(
                        system=system,
                        hash_sha256=sha256_hex,
                        status=FileVaultFile.STATUS_AVAILABLE,
                    )
                    .order_by("-collected_at")
                    .first()
                )
                return FileVaultEdrAcquireResult(
                    success=True,
                    filevault_file_id=existing.id if existing else None,
                    filename=existing.filename if existing else display_name,
                    original_path=(existing.original_path if existing else original_path) or "",
                    size_bytes=int(existing.size or 0) if existing else 0,
                    sha256=sha256_hex,
                    source="sentinelone",
                    metadata={"deduplicated": True, "threat_id": tid},
                )

            return FileVaultEdrAcquireResult(
                success=True,
                filevault_file_id=row.id,
                filename=row.filename,
                original_path=row.original_path or original_path,
                size_bytes=int(row.size or 0),
                sha256=row.hash_sha256 or "",
                source="sentinelone",
                metadata={"threat_id": tid},
            )
    finally:
        # Best-effort scrub of the password binding in this frame.
        password = ""
        del password
