"""FileVault object storage helpers — malware-safe keys and uploads."""

from __future__ import annotations

import hashlib
import os
import re
from typing import BinaryIO, Iterator

from django.utils import timezone

from ..models import FileVaultFile, Organization, System
from .key_policy import assert_object_key_for_system
from .quota import QuotaExceededError, assert_quota, increment_storage_used
from .resolver import resolve_storage_for_organization
from .s3_client import app_storage_prefix, build_object_key
from .upload import _s3_client_for_resolved

EXECUTABLE_EXTENSIONS = frozenset(
    {
        ".exe",
        ".bat",
        ".cmd",
        ".com",
        ".ps1",
        ".psm1",
        ".vbs",
        ".vbe",
        ".js",
        ".jse",
        ".wsf",
        ".wsh",
        ".msi",
        ".msp",
        ".dll",
        ".scr",
        ".hta",
        ".cpl",
        ".jar",
        ".app",
        ".deb",
        ".rpm",
    }
)

_DONTRUN_SUFFIX = ".dontrun"
# fe-mft v3 (nested dirs): relative `Windows/Temp/NG1.bat__{entry}-{seq}__{random}_{n}_{stream}.dontrun`
# fe-mft v2 (flat + ref): `{underscored_path}__{entry}-{seq}__{random}_{n}_{stream}.dontrun`
# v1 (legacy): `{underscored_path}__{random}_{n}_{stream}.dontrun`
# Default $DATA stream often has an empty stream_name → trailing `_` before `.dontrun`.
_MFT_DONTRUN_RE_V2 = re.compile(
    r"^(?P<path>.+)__(?P<mft_ref>\d+-\d+)__(?P<random>[a-f0-9]+)_(?P<stream_num>\d+)_(?P<stream>.*)\.dontrun$",
    re.IGNORECASE,
)
_MFT_DONTRUN_RE_V1 = re.compile(
    r"^(?P<path>.+)__(?P<random>[a-f0-9]+)_(?P<stream_num>\d+)_(?P<stream>.*)\.dontrun$",
    re.IGNORECASE,
)


def sanitize_vault_filename(name: str) -> str:
    """Strip path separators and neutralize executable extensions."""
    base = os.path.basename((name or "").replace("\\", "/").strip())
    if not base:
        base = "unnamed"
    if base.lower().endswith(_DONTRUN_SUFFIX):
        stem = base[: -len(_DONTRUN_SUFFIX)]
        ext = os.path.splitext(stem)[1].lower()
        if ext in EXECUTABLE_EXTENSIONS:
            return f"{stem}{_DONTRUN_SUFFIX}"
        return base
    ext = os.path.splitext(base)[1].lower()
    if ext in EXECUTABLE_EXTENSIONS:
        return f"{base}{_DONTRUN_SUFFIX}"
    if not base.lower().endswith(_DONTRUN_SUFFIX):
        return f"{base}{_DONTRUN_SUFFIX}"
    return base


def strip_dontrun_suffix(name: str) -> str:
    """UI/display basename without the malware-safe ``.dontrun`` suffix."""
    base = os.path.basename((name or "").replace("\\", "/").strip())
    if base.lower().endswith(_DONTRUN_SUFFIX):
        return base[: -len(_DONTRUN_SUFFIX)] or base
    return base


def download_filename(filevault_file: FileVaultFile) -> str:
    """Safe attachment filename for HTTP download (always ``.dontrun``)."""
    return sanitize_vault_filename(filevault_file.filename)


def filevault_list_filename(row: FileVaultFile, metadata: dict | None = None) -> str:
    """
    Analyst-facing filename for tables/detail headers.

    Prefer the real host basename (no vault leaf / no ``.dontrun``).
    """
    meta = metadata if isinstance(metadata, dict) else (row.metadata or {})
    if row.source == "mft":
        basename = meta.get("original_basename")
        if isinstance(basename, str) and basename.strip():
            return strip_dontrun_suffix(basename.strip())
        scratch = (
            (meta.get("scratch_name") if isinstance(meta.get("scratch_name"), str) else None)
            or row.filename
            or ""
        )
        prov = mft_provenance_from_scratch_name(scratch)
        basename = prov.get("original_basename")
        if isinstance(basename, str) and basename.strip():
            return strip_dontrun_suffix(basename.strip())
    return strip_dontrun_suffix(row.filename or "unnamed")


def filevault_list_original_path(row: FileVaultFile, metadata: dict | None = None) -> str | None:
    """Best host path for Path column / detail (Windows-style when known)."""
    meta = metadata if isinstance(metadata, dict) else (row.metadata or {})
    for key in ("approx_host_path",):
        val = meta.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip().replace("/", "\\")
    if row.original_path and str(row.original_path).strip():
        return str(row.original_path).strip()
    if row.source == "mft":
        scratch = (
            (meta.get("scratch_name") if isinstance(meta.get("scratch_name"), str) else None)
            or row.filename
            or ""
        )
        prov = mft_provenance_from_scratch_name(scratch)
        path = prov.get("approx_host_path")
        if isinstance(path, str) and path.strip():
            return path.strip()
    return None


def _basename_from_sanitized_mft_path(sanitized_path: str) -> str | None:
    """
    Best-effort file basename from a host path or legacy underscored path.

    Examples:
      ``Windows\\Temp\\NG1.bat`` → ``NG1.bat``
      ``Windows_Temp_NG1.bat`` → ``NG1.bat``
    """
    text = (sanitized_path or "").strip().replace("\\", "/")
    if not text:
        return None
    if "/" in text:
        leaf = text.rsplit("/", 1)[-1]
        return leaf or None
    # Legacy flat underscore path: prefer last token that looks like a filename.
    parts = [p for p in text.split("_") if p]
    for part in reversed(parts):
        if "." in part and not part.startswith("."):
            return part
    return parts[-1] if parts else None


def humanize_mft_sanitized_path(sanitized_path: str) -> str:
    """
    Host path for display.

    Nested extract relatives already use ``/`` or ``\\``; legacy flat names used
    ``_`` for separators and are approximated by replacing ``_`` → ``\\``.
    """
    text = (sanitized_path or "").strip()
    if not text:
        return ""
    if "/" in text or "\\" in text:
        return text.replace("/", "\\")
    return text.replace("_", "\\")


def _match_mft_dontrun(base: str):
    """Return (match, version) for v2 (with ref) or v1 (legacy) leaf naming."""
    match = _MFT_DONTRUN_RE_V2.match(base)
    if match:
        return match, 2
    match = _MFT_DONTRUN_RE_V1.match(base)
    if match:
        return match, 1
    return None, 0


def _split_scratch_rel(scratch_name: str) -> tuple[str, str]:
    """Normalize scratch relative path → (parent_with_slashes, leaf_basename)."""
    normalized = (scratch_name or "").replace("\\", "/").strip().lstrip("/")
    parent = os.path.dirname(normalized)
    leaf = os.path.basename(normalized) or normalized
    return parent, leaf


def parse_mft_dontrun_filename(name: str) -> tuple[str | None, str]:
    """
    Parse fe-mft resident stream naming.

    ``name`` may be a nested relative path under the extract dir or a legacy
    flat underscore filename.

    Returns (host_original_path, display_filename).
    """
    parent, base = _split_scratch_rel(name)
    match, _version = _match_mft_dontrun(base)
    if not match:
        safe = strip_dontrun_suffix(base or name)
        if parent:
            host = humanize_mft_sanitized_path(f"{parent}/{os.path.splitext(base)[0]}")
            return host or None, safe
        return None, safe

    leaf_path = match.group("path")
    if parent:
        host_path = humanize_mft_sanitized_path(f"{parent}/{leaf_path}")
    else:
        host_path = humanize_mft_sanitized_path(leaf_path)

    preferred = _basename_from_sanitized_mft_path(leaf_path) or _basename_from_sanitized_mft_path(
        host_path
    )
    stream_name = (match.group("stream") or "").strip()
    if preferred:
        display = strip_dontrun_suffix(preferred)
    elif stream_name and stream_name.lower() not in ("data", "$data"):
        display = strip_dontrun_suffix(stream_name)
    else:
        display = strip_dontrun_suffix(leaf_path or base)
    return host_path or None, display


def mft_provenance_from_scratch_name(scratch_name: str) -> dict:
    """Structured MFT provenance derived from an extracted .dontrun scratch path."""
    parent, base = _split_scratch_rel(scratch_name)
    match, version = _match_mft_dontrun(base)
    host_path, display = parse_mft_dontrun_filename(scratch_name)
    out: dict = {
        "scratch_name": (scratch_name or "").replace("\\", "/").strip(),
        "display_filename": display,
    }
    if not match:
        if host_path:
            out["approx_host_path"] = host_path
            out["original_basename"] = strip_dontrun_suffix(
                _basename_from_sanitized_mft_path(host_path) or display
            )
        return out

    stream_name = match.group("stream") or ""
    naming_version = 3 if parent else version
    basename = strip_dontrun_suffix(
        _basename_from_sanitized_mft_path(match.group("path"))
        or _basename_from_sanitized_mft_path(host_path or "")
        or display
    )
    out.update(
        {
            "sanitized_path": host_path,
            "approx_host_path": host_path,
            "stream_number": int(match.group("stream_num")),
            "stream_name": stream_name or "$DATA",
            "original_basename": basename,
            "naming_version": naming_version,
        }
    )
    if version == 2:
        ref = match.group("mft_ref")
        if ref:
            out["reference_number"] = ref
            out["index"] = "mft"
    return out


def filevault_object_key(
    org: Organization,
    system: System,
    file_id: int,
    safe_filename: str,
    *,
    source: str = "mft",
) -> str:
    """Build canonical object key for a FileVault file."""
    return build_object_key(
        app_storage_prefix(),
        org.folder_path,
        system.folder_path,
        "filevault",
        source,
        str(file_id),
        safe_filename,
    )


def compute_file_hashes(path: str, chunk: int = 4096) -> tuple[str, str]:
    """Compute MD5 and SHA256 digests using chunked reads."""
    md5 = hashlib.md5()
    sha256 = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            data = handle.read(chunk)
            if not data:
                break
            md5.update(data)
            sha256.update(data)
    return md5.hexdigest(), sha256.hexdigest()


def upload_filevault_file(
    org: Organization,
    system: System,
    local_path: str,
    filevault_file: FileVaultFile,
) -> None:
    """
    Upload local bytes to resolved org storage with quota enforcement.

    Updates filevault_file in place on success.
    Raises QuotaExceededError when org quota would be exceeded.
    """
    size = os.path.getsize(local_path)
    assert_quota(org, size)

    safe_name = sanitize_vault_filename(filevault_file.filename)
    object_key = filevault_object_key(
        org,
        system,
        filevault_file.id,
        safe_name,
        source=filevault_file.source,
    )
    assert_object_key_for_system(org, system, object_key)

    resolved = resolve_storage_for_organization(org)
    client, bucket = _s3_client_for_resolved(resolved)

    with open(local_path, "rb") as handle:
        client.put_object(
            Bucket=bucket,
            Key=object_key,
            Body=handle,
            ContentType="application/octet-stream",
        )

    filevault_file.cloud_object_key = object_key
    filevault_file.storage_provider = resolved.storage_provider
    filevault_file.status = FileVaultFile.STATUS_AVAILABLE
    filevault_file.save(
        update_fields=["cloud_object_key", "storage_provider", "status"],
    )
    # Count quota only after the vault row is persisted — retries must not double-charge.
    increment_storage_used(org, size)


def mark_quota_rejected(filevault_file: FileVaultFile) -> None:
    filevault_file.status = FileVaultFile.STATUS_QUOTA_REJECTED
    filevault_file.save(update_fields=["status"])


def mark_upload_failed(filevault_file: FileVaultFile) -> None:
    filevault_file.status = FileVaultFile.STATUS_FAILED
    filevault_file.save(update_fields=["status"])


def _filevault_dedup_exists(**filters) -> bool:
    """Dedup only successful vault rows — failed/processing must not block retries."""
    return FileVaultFile.objects.filter(status=FileVaultFile.STATUS_AVAILABLE, **filters).exists()


def _filevault_reusable_row(**filters) -> FileVaultFile | None:
    """Return a failed/quota-rejected row that can be retried in place (unique hash).

    PROCESSING rows are in-flight uploads — reusing them races concurrent workers.
    """
    return (
        FileVaultFile.objects.filter(
            status__in=(
                FileVaultFile.STATUS_FAILED,
                FileVaultFile.STATUS_QUOTA_REJECTED,
            ),
            **filters,
        )
        .order_by("-created_at")
        .first()
    )


def iter_filevault_object(
    org: Organization,
    filevault_file: FileVaultFile,
    *,
    chunk_size: int = 65536,
) -> tuple[Iterator[bytes], str]:
    """
    Stream object bytes from storage for download.

    Returns (chunk_iterator, safe_download_filename).
    """
    if not filevault_file.cloud_object_key:
        raise FileNotFoundError("FileVault object has no cloud_object_key")

    assert_object_key_for_system(org, filevault_file.system, filevault_file.cloud_object_key)
    resolved = resolve_storage_for_organization(org)
    client, bucket = _s3_client_for_resolved(resolved)

    response = client.get_object(Bucket=bucket, Key=filevault_file.cloud_object_key)

    def _iter() -> Iterator[bytes]:
        body: BinaryIO = response["Body"]
        try:
            while True:
                chunk = body.read(chunk_size)
                if not chunk:
                    break
                yield chunk
        finally:
            body.close()

    return _iter(), download_filename(filevault_file)


def _format_hex_dump(data: bytes) -> list[str]:
    lines: list[str] = []
    for offset in range(0, len(data), 16):
        chunk = data[offset : offset + 16]
        hex_part = " ".join(f"{byte:02x}" for byte in chunk)
        ascii_part = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in chunk)
        lines.append(f"{offset:08x}  {hex_part:<47}  {ascii_part}")
    return lines


def _text_preview_from_bytes(data: bytes) -> tuple[str | None, bool]:
    if not data:
        return "", True
    printable_count = sum(1 for byte in data if 32 <= byte < 127 or byte in (9, 10, 13))
    mostly_text = printable_count / len(data) >= 0.85
    if not mostly_text:
        return None, False
    try:
        return data.decode("utf-8"), True
    except UnicodeDecodeError:
        return data.decode("latin-1"), True


def read_filevault_preview_bytes(
    org: Organization,
    filevault_file: FileVaultFile,
    *,
    limit: int,
) -> bytes:
    """Read up to ``limit`` bytes from the start of a vault object."""
    if not filevault_file.cloud_object_key:
        raise FileNotFoundError("FileVault object has no cloud_object_key")

    assert_object_key_for_system(org, filevault_file.system, filevault_file.cloud_object_key)
    resolved = resolve_storage_for_organization(org)
    client, bucket = _s3_client_for_resolved(resolved)

    read_len = max(0, min(limit, filevault_file.size))
    if read_len == 0:
        return b""

    range_end = read_len - 1
    response = client.get_object(
        Bucket=bucket,
        Key=filevault_file.cloud_object_key,
        Range=f"bytes=0-{range_end}",
    )
    body: BinaryIO = response["Body"]
    try:
        return body.read(read_len)
    finally:
        body.close()


def build_filevault_preview_payload(
    org: Organization,
    filevault_file: FileVaultFile,
    *,
    limit: int,
) -> dict:
    """Build JSON-serializable preview payload with capped hex/text views."""
    from django.conf import settings as django_settings

    max_file_bytes = django_settings.FILEVAULT_PREVIEW_MAX_FILE_BYTES
    max_limit = django_settings.FILEVAULT_PREVIEW_MAX_LIMIT
    effective_limit = max(1, min(limit, max_limit))

    size = int(filevault_file.size)
    if size > max_file_bytes:
        return {
            "size": size,
            "preview_available": False,
            "reason": "file_exceeds_preview_max_bytes",
            "max_preview_file_bytes": max_file_bytes,
            "preview_limit": effective_limit,
        }

    if filevault_file.status != FileVaultFile.STATUS_AVAILABLE:
        return {
            "size": size,
            "preview_available": False,
            "reason": "file_not_available",
            "preview_limit": effective_limit,
        }

    preview_len = min(size, effective_limit)
    data = read_filevault_preview_bytes(org, filevault_file, limit=preview_len)
    text_preview, is_mostly_text = _text_preview_from_bytes(data)

    return {
        "size": size,
        "preview_available": True,
        "preview_bytes": len(data),
        "preview_limit": effective_limit,
        "truncated": size > len(data),
        "hex": data.hex(),
        "hex_lines": _format_hex_dump(data),
        "text_preview": text_preview,
        "is_mostly_text": is_mostly_text,
    }


def _filevault_row_for_script_block(system: System, script_block_id: str):
    """Rows indexed for ScriptBlock lookup (primary id or alias list)."""
    sbid = str(script_block_id).strip()
    if not sbid:
        return FileVaultFile.objects.none()
    primary = FileVaultFile.objects.filter(
        system=system,
        metadata__script_block_id=sbid,
    )
    if primary.exists():
        return primary
    # JSONField contains is unavailable on SQLite test backend; scan aliases in Python.
    alias_pks = [
        row.pk
        for row in FileVaultFile.objects.filter(system=system).only("pk", "metadata")
        if sbid in [str(a) for a in (row.metadata or {}).get("script_block_ids") or []]
    ]
    return FileVaultFile.objects.filter(pk__in=alias_pks)


def _link_script_block_to_existing_row(row: FileVaultFile, script_block_id: str) -> FileVaultFile:
    """
    Attach a 4104 ScriptBlock id to an existing vault row (e.g. MFT recovered first).

    Returns the row when linked or already indexed; None when a different primary id
    is set and this ScriptBlock is already recorded as an alias.
    """
    sbid = str(script_block_id).strip()
    if not sbid:
        return row
    meta = dict(row.metadata or {})
    primary = str(meta.get("script_block_id") or "").strip()
    aliases = [str(a).strip() for a in (meta.get("script_block_ids") or []) if str(a).strip()]
    if primary == sbid or sbid in aliases:
        return row
    if not primary:
        meta["script_block_id"] = sbid
        meta["source_4104_linked"] = True
        row.metadata = meta
        row.save(update_fields=["metadata"])
        return row
    if sbid not in aliases:
        aliases.append(sbid)
        meta["script_block_ids"] = sorted(set(aliases))
        row.metadata = meta
        row.save(update_fields=["metadata"])
    return row


def create_filevault_file_from_local(
    org: Organization,
    system: System,
    local_path: str,
    *,
    source: str = "mft",
    scratch_name: str = "",
    metadata: dict | None = None,
    filename: str | None = None,
    original_path: str | None = None,
    collected_at=None,
) -> FileVaultFile | None:
    """
    Hash, dedup, create row, and upload a local .dontrun file.

    Returns the FileVaultFile on success, None if duplicate content skipped.
    Raises QuotaExceededError when quota exceeded (row marked quota_rejected).

    When ``filename`` is provided (e.g. 4104 recovery), it is sanitized and used
    as the display name instead of parsing an MFT ``.dontrun`` scratch name.
    """
    meta = dict(metadata or {})
    script_block_id = meta.get("script_block_id")
    sbid = str(script_block_id).strip() if script_block_id else ""
    if source == "4104" and sbid:
        # Available rows already indexed for this ScriptBlock skip re-ingest.
        # In-flight PROCESSING rows must not be retried by a concurrent worker.
        if (
            _filevault_row_for_script_block(system, sbid)
            .filter(
                status__in=(
                    FileVaultFile.STATUS_AVAILABLE,
                    FileVaultFile.STATUS_PROCESSING,
                )
            )
            .exists()
        ):
            return None

    md5_hex, sha256_hex = compute_file_hashes(local_path)
    existing = FileVaultFile.objects.filter(system=system, hash_sha256=sha256_hex).first()
    if existing is not None:
        if existing.status == FileVaultFile.STATUS_AVAILABLE:
            if source == "4104" and sbid:
                return _link_script_block_to_existing_row(existing, sbid)
            return None
        if existing.status == FileVaultFile.STATUS_PROCESSING:
            return None

    if filename:
        # Analyst-facing name without .dontrun; download path re-applies it.
        display_name = strip_dontrun_suffix(sanitize_vault_filename(filename))
        resolved_original = original_path
    else:
        parsed_path, display_name = parse_mft_dontrun_filename(
            scratch_name or os.path.basename(local_path),
        )
        resolved_original = original_path if original_path is not None else parsed_path

    size = os.path.getsize(local_path)
    if source == "mft":
        mft_meta = mft_provenance_from_scratch_name(scratch_name or os.path.basename(local_path))
        meta = {**mft_meta, **meta}
        if not meta.get("scratch_name"):
            meta["scratch_name"] = scratch_name or os.path.basename(local_path)
        if resolved_original is None and mft_meta.get("approx_host_path"):
            resolved_original = mft_meta["approx_host_path"]
        if not filename:
            display_name = strip_dontrun_suffix(
                str(mft_meta.get("original_basename") or display_name or "unnamed")
            )
    elif not meta:
        meta = {"scratch_name": scratch_name or os.path.basename(local_path)}
    else:
        display_name = strip_dontrun_suffix(display_name)

    # Reuse failed/processing rows so retries do not violate uniq_filevault_system_sha256.
    row = _filevault_reusable_row(system=system, hash_sha256=sha256_hex)
    if row is None and source == "4104" and script_block_id:
        row = _filevault_reusable_row(
            system=system,
            source="4104",
            metadata__script_block_id=str(script_block_id),
        )
    if row is not None:
        row.filename = display_name
        row.original_path = resolved_original
        row.size = size
        row.source = source
        row.hash_md5 = md5_hex
        row.hash_sha256 = sha256_hex
        row.collected_at = collected_at or timezone.now()
        row.status = FileVaultFile.STATUS_PROCESSING
        row.metadata = meta
        row.cloud_object_key = ""
        row.storage_provider = ""
        row.save(
            update_fields=[
                "filename",
                "original_path",
                "size",
                "source",
                "hash_md5",
                "hash_sha256",
                "collected_at",
                "status",
                "metadata",
                "cloud_object_key",
                "storage_provider",
            ]
        )
    else:
        row = FileVaultFile.objects.create(
            system=system,
            filename=display_name,
            original_path=resolved_original,
            size=size,
            source=source,
            hash_md5=md5_hex,
            hash_sha256=sha256_hex,
            collected_at=collected_at or timezone.now(),
            status=FileVaultFile.STATUS_PROCESSING,
            metadata=meta,
        )

    try:
        upload_filevault_file(org, system, local_path, row)
    except QuotaExceededError:
        mark_quota_rejected(row)
        raise
    except Exception:
        mark_upload_failed(row)
        raise

    return row
