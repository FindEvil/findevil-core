"""Orchestrate Falcon RTR file acquisition to local acquisitions folder."""

from __future__ import annotations

import json
import logging
import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, List, Optional

from django.conf import settings

from .edr_connectors.crowdstrike import CrowdStrikeConnector

logger = logging.getLogger(__name__)

_POLL_INTERVAL_SEC = 3
_MAX_POLL_SEC = 300
# CrowdStrike standard password for RTR `get` archives (7z, not zip).
FALCON_RTR_ARCHIVE_PASSWORD = "infected"
_SEVEN_ZIP_MAGIC = b"7z\xbc\xaf'\x1c"


@dataclass
class AcquireResult:
    success: bool
    saved_path: str = ""
    saved_filename: str = ""
    extracted_files: List[str] = field(default_factory=list)
    sha256: str = ""
    size_bytes: int = 0
    remote_path: str = ""
    error: str = ""


ProgressCallback = Callable[[str, str], None]


def _sanitize_basename(remote_path: str) -> str:
    """Derive a safe local basename from a remote file path."""
    normalized = (remote_path or "").replace("\\", "/").strip()
    base = os.path.basename(normalized) or "acquired_file"
    base = re.sub(r"[^\w.\-]", "_", base)
    return base.strip("._") or "acquired_file"


def build_acquire_filename(remote_path: str) -> str:
    """Build a unique local 7z filename for an acquired file."""
    base = _sanitize_basename(remote_path)
    if not base.lower().endswith(".7z"):
        stem = base.rsplit(".", 1)[0] if "." in base else base
        base = stem
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    return f"{base}_{stamp}.7z"


def get_system_acquisitions_dir(system) -> str:
    """Absolute path to the system's acquisitions folder."""
    case_folder = os.path.join(settings.MEDIA_ROOT, system.organization.folder_path)
    system_folder = os.path.join(case_folder, system.folder_path)
    return os.path.join(system_folder, "acquisitions")


def ensure_acquisitions_dir(system) -> str:
    """Create acquisitions folder if missing; return absolute path."""
    path = get_system_acquisitions_dir(system)
    os.makedirs(path, exist_ok=True)
    return path


def validate_remote_path(remote_path: str) -> Optional[str]:
    """Return error message if remote_path is invalid, else None."""
    path = (remote_path or "").strip()
    if not path:
        return "file_path is required."
    if ".." in path.replace("\\", "/"):
        return "file_path must not contain '..'."
    if len(path) > 4096:
        return "file_path is too long."
    return None


def _download_filename(file_entry: dict, remote_path: str) -> str:
    """Filename parameter for RTR_GetExtractedFileContents."""
    for key in ("filename", "name", "file_name", "path"):
        value = file_entry.get(key)
        if isinstance(value, str) and value.strip():
            base = os.path.basename(value.replace("\\", "/").strip())
            if base:
                return base
    return _sanitize_basename(remote_path)


def _validate_falcon_archive(content: bytes) -> Optional[str]:
    """Return an error if bytes do not look like a Falcon 7z archive."""
    if not content:
        return "Downloaded file is empty."
    if content[:6] == _SEVEN_ZIP_MAGIC:
        return None
    if content[:1] in (b"{", b"["):
        try:
            payload = json.loads(content.decode("utf-8"))
            errors = payload.get("errors") or []
            if errors and isinstance(errors[0], dict):
                msg = errors[0].get("message") or errors[0].get("code")
                if msg:
                    return f"Falcon download error: {msg}"
        except Exception:
            pass
        return "Falcon returned JSON instead of a file archive."
    if content[:2] == b"PK":
        return (
            "Downloaded file is a ZIP archive, not 7z. Open with 7-Zip using password "
            f"'{FALCON_RTR_ARCHIVE_PASSWORD}'."
        )
    preview = content[:80]
    if all(32 <= byte < 127 or byte in (9, 10, 13) for byte in preview):
        return f"Download looks like text, not a 7z archive: {preview[:60]!r}"
    return (
        "Download is not a valid Falcon 7z archive. Use 7-Zip (not macOS Archive Utility) "
        f"with password '{FALCON_RTR_ARCHIVE_PASSWORD}'."
    )


def _extract_falcon_archive(archive_path: str, extract_dir: str) -> tuple[List[str], Optional[str]]:
    """Extract a Falcon RTR 7z archive; return extracted file names."""
    from .utils import safe_extract_7z_archive

    os.makedirs(extract_dir, exist_ok=True)
    try:
        safe_extract_7z_archive(
            archive_path,
            extract_dir,
            password=FALCON_RTR_ARCHIVE_PASSWORD,
        )
    except ValueError as exc:
        logger.warning("Unsafe Falcon archive member path in %s: %s", archive_path, exc)
        return [], f"Unsafe path in Falcon archive: {exc}"
    except Exception as exc:
        logger.exception("Failed to extract Falcon archive %s", archive_path)
        return [], (
            f"Could not extract Falcon 7z archive with password "
            f"'{FALCON_RTR_ARCHIVE_PASSWORD}': {exc}"
        )

    extracted = [
        name
        for name in sorted(os.listdir(extract_dir))
        if os.path.isfile(os.path.join(extract_dir, name))
    ]
    if not extracted:
        return [], "Falcon archive extracted but contained no files."
    return extracted, None


def acquire_file_in_session(
    connector: CrowdStrikeConnector,
    session_id: str,
    remote_path: str,
    save_dir: str,
    on_progress: Optional[ProgressCallback] = None,
) -> AcquireResult:
    """
    Pull a file using an existing RTR session (session lifecycle managed by caller).
    """

    def progress(phase: str, message: str) -> None:
        if on_progress:
            on_progress(phase, message)

    path_err = validate_remote_path(remote_path)
    if path_err:
        return AcquireResult(success=False, remote_path=remote_path, error=path_err)

    os.makedirs(save_dir, exist_ok=True)
    media_root = os.path.abspath(settings.MEDIA_ROOT)
    abs_save_dir = os.path.abspath(save_dir)
    if not abs_save_dir.startswith(media_root):
        return AcquireResult(
            success=False,
            remote_path=remote_path,
            error="Save directory is outside MEDIA_ROOT.",
        )

    cloud_file_id: Optional[str] = None

    try:
        progress("uploading", f"Requesting file from host: {remote_path}")
        cloud_request_id, err = connector.rtr_get_file(session_id, remote_path.strip())
        if err or not cloud_request_id:
            return AcquireResult(
                success=False,
                remote_path=remote_path,
                error=err or "Falcon get command failed.",
            )

        file_entry = None
        deadline = time.monotonic() + _MAX_POLL_SEC
        while time.monotonic() < deadline:
            files, err = connector.rtr_list_files_v2(session_id)
            if err:
                return AcquireResult(success=False, remote_path=remote_path, error=err)

            matching = [
                f for f in files if str(f.get("cloud_request_id") or "") == cloud_request_id
            ]
            if matching:
                file_entry = matching[0]
                if file_entry.get("complete"):
                    break
            time.sleep(_POLL_INTERVAL_SEC)
        else:
            return AcquireResult(
                success=False,
                remote_path=remote_path,
                error="Timed out waiting for Falcon to upload the file from the host.",
            )

        sha256 = str(file_entry.get("sha256") or "")
        cloud_file_id = str(file_entry.get("id") or sha256)
        if not sha256:
            return AcquireResult(
                success=False,
                remote_path=remote_path,
                error="Falcon did not return a file SHA256 after upload.",
            )

        download_name = _download_filename(file_entry, remote_path.strip())
        progress("downloading", "Downloading file from Falcon cloud")
        content, err = connector.rtr_download_file(session_id, sha256, download_name)
        if err or not content:
            return AcquireResult(
                success=False,
                remote_path=remote_path,
                error=err or "Empty download from Falcon.",
            )

        archive_error = _validate_falcon_archive(content)
        if archive_error:
            return AcquireResult(success=False, remote_path=remote_path, error=archive_error)

        filename = build_acquire_filename(remote_path)
        saved_path = os.path.join(save_dir, filename)
        with open(saved_path, "wb") as handle:
            handle.write(content)

        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        extract_dir = os.path.join(save_dir, f"extracted_{stamp}")
        progress("extracting", "Extracting acquired file from Falcon 7z archive")
        extracted_files, extract_err = _extract_falcon_archive(saved_path, extract_dir)
        if extract_err:
            return AcquireResult(
                success=False,
                remote_path=remote_path,
                saved_path=saved_path,
                saved_filename=filename,
                size_bytes=len(content),
                error=extract_err,
            )

        progress("complete", f"Saved {filename}")
        return AcquireResult(
            success=True,
            saved_path=saved_path,
            saved_filename=filename,
            extracted_files=[os.path.join(extract_dir, name) for name in extracted_files],
            sha256=sha256,
            size_bytes=len(content),
            remote_path=remote_path.strip(),
        )

    finally:
        if session_id and cloud_file_id:
            connector.rtr_delete_file_v2(session_id, cloud_file_id)


def acquire_file_from_device(
    connector: CrowdStrikeConnector,
    device_id: str,
    remote_path: str,
    save_dir: str,
    on_progress: Optional[ProgressCallback] = None,
) -> AcquireResult:
    """
    Pull a file from a Falcon-managed host via RTR and save the 7z archive locally.

    Args:
        connector: Authenticated CrowdStrikeConnector.
        device_id: Falcon AID (32-char hex).
        remote_path: Full path on the remote host.
        save_dir: Local directory (acquisitions/) to write into.
        on_progress: Optional callback(phase, message).
    """

    def progress(phase: str, message: str) -> None:
        if on_progress:
            on_progress(phase, message)

    path_err = validate_remote_path(remote_path)
    if path_err:
        return AcquireResult(success=False, remote_path=remote_path, error=path_err)

    os.makedirs(save_dir, exist_ok=True)
    media_root = os.path.abspath(settings.MEDIA_ROOT)
    abs_save_dir = os.path.abspath(save_dir)
    if not abs_save_dir.startswith(media_root):
        return AcquireResult(
            success=False,
            remote_path=remote_path,
            error="Save directory is outside MEDIA_ROOT.",
        )

    session_id: Optional[str] = None

    try:
        progress("connecting", "Initializing Falcon RTR session")
        session_id, err = connector.init_rtr_session(device_id)
        if err or not session_id:
            return AcquireResult(
                success=False,
                remote_path=remote_path,
                error=err or "Could not initialize RTR session.",
            )

        return acquire_file_in_session(
            connector,
            session_id,
            remote_path,
            save_dir,
            on_progress=on_progress,
        )

    finally:
        if session_id:
            connector.rtr_delete_session(session_id)
