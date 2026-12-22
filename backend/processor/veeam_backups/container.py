"""Open and validate Veeam full backups; discover inner disks (#523)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import BinaryIO

from dissect.archive.exceptions import Error as DissectArchiveError
from dissect.archive.vbk import VBK, VBKError

from processor.veeam_backups.detection import (
    increment_extension_name,
    is_allowed_format_version,
    parse_storage_header,
)
from processor.veeam_backups.disk_discovery import InnerDiskCandidate, discover_inner_disks
from processor.veeam_backups.errors import (
    ERROR_CORRUPT,
    ERROR_INCREMENT_OR_PATCH,
    ERROR_INNER_DISK_UNSUPPORTED,
    ERROR_NO_DISK,
    ERROR_UNKNOWN_FORMAT_VERSION,
    VeeamBackupError,
)
from processor.veeam_backups.prechecks import (
    PrecheckReport,
    run_ordered_prechecks,
)


@dataclass(frozen=True)
class OpenVeeamBackupResult:
    format_version: int
    precheck: PrecheckReport
    disks: tuple[InnerDiskCandidate, ...]
    vbk: VBK


def _basename(path: str) -> str:
    return os.path.basename(path)


def _reject_increment_extension(file_name: str) -> None:
    if increment_extension_name(file_name):
        raise VeeamBackupError(ERROR_INCREMENT_OR_PATCH)


def _open_vbk_stream(fh: BinaryIO, *, verify: bool) -> VBK:
    fh.seek(0)
    header_bytes = fh.read(512)
    info = parse_storage_header(header_bytes)
    if info is None:
        raise VeeamBackupError(ERROR_CORRUPT)
    if not is_allowed_format_version(info.format_version):
        raise VeeamBackupError(ERROR_UNKNOWN_FORMAT_VERSION)
    fh.seek(0)
    try:
        return VBK(fh, verify=verify)
    except VBKError as exc:
        raise VeeamBackupError(ERROR_CORRUPT) from exc
    except DissectArchiveError as exc:
        raise VeeamBackupError(ERROR_CORRUPT) from exc
    except (EOFError, OSError) as exc:
        raise VeeamBackupError(ERROR_CORRUPT) from exc


def open_veeam_backup(
    fh: BinaryIO,
    *,
    file_name: str = "backup.vbk",
    verify: bool = True,
) -> OpenVeeamBackupResult:
    """Open a read-only VBK, run pre-checks in order, and discover inner disks."""
    _reject_increment_extension(file_name)
    vbk = _open_vbk_stream(fh, verify=verify)
    precheck = run_ordered_prechecks(vbk)
    machine_folder = next(vbk.root.iterdir())
    discovery = discover_inner_disks(machine_folder)
    if discovery.supported:
        disks: tuple[InnerDiskCandidate, ...] = discovery.supported
    elif discovery.unsupported_inner_file_count > 0:
        raise VeeamBackupError(ERROR_INNER_DISK_UNSUPPORTED)
    else:
        raise VeeamBackupError(ERROR_NO_DISK)
    return OpenVeeamBackupResult(
        format_version=int(vbk.format_version),
        precheck=precheck,
        disks=disks,
        vbk=vbk,
    )


def open_veeam_backup_path(path: str, *, verify: bool = True) -> OpenVeeamBackupResult:
    """Convenience wrapper around :func:`open_veeam_backup` for a filesystem path."""
    with open(path, "rb") as fh:
        return open_veeam_backup(fh, file_name=_basename(path), verify=verify)
