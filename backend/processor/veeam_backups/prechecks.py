"""Pre-check signals for Veeam full backups (#522 spike, #523 error mapping)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, BinaryIO

from dissect.archive.c_vbk import c_vbk

from processor.veeam_backups.bank_encryption import count_encrypted_banks
from processor.veeam_backups.errors import (
    ERROR_ENCRYPTED,
    ERROR_INCREMENT_OR_PATCH,
    ERROR_MULTI_MACHINE,
    ERROR_UNSUPPORTED_COMPRESSION,
    VeeamBackupError,
)

if TYPE_CHECKING:
    from dissect.archive.vbk import VBK


@dataclass(frozen=True)
class PrecheckReport:
    """Counts-only summary safe for logs and CI."""

    format_version: int
    machine_folder_count: int
    increment_or_patch_item_count: int
    encrypted_bank_count: int
    unsupported_compression_type_ids: tuple[int, ...]
    data_block_count: int
    allowed_compression_only: bool

    @property
    def is_encrypted(self) -> bool:
        return self.encrypted_bank_count > 0

    @property
    def has_wrong_machine_count(self) -> bool:
        return self.machine_folder_count != 1

    @property
    def is_multi_machine(self) -> bool:
        """True when more than one machine folder (spike false-positive guard)."""
        return self.machine_folder_count > 1

    @property
    def has_increment_or_patch(self) -> bool:
        return self.increment_or_patch_item_count > 0

    @property
    def has_unsupported_compression(self) -> bool:
        return not self.allowed_compression_only


def _count_increment_patch(root) -> int:
    from dissect.archive.vbk import IncrementItem, PatchItem

    count = 0
    stack = [root]
    while stack:
        item = stack.pop()
        if isinstance(item, (IncrementItem, PatchItem)):
            count += 1
            continue
        if getattr(item, "is_dir", lambda: False)():
            try:
                stack.extend(item.iterdir())
            except Exception:
                pass
    return count


def _machine_folders(root) -> int:
    """Top-level machine folders: direct children of the VBK root directory."""
    try:
        return sum(1 for _ in root.iterdir())
    except Exception:
        return 0


def _compression_scan(vbk: "VBK") -> tuple[int, tuple[int, ...]]:
    """Return (data_block_count, unsupported_compression_type_ids)."""
    allowed = {
        int(c_vbk.CompressionType.Plain),
        int(c_vbk.CompressionType.LZ4),
    }
    unsupported: set[int] = set()
    data_blocks = 0
    for descriptor in vbk.block_store:
        if not descriptor.is_data_block():
            continue
        data_blocks += 1
        ctype = int(descriptor.compression_type)
        if ctype not in allowed:
            unsupported.add(ctype)
    return data_blocks, tuple(sorted(unsupported))


def inspect_open_backup(vbk: "VBK") -> PrecheckReport:
    """Build a full pre-check report (used by spike tests; walks directory tree)."""
    data_blocks, bad_types = _compression_scan(vbk)
    return PrecheckReport(
        format_version=int(vbk.format_version),
        machine_folder_count=_machine_folders(vbk.root),
        increment_or_patch_item_count=_count_increment_patch(vbk.root),
        encrypted_bank_count=count_encrypted_banks(vbk),
        unsupported_compression_type_ids=bad_types,
        data_block_count=data_blocks,
        allowed_compression_only=len(bad_types) == 0,
    )


def run_ordered_prechecks(vbk: "VBK") -> PrecheckReport:
    """Run Spec v2 pre-checks in order; raise :class:`VeeamBackupError` on failure."""
    encrypted_bank_count = count_encrypted_banks(vbk)
    if encrypted_bank_count > 0:
        raise VeeamBackupError(ERROR_ENCRYPTED)

    increment_or_patch_item_count = _count_increment_patch(vbk.root)
    if increment_or_patch_item_count > 0:
        raise VeeamBackupError(ERROR_INCREMENT_OR_PATCH)

    machine_folder_count = _machine_folders(vbk.root)
    if machine_folder_count != 1:
        raise VeeamBackupError(
            ERROR_MULTI_MACHINE,
            machine_folder_count=machine_folder_count,
        )

    data_blocks, bad_types = _compression_scan(vbk)
    if bad_types:
        raise VeeamBackupError(ERROR_UNSUPPORTED_COMPRESSION, compression_type_id=bad_types[0])

    return PrecheckReport(
        format_version=int(vbk.format_version),
        machine_folder_count=machine_folder_count,
        increment_or_patch_item_count=increment_or_patch_item_count,
        encrypted_bank_count=encrypted_bank_count,
        unsupported_compression_type_ids=bad_types,
        data_block_count=data_blocks,
        allowed_compression_only=True,
    )


def run_spike_prechecks(fh: BinaryIO, *, verify: bool = True) -> PrecheckReport:
    """Open a VBK stream with dissect.archive and return spike pre-check counts."""
    from dissect.archive.vbk import VBK

    vbk = VBK(fh, verify=verify)
    return inspect_open_backup(vbk)
