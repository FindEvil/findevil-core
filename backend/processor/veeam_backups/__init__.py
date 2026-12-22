"""Veeam full-backup (``.vbk``) container layer for #506."""

from processor.veeam_backups.container import OpenVeeamBackupResult, open_veeam_backup
from processor.veeam_backups.errors import VeeamBackupError
from processor.veeam_backups.handoff import extract_veeam_handoff_payload
from processor.veeam_backups.prechecks import (
    PrecheckReport,
    inspect_open_backup,
    run_spike_prechecks,
)

__all__ = [
    "OpenVeeamBackupResult",
    "PrecheckReport",
    "VeeamBackupError",
    "extract_veeam_handoff_payload",
    "inspect_open_backup",
    "open_veeam_backup",
    "run_spike_prechecks",
]
