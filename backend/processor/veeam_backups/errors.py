"""Stable error codes and user-facing messages for Veeam backup open (#523)."""

from __future__ import annotations

ERROR_INCREMENT_OR_PATCH = "increment_or_patch"
ERROR_ENCRYPTED = "encrypted"
ERROR_MULTI_MACHINE = "multi_machine"
ERROR_UNSUPPORTED_COMPRESSION = "unsupported_compression"
ERROR_UNKNOWN_FORMAT_VERSION = "unknown_format_version"
ERROR_CORRUPT = "corrupt"
ERROR_NO_DISK = "no_disk"
ERROR_INNER_DISK_UNSUPPORTED = "inner_disk_unsupported"
ERROR_VBK_IN_PACKAGE = "vbk_in_package"

ERROR_MESSAGES: dict[str, str] = {
    ERROR_INCREMENT_OR_PATCH: (
        "This backup needs its full chain; use Veeam Export Backup to make a single .vbk"
    ),
    ERROR_ENCRYPTED: "Encrypted Veeam backup; not supported yet",
    ERROR_MULTI_MACHINE: (
        "Veeam backup contains more than one machine; use a per-machine backup or export one machine"
    ),
    ERROR_UNSUPPORTED_COMPRESSION: "Unsupported compression in Veeam backup",
    ERROR_UNKNOWN_FORMAT_VERSION: "Unknown or unsupported Veeam backup format version",
    ERROR_CORRUPT: "Veeam backup is corrupt, truncated, or failed metadata verification",
    ERROR_NO_DISK: "No supported disk image found in the Veeam backup",
    ERROR_INNER_DISK_UNSUPPORTED: "Inner disk layout is not supported yet",
    ERROR_VBK_IN_PACKAGE: (
        "Veeam .vbk inside a Collection package is not supported; upload the .vbk file directly"
    ),
}

_COMPRESSION_NAME_BY_ID: dict[int, str] = {
    2: "RLE",
    3: "Zlib High",
    4: "Zlib Low",
}


class VeeamBackupError(Exception):
    """Failed to open or validate a Veeam full backup."""

    def __init__(
        self,
        code: str,
        *,
        compression_type_id: int | None = None,
        machine_folder_count: int | None = None,
    ) -> None:
        self.code = code
        self.compression_type_id = compression_type_id
        self.machine_folder_count = machine_folder_count
        message = self._build_message(code, compression_type_id, machine_folder_count)
        super().__init__(message)

    @staticmethod
    def _build_message(
        code: str,
        compression_type_id: int | None,
        machine_folder_count: int | None,
    ) -> str:
        if code == ERROR_UNSUPPORTED_COMPRESSION and compression_type_id is not None:
            name = _COMPRESSION_NAME_BY_ID.get(compression_type_id)
            if name:
                return f"{ERROR_MESSAGES[code]} ({name})"
            return f"{ERROR_MESSAGES[code]} (type id {compression_type_id})"
        if code == ERROR_MULTI_MACHINE and machine_folder_count is not None:
            if machine_folder_count == 0:
                return (
                    "Veeam backup contains no machine folders; "
                    "use a per-machine backup or export one machine"
                )
            return (
                f"Veeam backup contains {machine_folder_count} machines; "
                "use a per-machine backup or export one machine"
            )
        return ERROR_MESSAGES.get(code, code)
