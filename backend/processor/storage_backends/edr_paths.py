"""EDR identifiers used in cloud storage object key paths."""

from __future__ import annotations

EDR_ACQUISITION_FOLDERS = {
    "falcon": "falcon",
    "sentinelone": "sentinelone",
    "offline": "offline-collection",
    "velociraptor": "velociraptor",
    "cloud_intake": "cloud-intake",
}

DEFAULT_ACQUISITION_EDR = "falcon"
OFFLINE_ACQUISITION_SOURCE = "offline"
CLOUD_INTAKE_ACQUISITION_SOURCE = "cloud_intake"


def acquisition_edr_folder(edr_provider: str) -> str:
    """Return the acquisitions subfolder name for an EDR integration."""
    key = (edr_provider or "").strip().lower()
    folder = EDR_ACQUISITION_FOLDERS.get(key)
    if not folder:
        raise ValueError(
            f"Unsupported EDR provider for acquisition upload: {edr_provider}. "
            f"Supported: {', '.join(sorted(EDR_ACQUISITION_FOLDERS))}."
        )
    return folder
