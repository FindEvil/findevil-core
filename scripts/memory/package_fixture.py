"""Build a synthetic ≥4 GiB Collection package with a public memory sample (#521).

Padding is DEFLATEd so the on-disk zip stays small while central-directory
``file_size`` still records ≥4 GiB uncompressed for Spec v2 / integration #521.
"""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

# Spec v2 / ADR 0016: Collection package test uses ≥4 GiB uncompressed payload.
MIN_UNCOMPRESSED_BYTES = 4 * 1024 * 1024 * 1024
PADDING_MEMBER = "_synthetic/package_padding.bin"
MEMORY_MEMBER = "contoso-ws-01/contoso-ws-01.raw"
MANIFEST_MEMBER = "contoso-ws-01/package_manifest.json"


def uncompressed_payload_size(memory_bytes: int) -> tuple[int, int]:
    """Return (padding_bytes, total_uncompressed) for a given memory sample size."""
    padding = max(0, MIN_UNCOMPRESSED_BYTES - int(memory_bytes))
    return padding, padding + int(memory_bytes)


def build_collection_package(
    zip_path: Path,
    memory_image: Path,
    *,
    padding_bytes: int | None = None,
) -> dict[str, int | str]:
    """Write a zip Collection package; return size metadata for integration logs."""
    memory_image = memory_image.resolve()
    if not memory_image.is_file():
        raise FileNotFoundError(memory_image)
    mem_size = memory_image.stat().st_size
    pad, total = uncompressed_payload_size(mem_size)
    if padding_bytes is not None:
        pad = int(padding_bytes)
        total = pad + mem_size
        if total < MIN_UNCOMPRESSED_BYTES:
            raise ValueError(
                f"package uncompressed size {total} < {MIN_UNCOMPRESSED_BYTES}"
            )

    zip_path.parent.mkdir(parents=True, exist_ok=True)
    manifest = {
        "host": "WS-01",
        "organization_placeholder": "contoso",
        "synthetic": True,
        "padding_bytes": pad,
        "memory_member": MEMORY_MEMBER,
    }

    with zipfile.ZipFile(
        zip_path,
        "w",
        compression=zipfile.ZIP_STORED,
        allowZip64=True,
    ) as zf:
        zf.writestr(MANIFEST_MEMBER, json.dumps(manifest, indent=2))
        if pad:
            pad_info = zipfile.ZipInfo(PADDING_MEMBER)
            pad_info.compress_type = zipfile.ZIP_DEFLATED
            with zf.open(pad_info, "w", force_zip64=True) as handle:
                remaining = pad
                chunk = b"\x00" * (1024 * 1024)
                while remaining > 0:
                    n = min(len(chunk), remaining)
                    handle.write(chunk[:n])
                    remaining -= n
        zf.write(memory_image, MEMORY_MEMBER)

    with zipfile.ZipFile(zip_path, "r") as zf:
        recorded = sum(info.file_size for info in zf.infolist())

    if recorded < MIN_UNCOMPRESSED_BYTES:
        raise RuntimeError(
            f"zip recorded uncompressed {recorded} < {MIN_UNCOMPRESSED_BYTES}"
        )

    return {
        "zip_path": str(zip_path),
        "zip_bytes": zip_path.stat().st_size,
        "uncompressed_bytes": recorded,
        "memory_bytes": mem_size,
        "padding_bytes": pad,
    }


def recorded_uncompressed_bytes(zf: zipfile.ZipFile) -> int:
    return sum(info.file_size for info in zf.infolist())


def extract_collection_members(
    zip_path: Path,
    dest: Path,
    *,
    skip_padding: bool = True,
) -> tuple[int, int]:
    """Extract Collection zip members; return (recorded_uncompressed, bytes_on_disk)."""
    dest.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "r") as zf:
        recorded = recorded_uncompressed_bytes(zf)
        on_disk = 0
        for name in zf.namelist():
            if skip_padding and name == PADDING_MEMBER:
                continue
            zf.extract(name, dest)
            path = dest / name
            if path.is_file():
                on_disk += path.stat().st_size
        return recorded, on_disk