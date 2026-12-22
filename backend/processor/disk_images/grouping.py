"""Group multi-piece disk images inside a Collection package (#512).

Split raw (``.001``…), multi-segment E01, and split VMDK (descriptor + extents)
arrive as a zip. This module finds primary open paths and verifies pieces.
VMDK extents come from the descriptor (not filename patterns).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

from processor.disk_images.constants import DISK_IMAGE_DETECTED_TYPES
from processor.disk_images.errors import MissingPieceError, UnsupportedImageError
from processor.file_type_detector import detect_file_signature

_SPLIT_RAW_RE = re.compile(r"^(?P<stem>.+)\.(?P<num>\d{3})$", re.IGNORECASE)
_E01_RE = re.compile(
    r"^(?P<stem>.+)\.(?P<ext>e\d{2}|s\d{2}|l\d{2}|ex\d{2}|lx\d{2})$", re.IGNORECASE
)


@dataclass(frozen=True)
class DiskImageSet:
    """One logical disk image found under an extracted Collection package."""

    format: str
    primary_path: Path
    piece_paths: tuple[Path, ...]


def _relative_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for path in sorted(root.rglob("*")):
        if path.is_file() and not path.name.startswith("._") and path.name != ".DS_Store":
            files.append(path)
    return files


def _detect_type(path: Path) -> Optional[str]:
    hit = detect_file_signature(str(path))
    if hit is None:
        return None
    if hit.detected_type in DISK_IMAGE_DETECTED_TYPES:
        return hit.detected_type
    return None


def find_disk_image_sets(root: Path) -> list[DiskImageSet]:
    """Discover disk-image sets under ``root`` (after unzip of a Collection)."""
    files = _relative_files(root)
    if not files:
        return []

    claimed: set[Path] = set()
    sets: list[DiskImageSet] = []

    # Prefer explicit EWF / VMDK / VHD(X) primaries, then split/single raw.
    for path in files:
        if path in claimed:
            continue
        lower = path.name.lower()
        detected = _detect_type(path)

        if detected == "ewf" or _E01_RE.match(path.name):
            pieces = _ewf_pieces(path)
            for p in pieces:
                claimed.add(p)
            sets.append(
                DiskImageSet(format="ewf", primary_path=pieces[0], piece_paths=tuple(pieces))
            )
            continue

        if detected == "vmdk" or lower.endswith(".vmdk"):
            pieces = _vmdk_pieces(path)
            for p in pieces:
                claimed.add(p)
            sets.append(DiskImageSet(format="vmdk", primary_path=path, piece_paths=tuple(pieces)))
            continue

        if detected in {"vhd", "vhdx"} or lower.endswith((".vhd", ".vhdx")):
            claimed.add(path)
            sets.append(
                DiskImageSet(
                    format="vhdx" if lower.endswith(".vhdx") else "vhd",
                    primary_path=path,
                    piece_paths=(path,),
                )
            )
            continue

        if (
            detected == "raw_disk_image"
            or _SPLIT_RAW_RE.match(path.name)
            or lower.endswith((".dd", ".raw", ".img"))
        ):
            pieces = _raw_pieces(path)
            if any(p in claimed for p in pieces):
                continue
            for p in pieces:
                claimed.add(p)
            sets.append(
                DiskImageSet(format="raw", primary_path=pieces[0], piece_paths=tuple(pieces))
            )

    return sets


def _ewf_pieces(primary: Path) -> list[Path]:
    """Resolve E01 siblings; missing segments fail clearly at open or here."""
    try:
        import pyewf

        names = list(pyewf.glob(str(primary)))
    except Exception:
        names = [str(primary)]
    pieces = [Path(n) for n in names]
    for piece in pieces:
        if not piece.is_file():
            raise MissingPieceError(f"missing E01/EWF segment file: {piece}")
    if not pieces:
        raise MissingPieceError(f"missing E01/EWF segment file: {primary}")
    return pieces


def _raw_pieces(primary: Path) -> list[Path]:
    match = _SPLIT_RAW_RE.match(primary.name)
    if not match:
        return [primary]
    stem = match.group("stem")
    parent = primary.parent
    pieces: list[Path] = []
    n = 1
    while True:
        candidate = parent / f"{stem}.{n:03d}"
        if not candidate.is_file():
            if n == 1:
                return [primary]
            break
        pieces.append(candidate)
        n += 1
    # Gap detection: if .001 and .003 exist without .002, fail.
    expected = {parent / f"{stem}.{i:03d}" for i in range(1, len(pieces) + 1)}
    if set(pieces) != expected:
        missing = sorted(expected - set(pieces))
        raise MissingPieceError(f"missing raw split piece: {missing[0]}")
    return pieces


def _vmdk_pieces(descriptor: Path) -> list[Path]:
    """Extent list from the VMDK descriptor (Spec v3.1 split VMDK rule)."""
    text = descriptor.read_text(encoding="utf-8", errors="replace")
    if "parentFileNameHint" in text or re.search(r"(?im)^\s*parentFileNameHint\s*=", text):
        raise UnsupportedImageError("VMDK snapshots / differencing disks are unsupported in v1")
    extents: list[Path] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        # Extent line: RW <size> SPARSE "file"  or FLAT "file" <offset>
        m = re.match(
            r'^(?:RW|RDONLY)\s+\d+\s+(?:SPARSE|FLAT|ZERO|VMFS|VMFSSPARSE)\s+"([^"]+)"',
            stripped,
            re.IGNORECASE,
        )
        if not m:
            m = re.match(
                r"^(?:RW|RDONLY)\s+\d+\s+(?:SPARSE|FLAT)\s+(\S+)",
                stripped,
                re.IGNORECASE,
            )
        if m:
            extent = (descriptor.parent / m.group(1)).resolve()
            if not extent.is_file():
                raise MissingPieceError(f"missing VMDK extent: {extent}")
            extents.append(extent)
    # Monolithic descriptor may embed data; no external extents is OK.
    return [descriptor, *extents] if extents else [descriptor]


def choose_single_image_set(
    sets: Iterable[DiskImageSet],
    *,
    root: Optional[Path] = None,
) -> Optional[DiskImageSet]:
    """One image = one System: sole set, and no unrelated files under ``root``."""
    items = list(sets)
    if len(items) != 1:
        return None
    image = items[0]
    if root is None:
        return image
    claimed = {p.resolve() for p in image.piece_paths}
    extras = [p for p in _relative_files(root) if p.resolve() not in claimed]
    if extras:
        return None
    return image
