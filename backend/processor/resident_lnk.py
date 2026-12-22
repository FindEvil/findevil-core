"""Detect and recover resident LNK blobs from FileVault into the lnk parse pipeline."""

from __future__ import annotations

import hashlib
import logging
import os
import re
from pathlib import Path
from typing import Any, Iterable

logger = logging.getLogger(__name__)

LNK_MAGIC = b"\x4c\x00\x00\x00"
RECOVERED_LNK_SUBDIR = os.path.join("recovered", "lnk")
_LNK_BASENAME_RE = re.compile(r"\.lnk$", re.IGNORECASE)
_DONTRUN_SUFFIX = ".dontrun"
# Chunk size for Celery batch enqueue (avoid huge kwargs / long single tasks).
RECOVER_LNK_BATCH_SIZE = 50


def strip_dontrun(name: str) -> str:
    base = os.path.basename((name or "").replace("\\", "/"))
    if base.lower().endswith(_DONTRUN_SUFFIX):
        return base[: -len(_DONTRUN_SUFFIX)] or base
    return base


def is_lnk_basename(name: str) -> bool:
    return bool(_LNK_BASENAME_RE.search(strip_dontrun(name)))


def is_lnk_magic(data: bytes | None) -> bool:
    return bool(data) and len(data) >= 4 and data[:4] == LNK_MAGIC


def is_lnk_candidate(
    *,
    filename: str | None = None,
    path: str | Path | None = None,
    peek_bytes: bytes | None = None,
) -> bool:
    """True if basename looks like .lnk or bytes start with MS-SHLLINK magic."""
    for candidate in (filename, str(path) if path else None):
        if candidate and is_lnk_basename(candidate):
            return True
    if peek_bytes is not None:
        return is_lnk_magic(peek_bytes)
    if path is not None:
        p = Path(path)
        if p.is_file():
            try:
                with open(p, "rb") as handle:
                    return is_lnk_magic(handle.read(4))
            except OSError:
                return False
    return False


def filevault_row_is_lnk_candidate(row: Any) -> bool:
    """Inspect a FileVaultFile-like row for LNK candidacy (metadata + filename)."""
    meta = row.metadata if isinstance(getattr(row, "metadata", None), dict) else {}
    names = [
        getattr(row, "filename", None),
        meta.get("original_basename"),
        meta.get("scratch_name"),
        getattr(row, "original_path", None),
    ]
    for name in names:
        if isinstance(name, str) and is_lnk_basename(name):
            return True
    return False


def recovered_lnk_dirname(raw_folder: str) -> str:
    return os.path.join(raw_folder, RECOVERED_LNK_SUBDIR)


def build_recovered_lnk_filename(
    *,
    original_basename: str,
    reference_number: str | None,
    filevault_id: int,
) -> str:
    """
    Stable parseable name under recovered/lnk/.

    Embeds ``__entry-seq__`` so ``extract_source_mft_from_path`` can set source_mft_*.
    """
    base = strip_dontrun(original_basename or "shortcut.lnk")
    # Avoid double .lnk in stem before token
    stem = base
    if stem.lower().endswith(".lnk"):
        stem = stem[: -len(".lnk")]
    stem = re.sub(r"[^\w.\- ()\[\]]+", "_", stem).strip("._") or "shortcut"
    ref = (reference_number or "").strip()
    if ref and re.fullmatch(r"\d+-\d+", ref):
        return f"{stem}__{ref}__recovered.lnk"
    return f"{stem}__fv{filevault_id}__recovered.lnk"


def path_is_recovered_lnk(source_path: str | None) -> bool:
    if not source_path:
        return False
    norm = source_path.replace("\\", "/").lower()
    return "/recovered/lnk/" in norm


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def chunked(ids: Iterable[int], size: int = RECOVER_LNK_BATCH_SIZE) -> list[list[int]]:
    out: list[list[int]] = []
    batch: list[int] = []
    for item in ids:
        batch.append(int(item))
        if len(batch) >= size:
            out.append(batch)
            batch = []
    if batch:
        out.append(batch)
    return out
