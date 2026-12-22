"""Normalize Velociraptor upload paths for bucket keys and local staging (AC 32)."""

from __future__ import annotations

import re

MAX_PATH_CHARS = 1024
MAX_COMPONENT_CHARS = 255

_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_DEVICE_PREFIX_RE = re.compile(r"^//[.?]/")
_DRIVE_RE = re.compile(r"^([A-Za-z]):(?:/|$)")


class UnsafePathError(ValueError):
    """Path cannot be used as a destination (zip-slip, drive tricks, controls)."""


def normalize_upload_path(original: str) -> str:
    """Return a relative POSIX path used for both the bucket key and staging.

    Windows ``C:\\…`` and ``\\\\.\\C:\\…`` map to ``Content/C/…``. Linux and
    macOS absolute paths drop the leading slash. ``..``, NULs, over-long names,
    and leftover drive-letter tricks are refused.
    """
    raw = original or ""
    if _CONTROL_RE.search(raw):
        raise UnsafePathError("The file path contains control characters.")
    if len(raw) > MAX_PATH_CHARS:
        raise UnsafePathError("The file path is too long.")

    path = raw.replace("\\", "/")
    path = _DEVICE_PREFIX_RE.sub("", path)

    drive_match = _DRIVE_RE.match(path)
    if drive_match:
        drive = drive_match.group(1).upper()
        remainder = path[2:].lstrip("/")
        if not remainder:
            raise UnsafePathError("The file path is empty after the drive letter.")
        rel = f"Content/{drive}/{remainder}"
    elif path.startswith("/"):
        rel = path.lstrip("/")
        if not rel:
            raise UnsafePathError("The file path is empty.")
    else:
        rel = path.strip()

    if not rel:
        raise UnsafePathError("The file path is empty.")
    if _DRIVE_RE.match(rel):
        raise UnsafePathError("The file path uses a drive-letter trick.")

    parts: list[str] = []
    for part in rel.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            raise UnsafePathError("The file path must not contain '..'.")
        if len(part) > MAX_COMPONENT_CHARS:
            raise UnsafePathError("A path component is too long.")
        if ":" in part:
            raise UnsafePathError("The file path uses a drive-letter trick.")
        parts.append(part)
    if not parts:
        raise UnsafePathError("The file path is empty.")
    return "/".join(parts)
