"""Memory-image routing helpers (Spec v2 / #517)."""

from __future__ import annotations

import os
from typing import Optional

from django.conf import settings

from processor.memory.constants import (
    DEFAULT_MEMORY_IMAGE_MIN_BYTES,
    EXCLUDED_MEMORY_BASENAMES,
    MEMORY_PARSER_NAME,
    MEMORY_RAW_EXTENSIONS,
)

_PAGEDUMP = b"PAGEDUMP"
_PAGEDU64 = b"PAGEDU64"


def memory_image_min_bytes() -> int:
    return int(
        getattr(
            settings,
            "MEMORY_IMAGE_MIN_BYTES",
            DEFAULT_MEMORY_IMAGE_MIN_BYTES,
        )
    )


def is_excluded_memory_basename(file_name: str) -> bool:
    return file_name.lower() in EXCLUDED_MEMORY_BASENAMES


def detect_windows_crash_dump_signature(header: bytes) -> bool:
    return header.startswith(_PAGEDUMP) or header.startswith(_PAGEDU64)


def memory_extension_match(file_name: str) -> bool:
    lower = file_name.lower()
    return any(lower.endswith(ext) for ext in MEMORY_RAW_EXTENSIONS)


def should_route_to_memory(
    file_path: str,
    *,
    size_bytes: int | None = None,
    header: bytes | None = None,
) -> tuple[bool, Optional[str]]:
    """Return whether the file should use the memory parser and optional detected_type."""
    path_str = os.fspath(file_path)
    file_name = os.path.basename(path_str.replace("\\", "/"))
    lower_name = file_name.lower()

    if is_excluded_memory_basename(lower_name):
        return False, None

    hdr = header
    if hdr is None:
        try:
            with open(path_str, "rb") as handle:
                hdr = handle.read(16)
        except OSError:
            hdr = b""

    if lower_name.endswith(".img"):
        return False, None
    if lower_name.endswith(".bin") and not detect_windows_crash_dump_signature(hdr):
        return False, None

    if size_bytes is None:
        try:
            size_bytes = os.path.getsize(path_str)
        except OSError:
            size_bytes = 0

    floor = memory_image_min_bytes()
    if size_bytes < floor:
        return False, None

    if detect_windows_crash_dump_signature(hdr):
        return True, "windows_crash_dump"

    if memory_extension_match(lower_name):
        return True, "windows_memory_dump"

    return False, None


def memory_routing_decision(file_path: str, *, size_bytes: int | None = None):
    """Build a RoutingDecision for a memory-routed file."""
    from processor.file_type_detector import RoutingDecision

    route, detected_type = should_route_to_memory(file_path, size_bytes=size_bytes)
    if not route:
        return None
    confidence = 0.92 if detected_type == "windows_crash_dump" else 0.7
    method = "signature" if detected_type == "windows_crash_dump" else "extension"
    return RoutingDecision(
        chosen_parser=MEMORY_PARSER_NAME,
        method=method,
        confidence=confidence,
        detected_type=detected_type,
        name_hint_parsers=[MEMORY_PARSER_NAME],
    )
