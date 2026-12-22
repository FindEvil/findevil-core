"""Read tenant-only provenance metadata from a Veeam machine folder (#524)."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from dissect.archive.vbk import DirItem

_VM_NAME_RE = re.compile(r'\bVmName="([^"]+)"', re.IGNORECASE)
_DISPLAY_NAME_RE = re.compile(r'\bDisplayName="([^"]+)"', re.IGNORECASE)


def machine_display_name(machine_folder: "DirItem") -> str | None:
    """Return a display name from ``summary.xml`` when present.

    Shown only as provenance inside the owning tenant; never log this value.
    """
    if not machine_folder.is_dir():
        return None
    for child in machine_folder.iterdir():
        if not child.is_file():
            continue
        if getattr(child, "name", None) != "summary.xml":
            continue
        try:
            payload = child.open().read()
        except OSError:
            return None
        return _parse_summary_display_name(payload)
    return None


def _parse_summary_display_name(payload: bytes) -> str | None:
    text = payload.decode("utf-8", errors="replace")
    match = _VM_NAME_RE.search(text)
    if match and match.group(1).strip():
        return match.group(1).strip()
    match = _DISPLAY_NAME_RE.search(text)
    if match and match.group(1).strip():
        return match.group(1).strip()
    try:
        root = ET.fromstring(payload)
    except ET.ParseError:
        return None
    for tag in ("VmName", "DisplayName", "Name"):
        node = root.find(f".//{tag}")
        if node is not None and (node.text or "").strip():
            return (node.text or "").strip()
    return None
