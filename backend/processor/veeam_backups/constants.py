"""Shared constants for Veeam full-backup ingest (#506)."""

from __future__ import annotations

ALLOWED_FORMAT_VERSIONS: frozenset[int] = frozenset({9, 13})

DETECTED_TYPE_VEEAM_VBK = "veeam_vbk"
