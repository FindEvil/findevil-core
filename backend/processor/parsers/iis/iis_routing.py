"""IIS log routing helpers (spec v2 §5.2)."""

from __future__ import annotations

import os
import re
from os import PathLike
from typing import Optional, Union

PathArg = Union[str, PathLike[str]]

SNIFF_BYTES = 4096
UTF8_BOM = b"\xef\xbb\xbf"

_SOFTWARE_IIS = "#Software: Microsoft Internet Information Services"
_SOFTWARE_HTTP_API = "#Software: Microsoft HTTP API"

# Basename hints (case-insensitive) — spec §5.2
_IIS_NAME_RE = re.compile(
    r"(?i)^(?:u_)?(?:ex|in|nc)\d{6,8}(?:_x)?\.log$"
    r"|^(?:u_)?(?:extend|inetsv|ncsa)\d+(?:_x)?\.log$"
    r"|^httperr\d+\.log$"
    r"|\.ibl$"
)

_FTP_SMTP_PATH_RE = re.compile(r"(?i)(?:^|[\\/])(?:FTPSVC|SMTPSVC)")
_FTP_FIELDS_MARKERS = frozenset({"x-session", "x-fullpath"})

IIS_PARSER_NAME = "iis2es"


def _path_str(file_path: PathArg) -> str:
    return os.fspath(file_path)


def _normalize_basename(file_path: PathArg) -> str:
    return os.path.basename(_path_str(file_path).replace("\\", "/"))


def read_sniff_region(file_path: PathArg, size: int = SNIFF_BYTES) -> bytes:
    try:
        with open(_path_str(file_path), "rb") as handle:
            return handle.read(size)
    except OSError:
        return b""


def sniff_text_has_iis_directive(sniff: bytes) -> bool:
    """True when sniff contains a W3C #Software line for IIS or HTTP.sys."""
    if sniff.startswith(UTF8_BOM):
        sniff = sniff[3:]
    try:
        text = sniff.decode("utf-8")
    except UnicodeDecodeError:
        text = sniff.decode("cp1252", errors="replace")
    for line in text.split("\n"):
        stripped = line.strip("\r")
        if stripped.startswith(_SOFTWARE_IIS) or stripped.startswith(_SOFTWARE_HTTP_API):
            return True
    return False


def basename_matches_iis_name_hint(file_name: str) -> bool:
    return _IIS_NAME_RE.search(file_name) is not None


def path_suggests_ftp_smtp_log(file_path: PathArg) -> bool:
    return _FTP_SMTP_PATH_RE.search(_path_str(file_path).replace("/", "\\")) is not None


def fields_line_is_ftp_smtp(fields_line: str) -> bool:
    """True when a ``#Fields`` directive names FTP/SMTP W3C columns."""
    lowered = fields_line.lower()
    return any(marker in lowered for marker in _FTP_FIELDS_MARKERS)


def should_route_to_iis(file_path: PathArg) -> tuple[bool, Optional[str], float, str]:
    """Return (route, detected_type, confidence, method)."""
    file_name = _normalize_basename(file_path)
    sniff = read_sniff_region(file_path)
    if sniff_text_has_iis_directive(sniff):
        return True, "iis_w3c", 0.95, "signature"
    if basename_matches_iis_name_hint(file_name):
        return True, "iis_log", 0.75, "name"
    return False, None, 0.0, "none"


def iis_routing_decision(file_path: PathArg, *, size_bytes: int | None = None):
    """Build a ``RoutingDecision`` when this file should use the IIS parser."""
    from processor.file_type_detector import RoutingDecision

    del size_bytes
    route, detected_type, confidence, method = should_route_to_iis(file_path)
    if not route:
        return None
    file_name = _normalize_basename(file_path)
    return RoutingDecision(
        chosen_parser=IIS_PARSER_NAME,
        method=method,
        confidence=confidence,
        detected_type=detected_type,
        name_hint_parsers=[IIS_PARSER_NAME] if basename_matches_iis_name_hint(file_name) else [],
    )