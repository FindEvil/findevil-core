"""Map parser keys to artifact types for content-free reporting."""

from __future__ import annotations

from typing import Optional

# When routing uses name/extension without magic bytes, route_file leaves
# detected_type=None while still choosing a parser. Scorecards need a type.
PARSER_IMPLIED_TYPE: dict[str, str] = {
    "prefetch2es": "prefetch",
    "evtx": "evtx",
    "lnk2es": "lnk",
    "jumplist2es": "jumplist",
    "mft": "mft",
    "mft-csv": "mft",
    "mft2es": "mft",
    "registry": "registry_hive",
    "shellbags2es": "registry_hive",
    "logfile": "logfile",
    "logfile2es": "logfile",
    "usn": "usnjrnl",
    "ual2es": "ual",
    "browser_activity": "browser_activity",
    "browser_activity2es": "browser_activity",
    "activities_cache": "activities_cache",
    "activities_cache2es": "activities_cache",
    "srum": "srum",
    "srum2es": "srum",
    "mplog": "mplog",
    "console_history": "console_history",
    "mpenginedb": "mpenginedb",
    "mpenginedb2es": "mpenginedb",
    "iis": "iis_w3c",
    "iis2es": "iis_w3c",
}


def implied_detected_type(parser: Optional[str]) -> Optional[str]:
    """Return the artifact type implied by a chosen parser, if known."""
    if not parser:
        return None
    return PARSER_IMPLIED_TYPE.get(parser)
