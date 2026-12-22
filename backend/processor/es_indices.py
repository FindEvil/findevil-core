"""Shared Elasticsearch artifact index names for Find Evil Core and Forensics."""

from __future__ import annotations

# Indices that store case/organization-scoped forensic documents (case_name field).
CASE_ARTIFACT_ES_INDICES: tuple[str, ...] = (
    "mft",
    "evtx",
    "evtx-v2",
    "usnjrnl",
    "registry",
    "defender",
    "powershell",
    "useraccesslogging",
    "prefetch",
    "shellbags",
    "findings",
    "detection-findings",
    "signals",
    "network",
    "amcache",
    "srum",
    "ual",
    "jumplist",
    "lnk",
    "logfile",
    "browser_activity",
    "activities_cache",
    "shimcache",
    "mpenginedb",
    "memory",
    "iis",
    "identity",
)
