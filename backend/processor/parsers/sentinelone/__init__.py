"""SentinelOne EDR threats/alerts/activities → OCSF Detection Finding helpers."""

from .ocsf import (
    build_sentinelone_activity_finding,
    build_sentinelone_alert_finding,
    build_sentinelone_threat_finding,
    compute_sentinelone_finding_doc_id,
)

__all__ = [
    "build_sentinelone_activity_finding",
    "build_sentinelone_alert_finding",
    "build_sentinelone_threat_finding",
    "compute_sentinelone_finding_doc_id",
]
