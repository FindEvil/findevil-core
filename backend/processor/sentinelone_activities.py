"""Sync SentinelOne activities into Elasticsearch as OCSF findings."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta
from datetime import timezone as dt_timezone
from typing import Any, Optional

from django.utils import timezone

from .edr_connectors.sentinelone import (
    DEFAULT_ACTIVITIES_LOOKBACK_DAYS,
    SentinelOneConnector,
    _parse_s1_datetime,
)
from .integration_crypto import decrypt_secret
from .models import Organization, OrganizationSentinelOneIntegration, System
from .parsers.base_parser import elasticsearch_client_from_settings
from .parsers.detection.findings_es import bulk_upsert_findings, ensure_findings_index_and_alias
from .parsers.sentinelone.ocsf import build_sentinelone_activity_finding
from .user_artifacts import get_case_name_for_es

logger = logging.getLogger(__name__)


def _agent_id_to_system_map(case: Organization) -> dict[str, System]:
    """Map SentinelOne agent id → System for this org."""
    out: dict[str, System] = {}
    for system in System.objects.filter(organization=case):
        meta = system.system_metadata or {}
        agent_id = str(meta.get("edr_system_id") or "").strip()
        if agent_id and meta.get("edr_platform") in ("SentinelOne", "SentinelOneConnector"):
            out[agent_id] = system
    return out


def _resolve_system(
    agent_map: dict[str, System],
    agent_id: str,
    computer_name: str,
) -> tuple[str, bool]:
    if agent_id and agent_id in agent_map:
        system = agent_map[agent_id]
        return (system.name or system.hostname or computer_name or "", True)
    return (computer_name or "", False)


def _activity_window_start(
    integration: OrganizationSentinelOneIntegration,
    *,
    now: Optional[datetime] = None,
) -> datetime:
    """Incremental start: stored high-water mark, else default lookback."""
    now = now or timezone.now()
    hwm = integration.activities_high_water_mark
    if hwm is not None:
        if hwm.tzinfo is None:
            return hwm.replace(tzinfo=dt_timezone.utc)
        return hwm
    return now - timedelta(days=DEFAULT_ACTIVITIES_LOOKBACK_DAYS)


def _max_created_at(activities: list[dict[str, Any]]) -> Optional[datetime]:
    latest: Optional[datetime] = None
    for row in activities:
        parsed = _parse_s1_datetime(row.get("createdAt"))
        if parsed is None:
            continue
        if latest is None or parsed > latest:
            latest = parsed
    return latest


def sync_sentinelone_activities(
    case: Organization,
    integration: OrganizationSentinelOneIntegration,
    *,
    es_client=None,
    connector: Optional[SentinelOneConnector] = None,
    now: Optional[datetime] = None,
) -> dict[str, Any]:
    """
    Pull activities read-only with createdAt__gte and upsert OCSF findings.

    Stable document ids (org case_name + activityUuid/id). Advances
    ``activities_high_water_mark`` only after a bulk index with zero errors
    so a partial failure is retried on the next sync.
    """
    now = now or timezone.now()
    created_at_gte = _activity_window_start(integration, now=now)

    if connector is None:
        token = decrypt_secret(integration.api_token_encrypted)
        connector = SentinelOneConnector(
            integration.console_url,
            {"api_token": token},
            site_id=integration.site_id,
        )

    type_names = connector.get_activity_types()
    activities = connector.list_all_activities(created_at_gte=created_at_gte)

    case_name = get_case_name_for_es(case)
    agent_map = _agent_id_to_system_map(case)
    docs: list[dict[str, Any]] = []
    linked = 0
    unlinked = 0

    for activity in activities:
        agent_id = str(activity.get("agentId") or "").strip()
        computer = str(
            activity.get("computerName")
            or activity.get("agentComputerName")
            or activity.get("agentName")
            or ""
        ).strip()
        system_name, is_linked = _resolve_system(agent_map, agent_id, computer)
        if is_linked:
            linked += 1
        else:
            unlinked += 1

        raw_type = activity.get("activityType")
        type_name = ""
        try:
            type_id = int(raw_type) if raw_type is not None and str(raw_type).strip() else None
        except (TypeError, ValueError):
            type_id = None
        if type_id is not None:
            type_name = type_names.get(type_id, "")

        docs.append(
            build_sentinelone_activity_finding(
                activity,
                case_name=case_name,
                system_name=system_name,
                system_linked=is_linked,
                activity_type_name=type_name,
            )
        )

    es = es_client or elasticsearch_client_from_settings()
    ensure_findings_index_and_alias(es)
    indexed, errors = bulk_upsert_findings(es, docs)

    # HWM is the last successfully imported createdAt. Soft bulk errors leave
    # the mark unchanged so the next createdAt__gte window re-pulls failed rows.
    if errors == 0:
        new_hwm = _max_created_at(activities)
        if new_hwm is not None:
            current = integration.activities_high_water_mark
            if current is None or new_hwm > current:
                integration.activities_high_water_mark = new_hwm
                integration.save(update_fields=["activities_high_water_mark", "updated_at"])

    # Never log primaryDescription / secondaryDescription (usernames/IPs).
    logger.info(
        "SentinelOne activities sync for org %s: fetched=%s indexed=%s linked=%s "
        "unlinked=%s window_start=%s hwm=%s",
        case.id,
        len(activities),
        indexed,
        linked,
        unlinked,
        created_at_gte.isoformat(),
        (
            integration.activities_high_water_mark.isoformat()
            if integration.activities_high_water_mark
            else None
        ),
    )

    return {
        "skipped": False,
        "activities": len(activities),
        "indexed": indexed,
        "errors": errors,
        "linked": linked,
        "unlinked": unlinked,
        "case_name": case_name,
        "created_at_gte": created_at_gte.isoformat(),
        "activities_high_water_mark": (
            integration.activities_high_water_mark.isoformat()
            if integration.activities_high_water_mark
            else None
        ),
    }
