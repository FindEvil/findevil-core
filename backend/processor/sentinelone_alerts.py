"""Sync SentinelOne threats and alerts into Elasticsearch as OCSF findings."""

from __future__ import annotations

import logging
from typing import Any, Optional

from .edr_connectors.sentinelone import (
    FEATURE_ALERTS,
    STATUS_AVAILABLE,
    SentinelOneConnector,
)
from .integration_crypto import decrypt_secret
from .models import Organization, OrganizationSentinelOneIntegration, System
from .parsers.base_parser import elasticsearch_client_from_settings
from .parsers.detection.findings_es import bulk_upsert_findings, ensure_findings_index_and_alias
from .parsers.sentinelone.ocsf import (
    build_sentinelone_alert_finding,
    build_sentinelone_threat_finding,
)
from .user_artifacts import get_case_name_for_es

logger = logging.getLogger(__name__)


def _alerts_feature_available(integration: OrganizationSentinelOneIntegration) -> bool:
    """Hide/skip sync when preflight says alerts are unavailable."""
    snap = integration.capabilities_snapshot
    if not isinstance(snap, dict):
        # No snapshot yet — allow sync (probe may not have run).
        return True
    features = snap.get("features") or []
    if not isinstance(features, list):
        return True
    for row in features:
        if not isinstance(row, dict):
            continue
        if row.get("id") == FEATURE_ALERTS:
            return bool(row.get("available")) or row.get("status") == STATUS_AVAILABLE
    return True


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
    """Return (system_name, linked)."""
    if agent_id and agent_id in agent_map:
        system = agent_map[agent_id]
        return (system.name or system.hostname or computer_name or "", True)
    return (computer_name or "", False)


def _agent_id_from_finding_bits(payload: dict[str, Any]) -> tuple[str, str]:
    for key in ("agentDetectionInfo", "agentRealtimeInfo", "agent"):
        block = payload.get(key)
        if isinstance(block, dict):
            agent_id = str(block.get("agentId") or block.get("id") or "").strip()
            name = str(
                block.get("name")
                or block.get("agentComputerName")
                or block.get("computerName")
                or ""
            ).strip()
            if agent_id or name:
                return agent_id, name
    return (
        str(payload.get("agentId") or "").strip(),
        str(payload.get("computerName") or "").strip(),
    )


def sync_sentinelone_threats_and_alerts(
    case: Organization,
    integration: OrganizationSentinelOneIntegration,
    *,
    es_client=None,
    connector: Optional[SentinelOneConnector] = None,
) -> dict[str, Any]:
    """
    Pull threats + alerts read-only and upsert OCSF Detection Findings.

    Stable document ids (org case_name + vendor id). Re-runs update in place.
    """
    if not _alerts_feature_available(integration):
        logger.info(
            "SentinelOne alerts sync skipped for org %s: feature unavailable",
            case.id,
        )
        return {
            "skipped": True,
            "reason": "alerts_unavailable",
            "threats": 0,
            "alerts": 0,
            "indexed": 0,
            "errors": 0,
            "linked": 0,
            "unlinked": 0,
        }

    if connector is None:
        token = decrypt_secret(integration.api_token_encrypted)
        connector = SentinelOneConnector(
            integration.console_url,
            {"api_token": token},
            site_id=integration.site_id,
        )

    case_name = get_case_name_for_es(case)
    agent_map = _agent_id_to_system_map(case)

    docs: list[dict[str, Any]] = []
    linked = 0
    unlinked = 0

    threats = connector.list_all_threats()
    for threat in threats:
        agent_id, computer = _agent_id_from_finding_bits(threat)
        system_name, is_linked = _resolve_system(agent_map, agent_id, computer)
        if is_linked:
            linked += 1
        else:
            unlinked += 1
        docs.append(
            build_sentinelone_threat_finding(
                threat,
                case_name=case_name,
                system_name=system_name,
                system_linked=is_linked,
            )
        )

    alerts = connector.list_all_alerts()
    for alert in alerts:
        agent_id, computer = _agent_id_from_finding_bits(alert)
        system_name, is_linked = _resolve_system(agent_map, agent_id, computer)
        if is_linked:
            linked += 1
        else:
            unlinked += 1
        docs.append(
            build_sentinelone_alert_finding(
                alert,
                case_name=case_name,
                system_name=system_name,
                system_linked=is_linked,
            )
        )

    es = es_client or elasticsearch_client_from_settings()
    ensure_findings_index_and_alias(es)
    indexed, errors = bulk_upsert_findings(es, docs)

    return {
        "skipped": False,
        "threats": len(threats),
        "alerts": len(alerts),
        "indexed": indexed,
        "errors": errors,
        "linked": linked,
        "unlinked": unlinked,
        "case_name": case_name,
    }
