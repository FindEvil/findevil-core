"""Import Velociraptor alerts into persistent org-scoped rows (ticket E / ACs 25–27)."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from django.conf import settings
from django.core.cache import cache
from django.db import IntegrityError, transaction
from django.utils import timezone as dj_timezone

from .edr_connectors.velociraptor.client import VelociraptorClient
from .edr_connectors.velociraptor.config import parse_api_client_yaml
from .edr_connectors.velociraptor.errors import VelociraptorError
from .integration_crypto import decrypt_secret
from .models import Organization, OrganizationVelociraptorIntegration, System, VelociraptorAlert
from .velociraptor_sync import _velociraptor_block, parse_last_seen_at

logger = logging.getLogger(__name__)

ALERTS_QUERY_NAME = "alerts_source"
ALERTS_ARTIFACT = "Server.Internal.Alerts"

IMPORT_LOCK_KEY_PREFIX = "velociraptor-alert-import"
IMPORT_LOCK_TTL_SECONDS = 30 * 60

EMPTY_ALERTS_MESSAGE = (
    "No alerts yet. Velociraptor only records alerts when an artifact calls alert()."
)

DEFAULT_EVENT_DATA_MAX_BYTES = 32 * 1024

DEFAULT_INITIAL_DAYS = 30
DEFAULT_OVERLAP_SECONDS = 3600


class AlertImportLockBusy(RuntimeError):
    """Raised when another alert import for this organization still holds the lock."""


def _settings_int(name: str, default: int) -> int:
    return int(getattr(settings, name, default))


def _settings_event_data_cap() -> int:
    return _settings_int("VELOCIRAPTOR_ALERT_EVENT_DATA_MAX_BYTES", DEFAULT_EVENT_DATA_MAX_BYTES)


def initial_import_days() -> int:
    return max(1, _settings_int("VELOCIRAPTOR_ALERTS_INITIAL_DAYS", DEFAULT_INITIAL_DAYS))


def overlap_seconds() -> int:
    return max(0, _settings_int("VELOCIRAPTOR_ALERTS_OVERLAP_SECONDS", DEFAULT_OVERLAP_SECONDS))


def _import_lock_key(organization_id: int) -> str:
    return f"{IMPORT_LOCK_KEY_PREFIX}:{organization_id}"


def acquire_alert_import_lock(organization_id: int) -> bool:
    return bool(
        cache.add(
            _import_lock_key(organization_id),
            "1",
            timeout=IMPORT_LOCK_TTL_SECONDS,
        )
    )


def release_alert_import_lock(organization_id: int) -> None:
    cache.delete(_import_lock_key(organization_id))


def _cap_event_data(value: Any) -> tuple[Any, bool]:
    """Serialize event_data with a byte cap (AC 27). Returns (json-ready value, truncated)."""
    if value is None:
        return {}, False
    if not isinstance(value, (dict, list, str, int, float, bool)):
        value = str(value)
    try:
        encoded = json.dumps(value, ensure_ascii=False, default=str).encode("utf-8")
    except (TypeError, ValueError):
        value = str(value)
        encoded = json.dumps(value).encode("utf-8")
    cap = _settings_event_data_cap()
    if len(encoded) <= cap:
        return value if isinstance(value, (dict, list, str, int, float, bool)) else str(
            value
        ), False
    # Truncate string payload with a plain marker.
    marker = {"_truncated": True, "preview": encoded[: cap // 2].decode("utf-8", errors="replace")}
    return marker, True


def _alert_row_fields(row: dict[str, Any]) -> dict[str, Any] | None:
    name = str(row.get("name") or row.get("Name") or "").strip()
    if not name:
        return None
    client_id = str(row.get("client_id") or row.get("ClientId") or "").strip()
    ts_raw = row.get("timestamp") or row.get("Timestamp") or row.get("Time")
    alert_ts = parse_last_seen_at(ts_raw)
    if alert_ts is None:
        return None
    artifact = str(row.get("artifact") or row.get("Artifact") or "").strip()
    flow_id = str(row.get("flow_id") or row.get("FlowId") or row.get("flowId") or "").strip()
    event_raw = row.get("event_data") if "event_data" in row else row.get("EventData")
    event_data, truncated = _cap_event_data(event_raw)
    actioned_raw = row.get("actioned") if "actioned" in row else row.get("Actioned")
    actioned = bool(actioned_raw) if actioned_raw is not None else False
    return {
        "client_id": client_id,
        "name": name[:512],
        "alert_timestamp": alert_ts,
        "artifact": artifact[:512],
        "flow_id": flow_id[:128],
        "event_data": event_data if isinstance(event_data, dict) else {"value": event_data},
        "event_data_truncated": truncated,
        "actioned": actioned,
    }


def _system_index(case: Organization) -> dict[str, System]:
    by_client: dict[str, System] = {}
    for system in System.objects.filter(organization=case).only("id", "name", "system_metadata"):
        vr = _velociraptor_block(system.system_metadata or {})
        cid = str(vr.get("client_id") or "").strip()
        if cid:
            by_client[cid] = system
    return by_client


def link_unlinked_velociraptor_alerts(case: Organization) -> int:
    """
    Set ``system`` on client alerts that were stored before the matching System existed.

    Server-originated rows (empty ``client_id``) stay unlinked.
    """
    by_client = _system_index(case)
    if not by_client:
        return 0
    linked = 0
    pending = VelociraptorAlert.objects.filter(
        organization=case,
        system__isnull=True,
    ).exclude(client_id="")
    for alert in pending.only("id", "client_id"):
        system = by_client.get(alert.client_id)
        if not system:
            continue
        updated = VelociraptorAlert.objects.filter(pk=alert.pk, system__isnull=True).update(
            system=system
        )
        linked += updated
    return linked


def _import_window(
    integration: OrganizationVelociraptorIntegration, now: datetime
) -> tuple[datetime, datetime]:
    """Return (start, end) for the alerts source query (AC 25)."""
    end = now.astimezone(timezone.utc)
    if integration.alerts_high_water_mark:
        hwm = integration.alerts_high_water_mark
        if hwm.tzinfo is None:
            hwm = hwm.replace(tzinfo=timezone.utc)
        start = hwm - timedelta(seconds=overlap_seconds())
        if start > end:
            start = end - timedelta(seconds=overlap_seconds())
    else:
        start = end - timedelta(days=initial_import_days())
    return start, end


def _default_client_for_integration(
    integration: OrganizationVelociraptorIntegration,
) -> VelociraptorClient:
    yaml_plain = decrypt_secret(integration.api_client_yaml_encrypted)
    config = parse_api_client_yaml(yaml_plain)
    return VelociraptorClient(
        config,
        host=integration.server_address,
        port=int(integration.api_port),
        org_id=integration.velociraptor_org_id or "",
    )


def import_velociraptor_alerts(
    case: Organization,
    integration: OrganizationVelociraptorIntegration,
    *,
    client: VelociraptorClient | None = None,
    acquire_lock: bool = True,
) -> dict[str, Any]:
    """
    Pull alerts via allowlisted source() and upsert VelociraptorAlert rows.

    Dedupes on (organization, client_id, name, alert_timestamp, flow_id).
    Advances alerts_high_water_mark only after a successful import batch.
    """
    if integration.retries_paused:
        raise RuntimeError(
            "Velociraptor alert import is paused until credentials are fixed or verified."
        )

    org_id = case.id
    if acquire_lock and not acquire_alert_import_lock(org_id):
        raise AlertImportLockBusy(
            "A Velociraptor alert import is already running for this organization."
        )

    inserted = 0
    skipped = 0
    linked = 0
    max_ts: datetime | None = None

    try:
        sync_at = dj_timezone.now()
        start, end = _import_window(integration, sync_at)
        vr_client = client or _default_client_for_integration(integration)
        env = {
            "Artifact": ALERTS_ARTIFACT,
            "StartTime": str(int(start.timestamp())),
            "EndTime": str(int(end.timestamp())),
        }
        rows = vr_client.run_query(ALERTS_QUERY_NAME, env)
        systems_by_client = _system_index(case)

        for row in rows:
            if not isinstance(row, dict):
                continue
            fields = _alert_row_fields(row)
            if not fields:
                skipped += 1
                continue
            ts = fields["alert_timestamp"]
            if max_ts is None or ts > max_ts:
                max_ts = ts
            system = systems_by_client.get(fields["client_id"]) if fields["client_id"] else None
            try:
                with transaction.atomic():
                    alert_row, created = VelociraptorAlert.objects.get_or_create(
                        organization=case,
                        client_id=fields["client_id"],
                        name=fields["name"],
                        alert_timestamp=ts,
                        flow_id=fields["flow_id"],
                        defaults={
                            "system": system,
                            "artifact": fields["artifact"],
                            "event_data": fields["event_data"],
                            "event_data_truncated": fields["event_data_truncated"],
                            "actioned": fields["actioned"],
                        },
                    )
                if created:
                    inserted += 1
                else:
                    skipped += 1
                    if alert_row.system_id is None and system is not None:
                        if VelociraptorAlert.objects.filter(
                            pk=alert_row.pk, system__isnull=True
                        ).update(system=system):
                            linked += 1
            except IntegrityError:
                skipped += 1

        linked += link_unlinked_velociraptor_alerts(case)

        integration.last_alerts_sync_at = sync_at
        integration.last_error = ""
        if max_ts is not None:
            current = integration.alerts_high_water_mark
            if current is None or max_ts > current:
                integration.alerts_high_water_mark = max_ts
        integration.save(
            update_fields=[
                "last_alerts_sync_at",
                "alerts_high_water_mark",
                "last_error",
                "updated_at",
            ]
        )

        return {
            "inserted": inserted,
            "skipped": skipped,
            "linked": linked,
            "total_rows": len(rows),
            "window_start": start.isoformat(),
            "window_end": end.isoformat(),
            "last_alerts_sync_at": sync_at.isoformat(),
            "alerts_high_water_mark": (
                integration.alerts_high_water_mark.isoformat()
                if integration.alerts_high_water_mark
                else None
            ),
        }
    except VelociraptorError:
        raise
    except Exception:
        raise
    finally:
        if acquire_lock:
            release_alert_import_lock(org_id)


def list_velociraptor_alerts(
    case: Organization,
    integration: OrganizationVelociraptorIntegration | None,
    *,
    system_id: int | None = None,
    limit: int = 500,
) -> dict[str, Any]:
    """Serialize stored alerts for the Alerts view (AC 27)."""
    qs = VelociraptorAlert.objects.filter(organization=case).select_related("system")
    if system_id is not None:
        qs = qs.filter(system_id=system_id)
    qs = qs.order_by("-alert_timestamp", "-id")[: max(1, min(limit, 2000))]

    alerts: list[dict[str, Any]] = []
    for row in qs:
        system = row.system
        alerts.append(
            {
                "id": row.id,
                "timestamp_utc": row.alert_timestamp.astimezone(timezone.utc).strftime(
                    "%Y-%m-%d %H:%M:%S UTC"
                ),
                "timestamp": row.alert_timestamp.isoformat(),
                "name": row.name,
                "client_id": row.client_id,
                "system_id": system.id if system else None,
                "system_name": system.name if system else None,
                "artifact": row.artifact,
                "event_data": row.event_data,
                "event_data_truncated": row.event_data_truncated,
                "actioned": row.actioned,
                "flow_id": row.flow_id,
            }
        )

    filter_systems: list[dict[str, Any]] = []
    system_ids = (
        VelociraptorAlert.objects.filter(organization=case)
        .exclude(system_id__isnull=True)
        .values_list("system_id", flat=True)
        .distinct()
    )
    for system in System.objects.filter(id__in=system_ids).order_by("name"):
        filter_systems.append({"id": system.id, "name": system.name})

    last_sync = None
    if integration and integration.last_alerts_sync_at:
        last_sync = integration.last_alerts_sync_at.isoformat()

    total = VelociraptorAlert.objects.filter(organization=case).count()

    return {
        "alerts": alerts,
        "count": len(alerts),
        "total": total,
        "last_alerts_sync_at": last_sync,
        "empty": total == 0,
        "empty_message": EMPTY_ALERTS_MESSAGE if total == 0 else "",
        "filter_systems": filter_systems,
        "initial_import_days": initial_import_days(),
        "overlap_seconds": overlap_seconds(),
    }


def count_velociraptor_alerts(organization: Organization) -> int:
    return VelociraptorAlert.objects.filter(organization=organization).count()
