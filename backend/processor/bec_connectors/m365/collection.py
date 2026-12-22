"""Orchestrate M365 BEC pulls (tenant-wide) and connection probes."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from django.conf import settings

from processor.bec_connectors.evidence import filter_new_records, store_evidence_batch
from processor.bec_connectors.gaps import SourceCheckResult, SourceCheckStatus, merge_source_gaps
from processor.bec_connectors.m365.client import M365BecClient
from processor.bec_connectors.sources import (
    M365_SOURCE_APP_ROLE_ASSIGNMENTS,
    M365_SOURCE_AUTHENTICATION_METHODS,
    M365_SOURCE_DEVICES,
    M365_SOURCE_DIRECTORY_ROLES,
    M365_SOURCE_DIRECTORY_USERS,
    M365_SOURCE_ENTRA_DIRECTORY_AUDITS,
    M365_SOURCE_ENTRA_SIGNINS,
    M365_SOURCE_MAILBOX_RULES,
    M365_SOURCE_MAILBOX_SETTINGS,
    M365_SOURCE_MESSAGE_TRACE,
    M365_SOURCE_OAUTH_GRANTS,
    M365_SOURCE_SERVICE_PRINCIPALS,
    M365_SOURCE_UAL_GRAPH,
    M365_SOURCE_UAL_MANAGEMENT_API,
)
from processor.models import Organization, OrganizationMicrosoft365BecIntegration

logger = logging.getLogger(__name__)

# Message trace (#834): 90-day retention; Graph allows 10-day chunks (iter_message_traces).
M365_MESSAGE_TRACE_INITIAL_DAYS = 90
M365_MESSAGE_TRACE_INCREMENTAL_DAYS = 10


def _purview_audit_poll_kwargs() -> dict[str, float | int]:
    interval = float(getattr(settings, "M365_BEC_PURVIEW_AUDIT_POLL_INTERVAL_SEC", 3.0))
    max_wait = int(getattr(settings, "M365_BEC_PURVIEW_AUDIT_MAX_WAIT_SEC", 300))
    if interval <= 0:
        max_polls = max_wait if max_wait > 0 else 100
    else:
        max_polls = max(1, int(max_wait / interval))
    return {"poll_interval_sec": interval, "max_polls": max_polls}


def _message_trace_window_start(
    end: datetime,
    *,
    last_collection_at: Optional[datetime],
) -> datetime:
    """#839 initial pull as far back as the source allows (#834: 90 days)."""
    if last_collection_at is None:
        return end - timedelta(days=M365_MESSAGE_TRACE_INITIAL_DAYS)
    return end - timedelta(days=M365_MESSAGE_TRACE_INCREMENTAL_DAYS)


def _err_status(exc: Exception) -> tuple[SourceCheckStatus, str]:
    msg = str(exc).lower()
    if "authorization" in msg or "403" in msg or "insufficient" in msg:
        return SourceCheckStatus.MISSING_PERMISSION, str(exc)
    if "premium" in msg or "license" in msg:
        return SourceCheckStatus.NOT_LICENSED, str(exc)
    return SourceCheckStatus.ERROR, str(exc)


def build_m365_client(integration: OrganizationMicrosoft365BecIntegration) -> M365BecClient:
    if not integration.tenant_id:
        raise ValueError("tenant_id is not set")
    return M365BecClient(
        tenant_id=integration.tenant_id,
        cloud=integration.cloud_region or "commercial",
        custom_login_url=integration.custom_login_url or "",
        custom_graph_url=integration.custom_graph_url or "",
        custom_manage_url=integration.custom_manage_url or "",
    )


def probe_m365_sources(
    case: Organization,
    integration: OrganizationMicrosoft365BecIntegration,
    *,
    client: Optional[M365BecClient] = None,
) -> list[SourceCheckResult]:
    """One small read per source (#838)."""
    client = client or build_m365_client(integration)
    results: list[SourceCheckResult] = []
    probes = [
        (M365_SOURCE_ENTRA_SIGNINS, lambda: client.list_sign_ins(top=1)),
        (M365_SOURCE_ENTRA_DIRECTORY_AUDITS, lambda: client.list_directory_audits(top=1)),
        (M365_SOURCE_OAUTH_GRANTS, lambda: client.list_oauth2_permission_grants(top=1)),
        (M365_SOURCE_SERVICE_PRINCIPALS, lambda: client.list_service_principals(top=1)),
        (M365_SOURCE_DIRECTORY_ROLES, lambda: client.list_directory_roles()),
        (M365_SOURCE_DEVICES, lambda: client.list_devices_page(top=1)),
        (M365_SOURCE_DIRECTORY_USERS, lambda: client.list_users_page(top=1)),
        (M365_SOURCE_MAILBOX_SETTINGS, lambda: client.list_users_page(top=1)),
        (M365_SOURCE_MAILBOX_RULES, lambda: client.list_users_page(top=1)),
    ]
    for source_id, fn in probes:
        try:
            fn()
            results.append(SourceCheckResult(source_id, SourceCheckStatus.OK))
        except Exception as exc:
            status, message = _err_status(exc)
            results.append(SourceCheckResult(source_id, status, message))

    try:
        sps = client.list_service_principals(top=1).get("value") or []
        if sps:
            client.list_app_role_assignments(str(sps[0]["id"]))
        results.append(SourceCheckResult(M365_SOURCE_APP_ROLE_ASSIGNMENTS, SourceCheckStatus.OK))
    except Exception as exc:
        status, message = _err_status(exc)
        results.append(SourceCheckResult(M365_SOURCE_APP_ROLE_ASSIGNMENTS, status, message))

    try:
        end = datetime.now(timezone.utc)
        start = end - timedelta(days=1)
        client.list_message_traces(
            params={
                "$top": 1,
                "startDate": start.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                "endDate": end.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            }
        )
        results.append(SourceCheckResult(M365_SOURCE_MESSAGE_TRACE, SourceCheckStatus.OK))
    except Exception as exc:
        status, message = _err_status(exc)
        results.append(SourceCheckResult(M365_SOURCE_MESSAGE_TRACE, status, message))

    try:
        end = datetime.now(timezone.utc)
        start = end - timedelta(hours=1)
        created = client.start_audit_log_query(
            {
                "filterStartDateTime": start.isoformat().replace("+00:00", "Z"),
                "filterEndDateTime": end.isoformat().replace("+00:00", "Z"),
                "recordTypeFilters": ["ExchangeItem"],
            }
        )
        qid = created.get("id")
        if qid:
            client.list_audit_log_query_records_page(str(qid), top=1)
        results.append(SourceCheckResult(M365_SOURCE_UAL_GRAPH, SourceCheckStatus.OK))
    except Exception as exc:
        status, message = _err_status(exc)
        if "disabled" in message.lower() or "audit" in message.lower():
            status = SourceCheckStatus.AUDITING_OFF
        results.append(SourceCheckResult(M365_SOURCE_UAL_GRAPH, status, message))

    try:
        end = datetime.now(timezone.utc)
        start = end - timedelta(hours=1)
        client.management_list_content(
            content_type="Audit.Exchange",
            start_time=start.strftime("%Y-%m-%dT%H:%M:%S"),
            end_time=end.strftime("%Y-%m-%dT%H:%M:%S"),
        )
        results.append(SourceCheckResult(M365_SOURCE_UAL_MANAGEMENT_API, SourceCheckStatus.OK))
    except Exception as exc:
        status, message = _err_status(exc)
        results.append(SourceCheckResult(M365_SOURCE_UAL_MANAGEMENT_API, status, message))

    results.append(
        SourceCheckResult(
            "m365.exchange.powershell_forwarding_delegates",
            SourceCheckStatus.GAP,
            "Current-state mailbox forwarding/delegates via Exchange Online PowerShell is not "
            "implemented; rely on UAL change history and Graph mailboxSettings/messageRules.",
        )
    )

    integration.source_gaps = merge_source_gaps(integration.source_gaps, results)
    integration.save(update_fields=["source_gaps"])
    return results


def _iter_user_ids(client: M365BecClient, *, page_size: int = 100) -> list[str]:
    rows = client.graph_list_all(
        "/users",
        params={"$top": page_size, "$select": "id,userPrincipalName"},
    )
    return [str(row["id"]) for row in rows if row.get("id")]


def collect_m365_bec(
    case: Organization,
    integration: OrganizationMicrosoft365BecIntegration,
    *,
    client: Optional[M365BecClient] = None,
    user_limit: Optional[int] = None,
) -> dict[str, Any]:
    """Initial / incremental collection (#832–#834, #833, #839)."""
    client = client or build_m365_client(integration)
    cursors: dict[str, Any] = dict(integration.collection_cursors or {})
    seen: set[str] = set(cursors.get("dedupe_keys") or [])
    stats: dict[str, Any] = {"batches": 0, "records": 0, "errors": []}

    def _pull(source_id: str, records: list, *, endpoint: str, start: datetime, end: datetime):
        nonlocal stats
        new_rows = filter_new_records(records, source_id=source_id, seen_keys=seen)
        if not new_rows:
            return
        store_evidence_batch(
            case,
            provider="m365",
            source_id=source_id,
            window_start=start,
            window_end=end,
            records=new_rows,
            api_endpoint=endpoint,
            tenant_or_customer_id=integration.tenant_id,
        )
        stats["batches"] += 1
        stats["records"] += len(new_rows)

    end = datetime.now(timezone.utc)
    sign_in_start = end - timedelta(days=30)

    try:
        sign_ins = client.graph_list_all("/auditLogs/signIns", params={"$top": 999})
        _pull(
            M365_SOURCE_ENTRA_SIGNINS,
            sign_ins,
            endpoint="/auditLogs/signIns",
            start=sign_in_start,
            end=end,
        )
    except Exception as exc:
        stats["errors"].append({"source": M365_SOURCE_ENTRA_SIGNINS, "error": str(exc)})

    try:
        audits = client.graph_list_all("/auditLogs/directoryAudits", params={"$top": 999})
        _pull(
            M365_SOURCE_ENTRA_DIRECTORY_AUDITS,
            audits,
            endpoint="/auditLogs/directoryAudits",
            start=sign_in_start,
            end=end,
        )
    except Exception as exc:
        stats["errors"].append({"source": M365_SOURCE_ENTRA_DIRECTORY_AUDITS, "error": str(exc)})

    try:
        grants = client.graph_list_all("/oauth2PermissionGrants", params={"$top": 999})
        _pull(
            M365_SOURCE_OAUTH_GRANTS,
            grants,
            endpoint="/oauth2PermissionGrants",
            start=sign_in_start,
            end=end,
        )
    except Exception as exc:
        stats["errors"].append({"source": M365_SOURCE_OAUTH_GRANTS, "error": str(exc)})

    try:
        principals = client.graph_list_all("/servicePrincipals", params={"$top": 999})
        _pull(
            M365_SOURCE_SERVICE_PRINCIPALS,
            principals,
            endpoint="/servicePrincipals",
            start=sign_in_start,
            end=end,
        )
        assignment_rows: list[dict] = []
        for sp in principals:
            sp_id = str(sp.get("id") or "")
            if not sp_id:
                continue
            try:
                assigned = client.graph_list_all(
                    f"/servicePrincipals/{sp_id}/appRoleAssignedTo",
                )
                assignment_rows.extend(
                    [
                        {"servicePrincipalId": sp_id, **row}
                        if isinstance(row, dict)
                        else {"servicePrincipalId": sp_id, "value": row}
                        for row in assigned
                    ]
                )
            except Exception as exc:
                stats["errors"].append(
                    {
                        "source": M365_SOURCE_APP_ROLE_ASSIGNMENTS,
                        "servicePrincipalId": sp_id,
                        "error": str(exc),
                    }
                )
        _pull(
            M365_SOURCE_APP_ROLE_ASSIGNMENTS,
            assignment_rows,
            endpoint="/servicePrincipals/{id}/appRoleAssignedTo",
            start=sign_in_start,
            end=end,
        )
    except Exception as exc:
        stats["errors"].append({"source": M365_SOURCE_SERVICE_PRINCIPALS, "error": str(exc)})

    try:
        roles = client.graph_list_all("/directoryRoles", params={"$expand": "members"})
        _pull(
            M365_SOURCE_DIRECTORY_ROLES,
            roles,
            endpoint="/directoryRoles",
            start=sign_in_start,
            end=end,
        )
    except Exception as exc:
        stats["errors"].append({"source": M365_SOURCE_DIRECTORY_ROLES, "error": str(exc)})

    try:
        devices = client.graph_list_all("/devices", params={"$top": 999})
        _pull(
            M365_SOURCE_DEVICES,
            devices,
            endpoint="/devices",
            start=sign_in_start,
            end=end,
        )
    except Exception as exc:
        stats["errors"].append({"source": M365_SOURCE_DEVICES, "error": str(exc)})

    try:
        directory_users = client.graph_list_all(
            "/users",
            params={
                "$top": 999,
                "$select": "id,userPrincipalName,accountEnabled,userType,createdDateTime",
            },
        )
        _pull(
            M365_SOURCE_DIRECTORY_USERS,
            directory_users,
            endpoint="/users",
            start=sign_in_start,
            end=end,
        )
    except Exception as exc:
        stats["errors"].append({"source": M365_SOURCE_DIRECTORY_USERS, "error": str(exc)})

    trace_start = _message_trace_window_start(
        end, last_collection_at=integration.last_collection_at
    )
    try:
        traces = list(client.iter_message_traces(start=trace_start, end=end))
        _pull(
            M365_SOURCE_MESSAGE_TRACE,
            traces,
            endpoint="/admin/exchange/tracing/messageTraces",
            start=trace_start,
            end=end,
        )
    except Exception as exc:
        stats["errors"].append({"source": M365_SOURCE_MESSAGE_TRACE, "error": str(exc)})

    try:
        user_ids = _iter_user_ids(client)
        if user_limit is not None:
            user_ids = user_ids[:user_limit]
        settings_rows = []
        rules_rows = []
        auth_method_rows = []
        for uid in user_ids:
            try:
                settings_rows.append(
                    {"user_id": uid, "mailboxSettings": client.get_user_mailbox_settings(uid)}
                )
            except Exception as exc:
                stats["errors"].append(
                    {"source": M365_SOURCE_MAILBOX_SETTINGS, "user": uid, "error": str(exc)}
                )
            try:
                rules_rows.append(
                    {"user_id": uid, "rules": client.list_inbox_rules(uid).get("value") or []}
                )
            except Exception as exc:
                stats["errors"].append(
                    {"source": M365_SOURCE_MAILBOX_RULES, "user": uid, "error": str(exc)}
                )
            try:
                auth_method_rows.append(
                    {
                        "user_id": uid,
                        "methods": client.list_user_authentication_methods(uid).get("value") or [],
                    }
                )
            except Exception as exc:
                stats["errors"].append(
                    {"source": M365_SOURCE_AUTHENTICATION_METHODS, "user": uid, "error": str(exc)}
                )
        _pull(
            M365_SOURCE_MAILBOX_SETTINGS,
            settings_rows,
            endpoint="/users/{id}/mailboxSettings",
            start=end - timedelta(hours=1),
            end=end,
        )
        _pull(
            M365_SOURCE_MAILBOX_RULES,
            rules_rows,
            endpoint="/users/{id}/mailFolders/inbox/messageRules",
            start=end - timedelta(hours=1),
            end=end,
        )
        _pull(
            M365_SOURCE_AUTHENTICATION_METHODS,
            auth_method_rows,
            endpoint="/users/{id}/authentication/methods",
            start=end - timedelta(hours=1),
            end=end,
        )
    except Exception as exc:
        stats["errors"].append({"source": "m365.users", "error": str(exc)})

    mgmt_start = end - timedelta(days=7)
    try:
        ual_events = client.management_download_audit_records(
            content_type="Audit.Exchange",
            start_time=mgmt_start.strftime("%Y-%m-%dT%H:%M:%S"),
            end_time=end.strftime("%Y-%m-%dT%H:%M:%S"),
        )
        _pull(
            M365_SOURCE_UAL_MANAGEMENT_API,
            ual_events,
            endpoint="manage.office.com/activity/feed/contentUri",
            start=mgmt_start,
            end=end,
        )
    except Exception as exc:
        stats["errors"].append({"source": M365_SOURCE_UAL_MANAGEMENT_API, "error": str(exc)})

    try:
        ual_start = end - timedelta(days=1)
        audit_records = client.fetch_audit_log_query_records(
            {
                "filterStartDateTime": ual_start.isoformat().replace("+00:00", "Z"),
                "filterEndDateTime": end.isoformat().replace("+00:00", "Z"),
                "recordTypeFilters": ["ExchangeItem", "ExchangeAdmin"],
            },
            **_purview_audit_poll_kwargs(),
        )
        _pull(
            M365_SOURCE_UAL_GRAPH,
            audit_records,
            endpoint="/security/auditLog/queries/{id}/records",
            start=ual_start,
            end=end,
        )
    except Exception as exc:
        stats["errors"].append({"source": M365_SOURCE_UAL_GRAPH, "error": str(exc)})

    cursors["dedupe_keys"] = list(seen)[-50_000:]
    integration.collection_cursors = cursors
    integration.last_collection_at = end
    integration.save(update_fields=["collection_cursors", "last_collection_at"])
    return stats
