"""Google Workspace BEC probes and collection (#836, #837)."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from processor.bec_connectors.evidence import filter_new_records, store_evidence_batch
from processor.bec_connectors.gaps import SourceCheckResult, SourceCheckStatus, merge_source_gaps
from processor.bec_connectors.google_workspace.client import GoogleBecClient
from processor.bec_connectors.sources import (
    GOOGLE_SOURCE_ALERT_CENTER,
    GOOGLE_SOURCE_DIRECTORY_TOKENS,
    GOOGLE_SOURCE_GMAIL_SETTINGS,
    GOOGLE_SOURCE_REPORTS_ADMIN,
    GOOGLE_SOURCE_REPORTS_DRIVE,
    GOOGLE_SOURCE_REPORTS_GMAIL,
    GOOGLE_SOURCE_REPORTS_LOGIN,
    GOOGLE_SOURCE_REPORTS_TOKEN,
)
from processor.models import Organization, OrganizationGoogleWorkspaceBecIntegration

logger = logging.getLogger(__name__)


def build_google_client(
    integration: OrganizationGoogleWorkspaceBecIntegration,
) -> GoogleBecClient:
    if not integration.impersonate_admin:
        raise ValueError("impersonate_admin is required")
    return GoogleBecClient(impersonate_admin=integration.impersonate_admin)


def probe_google_sources(
    case: Organization,
    integration: OrganizationGoogleWorkspaceBecIntegration,
    *,
    client: Optional[GoogleBecClient] = None,
) -> list[SourceCheckResult]:
    client = client or build_google_client(integration)
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=1)
    start_s = start.isoformat().replace("+00:00", "Z")
    end_s = end.isoformat().replace("+00:00", "Z")
    results: list[SourceCheckResult] = []

    def _probe(source_id: str, fn):
        try:
            fn()
            results.append(SourceCheckResult(source_id, SourceCheckStatus.OK))
        except Exception as exc:
            msg = str(exc)
            status = SourceCheckStatus.ERROR
            if "not authorized" in msg.lower() or "403" in msg:
                status = SourceCheckStatus.MISSING_PERMISSION
            if "not yet" in msg.lower() or "propagation" in msg.lower():
                status = SourceCheckStatus.NOT_PROPAGATED
            results.append(SourceCheckResult(source_id, status, msg))

    _probe(
        GOOGLE_SOURCE_REPORTS_LOGIN,
        lambda: client.list_reports_activities(
            application_name="login", start_time=start_s, end_time=end_s, max_results=1
        ),
    )
    _probe(
        GOOGLE_SOURCE_REPORTS_ADMIN,
        lambda: client.list_reports_activities(
            application_name="admin", start_time=start_s, end_time=end_s, max_results=1
        ),
    )
    _probe(
        GOOGLE_SOURCE_REPORTS_GMAIL,
        lambda: client.list_reports_activities(
            application_name="gmail", start_time=start_s, end_time=end_s, max_results=1
        ),
    )
    _probe(
        GOOGLE_SOURCE_REPORTS_TOKEN,
        lambda: client.list_reports_activities(
            application_name="token", start_time=start_s, end_time=end_s, max_results=1
        ),
    )
    _probe(
        GOOGLE_SOURCE_REPORTS_DRIVE,
        lambda: client.list_reports_activities(
            application_name="drive", start_time=start_s, end_time=end_s, max_results=1
        ),
    )

    try:
        users = client.list_users(max_results=1).get("users") or []
        sample = users[0]["primaryEmail"] if users else integration.impersonate_admin
        client.gmail_settings_bundle(sample)
        results.append(SourceCheckResult(GOOGLE_SOURCE_GMAIL_SETTINGS, SourceCheckStatus.OK))
        if sample:
            client.list_user_tokens(sample)
            results.append(SourceCheckResult(GOOGLE_SOURCE_DIRECTORY_TOKENS, SourceCheckStatus.OK))
    except Exception as exc:
        results.append(
            SourceCheckResult(GOOGLE_SOURCE_GMAIL_SETTINGS, SourceCheckStatus.ERROR, str(exc))
        )

    _probe(GOOGLE_SOURCE_ALERT_CENTER, lambda: client.list_alerts())

    integration.source_gaps = merge_source_gaps(integration.source_gaps, results)
    integration.save(update_fields=["source_gaps"])
    return results


def collect_google_bec(
    case: Organization,
    integration: OrganizationGoogleWorkspaceBecIntegration,
    *,
    client: Optional[GoogleBecClient] = None,
) -> dict[str, Any]:
    client = client or build_google_client(integration)
    cursors: dict[str, Any] = dict(integration.collection_cursors or {})
    seen: set[str] = set(cursors.get("dedupe_keys") or [])
    stats: dict[str, Any] = {"batches": 0, "records": 0, "errors": []}
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=30)
    start_s = start.isoformat().replace("+00:00", "Z")
    end_s = end.isoformat().replace("+00:00", "Z")

    def _pull(source_id: str, records: list, endpoint: str):
        nonlocal stats
        new_rows = filter_new_records(records, source_id=source_id, seen_keys=seen)
        if not new_rows:
            return
        store_evidence_batch(
            case,
            provider="google_workspace",
            source_id=source_id,
            window_start=start,
            window_end=end,
            records=new_rows,
            api_endpoint=endpoint,
            tenant_or_customer_id=integration.primary_domain or "",
        )
        stats["batches"] += 1
        stats["records"] += len(new_rows)

    for app, source in (
        ("login", GOOGLE_SOURCE_REPORTS_LOGIN),
        ("admin", GOOGLE_SOURCE_REPORTS_ADMIN),
        ("gmail", GOOGLE_SOURCE_REPORTS_GMAIL),
        ("token", GOOGLE_SOURCE_REPORTS_TOKEN),
        ("drive", GOOGLE_SOURCE_REPORTS_DRIVE),
    ):
        try:
            items = list(
                client.iter_reports_activities(
                    application_name=app,
                    start_time=start_s,
                    end_time=end_s,
                    page_size=500,
                )
            )
            _pull(source, items, f"reports/v1/activity/{app}")
        except Exception as exc:
            stats["errors"].append({"source": source, "error": str(exc)})

    try:
        settings_rows = []
        token_rows = []
        for user in client.list_all_users(page_size=500):
            email = user.get("primaryEmail")
            if not email:
                continue
            try:
                settings_rows.append(
                    {"user": email, "settings": client.gmail_settings_bundle(email)}
                )
            except Exception as exc:
                stats["errors"].append(
                    {"source": GOOGLE_SOURCE_GMAIL_SETTINGS, "user": email, "error": str(exc)}
                )
            try:
                token_rows.append(
                    {"user": email, "tokens": client.list_user_tokens(email).get("items") or []}
                )
            except Exception as exc:
                stats["errors"].append(
                    {"source": GOOGLE_SOURCE_DIRECTORY_TOKENS, "user": email, "error": str(exc)}
                )
        _pull(GOOGLE_SOURCE_GMAIL_SETTINGS, settings_rows, "gmail/v1/users/settings")
        _pull(GOOGLE_SOURCE_DIRECTORY_TOKENS, token_rows, "directory/v1/users/tokens")
    except Exception as exc:
        stats["errors"].append({"source": "google.users", "error": str(exc)})

    try:
        alerts = client.list_alerts().get("alerts") or []
        _pull(GOOGLE_SOURCE_ALERT_CENTER, alerts, "alertcenter/v1beta1/alerts")
    except Exception as exc:
        stats["errors"].append({"source": GOOGLE_SOURCE_ALERT_CENTER, "error": str(exc)})

    cursors["dedupe_keys"] = list(seen)[-50_000:]
    integration.collection_cursors = cursors
    integration.last_collection_at = end
    integration.save(update_fields=["collection_cursors", "last_collection_at"])
    return stats
