"""Synthetic Contoso demo: one organization, host WS-01, alice and bob.

Nothing here is from a real investigation. Elasticsearch documents use the same
field names as parsed EVTX and detection findings so search, timeline, and
detections have something to show.
"""

from __future__ import annotations

from typing import Any

from django.core.management.base import CommandError

from processor.models import Organization, OrganizationIdentity, System
from processor.parsers.search_blob import attach_search_blob

DEMO_ORG_NAME = "Contoso"
DEMO_FOLDER = "contoso"
DEMO_HOST = "WS-01"
DEMO_DOMAIN = "contoso"
DEMO_DESCRIPTION = (
    "Synthetic demo. Host WS-01, domain contoso, users alice and bob. Not a real investigation."
)

ALICE_SID = "S-1-5-21-111-222-333-1001"
BOB_SID = "S-1-5-21-111-222-333-1002"

# Stable ids so running the loader again replaces the same documents.
ALICE_LOGON_ID = "demo-contoso-ws01-4624-alice"
ALICE_PROCESS_ID = "demo-contoso-ws01-4688-alice"
BOB_LOGON_ID = "demo-contoso-ws01-4624-bob"
BOB_TASK_ID = "demo-contoso-ws01-4698-bob"
FINDING_ID = "demo-contoso-finding-powershell"


def _evtx(
    doc_id: str,
    *,
    username: str,
    sid: str,
    event_id: int,
    message: str,
    time_iso: str,
    time_ms: int,
) -> dict[str, Any]:
    source = {
        "@timestamp": time_iso,
        "time": time_ms,
        "type": "evtx",
        "case_name": DEMO_FOLDER,
        "system_name": DEMO_HOST,
        "class_uid": 3002,
        "category_uid": 3,
        "activity_id": 1,
        "severity_id": 1,
        "message": message,
        "actor": {
            "user": {
                "name": username,
                "domain": DEMO_DOMAIN,
                "uid": sid,
                "type": "User",
            }
        },
        "user": {"name": username, "domain": DEMO_DOMAIN, "uid": sid},
        "device": {
            "name": DEMO_HOST,
            "hostname": DEMO_HOST,
            "domain": DEMO_DOMAIN,
            "type": "Desktop",
        },
        "metadata": {
            "event_code": str(event_id),
            "log_name": "Security",
            "uid": doc_id,
            "product": {"name": "Microsoft Windows"},
        },
        "unmapped": {
            "channel": "Security",
            "event_id": event_id,
        },
    }
    attach_search_blob(source)
    return {"_index": "evtx", "_id": doc_id, "_source": source}


def build_evtx_actions() -> list[dict[str, Any]]:
    """A handful of fake Security events for search and the timeline."""
    return [
        _evtx(
            ALICE_LOGON_ID,
            username="alice",
            sid=ALICE_SID,
            event_id=4624,
            message="alice logged on to WS-01 (synthetic demo).",
            time_iso="2024-06-01T12:00:00+00:00",
            time_ms=1717243200000,
        ),
        _evtx(
            ALICE_PROCESS_ID,
            username="alice",
            sid=ALICE_SID,
            event_id=4688,
            message="alice started powershell.exe on WS-01 (synthetic demo).",
            time_iso="2024-06-01T12:05:00+00:00",
            time_ms=1717243500000,
        ),
        _evtx(
            BOB_LOGON_ID,
            username="bob",
            sid=BOB_SID,
            event_id=4624,
            message="bob logged on to WS-01 (synthetic demo).",
            time_iso="2024-06-01T13:00:00+00:00",
            time_ms=1717246800000,
        ),
        _evtx(
            BOB_TASK_ID,
            username="bob",
            sid=BOB_SID,
            event_id=4698,
            message="bob created scheduled task Nightly backup on WS-01 (synthetic demo).",
            time_iso="2024-06-01T13:10:00+00:00",
            time_ms=1717247400000,
        ),
    ]


def build_finding_docs() -> list[dict[str, Any]]:
    """One synthetic detection finding that points at alice's process event."""
    return [
        {
            "_id": FINDING_ID,
            "@timestamp": "2024-06-01T12:05:00+00:00",
            "time": 1717243500000,
            "type": "detection_finding",
            "case_name": DEMO_FOLDER,
            "system_name": DEMO_HOST,
            "class_uid": 2004,
            "category_uid": 2,
            "activity_id": 1,
            "severity_id": 4,
            "status_id": 1,
            "is_alert": True,
            "message": "Synthetic demo finding: alice started powershell.exe on WS-01.",
            "device": {"name": DEMO_HOST, "type_id": 1},
            "finding_info": {
                "uid": "demo-contoso-powershell",
                "title": "Demo: suspicious PowerShell",
                "desc": "Synthetic finding for the Contoso demo. Not a real detection.",
            },
            "metadata": {
                "version": "1.0.0",
                "event_code": "4688",
                "log_name": "Security",
                "original_event_uid": ALICE_PROCESS_ID,
            },
            "unmapped": {
                "rule_engine": "demo",
                "engine": "demo",
                "rule_id": "demo-contoso-powershell",
                "rule_level": "high",
                "channel": "Security",
                "event_id": 4688,
                "record_id": ALICE_PROCESS_ID,
                "details": "Synthetic demo finding. alice started powershell.exe on WS-01.",
                "source_index": "evtx",
                "source_doc_id": ALICE_PROCESS_ID,
            },
        }
    ]


def ensure_demo_records() -> tuple[Organization, System]:
    """Create or refresh the Contoso organization, WS-01, alice, and bob."""
    org, _created = Organization.objects.get_or_create(
        folder_path=DEMO_FOLDER,
        defaults={"name": DEMO_ORG_NAME, "description": DEMO_DESCRIPTION},
    )
    if org.name != DEMO_ORG_NAME or org.description != DEMO_DESCRIPTION:
        org.name = DEMO_ORG_NAME
        org.description = DEMO_DESCRIPTION
        org.save(update_fields=["name", "description"])

    system, _created = System.objects.get_or_create(
        organization=org,
        name=DEMO_HOST,
        defaults={"os": "Windows"},
    )
    system.os = "Windows"
    system.hostname = DEMO_HOST
    system.domain = DEMO_DOMAIN
    system.folder_path = DEMO_HOST
    system.status = "Completed"
    system.processing_progress = 100
    system.system_type = "workstation"
    system.ip_address = "10.1.1.21"
    system.os_display_name = "Windows 11 Pro"
    system.save()

    for display_name, sid in (("alice", ALICE_SID), ("bob", BOB_SID)):
        identity, _created = OrganizationIdentity.objects.get_or_create(
            organization=org,
            display_name=display_name,
            defaults={"sid": sid, "account_type": OrganizationIdentity.ACCOUNT_TYPE_DOMAIN},
        )
        identity.sid = sid
        identity.account_type = OrganizationIdentity.ACCOUNT_TYPE_DOMAIN
        identity.system_names = [DEMO_HOST]
        identity.username_variants = [display_name, f"{DEMO_DOMAIN}\\{display_name}"]
        identity.artifact_sources = ["evtx"]
        identity.is_machine_account = False
        identity.save()
    return org, system


def index_demo_documents(es=None) -> tuple[int, int]:
    """Write the fake events. Returns (evtx_count, finding_count)."""
    from elasticsearch import helpers

    from processor.parsers.base_parser import elasticsearch_client_from_settings
    from processor.parsers.detection.findings_es import (
        bulk_upsert_findings,
        ensure_findings_index_and_alias,
    )
    from processor.parsers.evtx.evtx import EVTXParser

    client = es or elasticsearch_client_from_settings()
    try:
        parser = EVTXParser()
        if client is not None and getattr(parser, "es", None) is None:
            parser.es = client
        parser.ensure_evtx_v2_index_and_alias()
        actions = build_evtx_actions()
        success, errors = helpers.bulk(client, actions, refresh="wait_for", raise_on_error=False)
        error_count = len(errors) if isinstance(errors, list) else 0
        if error_count:
            raise CommandError(f"Elasticsearch rejected {error_count} demo events.")
        ensure_findings_index_and_alias(client)
        findings = build_finding_docs()
        found, finding_errors = bulk_upsert_findings(client, findings)
        if finding_errors:
            raise CommandError(f"Elasticsearch rejected {finding_errors} demo findings.")
        client.indices.refresh(index="evtx,findings")
    except CommandError:
        raise
    except Exception as exc:
        raise CommandError(
            "Elasticsearch is not ready. Wait until FindEvil is healthy, then run this again. "
            f"({exc.__class__.__name__})"
        ) from exc
    return int(success), int(found)


def load_demo_case(es=None) -> tuple[Organization, System, int, int]:
    org, system = ensure_demo_records()
    evtx_count, finding_count = index_demo_documents(es)
    return org, system, evtx_count, finding_count
