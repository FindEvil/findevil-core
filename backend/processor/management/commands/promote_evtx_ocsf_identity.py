#!/usr/bin/env python3
"""
Promote first-class OCSF baseline fields on existing EVTX documents.

Applies the same ``_apply_evtx_baseline_ocsf`` fill-gaps logic used at ingest
(device hostname/os, actor.user/session/process, endpoints, etc.). For log-clear
events (104/1102), also applies ``_apply_log_cleared_first_class_objects``
(resources[]). When ``evtx_raw`` is present and ``unmapped.evtx_event_data`` is
empty/incomplete, EventData is rebuilt from ``evtx_raw``. Security 4798/5379
with ``evtx_raw`` are re-dispatched through ``evtx_to_ocsf``. RDPClient
1024/1025 are re-dispatched from ``evtx_raw`` or preserved EventData (Name/Value
→ dst_endpoint). Refreshes ``search_blob``.

Example::

    python manage.py promote_evtx_ocsf_identity --indices evtx-v2 --dry-run
    python manage.py promote_evtx_ocsf_identity --indices evtx-v2
    python manage.py promote_evtx_ocsf_identity --indices evtx-v2 --event-codes 4798,5379
    python manage.py promote_evtx_ocsf_identity --indices evtx-v2 --event-codes 1024,1025,1149
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional

from django.core.management.base import BaseCommand
from elasticsearch.helpers import bulk, scan

from processor.elasticsearch_client import create_elasticsearch_client
from processor.parsers.evtx.evtx_ocsf import (
    _apply_evtx_baseline_ocsf,
    _apply_log_cleared_first_class_objects,
    _event_data,
    _tier1_preserve_data,
    evtx_to_ocsf,
)
from processor.parsers.search_blob import build_search_blob

logger = logging.getLogger(__name__)

_REDISPATCH_CODES_RAW = frozenset({"4798", "5379"})
_REDISPATCH_CODES_PRESERVED = frozenset({"1024", "1025", "1149"})
_REDISPATCH_CODES = _REDISPATCH_CODES_RAW | _REDISPATCH_CODES_PRESERVED


def _evtx_event_data_incomplete(data: Any) -> bool:
    if not isinstance(data, dict) or not data:
        return True
    meaningful = [
        k
        for k in data.keys()
        if isinstance(k, str) and not k.startswith("_") and k not in ("UserData",)
    ]
    if meaningful:
        return False
    # 1149 / log-clear: only UserData.EventXML or LogFileCleared was preserved.
    ud = data.get("UserData")
    if isinstance(ud, dict) and (
        ud.get("EventXML")
        or ud.get("eventxml")
        or ud.get("LogFileCleared")
        or ud.get("logfilecleared")
    ):
        return False
    return True


def _raw_event_from_evtx_raw(src: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    raw = src.get("evtx_raw")
    if not isinstance(raw, dict):
        return None
    if isinstance(raw.get("Event"), dict):
        return raw
    if "System" in raw or "EventData" in raw or "UserData" in raw:
        return {"Event": raw}
    return None


def _raw_event_from_preserved(src: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Rebuild a minimal EVTX Event dict from unmapped.evtx_* for re-conversion helpers."""
    unmapped = src.get("unmapped") if isinstance(src.get("unmapped"), dict) else {}
    evtx_sys = unmapped.get("evtx_system") if isinstance(unmapped.get("evtx_system"), dict) else {}
    data = unmapped.get("evtx_event_data")
    if not isinstance(data, dict) and not evtx_sys:
        return None
    device = src.get("device") if isinstance(src.get("device"), dict) else {}
    system: Dict[str, Any] = {
        "Channel": evtx_sys.get("channel") or unmapped.get("channel"),
        "Computer": evtx_sys.get("computer") or device.get("name"),
        "EventID": evtx_sys.get("event_id") or unmapped.get("event_id"),
        "EventRecordID": evtx_sys.get("event_record_id"),
        "Provider": {"#attributes": {"Name": evtx_sys.get("provider_name")}},
        "TimeCreated": {"#attributes": {"SystemTime": evtx_sys.get("system_time")}},
    }
    if evtx_sys.get("level") is not None:
        system["Level"] = evtx_sys["level"]
    if evtx_sys.get("keywords") is not None:
        system["Keywords"] = evtx_sys["keywords"]
    if evtx_sys.get("task") is not None:
        system["Task"] = evtx_sys["task"]
    if evtx_sys.get("opcode") is not None:
        system["Opcode"] = evtx_sys["opcode"]
    if evtx_sys.get("correlation_activity_id"):
        system["Correlation"] = {"#attributes": {"ActivityID": evtx_sys["correlation_activity_id"]}}
    if evtx_sys.get("execution_process_id") is not None:
        system["Execution"] = {"#attributes": {"ProcessID": evtx_sys["execution_process_id"]}}
    event: Dict[str, Any] = {"System": system}
    if isinstance(data, dict):
        if "UserData" in data or "EventData" in data:
            event.update({k: v for k, v in data.items() if k in ("UserData", "EventData")})
        elif "LogFileCleared" in data or "logfilecleared" in data:
            event["UserData"] = data
        else:
            # Flat Subject*/Channel EventData shape
            event["EventData"] = {k: v for k, v in data.items() if not str(k).startswith("_")}
    return {"Event": event}


def _raw_event_from_source(src: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Prefer full ``evtx_raw``; fall back to preserved unmapped EventData."""
    from_raw = _raw_event_from_evtx_raw(src)
    if from_raw is not None:
        return from_raw
    return _raw_event_from_preserved(src)


def _ensure_evtx_event_data_from_raw(src: Dict[str, Any], raw: Optional[Dict[str, Any]]) -> None:
    """Fill ``unmapped.evtx_event_data`` from raw Event when incomplete."""
    unmapped = src.get("unmapped") if isinstance(src.get("unmapped"), dict) else {}
    if not isinstance(unmapped, dict):
        unmapped = {}
        src["unmapped"] = unmapped
    if not _evtx_event_data_incomplete(unmapped.get("evtx_event_data")):
        return
    if raw is None:
        return
    preserved = _tier1_preserve_data(raw)
    # Prefer keyed extraction (handles named Data[])
    keyed = _event_data(raw)
    payload = keyed if keyed else preserved
    if payload:
        # Drop forensic-only keys from the stored blob when present alongside real fields
        clean = {k: v for k, v in payload.items() if not str(k).startswith("_")}
        unmapped["evtx_event_data"] = clean or payload
        src["unmapped"] = unmapped


def _merge_redispatch(src: Dict[str, Any], fresh: Dict[str, Any]) -> None:
    """Copy first-class fields from a fresh ``evtx_to_ocsf`` conversion onto ``src``."""
    for key in (
        "actor",
        "user",
        "device",
        "process",
        "resources",
        "message",
        "src_endpoint",
        "dst_endpoint",
        "win_service",
        "logon_type_id",
        "status_code",
        "severity_id",
        "class_uid",
        "type_uid",
        "activity_id",
        "category_uid",
    ):
        if fresh.get(key) is not None:
            src[key] = fresh[key]
    fresh_unmapped = fresh.get("unmapped") if isinstance(fresh.get("unmapped"), dict) else {}
    unmapped = src.get("unmapped") if isinstance(src.get("unmapped"), dict) else {}
    if not isinstance(unmapped, dict):
        unmapped = {}
    for k, v in fresh_unmapped.items():
        if v is not None:
            unmapped[k] = v
    src["unmapped"] = unmapped
    meta = src.get("metadata") if isinstance(src.get("metadata"), dict) else {}
    fresh_meta = fresh.get("metadata") if isinstance(fresh.get("metadata"), dict) else {}
    if fresh_meta:
        meta = {**meta, **fresh_meta}
        src["metadata"] = meta


def _needs_promotion(src: dict) -> bool:
    actor = (src.get("actor") or {}).get("user") or {}
    unmapped = src.get("unmapped") or {}
    device = src.get("device") or {}
    if not isinstance(unmapped, dict):
        unmapped = {}
    code = str((src.get("metadata") or {}).get("event_code") or "")

    # RDP endpoint/message upgrades — check before generic "preserved ok" short-circuit.
    if code in ("1024", "1025"):
        if src.get("class_uid") != 4005:
            return True
        if not src.get("dst_endpoint") and not unmapped.get("rdp_server"):
            return True
        if not src.get("src_endpoint"):
            return True
        msg = str(src.get("message") or "")
        if " from " not in msg or " to " not in msg:
            return True
        if " connecting to " in msg or " connected to " in msg:
            return True
    if code == "1149":
        if src.get("class_uid") != 4005:
            return True
        if not src.get("dst_endpoint"):
            return True
        if not src.get("src_endpoint"):
            return True
        msg = str(src.get("message") or "")
        if not msg.startswith("RDP logon from "):
            return True
        if unmapped.get("rdp_role") != "server":
            return True

    has_preserved = not _evtx_event_data_incomplete(unmapped.get("evtx_event_data"))
    has_raw = _raw_event_from_evtx_raw(src) is not None
    if has_raw and not has_preserved:
        return True

    device_ok = isinstance(device, dict) and bool(device.get("hostname"))
    os_ok = isinstance(device, dict) and bool((device.get("os") or {}).get("type"))
    if not device_ok and isinstance(device, dict) and device.get("name"):
        return True
    if not os_ok and isinstance(device, dict) and device.get("name"):
        return True
    if not has_preserved:
        # Still promote device.os / hostname from device.name alone.
        return not device_ok or not os_ok
    if not actor.get("uid"):
        return True
    if not unmapped.get("logon_id") and not ((src.get("actor") or {}).get("session") or {}).get(
        "uid"
    ):
        return True
    if not device_ok:
        return True
    if actor.get("name") and not ((src.get("user") or {}).get("name")):
        return True
    if "\\" in str(actor.get("name") or "") and not actor.get("domain"):
        return True
    # Log-clear first-class objects
    if code in ("104", "1102"):
        if not ((src.get("actor") or {}).get("session") or {}).get("uid"):
            return True
        if not src.get("resources"):
            return True
    if code == "4798":
        if not ((src.get("process") or {}).get("file") or {}).get("path") and not (
            src.get("process") or {}
        ).get("name"):
            return True
        if not ((src.get("user") or {}).get("name") or (src.get("user") or {}).get("uid")):
            return True
    if code == "5379":
        if not unmapped.get("credential_target") and not src.get("resources"):
            return True
    return False


class Command(BaseCommand):
    help = "Promote EVTX OCSF identity/host fields from preserved EventData on existing docs."

    def add_arguments(self, parser):
        parser.add_argument("--host", default="http://localhost:9200")
        parser.add_argument("--indices", default="evtx-v2")
        parser.add_argument("--chunk-size", type=int, default=400)
        parser.add_argument("--dry-run", action="store_true")
        parser.add_argument(
            "--event-codes",
            default="",
            help="Optional comma-separated metadata.event_code filter (e.g. 1102,104).",
        )

    def handle(self, *args, **options):
        host = options["host"]
        indices = options["indices"]
        chunk_size = options["chunk_size"]
        dry_run = options["dry_run"]
        codes = [c.strip() for c in (options["event_codes"] or "").split(",") if c.strip()]

        es = create_elasticsearch_client([host], request_timeout=120)
        query: dict = {"query": {"match_all": {}}}
        if codes:
            query = {
                "query": {
                    "bool": {
                        "should": [{"term": {"metadata.event_code": c}} for c in codes],
                        "minimum_should_match": 1,
                    }
                }
            }

        def actions():
            for hit in scan(es, index=indices, query=query, scroll="5m", size=chunk_size):
                src = hit.get("_source") or {}
                if not isinstance(src, dict) or not _needs_promotion(src):
                    continue
                before = {
                    "actor": src.get("actor"),
                    "user": src.get("user"),
                    "device": src.get("device"),
                    "resources": src.get("resources"),
                    "process": src.get("process"),
                    "src_endpoint": src.get("src_endpoint"),
                    "dst_endpoint": src.get("dst_endpoint"),
                    "message": src.get("message"),
                    "class_uid": src.get("class_uid"),
                    "type_uid": src.get("type_uid"),
                    "logon_id": (src.get("unmapped") or {}).get("logon_id"),
                    "credential_target": (src.get("unmapped") or {}).get("credential_target"),
                    "rdp_role": (src.get("unmapped") or {}).get("rdp_role"),
                    "sequence": (src.get("metadata") or {}).get("sequence"),
                    "severity_id": src.get("severity_id"),
                }
                raw = _raw_event_from_source(src)
                code = str((src.get("metadata") or {}).get("event_code") or "")
                redispatch_raw = (
                    code in _REDISPATCH_CODES_RAW and _raw_event_from_evtx_raw(src) is not None
                )
                redispatch_preserved = code in _REDISPATCH_CODES_PRESERVED and raw is not None
                if redispatch_raw or redispatch_preserved:
                    try:
                        event_for_ocsf = _raw_event_from_evtx_raw(src) if redispatch_raw else raw
                        fresh = evtx_to_ocsf(event_for_ocsf or raw)
                        _merge_redispatch(src, fresh)
                    except Exception as e:
                        logger.warning(
                            "promote redispatch failed for %s/%s: %s",
                            hit.get("_index"),
                            hit.get("_id"),
                            e,
                        )
                        _ensure_evtx_event_data_from_raw(src, raw)
                        _apply_evtx_baseline_ocsf(src, event=raw)
                else:
                    _ensure_evtx_event_data_from_raw(src, raw)
                    # Refresh raw from preserved after heal
                    raw = _raw_event_from_source(src)
                    _apply_evtx_baseline_ocsf(src, event=raw)
                    if code in ("104", "1102") and raw:
                        _apply_log_cleared_first_class_objects(src, raw)
                        _apply_evtx_baseline_ocsf(src, event=raw)
                src["search_blob"] = build_search_blob(src)
                after = {
                    "actor": src.get("actor"),
                    "user": src.get("user"),
                    "device": src.get("device"),
                    "resources": src.get("resources"),
                    "process": src.get("process"),
                    "src_endpoint": src.get("src_endpoint"),
                    "dst_endpoint": src.get("dst_endpoint"),
                    "message": src.get("message"),
                    "class_uid": src.get("class_uid"),
                    "type_uid": src.get("type_uid"),
                    "logon_id": (src.get("unmapped") or {}).get("logon_id"),
                    "credential_target": (src.get("unmapped") or {}).get("credential_target"),
                    "rdp_role": (src.get("unmapped") or {}).get("rdp_role"),
                    "sequence": (src.get("metadata") or {}).get("sequence"),
                    "severity_id": src.get("severity_id"),
                }
                if before == after:
                    continue
                doc = {
                    "actor": src.get("actor"),
                    "user": src.get("user"),
                    "device": src.get("device"),
                    "unmapped": src.get("unmapped"),
                    "search_blob": src["search_blob"],
                }
                for key in (
                    "resources",
                    "process",
                    "src_endpoint",
                    "dst_endpoint",
                    "message",
                    "win_service",
                    "logon_type_id",
                    "status_code",
                    "severity_id",
                    "disposition_id",
                    "class_uid",
                    "type_uid",
                    "activity_id",
                    "category_uid",
                ):
                    if src.get(key) is not None:
                        doc[key] = src[key]
                if (src.get("metadata") or {}).get("sequence") is not None or (
                    src.get("metadata") or {}
                ).get("mapping_version"):
                    doc["metadata"] = {**(src.get("metadata") or {})}
                yield {
                    "_op_type": "update",
                    "_index": hit["_index"],
                    "_id": hit["_id"],
                    "doc": doc,
                    "detect_noop": False,
                }

        if dry_run:
            n = sum(1 for _ in actions())
            self.stdout.write(
                self.style.WARNING(
                    f"Dry run: would promote {n} documents (indices={indices}, codes={codes or 'all'})"
                )
            )
            return

        success, failed = bulk(es, actions(), chunk_size=chunk_size, raise_on_error=False)
        failed_n = len(failed) if isinstance(failed, list) else int(failed or 0)
        self.stdout.write(
            self.style.SUCCESS(
                f"promote_evtx_ocsf_identity finished: {success} updates, {failed_n} failures "
                f"(indices={indices}, codes={codes or 'all'})"
            )
        )
        if failed_n:
            logger.warning("promote_evtx_ocsf_identity failures sample: %s", failed[:3])
