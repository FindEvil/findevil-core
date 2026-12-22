"""4104 script block reassembly (derive-then-query) per DEC-4104-001.

Shared group/concat core feeds both ES detection derived docs and FileVault recovery.
"""

from __future__ import annotations

import logging
import os
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from elasticsearch import helpers

from processor.parsers.document_id import hashed_document_id
from processor.parsers.evtx.evtx import INDEX_ALIAS

logger = logging.getLogger(__name__)


def compute_reassembled_doc_id(case_name: str, system_name: str, script_uid: str) -> str:
    return hashed_document_id(case_name, system_name, "reassembled-4104", script_uid)


def _fragment_sort_key(source: dict[str, Any]) -> int:
    unmapped = source.get("unmapped") or {}
    num = unmapped.get("message_number")
    if num is None:
        ed = unmapped.get("evtx_event_data") or {}
        num = ed.get("MessageNumber")
    if num is None:
        return 0
    try:
        return int(num)
    except (TypeError, ValueError):
        return 0


def _event_time_ms(source: dict[str, Any]) -> int | None:
    """Prefer OCSF time (ms); fall back to original_time / system_time."""
    time_ms = source.get("time")
    if time_ms is not None:
        try:
            return int(time_ms)
        except (TypeError, ValueError):
            pass
    meta = source.get("metadata") or {}
    for key in ("original_time",):
        raw = meta.get(key)
        if not raw:
            continue
        try:
            dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
            return int(dt.timestamp() * 1000)
        except (ValueError, TypeError, OSError):
            continue
    unmapped = source.get("unmapped") or {}
    sys_block = unmapped.get("evtx_system") or {}
    st = sys_block.get("system_time")
    if st:
        try:
            dt = datetime.fromisoformat(str(st).replace("Z", "+00:00"))
            return int(dt.timestamp() * 1000)
        except (ValueError, TypeError, OSError):
            pass
    return None


def _path_hint(source: dict[str, Any]) -> str | None:
    unmapped = source.get("unmapped") or {}
    ed = unmapped.get("evtx_event_data") or {}
    path = ed.get("Path") or unmapped.get("path")
    if path is None:
        return None
    text = str(path).strip()
    return text or None


def vault_filename_for_4104(path_hint: str | None, script_uid: str) -> str:
    """Display basename before sanitize: Path basename or {ScriptBlockId}.ps1."""
    if path_hint:
        base = os.path.basename(path_hint.replace("\\", "/").strip())
        if base:
            if not os.path.splitext(base)[1]:
                return f"{base}.ps1"
            return base
    safe_uid = "".join(c if c.isalnum() or c in "-_" else "_" for c in script_uid)[:120]
    return f"{safe_uid or 'script'}.ps1"


def _apply_forensic_timestamp(derived: dict[str, Any], time_ms: int | None) -> None:
    """
    Stamp @timestamp from the source event time — never ingest/now.

    Reassembled docs previously used datetime.now(), which made Search sort/filter
    show 2026 ingest dates for 2023 EVTX events.
    """
    if time_ms is None:
        return
    try:
        dt = datetime.fromtimestamp(int(time_ms) / 1000.0, tz=timezone.utc)
    except (ValueError, TypeError, OSError):
        return
    derived["time"] = int(time_ms)
    derived["@timestamp"] = dt.isoformat().replace("+00:00", "Z")
    meta = derived.setdefault("metadata", {})
    if not meta.get("original_time"):
        meta["original_time"] = derived["@timestamp"]
    unmapped = derived.setdefault("unmapped", {})
    if unmapped.get("time_status") in (None, "missing", "invalid"):
        unmapped["time_status"] = "ok"


@dataclass
class ReassembledScript:
    script_uid: str
    combined_text: str
    fragment_ids: list[str]
    earliest_time_ms: int | None
    reassembly_status: str
    path_hint: str | None
    message_total: int | None
    template: dict[str, Any] = field(default_factory=dict)


# One page of script fragments, not 5,000 full documents.
FRAGMENT_PAGE_SIZE = 200
# Only the fields reassembly reads. Script text is included once, not via the
# stored raw EventData blob.
FRAGMENT_SOURCE_FIELDS = [
    "script.uid",
    "script.script_content",
    "unmapped.script_block_id",
    "unmapped.message_number",
    "unmapped.message_total",
    "unmapped.evtx_event_data.ScriptBlockId",
    "unmapped.evtx_event_data.MessageNumber",
    "unmapped.evtx_event_data.MessageTotal",
    "unmapped.evtx_event_data.Path",
    "time",
    "metadata.original_time",
    "metadata.event_code",
    "@timestamp",
    "case_name",
    "system_name",
    "type",
]


def search_4104_fragment_hits(
    es,
    *,
    case_name: str,
    system_name: str,
    size: int = FRAGMENT_PAGE_SIZE,
) -> list[dict[str, Any]]:
    """Page non-reassembled 4104 hits with PIT + _shard_doc search_after and a narrow _source."""
    page_size = max(1, min(int(size), FRAGMENT_PAGE_SIZE))
    pit_id: str | None = None
    if hasattr(es, "open_point_in_time"):
        try:
            pit_resp = es.open_point_in_time(
                index=INDEX_ALIAS, keep_alive="2m", ignore_unavailable=True
            )
            if isinstance(pit_resp, dict) and isinstance(pit_resp.get("id"), str):
                pit_id = pit_resp["id"]
        except Exception as exc:
            if getattr(exc, "status_code", None) == 404 or "index_not_found_exception" in str(exc):
                return []
            logger.warning("4104 PIT open failed: %s", exc)
            return []

    search_after = None
    hits_out: list[dict[str, Any]] = []
    try:
        while True:
            query: dict[str, Any] = {
                "size": page_size,
                "_source": FRAGMENT_SOURCE_FIELDS,
                "sort": [{"time": "asc"}, {"_shard_doc": "asc"}],
                "query": {
                    "bool": {
                        "must": [
                            {"term": {"case_name": case_name}},
                            {"term": {"system_name": system_name}},
                            {"term": {"type": "evtx"}},
                            {"term": {"metadata.event_code": "4104"}},
                        ],
                        "must_not": [{"term": {"unmapped.reassembled": True}}],
                    }
                },
            }
            if pit_id is not None:
                query["pit"] = {"id": pit_id, "keep_alive": "2m"}
            if search_after is not None:
                query["search_after"] = search_after
            try:
                if pit_id is not None:
                    resp = es.search(body=query, timeout="30s")
                else:
                    resp = es.search(index=INDEX_ALIAS, body=query, timeout="30s")
            except Exception as exc:
                logger.warning("4104 fragment search failed: %s", exc)
                break
            if isinstance(resp, dict) and isinstance(resp.get("pit_id"), str):
                pit_id = resp["pit_id"]
            page = list((resp.get("hits") or {}).get("hits") or [])
            if not page:
                break
            hits_out.extend(page)
            if len(page) < page_size:
                break
            search_after = page[-1].get("sort")
            if not search_after:
                break
    finally:
        if pit_id is not None and hasattr(es, "close_point_in_time"):
            try:
                es.close_point_in_time(body={"id": pit_id})
            except Exception:
                pass
    return hits_out


def build_4104_reassemblies(hits: list[dict[str, Any]]) -> list[ReassembledScript]:
    """Group fragment hits by ScriptBlockId and concatenate script text in order."""
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for hit in hits:
        source = hit.get("_source") or {}
        script = source.get("script") or {}
        script_uid = script.get("uid") or (source.get("unmapped") or {}).get("script_block_id")
        if not script_uid:
            ed = (source.get("unmapped") or {}).get("evtx_event_data") or {}
            script_uid = ed.get("ScriptBlockId")
        if not script_uid:
            continue
        groups[str(script_uid)].append(hit)

    results: list[ReassembledScript] = []
    for script_uid, fragments in groups.items():
        fragments.sort(key=lambda h: _fragment_sort_key(h.get("_source") or {}))
        contents: list[str] = []
        fragment_ids: list[str] = []
        template = dict(fragments[0].get("_source") or {})
        message_total: int | None = None
        earliest_ms: int | None = None
        path_hint: str | None = None

        for frag in fragments:
            src = frag.get("_source") or {}
            frag_ms = _event_time_ms(src)
            if frag_ms is not None and (earliest_ms is None or frag_ms < earliest_ms):
                earliest_ms = frag_ms
            if path_hint is None:
                path_hint = _path_hint(src)

            unmapped = src.get("unmapped") or {}
            if message_total is None and unmapped.get("message_total") is not None:
                try:
                    message_total = int(unmapped["message_total"])
                except (TypeError, ValueError):
                    message_total = None
            if message_total is None:
                ed = unmapped.get("evtx_event_data") or {}
                if ed.get("MessageTotal") is not None:
                    try:
                        message_total = int(ed["MessageTotal"])
                    except (TypeError, ValueError):
                        message_total = None

            script = src.get("script") or {}
            text = script.get("script_content") or ""
            if not text:
                ed = unmapped.get("evtx_event_data") or {}
                text = ed.get("ScriptBlockText") or ""
            if text:
                contents.append(str(text))
            fragment_ids.append(str(frag.get("_id") or ""))

        combined = "".join(contents)
        if not combined:
            continue

        status = "complete"
        if message_total is not None and len(fragments) != message_total:
            status = "partial"

        results.append(
            ReassembledScript(
                script_uid=script_uid,
                combined_text=combined,
                fragment_ids=[fid for fid in fragment_ids if fid],
                earliest_time_ms=earliest_ms,
                reassembly_status=status,
                path_hint=path_hint,
                message_total=message_total,
                template=template,
            )
        )
    return results


def derived_es_doc_from_reassembly(
    item: ReassembledScript,
    *,
    case_name: str,
    system_name: str,
) -> tuple[str, dict[str, Any]]:
    """Build stable _id and derived EVTX _source for detection indexing."""
    doc_id = compute_reassembled_doc_id(case_name, system_name, item.script_uid)
    derived = dict(item.template)
    derived["script"] = {
        **(derived.get("script") or {}),
        "uid": item.script_uid,
        "script_content": item.combined_text,
    }
    unmapped = {
        **(derived.get("unmapped") or {}),
        "reassembled": True,
        "reassembly_status": item.reassembly_status,
        "source_fragment_ids": item.fragment_ids,
        "script_block_id": item.script_uid,
    }
    ed = dict(unmapped.get("evtx_event_data") or {})
    ed["ScriptBlockText"] = item.combined_text
    if item.message_total is not None:
        ed["MessageTotal"] = item.message_total
        ed["MessageNumber"] = 1
    if item.path_hint and not ed.get("Path"):
        ed["Path"] = item.path_hint
    unmapped["evtx_event_data"] = ed
    derived["unmapped"] = unmapped
    derived["case_name"] = case_name
    derived["system_name"] = system_name
    derived["type"] = "evtx"
    derived["class_uid"] = 1009
    derived["type_uid"] = 100901
    _apply_forensic_timestamp(derived, item.earliest_time_ms)
    return doc_id, derived


def filevault_metadata_for_4104(
    item: ReassembledScript,
    *,
    case_name: str,
    system_name: str,
) -> dict[str, Any]:
    """Provenance metadata stored on FileVaultFile for Search deep-links."""
    doc_id = compute_reassembled_doc_id(case_name, system_name, item.script_uid)
    meta: dict[str, Any] = {
        "script_block_id": item.script_uid,
        "reassembly_status": item.reassembly_status,
        "reassembled_doc_id": doc_id,
        "index": INDEX_ALIAS,
        "source_fragment_ids": item.fragment_ids,
    }
    if item.path_hint:
        meta["path"] = item.path_hint
    if item.earliest_time_ms is not None:
        try:
            dt = datetime.fromtimestamp(item.earliest_time_ms / 1000.0, tz=timezone.utc)
            iso = dt.isoformat().replace("+00:00", "Z")
            meta["event_time"] = iso
            meta["original_time"] = iso
        except (ValueError, TypeError, OSError):
            pass
    return meta


def reassemble_4104_fragments(
    es,
    *,
    case_name: str,
    system_name: str,
) -> int:
    """
    Query 4104 fragments, group by script.uid, emit derived reassembled docs to evtx index.
    Returns count of reassembled documents written.
    """
    hits = search_4104_fragment_hits(es, case_name=case_name, system_name=system_name)
    items = build_4104_reassemblies(hits)
    actions: list[dict[str, Any]] = []
    for item in items:
        doc_id, derived = derived_es_doc_from_reassembly(
            item, case_name=case_name, system_name=system_name
        )
        actions.append({"_index": INDEX_ALIAS, "_id": doc_id, "_source": derived})

    if not actions:
        return 0

    success, _ = helpers.bulk(es, actions, raise_on_error=False)
    if success:
        from processor.parsers.es_index_settings import refresh_es_indices

        refresh_es_indices(es, [INDEX_ALIAS])
    logger.info(
        "4104 reassembly wrote %s derived docs for %s/%s",
        success,
        case_name,
        system_name,
    )
    return int(success)
