"""Splunk-like full-text field: serialize document JSON for classic search."""

from __future__ import annotations

import json
from typing import Any

from .document_id import ensure_deterministic_action_id

# Cap the catch-all blob. The wildcard subfield indexes every byte of this
# string, so 8 KiB keeps classic substring search and drops the long tail.
SEARCH_BLOB_MAX_BYTES = 8192


def finalize_bulk_actions(actions: list[dict[str, Any]]) -> None:
    """Attach search_blob and deterministic _id to every bulk action _source (mutates in place)."""
    for action in actions:
        src = action.get("_source")
        if isinstance(src, dict):
            attach_search_blob(src)
        ensure_deterministic_action_id(action)


def merge_search_blob_mapping(mapping: dict[str, Any]) -> dict[str, Any]:
    """Ensure mappings.properties.search_blob exists (mutates mapping)."""
    props = mapping.setdefault("mappings", {}).setdefault("properties", {})
    current = props.get("search_blob")
    desired = search_blob_mapping_property()
    if not isinstance(current, dict):
        props["search_blob"] = desired
        return mapping
    fields = current.setdefault("fields", {})
    wildcard = (desired.get("fields") or {}).get("wildcard")
    if wildcard and "wildcard" not in fields:
        fields["wildcard"] = wildcard
    current.setdefault("type", "text")
    return mapping


def _dedupe_payload_for_search_blob(doc: dict[str, Any]) -> dict[str, Any]:
    """Build search_blob input, omitting duplicate EVTX/IIS payloads without touching MFT."""
    doc_type = doc.get("type")
    if doc_type not in ("evtx", "iis"):
        return {k: v for k, v in doc.items() if k != "search_blob"}

    payload: dict[str, Any] = {}
    deferred_raw_data = None
    has_raw_data = False

    for k, v in doc.items():
        if k == "search_blob":
            continue
        if k == "raw_data":
            has_raw_data = True
            deferred_raw_data = v
            continue
        payload[k] = v

    unmapped = payload.get("unmapped")
    if doc_type == "evtx" and isinstance(unmapped, dict) and "evtx_event_data" in unmapped:
        if payload.get("event_data"):
            copied_unmapped = dict(unmapped)
            copied_unmapped.pop("evtx_event_data", None)
            payload["unmapped"] = copied_unmapped

    if doc_type == "iis" and isinstance(unmapped, dict) and isinstance(unmapped.get("iis"), dict):
        iis_meta = unmapped["iis"]
        http_req = payload.get("http_request")
        req_ua = http_req.get("user_agent") if isinstance(http_req, dict) else None
        if req_ua and iis_meta.get("user_agent_raw") == req_ua:
            copied_unmapped = dict(unmapped)
            copied_iis = dict(iis_meta)
            copied_iis.pop("user_agent_raw", None)
            copied_unmapped["iis"] = copied_iis
            payload["unmapped"] = copied_unmapped

    if has_raw_data:
        payload["raw_data"] = deferred_raw_data

    return payload


def build_search_blob(doc: dict[str, Any]) -> str:
    """Serialize document values to a single searchable string (excludes prior search_blob).

    The FE ``fe-mft -o ocsf-bulk`` path duplicates this logic in Rust —
    see ``experiments/rust-parsers/fe-mft/src/bulk_stream.rs`` (and
    ``DEFAULT_SEARCH_BLOB_MAX_BYTES`` there) — so MFT documents can skip the
    Python dumps/loads hop. Cap and UTF-8 character-boundary cut semantics must
    stay aligned; the action-parity harness asserts byte equality on
    public/synthetic samples.
    """
    payload = _dedupe_payload_for_search_blob(doc)
    try:
        text = json.dumps(payload, default=str, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError):
        text = str(payload)
    raw = text.encode("utf-8")
    if len(raw) <= SEARCH_BLOB_MAX_BYTES:
        return text
    return raw[:SEARCH_BLOB_MAX_BYTES].decode("utf-8", errors="ignore")


def attach_search_blob(doc: dict[str, Any]) -> dict[str, Any]:
    """Mutate doc in place: set top-level search_blob for Elasticsearch indexing."""
    doc["search_blob"] = build_search_blob(doc)
    return doc


def search_blob_mapping_property() -> dict[str, Any]:
    """Elasticsearch mapping fragment for the search_blob field."""
    return {
        "type": "text",
        "fields": {
            # Literal substring (Splunk-like classic search). Existing docs need
            # an update/reindex before this subfield is populated.
            "wildcard": {"type": "wildcard", "ignore_above": SEARCH_BLOB_MAX_BYTES},
        },
    }
