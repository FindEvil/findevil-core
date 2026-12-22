"""Deterministic Elasticsearch document IDs for parsed Artifacts.

Elasticsearch rejects ``_id`` values longer than 512 bytes. Concatenating
URLs, command lines, or registry paths into ``_id`` fails the whole bulk
index. Hash the identity tuple the same way EVTX already does.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

ES_ID_MAX_BYTES = 512
_NON_IDENTITY_SOURCE_KEYS = frozenset({"search_blob", "tags", "ingested_at", "parsed_at"})


def hashed_document_id(*parts: Any) -> str:
    """Return a stable 64-character hex SHA-256 of ``|``-joined identity parts.

    Uses ``str(part)`` so ``None`` hashes the same as the previous f-string payloads.
    """
    payload = "|".join(str(part) for part in parts)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def ensure_deterministic_action_id(action: dict[str, Any]) -> dict[str, Any]:
    """Assign a deterministic ``_id`` when missing so re-parses never orphan Postgres tags/notes."""
    if not isinstance(action, dict) or action.get("_id"):
        return action
    source = action.get("_source")
    if isinstance(source, dict):
        identity_payload = {k: v for k, v in source.items() if k not in _NON_IDENTITY_SOURCE_KEYS}
        canonical = json.dumps(
            identity_payload,
            sort_keys=True,
            default=str,
            ensure_ascii=False,
            separators=(",", ":"),
        )
        action["_id"] = hashed_document_id(action.get("_index") or "", canonical)
    return action
