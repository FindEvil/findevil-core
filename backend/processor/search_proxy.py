"""
Authenticated proxy for browser search/update operations against Elasticsearch.

Avoids exposing /api/elasticsearch/* through Next.js (edge WAFs may block ES-shaped paths/bodies).
"""

from __future__ import annotations

import logging
import re
from typing import Any

from elasticsearch import Elasticsearch, helpers
from elasticsearch.exceptions import ElasticsearchException, RequestError, TransportError
from rest_framework import status
from rest_framework.decorators import api_view
from rest_framework.response import Response

from processor.parsers.base_parser import elasticsearch_client_from_settings
from processor.parsers.es_readiness_cache import is_es_ready_cached, mark_es_ready
from processor.tenant_es import get_allowed_case_names, scope_search_body_for_user
from processor.tenant_permissions import (
    ORGANIZATION_FORBIDDEN_BODY,
    check_tenant_assigned,
    is_staff_user,
)

logger = logging.getLogger(__name__)

# Analyst pages are at most 200 hits and stay inside the default result window.
MAX_SEARCH_SIZE = 200
MAX_RESULT_WINDOW = 10_000
MAX_AGG_SIZE = 200
MAX_ESQL_LIMIT = 200
MAX_BULK_UPDATE_ITEMS = 200
_ESQL_LIMIT_RE = re.compile(r"(?i)\|\s*limit\s+(\d+)")
_AGG_WITH_SIZE = frozenset(
    {"terms", "composite", "significant_terms", "rare_terms", "sampler", "diversified_sampler"}
)

# Index pattern: comma-separated names, wildcard, or single segment (no path traversal).
_INDICES_PATTERN = re.compile(r"^[\w*.,-]+$")
_INDEX_SINGLE_PATTERN = re.compile(r"^[\w.*-]+$")
_TENANT_SCOPING_DOC_FIELDS = frozenset({"case_name"})
_TENANT_PATCHABLE_DOC_FIELDS = frozenset({"tags"})
# Analyst triage tags (m/s/g). Indices with dynamic:false (e.g. evtx-v2) ignore
# unmapped fields for search unless we declare them explicitly.
_TAGS_KEYWORD_MAPPING = {"properties": {"tags": {"type": "keyword"}}}


def ensure_document_tags_mapping(es: Elasticsearch, index: str) -> bool:
    """
    Ensure ``tags`` is mapped so triage patches are searchable.

    Returns True when a mapping PUT was attempted (field was missing).
    No-ops when ``tags`` already exists (any type — e.g. MFT text+keyword).
    """
    idx = (index or "").strip()
    if not idx:
        return False
    if is_es_ready_cached(es, "tags_mapping", idx):
        return False
    try:
        mapping = es.indices.get_mapping(index=idx)
    except Exception:
        logger.debug("ensure_document_tags_mapping get_mapping failed index=%s", idx, exc_info=True)
        return False

    # Alias may resolve to multiple concrete indices.
    concrete_missing: list[str] = []
    for concrete, body in (mapping or {}).items():
        props = ((body or {}).get("mappings") or {}).get("properties") or {}
        if "tags" not in props:
            concrete_missing.append(concrete)

    if not concrete_missing:
        mark_es_ready(es, "tags_mapping", idx)
        return False

    all_updated = True
    for concrete in concrete_missing:
        try:
            es.indices.put_mapping(index=concrete, body=_TAGS_KEYWORD_MAPPING)
            logger.info("Added tags keyword mapping on index=%s", concrete)
        except Exception:
            all_updated = False
            logger.warning("Failed to add tags mapping on index=%s", concrete, exc_info=True)
    if all_updated:
        mark_es_ready(es, "tags_mapping", idx)
    return True


def _contains_global_aggregation(obj: Any) -> bool:
    """Return True when the DSL includes a global aggregation bucket."""

    def walk(node: Any) -> bool:
        if isinstance(node, dict):
            if "global" in node:
                return True
            return any(walk(value) for value in node.values())
        if isinstance(node, list):
            return any(walk(item) for item in node)
        return False

    return walk(obj)


def _normalize_es_response(raw: Any) -> Any:
    if hasattr(raw, "body"):
        return raw.body
    if isinstance(raw, dict):
        return raw
    try:
        return dict(raw)
    except (TypeError, ValueError):
        return raw


def _validate_indices(indices: str | None) -> tuple[str | None, Response | None]:
    if indices is None:
        return None, None
    s = indices.strip()
    if not s or s == "*":
        return None, None
    if len(s) > 512 or not _INDICES_PATTERN.match(s):
        return None, Response(
            {"error": "invalid indices pattern"},
            status=status.HTTP_400_BAD_REQUEST,
        )
    return s, None


def _validate_index_name(index: str) -> Response | None:
    if not index or not isinstance(index, str):
        return Response({"error": "index is required"}, status=status.HTTP_400_BAD_REQUEST)
    s = index.strip()
    if len(s) > 255 or not _INDEX_SINGLE_PATTERN.match(s):
        return Response({"error": "invalid index"}, status=status.HTTP_400_BAD_REQUEST)
    return None  # valid


def _patches_tenant_scoping_field(doc: dict[str, Any]) -> bool:
    """Return True when a partial update tries to modify tenant boundary fields."""
    for key in doc:
        if key in _TENANT_SCOPING_DOC_FIELDS:
            return True
        if any(key.startswith(f"{field}.") for field in _TENANT_SCOPING_DOC_FIELDS):
            return True
    return False


def _aggregation_too_large(node: Any) -> str | None:
    if isinstance(node, dict):
        for key, value in node.items():
            if key in _AGG_WITH_SIZE and isinstance(value, dict) and value.get("size") is not None:
                try:
                    if int(value["size"]) > MAX_AGG_SIZE:
                        return (
                            f"Aggregation size must be {MAX_AGG_SIZE} or less. "
                            "Narrow the query instead of asking for every bucket."
                        )
                except (TypeError, ValueError):
                    return "Aggregation size must be an integer."
            found = _aggregation_too_large(value)
            if found:
                return found
    elif isinstance(node, list):
        for item in node:
            found = _aggregation_too_large(item)
            if found:
                return found
    return None


def search_body_limit_error(body: dict[str, Any]) -> str | None:
    """Return a plain-language error when a search would pull too much into memory."""
    try:
        size = int(body.get("size", 10))
        from_offset = int(body.get("from") or 0)
    except (TypeError, ValueError):
        return "size and from must be whole numbers."
    if size < 0 or from_offset < 0:
        return "size and from must be zero or greater."
    if size > MAX_SEARCH_SIZE:
        return f"size must be {MAX_SEARCH_SIZE} or less."
    if from_offset + size > MAX_RESULT_WINDOW:
        return (
            f"from + size must be {MAX_RESULT_WINDOW} or less. "
            "Use search_after to read past the first 10,000 hits."
        )
    return _aggregation_too_large(body.get("aggs") or body.get("aggregations"))


def enforce_esql_limit(query: str, limit: int = MAX_ESQL_LIMIT) -> tuple[str | None, str | None]:
    """Add a LIMIT when missing. Reject a LIMIT above the cap."""
    cap = max(1, int(limit))
    match = _ESQL_LIMIT_RE.search(query)
    if match is None:
        return query.rstrip() + f" | LIMIT {cap}", None
    current = int(match.group(1))
    if current > cap:
        return None, f"ES|QL LIMIT must be {cap} or less."
    return query, None


def _disallowed_tenant_patch_fields(doc: dict[str, Any]) -> set[str]:
    """Return doc keys tenants are not allowed to patch via search_update."""
    return {key for key in doc if key not in _TENANT_PATCHABLE_DOC_FIELDS}


@api_view(["POST"])
def search_dsl(request):
    """
    Run a search request body against ES (cluster-wide or specific indices).

    Body: { "indices": optional str (comma-separated or "*"), "body": { ... ES DSL ... } }
    """
    indices_raw = request.data.get("indices")
    body = request.data.get("body")

    if body is None or not isinstance(body, dict):
        return Response(
            {"error": "body must be a JSON object"},
            status=status.HTTP_400_BAD_REQUEST,
        )
    if indices_raw is not None and not isinstance(indices_raw, str):
        return Response(
            {"error": "indices must be a string or omitted"},
            status=status.HTTP_400_BAD_REQUEST,
        )

    indices, err = _validate_indices(indices_raw if isinstance(indices_raw, str) else None)
    if err:
        return err

    limit_error = search_body_limit_error(body)
    if limit_error:
        return Response({"error": limit_error}, status=status.HTTP_400_BAD_REQUEST)

    scoped_body, tenant_err = scope_search_body_for_user(request, body, "search_dsl")
    if tenant_err is not None:
        return tenant_err
    body = scoped_body

    if not is_staff_user(request.user) and _contains_global_aggregation(body):
        return Response(
            ORGANIZATION_FORBIDDEN_BODY,
            status=status.HTTP_403_FORBIDDEN,
        )

    es: Elasticsearch = elasticsearch_client_from_settings()
    # Lowercase "true": urllib.urlencode(bool) yields "True", which ES 8 rejects for these params.
    params = {"ignore_unavailable": "true", "allow_no_indices": "true", "timeout": "25s"}
    search_kwargs: dict[str, Any] = {"body": body, "params": params}
    if indices:
        search_kwargs["index"] = indices

    try:
        raw = es.search(**search_kwargs)
        return Response(_normalize_es_response(raw))
    except RequestError as e:
        info = getattr(e, "info", None) or {"error": str(e)}
        code = getattr(e, "status_code", None) or status.HTTP_400_BAD_REQUEST
        return Response(info, status=code)
    except TransportError as e:
        logger.warning("Elasticsearch transport error in search_dsl: %s", e)
        info = getattr(e, "info", None) or {"error": str(e)}
        code = getattr(e, "status_code", None) or status.HTTP_502_BAD_GATEWAY
        return Response(info, status=code)
    except ElasticsearchException as e:
        logger.exception("Elasticsearch error in search_dsl")
        return Response({"error": str(e)}, status=status.HTTP_502_BAD_GATEWAY)


@api_view(["POST"])
def search_esql(request):
    """Forward ES|QL to Elasticsearch POST /_query."""
    if denied := check_tenant_assigned(request, "search_esql"):
        return denied
    if not is_staff_user(request.user):
        return Response(ORGANIZATION_FORBIDDEN_BODY, status=status.HTTP_403_FORBIDDEN)

    query = request.data.get("query")
    if query is None or not isinstance(query, str):
        return Response(
            {"error": "query must be a non-empty string"},
            status=status.HTTP_400_BAD_REQUEST,
        )
    trimmed = query.strip()
    if not trimmed:
        return Response(
            {"error": "query must be a non-empty string"},
            status=status.HTTP_400_BAD_REQUEST,
        )
    trimmed, limit_error = enforce_esql_limit(trimmed)
    if limit_error or trimmed is None:
        return Response({"error": limit_error}, status=status.HTTP_400_BAD_REQUEST)

    es: Elasticsearch = elasticsearch_client_from_settings()
    try:
        data = es.transport.perform_request(
            "POST",
            "/_query",
            body={"query": trimmed},
            headers={"Content-Type": "application/json"},
        )
        return Response(data)
    except RequestError as e:
        info = getattr(e, "info", None) or {"error": str(e)}
        code = getattr(e, "status_code", None) or status.HTTP_400_BAD_REQUEST
        return Response(info, status=code)
    except TransportError as e:
        logger.warning("Elasticsearch transport error in search_esql: %s", e)
        info = getattr(e, "info", None) or {"error": str(e)}
        code = getattr(e, "status_code", None) or status.HTTP_502_BAD_GATEWAY
        return Response(info, status=code)
    except ElasticsearchException as e:
        logger.exception("Elasticsearch error in search_esql")
        return Response({"error": str(e)}, status=status.HTTP_502_BAD_GATEWAY)


@api_view(["POST"])
def search_update(request):
    """Partial document update (e.g. triage tags). Body: index, id, doc."""
    if denied := check_tenant_assigned(request, "search_update"):
        return denied

    index = request.data.get("index")
    doc_id = request.data.get("id")
    doc = request.data.get("doc")

    err = (
        _validate_index_name(index)
        if isinstance(index, str)
        else Response({"error": "index is required"}, status=status.HTTP_400_BAD_REQUEST)
    )
    if err:
        return err

    if doc_id is None:
        return Response({"error": "id is required"}, status=status.HTTP_400_BAD_REQUEST)
    doc_id_str = str(doc_id).strip()
    if not doc_id_str:
        return Response({"error": "id is required"}, status=status.HTTP_400_BAD_REQUEST)
    if doc is None or not isinstance(doc, dict):
        return Response(
            {"error": "doc must be a JSON object"},
            status=status.HTTP_400_BAD_REQUEST,
        )

    allowed = get_allowed_case_names(request.user)
    if allowed is not None:
        if not allowed:
            return Response(ORGANIZATION_FORBIDDEN_BODY, status=status.HTTP_403_FORBIDDEN)
        if _patches_tenant_scoping_field(doc):
            return Response(ORGANIZATION_FORBIDDEN_BODY, status=status.HTTP_403_FORBIDDEN)
        disallowed = _disallowed_tenant_patch_fields(doc)
        if disallowed:
            return Response(
                {
                    "error": "Only triage tags may be updated.",
                    "disallowed_fields": sorted(disallowed),
                },
                status=status.HTTP_403_FORBIDDEN,
            )

    es: Elasticsearch = elasticsearch_client_from_settings()
    if allowed is not None:
        try:
            existing = es.get(index=index.strip(), id=doc_id_str)
            source = existing.get("_source") or {}
            doc_case_name = source.get("case_name")
            if doc_case_name not in allowed:
                return Response(ORGANIZATION_FORBIDDEN_BODY, status=status.HTTP_403_FORBIDDEN)
        except Exception as e:
            logger.warning("search_update pre-check failed for %s/%s: %s", index, doc_id_str, e)
            return Response({"error": "Document not found"}, status=status.HTTP_404_NOT_FOUND)

    try:
        # dynamic:false indices (EVTX) store unknown fields in _source only — UI shows
        # the badge but term/tags filters miss until the field is mapped + reindexed.
        if "tags" in doc:
            ensure_document_tags_mapping(es, index.strip())

        # Tag filters should see the write immediately even with a 30s refresh_interval.
        refresh = "true" if "tags" in doc else "false"
        raw = es.update(
            index=index.strip(),
            id=doc_id_str,
            body={"doc": doc, "detect_noop": False} if "tags" in doc else {"doc": doc},
            params={"refresh": refresh},
        )
        return Response(_normalize_es_response(raw))
    except RequestError as e:
        info = getattr(e, "info", None) or {"error": str(e)}
        code = getattr(e, "status_code", None) or status.HTTP_400_BAD_REQUEST
        return Response(info, status=code)
    except TransportError as e:
        logger.warning("Elasticsearch transport error in search_update: %s", e)
        info = getattr(e, "info", None) or {"error": str(e)}
        code = getattr(e, "status_code", None) or status.HTTP_502_BAD_GATEWAY
        return Response(info, status=code)
    except ElasticsearchException as e:
        logger.exception("Elasticsearch error in search_update")
        return Response({"error": str(e)}, status=status.HTTP_502_BAD_GATEWAY)


@api_view(["POST"])
def search_bulk_update(request):
    """Bulk partial document update (e.g. multi-row triage tags). Body: { updates: [{index, id, doc}] }."""
    if denied := check_tenant_assigned(request, "search_bulk_update"):
        return denied

    raw_updates = request.data.get("updates")
    if not isinstance(raw_updates, list) or not raw_updates:
        return Response(
            {"error": "updates must be a non-empty list"},
            status=status.HTTP_400_BAD_REQUEST,
        )
    if len(raw_updates) > MAX_BULK_UPDATE_ITEMS:
        return Response(
            {"error": f"updates must contain at most {MAX_BULK_UPDATE_ITEMS} items"},
            status=status.HTTP_400_BAD_REQUEST,
        )

    allowed = get_allowed_case_names(request.user)
    if allowed is not None and not allowed:
        return Response(ORGANIZATION_FORBIDDEN_BODY, status=status.HTTP_403_FORBIDDEN)

    normalized: list[dict[str, Any]] = []
    for entry in raw_updates:
        if not isinstance(entry, dict):
            return Response(
                {"error": "each update item must be an object"},
                status=status.HTTP_400_BAD_REQUEST,
            )
        index = entry.get("index")
        doc_id = entry.get("id")
        doc = entry.get("doc")

        err = (
            _validate_index_name(index)
            if isinstance(index, str)
            else Response({"error": "index is required"}, status=status.HTTP_400_BAD_REQUEST)
        )
        if err:
            return err

        if doc_id is None or not str(doc_id).strip():
            return Response({"error": "id is required"}, status=status.HTTP_400_BAD_REQUEST)
        if doc is None or not isinstance(doc, dict):
            return Response(
                {"error": "doc must be a JSON object"},
                status=status.HTTP_400_BAD_REQUEST,
            )

        if allowed is not None:
            if _patches_tenant_scoping_field(doc):
                return Response(ORGANIZATION_FORBIDDEN_BODY, status=status.HTTP_403_FORBIDDEN)
            disallowed = _disallowed_tenant_patch_fields(doc)
            if disallowed:
                return Response(
                    {
                        "error": "Only triage tags may be updated.",
                        "disallowed_fields": sorted(disallowed),
                    },
                    status=status.HTTP_403_FORBIDDEN,
                )

        normalized.append(
            {
                "index": index.strip(),
                "id": str(doc_id).strip(),
                "doc": doc,
            }
        )

    es: Elasticsearch = elasticsearch_client_from_settings()
    if allowed is not None:
        try:
            mget_resp = es.mget(
                body={
                    "docs": [{"_index": item["index"], "_id": item["id"]} for item in normalized]
                },
                _source=["case_name"],
            )
        except Exception as e:
            logger.warning("search_bulk_update pre-check failed: %s", e)
            return Response({"error": "Document lookup failed"}, status=status.HTTP_502_BAD_GATEWAY)
        docs = (mget_resp or {}).get("docs") or []
        if len(docs) != len(normalized):
            return Response({"error": "Document not found"}, status=status.HTTP_404_NOT_FOUND)
        for doc_resp in docs:
            if not doc_resp.get("found"):
                return Response({"error": "Document not found"}, status=status.HTTP_404_NOT_FOUND)
            source = doc_resp.get("_source") or {}
            if source.get("case_name") not in allowed:
                return Response(ORGANIZATION_FORBIDDEN_BODY, status=status.HTTP_403_FORBIDDEN)

    try:
        tag_indices = sorted({item["index"] for item in normalized if "tags" in item["doc"]})
        for idx in tag_indices:
            ensure_document_tags_mapping(es, idx)

        bulk_actions = [
            {
                "_op_type": "update",
                "_index": item["index"],
                "_id": item["id"],
                "doc": item["doc"],
                **({"detect_noop": False} if "tags" in item["doc"] else {}),
            }
            for item in normalized
        ]
        success, errors = helpers.bulk(
            es,
            bulk_actions,
            raise_on_error=False,
            stats_only=False,
        )
        failed_count = errors if isinstance(errors, int) else len(errors or [])

        if tag_indices:
            try:
                es.indices.refresh(
                    index=",".join(tag_indices),
                    ignore_unavailable=True,
                    allow_no_indices=True,
                )
            except Exception:
                logger.warning(
                    "search_bulk_update refresh failed for indices=%s",
                    ",".join(tag_indices),
                    exc_info=True,
                )

        return Response({"updated": int(success), "failed": int(failed_count)})
    except RequestError as e:
        info = getattr(e, "info", None) or {"error": str(e)}
        code = getattr(e, "status_code", None) or status.HTTP_400_BAD_REQUEST
        return Response(info, status=code)
    except TransportError as e:
        logger.warning("Elasticsearch transport error in search_bulk_update: %s", e)
        info = getattr(e, "info", None) or {"error": str(e)}
        code = getattr(e, "status_code", None) or status.HTTP_502_BAD_GATEWAY
        return Response(info, status=code)
    except ElasticsearchException as e:
        logger.exception("Elasticsearch error in search_bulk_update")
        return Response({"error": str(e)}, status=status.HTTP_502_BAD_GATEWAY)
