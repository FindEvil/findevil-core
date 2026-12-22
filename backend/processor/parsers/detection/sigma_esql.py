"""Compile platform-pack Sigma YAML to ES|QL (no Elasticsearch)."""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from typing import Any

import yaml
from sigma.backends.elasticsearch.elasticsearch_esql import ESQLBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError

from processor.parsers.base_parser import elasticsearch_client_from_settings
from processor.parsers.detection.sigma_engine import MAX_RULE_CONTENT_BYTES
from processor.parsers.detection.sigma_rule_tier import strip_autorun_metadata_tags_for_compile
from processor.parsers.ocsf import ocsf_pipeline

logger = logging.getLogger(__name__)

PLATFORM_PACK_SOURCE_REPO = "https://find-evil.app/pack/platform"

# Hand-maintained Log source catalog. CI equality with PRODUCT_ARTIFACT_INDICES
# is the onboarding gate — do not generate this from ocsf_catalog.yaml.
_LOG_SOURCE_LABELS: dict[str, str] = {
    "evtx": "Windows event logs (EVTX)",
    "mft": "MFT",
    "usnjrnl": "USN Journal",
    "registry": "Registry hive parser",
    "defender": "Defender MPLog",
    "powershell": "PowerShell Console History",
    "useraccesslogging": "User Access Logging",
    "prefetch": "Prefetch",
    "shellbags": "Shellbags",
    "lnk": "LNK",
    "logfile": "NTFS LogFile",
    "browser_activity": "Browser activity",
    "activities_cache": "Activities cache",
    "amcache": "Amcache",
    "shimcache": "ShimCache",
    "srum": "SRUM",
    "jumplist": "Jump Lists",
    "mpenginedb": "Defender MpEngineDb",
    "memory": "Memory (live connections)",
    "iis": "IIS web server logs",
}

_COMPILE_INDEX_ALIASES: dict[str, str] = {
    "ual": "useraccesslogging",
    "eventlog": "evtx",
}


def _ordered_log_sources() -> tuple[dict[str, str], ...]:
    others = sorted(
        (name for name in _LOG_SOURCE_LABELS if name != "evtx"),
        key=lambda name: _LOG_SOURCE_LABELS[name].casefold(),
    )
    rows = [{"id": index, "label": _LOG_SOURCE_LABELS[index], "index": index} for index in others]
    rows.append({"id": "evtx", "label": _LOG_SOURCE_LABELS["evtx"], "index": "evtx"})
    return tuple(rows)


LOG_SOURCES: tuple[dict[str, str], ...] = _ordered_log_sources()

LOG_SOURCE_SIGMA: dict[str, dict[str, str]] = {
    source_id: {"product": "windows", "category": source_id} for source_id in _LOG_SOURCE_LABELS
}

_ALLOWED_INDEXES = frozenset(row["index"] for row in LOG_SOURCES)
_FROM_RE = re.compile(r"(?is)^\s*from\s+(\S+)")
_FORBIDDEN_FROM = frozenset({"*", "_all"})
_DATE_TRUNC_UNIT = re.compile(
    r"date_trunc\((\d+)(seconds|minutes|hours|days|weeks|months|years)\b",
    re.IGNORECASE,
)
_STATS_RE = re.compile(r"(?i)\|\s*stats\s+")
_SORT_RE = re.compile(r"(?i)\|\s*sort\s+")
_TIMEBUCKET_EVAL_RE = re.compile(r"\|\s*eval timebucket=date_trunc\([^)]+\)\s*", re.IGNORECASE)
_STATS_LINE = re.compile(r"\|\s*stats event_count=count\(\)[^|]*", re.IGNORECASE)
_EVENT_COUNT_WHERE = re.compile(r"\|\s*where event_count\s*>=", re.IGNORECASE)
_COMPACT_SUFFIX_MINUTES = 120


def _collapse_empty_esql_pipes(esql: str) -> str:
    """pySigma + rewrites can leave '| | stats'; ES|QL treats that as a bare '|'."""
    previous = None
    while previous != esql:
        previous = esql
        esql = re.sub(r"\|\s*\|", "|", esql)
    return esql


def _enrich_filename_extension_stats(esql: str) -> str:
    """Collapse file.name event_count correlations to one row per last suffix.

    Windows CBS extras (mum/cat) span years. A ransom extra-ext is compact, so
    keep suffixes whose first→last Update time is within a couple of hours.
    """
    if "file.name" not in esql:
        return esql
    esql = _TIMEBUCKET_EVAL_RE.sub(" ", esql)
    esql = _collapse_empty_esql_pipes(esql)
    if "last_ext" not in esql:
        esql = re.sub(
            r"(\|\s*stats\s+)",
            r'| eval last_ext = mv_last(split(file.name, ".")) \1',
            esql,
            count=1,
            flags=re.IGNORECASE,
        )
    esql = _STATS_LINE.sub(
        "| stats event_count=count(), "
        "first_seen=min(@timestamp), last_seen=max(@timestamp) "
        "by last_ext, system_name ",
        esql,
        count=1,
    )
    if "duration_min" not in esql and _EVENT_COUNT_WHERE.search(esql):
        esql = _EVENT_COUNT_WHERE.sub(
            '| eval duration_min = date_diff("minutes", first_seen, last_seen) '
            f"| where duration_min <= {_COMPACT_SUFFIX_MINUTES} | where event_count >=",
            esql,
            count=1,
        )
    return _collapse_empty_esql_pipes(esql)


def _load_sigma_docs(content: str) -> tuple[list[dict[str, Any]], list[str]]:
    try:
        loaded = list(yaml.safe_load_all(content))
    except yaml.YAMLError as exc:
        return [], [f"Invalid YAML: {exc}"]
    docs = [doc for doc in loaded if doc is not None]
    if not docs:
        return [], ["Sigma content is empty"]
    if any(not isinstance(doc, dict) for doc in docs):
        return [], ["Sigma content must be a mapping"]
    return docs, []


def _dump_sigma_docs(docs: list[dict[str, Any]]) -> str:
    return "---\n".join(yaml.safe_dump(doc, sort_keys=False).rstrip() + "\n" for doc in docs)


def _logsource_from_docs(docs: list[dict[str, Any]]) -> dict[str, Any]:
    for data in docs:
        logsource = data.get("logsource")
        if isinstance(logsource, dict) and "detection" in data:
            return logsource
    for data in docs:
        logsource = data.get("logsource")
        if isinstance(logsource, dict):
            return logsource
    return {}


def _title_description_from_docs(docs: list[dict[str, Any]]) -> tuple[str | None, str | None]:
    primary = next((doc for doc in docs if isinstance(doc.get("correlation"), dict)), None)
    if primary is None:
        primary = docs[0]
    title = str(primary.get("title") or "") or None
    description = str(primary.get("description") or "") or None
    return title, description


def _prefer_correlation_esql(queries: list[Any]) -> str:
    texts = [str(query) for query in queries]
    for text in texts:
        if _STATS_RE.search(text):
            return text
    return texts[0]


def _normalize_date_trunc(esql: str) -> str:
    """pySigma emits date_trunc(10seconds); ES|QL wants date_trunc(10 seconds)."""
    return _DATE_TRUNC_UNIT.sub(lambda match: f"date_trunc({match.group(1)} {match.group(2)}", esql)


def _jsonable(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    return str(value)


@dataclass
class CompileResult:
    valid: bool
    errors: list[str]
    esql: str | None
    index: str | None
    logsource: dict[str, Any] | None
    title: str | None = None
    description: str | None = None
    content: str = ""


def list_log_sources() -> list[dict[str, str]]:
    return [dict(row) for row in LOG_SOURCES]


def is_platform_pack_repo(source_repo: str | None) -> bool:
    return (source_repo or "").rstrip("/") == PLATFORM_PACK_SOURCE_REPO


def canonical_compile_index(category: str | None) -> str | None:
    """Resolve a Sigma category to a canonical Artifact index, if it is one."""
    raw = str(category or "").strip().lower()
    if not raw:
        return None
    mapped = _COMPILE_INDEX_ALIASES.get(raw, raw)
    if mapped in _ALLOWED_INDEXES:
        return mapped
    return None


def index_for_logsource(logsource: dict[str, Any] | None) -> str | None:
    """Map Sigma logsource to a compile index (ADR-0009)."""
    if not logsource:
        return "evtx"
    product = str(logsource.get("product") or "").strip().lower()
    if product and product != "windows":
        return None
    artifact_index = canonical_compile_index(logsource.get("category"))
    if artifact_index:
        return artifact_index
    return "evtx"


def apply_log_source_to_content(content: str, log_source_id: str) -> tuple[str, list[str]]:
    sigma_ls = LOG_SOURCE_SIGMA.get(log_source_id)
    if sigma_ls is None:
        return content, [f"Unknown log source: {log_source_id}"]
    docs, errors = _load_sigma_docs(content)
    if errors:
        return content, errors
    for data in docs:
        if "detection" in data or "logsource" in data:
            existing = data.get("logsource")
            merged = dict(existing) if isinstance(existing, dict) else {}
            merged.update(sigma_ls)
            data["logsource"] = merged
    return _dump_sigma_docs(docs), []


def constrain_esql_index(esql: str, index: str) -> str:
    """Force FROM onto the mapped index; never leave * / _all."""
    if _FROM_RE.search(esql):
        return _FROM_RE.sub(f"from {index}", esql, count=1)
    return f"from {index} metadata _id, _index, _version | where {esql}"


def esql_index_is_safe(esql: str, index: str) -> bool:
    match = _FROM_RE.search(esql)
    if not match:
        return False
    source = match.group(1).strip().strip("\"'`").rstrip(",").lower()
    if source in _FORBIDDEN_FROM or ":" in source:
        return False
    return source == index.lower() and index in _ALLOWED_INDEXES


def inject_esql_tenant_scope(
    esql: str,
    *,
    case_name: str,
    system_name: str | None = None,
    size: int,
) -> str:
    """Prepend tenant filters so a later WHERE cannot drop case_name / Host."""
    tenant = f"| where case_name == {json.dumps(case_name)}"
    if system_name:
        tenant = f"{tenant} and system_name == {json.dumps(system_name)}"
    parts = esql.split("|", 1)
    head = parts[0].rstrip()
    rest = parts[1].lstrip() if len(parts) > 1 else ""
    scoped = f"{head} {tenant}"
    if rest:
        scoped = f"{scoped} | {rest}"
    cap = max(1, int(size))
    match = re.search(r"(?i)\|\s*limit\s+(\d+)", scoped)
    if match is None:
        scoped = f"{scoped} | limit {cap}"
    elif int(match.group(1)) > cap:
        scoped = scoped[: match.start(1)] + str(cap) + scoped[match.end(1) :]
    return scoped


def compile_sigma_to_esql(content: str, log_source: str | None = None) -> CompileResult:
    """Parse + compile + map Log source. Does not query Elasticsearch."""
    if not isinstance(content, str):
        return CompileResult(False, ["content must be a string"], None, None, None)
    if not content.strip():
        return CompileResult(False, ["content is required"], None, None, None, content=content)
    if len(content.encode("utf-8")) > MAX_RULE_CONTENT_BYTES:
        return CompileResult(
            False, ["Rule content exceeds size limit"], None, None, None, content=content
        )

    working = content
    if log_source:
        working, inject_errors = apply_log_source_to_content(content, log_source)
        if inject_errors:
            return CompileResult(False, inject_errors, None, None, None, content=content)

    working = strip_autorun_metadata_tags_for_compile(working)

    docs, load_errors = _load_sigma_docs(working)
    if load_errors:
        return CompileResult(False, load_errors, None, None, None, content=working)

    logsource = _logsource_from_docs(docs)
    index = index_for_logsource(logsource)
    title, description = _title_description_from_docs(docs)
    if index is None:
        return CompileResult(
            False,
            ["Log source is not mapped to a compile index"],
            None,
            None,
            logsource or None,
            title=title,
            description=description,
            content=working,
        )

    try:
        collection = SigmaCollection.from_yaml(working)
        backend = ESQLBackend(
            processing_pipeline=ocsf_pipeline(include_hayabusa_aliases=(index == "evtx"))
        )
        queries = backend.convert(collection)
    except SigmaError as exc:
        return CompileResult(
            False,
            [str(exc)],
            None,
            index,
            logsource or None,
            title=title,
            description=description,
            content=working,
        )
    except Exception as exc:
        logger.debug("Sigma ES|QL compile failed: %s", exc)
        return CompileResult(
            False,
            [str(exc)],
            None,
            index,
            logsource or None,
            title=title,
            description=description,
            content=working,
        )

    if not queries:
        return CompileResult(
            False,
            ["Rule produced no query"],
            None,
            index,
            logsource or None,
            title=title,
            description=description,
            content=working,
        )

    esql = constrain_esql_index(_prefer_correlation_esql(queries), index)
    esql = _normalize_date_trunc(esql)
    esql = _enrich_filename_extension_stats(esql)
    if _STATS_RE.search(esql) and not _SORT_RE.search(esql):
        esql = f"{esql} | sort event_count desc"
    esql = _collapse_empty_esql_pipes(esql)
    if not esql_index_is_safe(esql, index):
        return CompileResult(
            False,
            ["Compiled query targeted a disallowed index"],
            None,
            index,
            logsource or None,
            title=title,
            description=description,
            content=working,
        )

    return CompileResult(
        True,
        [],
        esql,
        index,
        logsource or None,
        title=title,
        description=description,
        content=working,
    )


_LUCENE_CHAR_CLASS_CODE = re.compile(r"invalid character class \\(\d+)\s*$")


def _elasticsearch_reason(exc: BaseException) -> str:
    info = getattr(exc, "info", None)
    if isinstance(info, dict):
        err = info.get("error")
        if isinstance(err, dict):
            nested = err.get("caused_by")
            if isinstance(nested, dict) and nested.get("reason"):
                return str(nested["reason"])
            if err.get("reason"):
                return str(err["reason"])
        if isinstance(err, str) and err.strip():
            return err.strip()
    if isinstance(info, str) and info.strip():
        return info.strip()
    error = getattr(exc, "error", None)
    if isinstance(error, str) and error.strip() and error != "illegal_argument_exception":
        return error.strip()
    return ""


def _humanize_lucene_regex_error(reason: str) -> str:
    """Lucene prints '\\u' as '\\117' (decimal codepoint) in character-class errors."""
    match = _LUCENE_CHAR_CLASS_CODE.search(reason.strip())
    if not match:
        return reason
    code = int(match.group(1))
    if not (1 <= code < 0x110000):
        return reason
    char = chr(code)
    pretty = reason.replace(f"\\{match.group(1)}", f"\\{char}")
    if char == "u":
        return (
            f"{pretty}. ES|QL RLIKE uses Lucene regex, which does not support "
            "\\uXXXX or \\xNN; put the real characters in the class. "
            "|re|i also emits unsupported (?i)."
        )
    if char == "x":
        return (
            f"{pretty}. Lucene regex does not support \\xNN hex escapes; use the literal character."
        )
    if char.isprintable() and char not in "\\":
        return f"{pretty} (escape '\\{char}' is not valid in a Lucene character class.)"
    return pretty


def format_esql_query_error(exc: BaseException) -> str:
    """Analyst-facing reason for a failed Test / pack-run ES|QL query."""
    reason = _elasticsearch_reason(exc) or str(exc) or "Search query failed"
    return _humanize_lucene_regex_error(reason)


def _record_search_blob(by_name: dict[str, Any]) -> str:
    blob = by_name.get("search_blob")
    if blob is not None and str(blob).strip():
        return str(blob)
    extra = {key: value for key, value in by_name.items() if key not in ("_id", "_index")}
    if not extra:
        return ""
    return json.dumps(_jsonable(extra))


def execute_esql_query(esql: str) -> dict[str, Any]:
    """Run tenant-scoped ES|QL. Callers must inject case_name / Host first."""
    es = elasticsearch_client_from_settings()
    return es.transport.perform_request(
        "POST",
        "/_query",
        body={"query": esql},
        headers={"Content-Type": "application/json"},
    )


def records_from_esql_response(data: dict[str, Any], fallback_index: str) -> list[dict[str, Any]]:
    columns = data.get("columns") or []
    values = data.get("values") or []
    names = [c if isinstance(c, str) else (c or {}).get("name") for c in columns]
    records: list[dict[str, Any]] = []
    for row in values:
        by_name: dict[str, Any] = {}
        for i, name in enumerate(names):
            if name and i < len(row):
                by_name[name] = row[i]
        records.append(
            {
                "_id": str(by_name.get("_id") or ""),
                "index": str(by_name.get("_index") or fallback_index),
                "system_name": str(by_name.get("system_name") or ""),
                "case_name": str(by_name.get("case_name") or ""),
                "time": str(
                    by_name.get("first_seen")
                    or by_name.get("time")
                    or by_name.get("@timestamp")
                    or by_name.get("timebucket")
                    or ""
                ),
                "search_blob": _record_search_blob(by_name),
            }
        )
    return records


def hits_from_esql_response(data: dict[str, Any], fallback_index: str) -> list[dict[str, Any]]:
    columns = data.get("columns") or []
    values = data.get("values") or []
    names = [c if isinstance(c, str) else (c or {}).get("name") for c in columns]
    hits: list[dict[str, Any]] = []
    for row in values:
        by_name: dict[str, Any] = {}
        for i, name in enumerate(names):
            if name and i < len(row):
                by_name[name] = row[i]
        source = {k: v for k, v in by_name.items() if k not in ("_id", "_index")}
        hits.append(
            {
                "_id": str(by_name.get("_id") or ""),
                "_index": str(by_name.get("_index") or fallback_index),
                "_source": source,
            }
        )
    return hits
