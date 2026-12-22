"""Roll up per-host process observations from OCSF ES indices into Postgres HostProcess."""

from __future__ import annotations

import hashlib
import logging
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from django.conf import settings
from django.db import transaction
from elasticsearch import Elasticsearch

from .identity_artifacts import get_case_name_for_es, get_system_name_for_es

if TYPE_CHECKING:
    from .models import System

logger = logging.getLogger(__name__)

# Curated Windows / DFIR LOLBins and commonly abused built-in binaries (lowercase).
LOLBIN_NAMES: frozenset[str] = frozenset(
    {
        "bitsadmin.exe",
        "certutil.exe",
        "cmd.exe",
        "cmstp.exe",
        "cscript.exe",
        "curl.exe",
        "forfiles.exe",
        "hh.exe",
        "installutil.exe",
        "mavinject.exe",
        "msbuild.exe",
        "mshta.exe",
        "msiexec.exe",
        "net.exe",
        "net1.exe",
        "netsh.exe",
        "nltest.exe",
        "nslookup.exe",
        "ntdsutil.exe",
        "pcalua.exe",
        "powershell.exe",
        "powershell_ise.exe",
        "procdump.exe",
        "psexec.exe",
        "psexesvc.exe",
        "pwsh.exe",
        "reg.exe",
        "regasm.exe",
        "regsvcs.exe",
        "regsvr32.exe",
        "rundll32.exe",
        "sc.exe",
        "schtasks.exe",
        "tar.exe",
        "vssadmin.exe",
        "wbadmin.exe",
        "wevtutil.exe",
        "whoami.exe",
        "wmic.exe",
        "wscript.exe",
        "xcopy.exe",
        "robocopy.exe",
    }
)

EXECUTABLE_EXTENSIONS: tuple[str, ...] = (
    ".exe",
    ".dll",
    ".ps1",
    ".bat",
    ".cmd",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".msi",
    ".msp",
    ".scr",
    ".com",
    ".sys",
    ".hta",
)

MAX_USERS = 20
MAX_PARENTS = 20
MAX_COMMAND_LINES = 20
MAX_CMDLINE_LEN = 2000
MAX_PID_INSTANCES = 25
MAX_SCAN_DOCS = 15000
COMPOSITE_PAGE_SIZE = 1000
MAX_COMPOSITE_PAGES = 15

# Earliest plausible forensic timestamp (ignore epoch 0 / 1700-01-01 sentinels).
MIN_VALID_TS_MS = int(datetime(1980, 1, 1, tzinfo=timezone.utc).timestamp() * 1000)

SOURCE_LABELS: dict[str, str] = {
    "evtx": "EVTX",
    "memory": "Memory",
    "defender_mpenginedb": "Defender MpEngineDb",
    "defender_mplog": "Defender MPLog",
    "prefetch": "Prefetch",
    "srum": "SRUM",
    "activities_cache": "Windows Timeline",
    "powershell_history": "PowerShell History",
    "amcache": "Amcache",
    "shimcache": "Shimcache",
}

FINDINGS_INDEX = "findings"


def _default_es_client() -> Elasticsearch:
    es_url = getattr(settings, "ELASTICSEARCH_URL", None) or os.environ.get(
        "ELASTICSEARCH_URL", "http://elasticsearch:9200"
    )
    return Elasticsearch(es_url, request_timeout=30)


def candidate_system_names(system: System) -> list[str]:
    """Return deduplicated ES system_name candidates for a System row."""
    raw = [
        get_system_name_for_es(system),
        getattr(system, "es_system_name", "") or "",
        getattr(system, "folder_path", "") or "",
        getattr(system, "name", "") or "",
        getattr(system, "hostname", "") or "",
    ]
    seen: set[str] = set()
    out: list[str] = []
    for item in raw:
        cleaned = str(item).strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            out.append(cleaned)
    return out


def compute_process_key(name: str, path: str = "") -> str:
    norm_name = (name or "").strip().lower()
    norm_path = (path or "").strip().lower().replace("/", "\\")
    raw = f"{norm_name}|{norm_path}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _extract_basename(value: str) -> str:
    cleaned = (value or "").strip()
    if not cleaned:
        return ""
    norm = cleaned.replace("/", "\\")
    leaf = norm.rstrip("\\").rsplit("\\", 1)[-1]
    return leaf.strip() or cleaned


def _normalize_proc_name_and_path(
    name: Any = None,
    path: Any = None,
) -> tuple[str, str]:
    raw_name = str(name).strip() if name else ""
    raw_path = str(path).strip() if path else ""
    # Strip Defender prefix noise like ENG:OFNPROCESSED:
    if raw_path.upper().startswith("ENG:") and raw_path.count(":") >= 3:
        parts = raw_path.split(":", 2)
        if len(parts) == 3:
            raw_path = parts[2].strip()
    if not raw_name and raw_path:
        raw_name = _extract_basename(raw_path)
    elif raw_name and ("\\" in raw_name or "/" in raw_name):
        if not raw_path:
            raw_path = raw_name
        raw_name = _extract_basename(raw_name)
    # Reject placeholder names
    if raw_name.lower() in ("", "unknown", "-", "n/a", "none"):
        return "", ""
    return raw_name.lower()[:255], raw_path[:1024]


def _extract_cmdline(
    process_obj: dict[str, Any] | None, unmapped: dict[str, Any] | None = None
) -> str:
    if isinstance(process_obj, dict):
        for key in ("command_line", "cmd_line"):
            val = process_obj.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()[:MAX_CMDLINE_LEN]
    if isinstance(unmapped, dict):
        val = unmapped.get("cmd_line") or unmapped.get("command_line")
        if isinstance(val, str) and val.strip():
            return val.strip()[:MAX_CMDLINE_LEN]
    return ""


def _ms_to_dt(ms: Any) -> datetime | None:
    if ms is None or isinstance(ms, bool):
        return None
    try:
        val = int(float(ms))
    except (TypeError, ValueError):
        return None
    if val < MIN_VALID_TS_MS:
        return None
    # Guard against far-future corrupt timestamps (> 2100)
    if val > 4102444800000:
        return None
    return datetime.fromtimestamp(val / 1000.0, tz=timezone.utc)


def _iso_to_dt(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    ms = int(dt.timestamp() * 1000)
    return _ms_to_dt(ms)


def _coerce_dt(time_val: Any = None, timestamp_val: Any = None) -> datetime | None:
    dt = _ms_to_dt(time_val)
    if dt is not None:
        return dt
    return _iso_to_dt(timestamp_val)


def _parse_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    text = str(value).strip()
    if not text or text == "-":
        return None
    try:
        parsed = int(text, 0)
    except (TypeError, ValueError):
        return None
    return parsed if parsed >= 0 else None


def _is_executable_path(path: str, name: str) -> bool:
    check = (name or path or "").lower()
    if not check:
        return False
    return check.endswith(EXECUTABLE_EXTENSIONS)


def _extract_hashes(file_obj: dict[str, Any] | None) -> tuple[str, str, str]:
    sha256 = ""
    sha1 = ""
    md5 = ""
    if not isinstance(file_obj, dict):
        return sha256, sha1, md5
    hashes = file_obj.get("hashes")
    if not isinstance(hashes, list):
        return sha256, sha1, md5
    for entry in hashes:
        if not isinstance(entry, dict):
            continue
        algo = str(entry.get("algorithm") or "").strip().upper().replace("-", "")
        algo_id = entry.get("algorithm_id")
        val = str(entry.get("value") or "").strip().lower()
        if not val:
            continue
        if (algo == "SHA256" or algo_id == 3) and len(val) == 64:
            sha256 = val
        elif (algo == "SHA1" or algo_id == 2) and len(val) == 40:
            sha1 = val
        elif (algo == "MD5" or algo_id == 1) and len(val) == 32:
            md5 = val
    return sha256, sha1, md5


def _extract_user_label(doc: dict[str, Any]) -> str:
    actor = doc.get("actor") if isinstance(doc.get("actor"), dict) else {}
    actor_user = actor.get("user") if isinstance(actor.get("user"), dict) else {}
    user_obj = doc.get("user") if isinstance(doc.get("user"), dict) else {}
    for candidate in (actor_user, user_obj):
        name = str(candidate.get("name") or "").strip()
        domain = str(candidate.get("domain") or "").strip()
        uid = str(candidate.get("uid") or "").strip()
        if name and name not in ("-", "N/A", "unknown"):
            return f"{domain}\\{name}" if domain and "\\" not in name else name
        if uid and uid not in ("-", "S-1-0-0"):
            return uid
    return ""


@dataclass
class _ProcessAccum:
    name: str
    path: str = ""
    sha256: str = ""
    sha1: str = ""
    md5: str = ""
    publisher: str = ""
    source_counts: dict[str, int] = field(default_factory=dict)
    execution_count: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    users: list[str] = field(default_factory=list)
    _users_set: set[str] = field(default_factory=set)
    parent_processes: list[str] = field(default_factory=list)
    _parents_set: set[str] = field(default_factory=set)
    command_lines: list[str] = field(default_factory=list)
    _cmd_set: set[str] = field(default_factory=set)
    pid_instances: list[dict[str, Any]] = field(default_factory=list)
    _pid_keys: set[tuple[Any, ...]] = field(default_factory=set)

    def add_source_count(self, source: str, count: int) -> None:
        if count <= 0:
            return
        self.source_counts[source] = self.source_counts.get(source, 0) + count

    def observe_time(self, dt: datetime | None) -> None:
        if dt is None:
            return
        if self.first_seen is None or dt < self.first_seen:
            self.first_seen = dt
        if self.last_seen is None or dt > self.last_seen:
            self.last_seen = dt

    def add_user(self, user: str) -> None:
        u = (user or "").strip()[:255]
        if not u or u in self._users_set or len(self.users) >= MAX_USERS:
            return
        self._users_set.add(u)
        self.users.append(u)

    def add_parent(self, parent: str) -> None:
        p = (parent or "").strip()[:255]
        if (
            not p
            or p.lower() == "unknown"
            or p in self._parents_set
            or len(self.parent_processes) >= MAX_PARENTS
        ):
            return
        self._parents_set.add(p)
        self.parent_processes.append(p)

    def add_cmdline(self, cmd: str) -> None:
        c = (cmd or "").strip()[:MAX_CMDLINE_LEN]
        if not c or c in self._cmd_set or len(self.command_lines) >= MAX_COMMAND_LINES:
            return
        self._cmd_set.add(c)
        self.command_lines.append(c)

    def add_pid_instance(
        self,
        *,
        pid: int | None,
        ppid: int | None,
        parent_name: str,
        source: str,
        created_time: datetime | None,
        exit_time: datetime | None,
        command_line: str,
        user: str,
    ) -> None:
        if pid is None:
            return
        key = (pid, ppid, source, created_time.isoformat() if created_time else "")
        if key in self._pid_keys or len(self.pid_instances) >= MAX_PID_INSTANCES:
            return
        self._pid_keys.add(key)
        self.pid_instances.append(
            {
                "pid": pid,
                "ppid": ppid,
                "parent_name": parent_name or "",
                "source": source,
                "created_time": created_time.isoformat() if created_time else None,
                "exit_time": exit_time.isoformat() if exit_time else None,
                "command_line": command_line[:MAX_CMDLINE_LEN] if command_line else "",
                "user": user[:255] if user else "",
            }
        )

    def merge_from(self, other: _ProcessAccum) -> None:
        if not self.path and other.path:
            self.path = other.path
        if not self.sha256 and other.sha256:
            self.sha256 = other.sha256
        if not self.sha1 and other.sha1:
            self.sha1 = other.sha1
        if not self.md5 and other.md5:
            self.md5 = other.md5
        if not self.publisher and other.publisher:
            self.publisher = other.publisher
        for src, cnt in other.source_counts.items():
            self.add_source_count(src, cnt)
        self.execution_count = (
            max(self.execution_count, other.execution_count)
            if (other.execution_count and not self.execution_count)
            else self.execution_count + other.execution_count
        )
        self.observe_time(other.first_seen)
        self.observe_time(other.last_seen)
        for u in other.users:
            self.add_user(u)
        for p in other.parent_processes:
            self.add_parent(p)
        for c in other.command_lines:
            self.add_cmdline(c)
        for inst in other.pid_instances:
            if len(self.pid_instances) >= MAX_PID_INSTANCES:
                break
            key = (
                inst.get("pid"),
                inst.get("ppid"),
                inst.get("source"),
                inst.get("created_time") or "",
            )
            if key not in self._pid_keys:
                self._pid_keys.add(key)
                self.pid_instances.append(inst)


class _ProcessCollector:
    """Accumulates process observations and merges pathless entries into path-bearing rows."""

    def __init__(self) -> None:
        self.by_key: dict[tuple[str, str], _ProcessAccum] = {}

    def get_or_create(self, name: str, path: str = "") -> _ProcessAccum | None:
        norm_name, norm_path = _normalize_proc_name_and_path(name, path)
        if not norm_name:
            return None
        key = (norm_name, norm_path.lower().replace("/", "\\"))
        acc = self.by_key.get(key)
        if acc is None:
            acc = _ProcessAccum(name=norm_name, path=norm_path)
            self.by_key[key] = acc
        elif not acc.path and norm_path:
            acc.path = norm_path
        return acc

    def finalized(self) -> dict[str, _ProcessAccum]:
        """Merge pathless entries into highest-count path-bearing row sharing the same name."""
        by_name_with_path: dict[str, list[tuple[tuple[str, str], _ProcessAccum]]] = {}
        pathless: list[tuple[tuple[str, str], _ProcessAccum]] = []
        for key, acc in self.by_key.items():
            if key[1]:
                by_name_with_path.setdefault(key[0], []).append((key, acc))
            else:
                pathless.append((key, acc))

        merged: dict[str, _ProcessAccum] = {}
        best_for_name: dict[str, _ProcessAccum] = {}
        for name, items in by_name_with_path.items():
            items.sort(key=lambda pair: sum(pair[1].source_counts.values()), reverse=True)
            best_for_name[name] = items[0][1]
            for _, acc in items:
                merged[compute_process_key(acc.name, acc.path)] = acc

        for _, acc in pathless:
            target = best_for_name.get(acc.name)
            if target is not None:
                target.merge_from(acc)
            else:
                merged[compute_process_key(acc.name, "")] = acc
        return merged


def _safe_index_exists(es: Elasticsearch, index: str) -> bool:
    try:
        return bool(es.indices.exists(index=index))
    except Exception:
        logger.debug("Could not check index %s existence", index, exc_info=True)
        return False


def _host_filter(case_name: str, system_names: list[str]) -> list[dict[str, Any]]:
    return [
        {"term": {"case_name": case_name}},
        {"terms": {"system_name": system_names}},
    ]


def _pick_keyword_field(es: Elasticsearch, index: str, field_path: str) -> str | None:
    """Return the aggregatable keyword field path (direct keyword or .keyword subfield)."""
    try:
        mapping = es.indices.get_mapping(index=index)
    except Exception:
        return None
    if not mapping or not isinstance(mapping, dict):
        return None
    first_val = next(iter(mapping.values()), None)
    if not isinstance(first_val, dict):
        return None
    props = first_val.get("mappings", {}).get("properties", {})
    node: Any = props
    parts = field_path.split(".")
    for part in parts:
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
        if "properties" in node and part != parts[-1]:
            node = node["properties"]
    if not isinstance(node, dict):
        return None
    if node.get("type") == "keyword":
        return field_path
    fields = node.get("fields") or {}
    if isinstance(fields, dict) and fields.get("keyword", {}).get("type") == "keyword":
        return f"{field_path}.keyword"
    return None


def _iter_docs_bounded(
    es: Elasticsearch,
    index: str,
    query: dict[str, Any],
    source_fields: list[str],
    *,
    max_docs: int = MAX_SCAN_DOCS,
) -> list[dict[str, Any]]:
    """Bounded search scan (uses time + _id-free pagination safely without PIT)."""
    out: list[dict[str, Any]] = []
    page_size = min(1000, max_docs)
    offset = 0
    while len(out) < max_docs and offset < 10000:
        batch_size = min(page_size, max_docs - len(out), 10000 - offset)
        if batch_size <= 0:
            break
        body: dict[str, Any] = {
            "query": query,
            "from": offset,
            "size": batch_size,
            "_source": source_fields,
            "sort": [{"time": {"order": "desc", "missing": "_last"}}],
        }
        try:
            resp = es.search(index=index, body=body)
        except Exception:
            body.pop("sort", None)
            resp = es.search(index=index, body=body)
            hits = resp.get("hits", {}).get("hits", [])
            out.extend(h.get("_source") or {} for h in hits)
            break
        hits = resp.get("hits", {}).get("hits", [])
        if not hits:
            break
        out.extend(h.get("_source") or {} for h in hits)
        if len(hits) < batch_size:
            break
        offset += len(hits)
    return out


def _collect_evtx(
    es: Elasticsearch,
    case_name: str,
    system_names: list[str],
    collector: _ProcessCollector,
) -> None:
    if not _safe_index_exists(es, "evtx-v2"):
        return
    name_kw = _pick_keyword_field(es, "evtx-v2", "process.name") or "process.name"
    path_kw = _pick_keyword_field(es, "evtx-v2", "process.file.path")
    user_kw = _pick_keyword_field(es, "evtx-v2", "actor.user.name")
    parent_kw = _pick_keyword_field(es, "evtx-v2", "process.parent_process.name")

    process_event_filter = {
        "bool": {
            "should": [
                {"term": {"class_uid": 1007}},
                {
                    "bool": {
                        "filter": [
                            {"term": {"metadata.log_name": "Security"}},
                            {"terms": {"metadata.event_code": ["4688", "4689"]}},
                        ]
                    }
                },
                {
                    "bool": {
                        "filter": [
                            {"term": {"metadata.log_name": "Microsoft-Windows-Sysmon/Operational"}},
                            {"terms": {"metadata.event_code": ["1", "5"]}},
                        ]
                    }
                },
            ],
            "minimum_should_match": 1,
        }
    }
    query = {
        "bool": {
            "filter": _host_filter(case_name, system_names),
            "must": [process_event_filter],
        }
    }

    after_key: dict[str, Any] | None = None
    for _ in range(MAX_COMPOSITE_PAGES):
        comp: dict[str, Any] = {
            "size": COMPOSITE_PAGE_SIZE,
            "sources": [{"name": {"terms": {"field": name_kw}}}],
        }
        if after_key:
            comp["after"] = after_key
        sub_aggs: dict[str, Any] = {
            "min_time": {"min": {"field": "time"}},
            "max_time": {"max": {"field": "time"}},
            "samples": {
                "top_hits": {
                    "size": 6,
                    "sort": [{"time": {"order": "desc", "missing": "_last"}}],
                    "_source": [
                        "time",
                        "@timestamp",
                        "activity_id",
                        "process",
                        "actor",
                        "user",
                        "metadata.event_code",
                        "unmapped.evtx_event_data",
                    ],
                }
            },
        }
        if path_kw:
            sub_aggs["paths"] = {"terms": {"field": path_kw, "size": 5}}
        if user_kw:
            sub_aggs["users"] = {"terms": {"field": user_kw, "size": 10}}
        if parent_kw:
            sub_aggs["parents"] = {"terms": {"field": parent_kw, "size": 10}}

        resp = es.search(
            index="evtx-v2",
            size=0,
            body={"query": query, "aggs": {"procs": {"composite": comp, "aggs": sub_aggs}}},
        )
        agg = resp.get("aggregations", {}).get("procs", {})
        buckets = agg.get("buckets", [])
        if not buckets:
            break
        for b in buckets:
            raw_name = (b.get("key") or {}).get("name") or ""
            path_buckets = b.get("paths", {}).get("buckets", []) if path_kw else []
            best_path = path_buckets[0]["key"] if path_buckets else ""
            acc = collector.get_or_create(raw_name, best_path)
            if acc is None:
                continue
            count = int(b.get("doc_count") or 0)
            acc.add_source_count("evtx", count)
            acc.execution_count += count
            acc.observe_time(_ms_to_dt(b.get("min_time", {}).get("value")))
            acc.observe_time(_ms_to_dt(b.get("max_time", {}).get("value")))
            for ub in b.get("users", {}).get("buckets", []) if user_kw else []:
                acc.add_user(str(ub.get("key") or ""))
            for pb in b.get("parents", {}).get("buckets", []) if parent_kw else []:
                acc.add_parent(str(pb.get("key") or "").lower())
            for hit in b.get("samples", {}).get("hits", {}).get("hits", []):
                src = hit.get("_source") or {}
                proc = src.get("process") if isinstance(src.get("process"), dict) else {}
                fobj = proc.get("file") if isinstance(proc.get("file"), dict) else {}
                if not acc.path and fobj.get("path"):
                    acc.path = str(fobj["path"]).strip()[:1024]
                ev_data = (src.get("unmapped") or {}).get("evtx_event_data") or {}
                cmd = _extract_cmdline(proc) or (
                    str(ev_data.get("CommandLine") or "").strip()[:MAX_CMDLINE_LEN]
                    if isinstance(ev_data, dict) and ev_data.get("CommandLine")
                    else ""
                )
                acc.add_cmdline(cmd)
                user = _extract_user_label(src)
                acc.add_user(user)
                sha256, sha1, md5 = _extract_hashes(fobj)
                if sha256 and not acc.sha256:
                    acc.sha256 = sha256
                if sha1 and not acc.sha1:
                    acc.sha1 = sha1
                if md5 and not acc.md5:
                    acc.md5 = md5
                pub = str(
                    fobj.get("company_name")
                    or (ev_data.get("Company") if isinstance(ev_data, dict) else "")
                    or ""
                ).strip()[:255]
                if pub and not acc.publisher:
                    acc.publisher = pub
                parent = (
                    proc.get("parent_process")
                    if isinstance(proc.get("parent_process"), dict)
                    else {}
                )
                parent_name = str(parent.get("name") or "").strip()
                if not parent_name and isinstance(parent.get("file"), dict):
                    parent_name = _extract_basename(str(parent["file"].get("path") or ""))
                if not parent_name and isinstance(ev_data, dict):
                    parent_name = _extract_basename(
                        str(ev_data.get("ParentImage") or ev_data.get("ParentProcessName") or "")
                    )
                if parent_name:
                    acc.add_parent(parent_name.lower())
                # For 4688/Sysmon 1 legacy docs, prefer NewProcessId from EventData if process.pid holds parent PID
                ev_code = str((src.get("metadata") or {}).get("event_code") or "")
                pid = None
                ppid = _parse_int(parent.get("pid"))
                if ev_code == "4688" and isinstance(ev_data, dict):
                    pid = _parse_int(ev_data.get("NewProcessId"))
                    if ppid is None:
                        ppid = _parse_int(ev_data.get("ProcessId"))
                if pid is None:
                    pid = _parse_int(proc.get("pid"))
                if ppid is None and isinstance(ev_data, dict):
                    ppid = _parse_int(ev_data.get("ParentProcessId"))
                dt = _coerce_dt(src.get("time"), src.get("@timestamp"))
                if pid is not None and src.get("activity_id") != 2:
                    acc.add_pid_instance(
                        pid=pid,
                        ppid=ppid,
                        parent_name=parent_name.lower() if parent_name else "",
                        source="evtx",
                        created_time=dt,
                        exit_time=None,
                        command_line=cmd,
                        user=user,
                    )
        after_key = agg.get("after_key")
        if not after_key or len(buckets) < COMPOSITE_PAGE_SIZE:
            break

    # Targeted query for legacy PowerShell 400/403 engine events lacking process.name
    ps_legacy_query = {
        "bool": {
            "filter": _host_filter(case_name, system_names) + [{"term": {"class_uid": 1007}}],
            "must_not": [{"exists": {"field": "process.name"}}],
        }
    }
    try:
        ps_resp = es.search(
            index="evtx-v2",
            size=200,
            body={
                "query": ps_legacy_query,
                "_source": ["time", "@timestamp", "activity_id", "process", "actor", "user"],
                "sort": [{"time": {"order": "desc", "missing": "_last"}}],
            },
        )
        ps_hits = ps_resp.get("hits", {}).get("hits", [])
        if ps_hits:
            acc = collector.get_or_create("powershell.exe", "")
            if acc is not None:
                acc.add_source_count("evtx", len(ps_hits))
                for hit in ps_hits:
                    src = hit.get("_source") or {}
                    if src.get("activity_id") != 2:
                        acc.execution_count += 1
                    acc.observe_time(_coerce_dt(src.get("time"), src.get("@timestamp")))
                    acc.add_user(_extract_user_label(src))
                    proc = src.get("process") if isinstance(src.get("process"), dict) else {}
                    acc.add_cmdline(_extract_cmdline(proc))
    except Exception:
        logger.debug("Skipping legacy PowerShell 400/403 sample query", exc_info=True)


def _collect_memory(
    es: Elasticsearch,
    case_name: str,
    system_names: list[str],
    collector: _ProcessCollector,
) -> None:
    if not _safe_index_exists(es, "memory"):
        return
    query = {
        "bool": {
            "filter": _host_filter(case_name, system_names) + [{"term": {"class_uid": 1007}}],
        }
    }
    docs = _iter_docs_bounded(
        es,
        "memory",
        query,
        ["time", "@timestamp", "process", "actor", "user"],
    )
    for doc in docs:
        proc = doc.get("process") if isinstance(doc.get("process"), dict) else {}
        fobj = proc.get("file") if isinstance(proc.get("file"), dict) else {}
        acc = collector.get_or_create(
            proc.get("name") or fobj.get("name") or "", fobj.get("path") or ""
        )
        if acc is None:
            continue
        acc.add_source_count("memory", 1)
        acc.execution_count += 1
        created = _coerce_dt(proc.get("created_time") or doc.get("time"), doc.get("@timestamp"))
        exited = _ms_to_dt(proc.get("exit_time"))
        acc.observe_time(created)
        acc.observe_time(exited)
        cmd = _extract_cmdline(proc)
        acc.add_cmdline(cmd)
        user = _extract_user_label(doc)
        acc.add_user(user)
        parent = proc.get("parent_process") if isinstance(proc.get("parent_process"), dict) else {}
        ppid = _parse_int(parent.get("pid"))
        parent_name = str(parent.get("name") or "").strip().lower()
        if parent_name:
            acc.add_parent(parent_name)
        acc.add_pid_instance(
            pid=_parse_int(proc.get("pid")),
            ppid=ppid,
            parent_name=parent_name,
            source="memory",
            created_time=created,
            exit_time=exited,
            command_line=cmd,
            user=user,
        )


def _collect_mpenginedb(
    es: Elasticsearch,
    case_name: str,
    system_names: list[str],
    collector: _ProcessCollector,
) -> None:
    if not _safe_index_exists(es, "mpenginedb"):
        return
    query = {
        "bool": {
            "filter": _host_filter(case_name, system_names) + [{"term": {"class_uid": 1007}}],
        }
    }
    docs = _iter_docs_bounded(
        es,
        "mpenginedb",
        query,
        ["time", "@timestamp", "process", "file", "unmapped.cmd_line", "unmapped.command_line"],
    )
    for doc in docs:
        proc = doc.get("process") if isinstance(doc.get("process"), dict) else {}
        fobj = proc.get("file") if isinstance(proc.get("file"), dict) else doc.get("file") or {}
        if not isinstance(fobj, dict):
            fobj = {}
        name = proc.get("name") or fobj.get("name") or ""
        path = fobj.get("path") or ""
        acc = collector.get_or_create(name, path)
        if acc is None:
            continue
        acc.add_source_count("defender_mpenginedb", 1)
        acc.execution_count += 1
        dt = _coerce_dt(proc.get("created_time") or doc.get("time"), doc.get("@timestamp"))
        acc.observe_time(dt)
        cmd = _extract_cmdline(
            proc, doc.get("unmapped") if isinstance(doc.get("unmapped"), dict) else None
        )
        acc.add_cmdline(cmd)
        pid = _parse_int(proc.get("pid"))
        if pid is not None:
            acc.add_pid_instance(
                pid=pid,
                ppid=None,
                parent_name="",
                source="defender_mpenginedb",
                created_time=dt,
                exit_time=None,
                command_line=cmd,
                user="",
            )


def _collect_defender_mplog(
    es: Elasticsearch,
    case_name: str,
    system_names: list[str],
    collector: _ProcessCollector,
) -> None:
    if not _safe_index_exists(es, "defender"):
        return
    name_kw = _pick_keyword_field(es, "defender", "process.name")
    if not name_kw:
        return
    query = {
        "bool": {
            "filter": _host_filter(case_name, system_names) + [{"term": {"class_uid": 1007}}],
        }
    }
    after_key: dict[str, Any] | None = None
    for _ in range(MAX_COMPOSITE_PAGES):
        comp: dict[str, Any] = {
            "size": COMPOSITE_PAGE_SIZE,
            "sources": [{"name": {"terms": {"field": name_kw}}}],
        }
        if after_key:
            comp["after"] = after_key
        resp = es.search(
            index="defender",
            size=0,
            body={
                "query": query,
                "aggs": {
                    "procs": {
                        "composite": comp,
                        "aggs": {
                            "min_time": {"min": {"field": "time"}},
                            "max_time": {"max": {"field": "time"}},
                            "samples": {
                                "top_hits": {
                                    "size": 5,
                                    "_source": [
                                        "process.cmd_line",
                                        "process.command_line",
                                        "process.pid",
                                        "time",
                                    ],
                                }
                            },
                        },
                    }
                },
            },
        )
        agg = resp.get("aggregations", {}).get("procs", {})
        buckets = agg.get("buckets", [])
        if not buckets:
            break
        for b in buckets:
            raw_name = (b.get("key") or {}).get("name") or ""
            acc = collector.get_or_create(raw_name, "")
            if acc is None:
                continue
            count = int(b.get("doc_count") or 0)
            acc.add_source_count("defender_mplog", count)
            acc.execution_count += count
            acc.observe_time(_ms_to_dt(b.get("min_time", {}).get("value")))
            acc.observe_time(_ms_to_dt(b.get("max_time", {}).get("value")))
            for hit in b.get("samples", {}).get("hits", {}).get("hits", []):
                src = hit.get("_source") or {}
                proc = src.get("process") if isinstance(src.get("process"), dict) else {}
                cmd = _extract_cmdline(proc)
                acc.add_cmdline(cmd)
                pid = _parse_int(proc.get("pid"))
                if pid is not None:
                    acc.add_pid_instance(
                        pid=pid,
                        ppid=None,
                        parent_name="",
                        source="defender_mplog",
                        created_time=_ms_to_dt(src.get("time")),
                        exit_time=None,
                        command_line=cmd,
                        user="",
                    )
        after_key = agg.get("after_key")
        if not after_key or len(buckets) < COMPOSITE_PAGE_SIZE:
            break


def _collect_prefetch(
    es: Elasticsearch,
    case_name: str,
    system_names: list[str],
    collector: _ProcessCollector,
) -> None:
    if not _safe_index_exists(es, "prefetch"):
        return
    name_kw = _pick_keyword_field(es, "prefetch", "process.name")
    if not name_kw:
        return
    query = {
        "bool": {
            "filter": _host_filter(case_name, system_names) + [{"term": {"class_uid": 1007}}],
        }
    }
    after_key: dict[str, Any] | None = None
    for _ in range(MAX_COMPOSITE_PAGES):
        comp: dict[str, Any] = {
            "size": COMPOSITE_PAGE_SIZE,
            "sources": [{"name": {"terms": {"field": name_kw}}}],
        }
        if after_key:
            comp["after"] = after_key
        resp = es.search(
            index="prefetch",
            size=0,
            body={
                "query": query,
                "aggs": {
                    "procs": {
                        "composite": comp,
                        "aggs": {
                            "min_time": {"min": {"field": "time"}},
                            "max_time": {"max": {"field": "time"}},
                            "sample": {
                                "top_hits": {
                                    "size": 1,
                                    "_source": ["unmapped.run_count"],
                                }
                            },
                        },
                    }
                },
            },
        )
        agg = resp.get("aggregations", {}).get("procs", {})
        buckets = agg.get("buckets", [])
        if not buckets:
            break
        for b in buckets:
            raw_name = (b.get("key") or {}).get("name") or ""
            acc = collector.get_or_create(raw_name, "")
            if acc is None:
                continue
            doc_count = int(b.get("doc_count") or 0)
            run_count = doc_count
            sample_hits = b.get("sample", {}).get("hits", {}).get("hits", [])
            if sample_hits:
                rc_raw = ((sample_hits[0].get("_source") or {}).get("unmapped") or {}).get(
                    "run_count"
                )
                parsed_rc = _parse_int(rc_raw)
                if parsed_rc is not None and parsed_rc > run_count:
                    run_count = parsed_rc
            acc.add_source_count("prefetch", doc_count)
            acc.execution_count += run_count
            acc.observe_time(_ms_to_dt(b.get("min_time", {}).get("value")))
            acc.observe_time(_ms_to_dt(b.get("max_time", {}).get("value")))
        after_key = agg.get("after_key")
        if not after_key or len(buckets) < COMPOSITE_PAGE_SIZE:
            break


def _collect_srum(
    es: Elasticsearch,
    case_name: str,
    system_names: list[str],
    collector: _ProcessCollector,
) -> None:
    if not _safe_index_exists(es, "srum"):
        return
    name_kw = _pick_keyword_field(es, "srum", "process.name")
    path_kw = _pick_keyword_field(es, "srum", "process.file.path")
    user_kw = _pick_keyword_field(es, "srum", "actor.user.uid")
    if not name_kw:
        return
    query = {
        "bool": {
            "filter": _host_filter(case_name, system_names) + [{"term": {"class_uid": 1007}}],
        }
    }
    after_key: dict[str, Any] | None = None
    for _ in range(MAX_COMPOSITE_PAGES):
        comp: dict[str, Any] = {
            "size": COMPOSITE_PAGE_SIZE,
            "sources": [{"name": {"terms": {"field": name_kw}}}],
        }
        if after_key:
            comp["after"] = after_key
        sub_aggs: dict[str, Any] = {
            "min_time": {"min": {"field": "time"}},
            "max_time": {"max": {"field": "time"}},
        }
        if path_kw:
            sub_aggs["paths"] = {"terms": {"field": path_kw, "size": 3}}
        if user_kw:
            sub_aggs["users"] = {"terms": {"field": user_kw, "size": 10}}
        resp = es.search(
            index="srum",
            size=0,
            body={
                "query": query,
                "aggs": {"procs": {"composite": comp, "aggs": sub_aggs}},
            },
        )
        agg = resp.get("aggregations", {}).get("procs", {})
        buckets = agg.get("buckets", [])
        if not buckets:
            break
        for b in buckets:
            raw_name = (b.get("key") or {}).get("name") or ""
            path_buckets = b.get("paths", {}).get("buckets", []) if path_kw else []
            best_path = path_buckets[0]["key"] if path_buckets else ""
            acc = collector.get_or_create(raw_name, best_path)
            if acc is None:
                continue
            count = int(b.get("doc_count") or 0)
            acc.add_source_count("srum", count)
            acc.execution_count += count
            acc.observe_time(_ms_to_dt(b.get("min_time", {}).get("value")))
            acc.observe_time(_ms_to_dt(b.get("max_time", {}).get("value")))
            for ub in b.get("users", {}).get("buckets", []) if user_kw else []:
                acc.add_user(str(ub.get("key") or ""))
        after_key = agg.get("after_key")
        if not after_key or len(buckets) < COMPOSITE_PAGE_SIZE:
            break


def _collect_activities_cache(
    es: Elasticsearch,
    case_name: str,
    system_names: list[str],
    collector: _ProcessCollector,
) -> None:
    if not _safe_index_exists(es, "activities_cache"):
        return
    query = {
        "bool": {
            "filter": _host_filter(case_name, system_names) + [{"term": {"class_uid": 1007}}],
        }
    }
    docs = _iter_docs_bounded(
        es,
        "activities_cache",
        query,
        ["time", "@timestamp", "process", "file", "actor", "user"],
        max_docs=5000,
    )
    for doc in docs:
        proc = doc.get("process") if isinstance(doc.get("process"), dict) else {}
        fobj = doc.get("file") if isinstance(doc.get("file"), dict) else {}
        acc = collector.get_or_create(
            proc.get("name") or fobj.get("name") or "", fobj.get("path") or ""
        )
        if acc is None:
            continue
        acc.add_source_count("activities_cache", 1)
        acc.execution_count += 1
        acc.observe_time(_coerce_dt(doc.get("time"), doc.get("@timestamp")))
        acc.add_user(_extract_user_label(doc))


def _collect_powershell_history(
    es: Elasticsearch,
    case_name: str,
    system_names: list[str],
    collector: _ProcessCollector,
) -> None:
    if not _safe_index_exists(es, "powershell"):
        return
    query = {
        "bool": {
            "filter": _host_filter(case_name, system_names) + [{"term": {"class_uid": 1007}}],
        }
    }
    docs = _iter_docs_bounded(
        es,
        "powershell",
        query,
        ["time", "@timestamp", "process", "actor", "user"],
        max_docs=5000,
    )
    for doc in docs:
        proc = doc.get("process") if isinstance(doc.get("process"), dict) else {}
        acc = collector.get_or_create(proc.get("name") or "powershell.exe", "")
        if acc is None:
            continue
        acc.add_source_count("powershell_history", 1)
        acc.execution_count += 1
        acc.observe_time(_coerce_dt(doc.get("time"), doc.get("@timestamp")))
        acc.add_user(_extract_user_label(doc))
        acc.add_cmdline(_extract_cmdline(proc))


def _collect_amcache(
    es: Elasticsearch,
    case_name: str,
    system_names: list[str],
    collector: _ProcessCollector,
) -> None:
    if not _safe_index_exists(es, "amcache"):
        return
    query = {
        "bool": {
            "filter": _host_filter(case_name, system_names)
            + [{"terms": {"class_uid": [5007, 5020]}}],
        }
    }
    docs = _iter_docs_bounded(
        es,
        "amcache",
        query,
        ["time", "@timestamp", "class_uid", "file"],
        max_docs=10000,
    )
    for doc in docs:
        fobj = doc.get("file") if isinstance(doc.get("file"), dict) else None
        if not fobj:
            continue
        name = str(fobj.get("name") or "").strip()
        path = str(fobj.get("path") or "").strip()
        if not _is_executable_path(path, name):
            continue
        acc = collector.get_or_create(name, path)
        if acc is None:
            continue
        acc.add_source_count("amcache", 1)
        acc.observe_time(_coerce_dt(doc.get("time"), doc.get("@timestamp")))
        sha256, sha1, md5 = _extract_hashes(fobj)
        if sha256 and not acc.sha256:
            acc.sha256 = sha256
        if sha1 and not acc.sha1:
            acc.sha1 = sha1
        if md5 and not acc.md5:
            acc.md5 = md5
        pub = str(fobj.get("company_name") or "").strip()[:255]
        if pub and not acc.publisher:
            acc.publisher = pub


def _collect_shimcache(
    es: Elasticsearch,
    case_name: str,
    system_names: list[str],
    collector: _ProcessCollector,
) -> None:
    if not _safe_index_exists(es, "shimcache"):
        return
    query = {
        "bool": {
            "filter": _host_filter(case_name, system_names) + [{"term": {"class_uid": 5007}}],
        }
    }
    docs = _iter_docs_bounded(
        es,
        "shimcache",
        query,
        ["time", "@timestamp", "file", "path"],
        max_docs=10000,
    )
    for doc in docs:
        fobj = doc.get("file") if isinstance(doc.get("file"), dict) else {}
        name = str(fobj.get("name") or "").strip()
        path = str(fobj.get("path") or doc.get("path") or "").strip()
        if not _is_executable_path(path, name):
            continue
        acc = collector.get_or_create(name, path)
        if acc is None:
            continue
        acc.add_source_count("shimcache", 1)
        acc.observe_time(
            _coerce_dt(fobj.get("modified_time") or doc.get("time"), doc.get("@timestamp"))
        )


def _enrich_detections_and_tags(
    es: Elasticsearch,
    system: System,
    case_name: str,
    system_names: list[str],
    merged: dict[str, _ProcessAccum],
) -> tuple[dict[str, int], dict[str, int], dict[str, int]]:
    """Best-effort count of detections and analyst tags mentioning each process name."""
    det_counts: dict[str, int] = {}
    mal_counts: dict[str, int] = {}
    susp_counts: dict[str, int] = {}
    if not merged:
        return det_counts, mal_counts, susp_counts

    proc_names = {acc.name for acc in merged.values() if len(acc.name) >= 4}
    if not proc_names:
        return det_counts, mal_counts, susp_counts

    # Cross-reference ES detection findings for this host (bounded sample).
    if _safe_index_exists(es, FINDINGS_INDEX):
        try:
            resp = es.search(
                index=FINDINGS_INDEX,
                size=500,
                body={
                    "query": {"bool": {"filter": _host_filter(case_name, system_names)}},
                    "_source": [
                        "finding_info.title",
                        "message",
                        "unmapped.details",
                        "unmapped.file_path",
                    ],
                },
            )
            for hit in resp.get("hits", {}).get("hits", []):
                src = hit.get("_source") or {}
                blob = " ".join(
                    str(part or "")
                    for part in (
                        (src.get("finding_info") or {}).get("title"),
                        src.get("message"),
                        (src.get("unmapped") or {}).get("details"),
                        (src.get("unmapped") or {}).get("file_path"),
                    )
                ).lower()
                for pname in proc_names:
                    if pname in blob:
                        det_counts[pname] = det_counts.get(pname, 0) + 1
        except Exception:
            logger.debug("Skipping detection enrichment for system=%s", system.id, exc_info=True)

    # Cross-reference Postgres RecordTag rows for this host by fetching process.name from ES via mget.
    from .models import RecordTag

    tags = list(
        RecordTag.objects.filter(
            organization_id=system.organization_id,
            system_name__in=system_names,
            tag__in=[RecordTag.TAG_MALICIOUS, RecordTag.TAG_SUSPICIOUS],
        ).values_list("es_index", "es_doc_id", "tag")[:500]
    )
    if tags:
        try:
            docs = [{"_index": idx, "_id": doc_id} for idx, doc_id, _ in tags]
            mget = es.mget(
                body={"docs": docs}, _source=["process.name", "process.file.name", "file.name"]
            )
            for (_, _, tag_val), item in zip(tags, mget.get("docs", []), strict=False):
                if not item.get("found"):
                    continue
                src = item.get("_source") or {}
                raw_name = (
                    (src.get("process") or {}).get("name")
                    or ((src.get("process") or {}).get("file") or {}).get("name")
                    or (src.get("file") or {}).get("name")
                    or ""
                )
                pname, _ = _normalize_proc_name_and_path(raw_name, "")
                if pname and pname in proc_names:
                    if tag_val == RecordTag.TAG_MALICIOUS:
                        mal_counts[pname] = mal_counts.get(pname, 0) + 1
                    elif tag_val == RecordTag.TAG_SUSPICIOUS:
                        susp_counts[pname] = susp_counts.get(pname, 0) + 1
        except Exception:
            logger.debug("Skipping RecordTag enrichment for system=%s", system.id, exc_info=True)

    return det_counts, mal_counts, susp_counts


def sync_host_processes(
    system: System,
    *,
    es: Elasticsearch | None = None,
) -> dict[str, int]:
    """Sync rolled-up HostProcess rows for one System from Elasticsearch into Postgres."""
    from .models import HostProcess

    client = es if es is not None else _default_es_client()
    case_name = get_case_name_for_es(system.organization)
    system_names = candidate_system_names(system)
    if not case_name or not system_names:
        return {"synced": 0, "created": 0, "updated": 0, "deleted": 0}

    collector = _ProcessCollector()
    collectors = (
        ("evtx", _collect_evtx),
        ("memory", _collect_memory),
        ("mpenginedb", _collect_mpenginedb),
        ("defender_mplog", _collect_defender_mplog),
        ("prefetch", _collect_prefetch),
        ("srum", _collect_srum),
        ("activities_cache", _collect_activities_cache),
        ("powershell_history", _collect_powershell_history),
        ("amcache", _collect_amcache),
        ("shimcache", _collect_shimcache),
    )
    for label, fn in collectors:
        try:
            fn(client, case_name, system_names, collector)
        except Exception:
            logger.warning(
                "HostProcess collector %s failed for system=%s",
                label,
                system.id,
                exc_info=True,
            )

    merged = collector.finalized()
    det_counts, mal_counts, susp_counts = _enrich_detections_and_tags(
        client, system, case_name, system_names, merged
    )

    update_fields = [
        "name",
        "path",
        "sha256",
        "sha1",
        "md5",
        "publisher",
        "sources",
        "source_counts",
        "execution_count",
        "first_seen",
        "last_seen",
        "users",
        "parent_processes",
        "command_lines",
        "pid_instances",
        "is_lolbin",
        "detection_count",
        "tagged_malicious",
        "tagged_suspicious",
    ]

    created_count = 0
    updated_count = 0
    deleted_count = 0
    with transaction.atomic():
        existing_map = {row.process_key: row for row in HostProcess.objects.filter(system=system)}
        to_create: list[HostProcess] = []
        to_update: list[HostProcess] = []
        keep_keys: set[str] = set()

        for pkey, acc in merged.items():
            keep_keys.add(pkey)
            sources_sorted = sorted(acc.source_counts.keys())
            values = {
                "name": acc.name,
                "path": acc.path,
                "sha256": acc.sha256,
                "sha1": acc.sha1,
                "md5": acc.md5,
                "publisher": acc.publisher,
                "sources": sources_sorted,
                "source_counts": acc.source_counts,
                "execution_count": acc.execution_count,
                "first_seen": acc.first_seen,
                "last_seen": acc.last_seen,
                "users": acc.users,
                "parent_processes": acc.parent_processes,
                "command_lines": acc.command_lines,
                "pid_instances": acc.pid_instances,
                "is_lolbin": acc.name in LOLBIN_NAMES,
                "detection_count": det_counts.get(acc.name, 0),
                "tagged_malicious": mal_counts.get(acc.name, 0),
                "tagged_suspicious": susp_counts.get(acc.name, 0),
            }
            existing = existing_map.get(pkey)
            if existing is None:
                to_create.append(
                    HostProcess(
                        organization_id=system.organization_id,
                        system_id=system.id,
                        process_key=pkey,
                        **values,
                    )
                )
            else:
                for k, v in values.items():
                    setattr(existing, k, v)
                to_update.append(existing)

        if to_create:
            HostProcess.objects.bulk_create(to_create, batch_size=500)
            created_count = len(to_create)
        if to_update:
            HostProcess.objects.bulk_update(to_update, update_fields, batch_size=500)
            updated_count = len(to_update)
        stale_keys = set(existing_map.keys()) - keep_keys
        if stale_keys:
            deleted_count, _ = HostProcess.objects.filter(
                system=system, process_key__in=list(stale_keys)
            ).delete()

    return {
        "synced": len(merged),
        "created": created_count,
        "updated": updated_count,
        "deleted": deleted_count,
    }
