#!/usr/bin/env python3
import json
import logging
import os
import shutil
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from time import perf_counter, sleep
from typing import Any, Dict, Iterator, List, Optional, Sequence, TextIO, Union

from elasticsearch import ConnectionError as EsConnectionError
from elasticsearch import ConnectionTimeout, TransportError, helpers

from processor.fe_env import (
    effective_parser_threads,
    lower_subprocess_priority,
)

from ..base_parser import BaseParser, ParserResult
from ..bulk_limits import bulk_chunk_size, bulk_max_chunk_bytes
from ..mft.mft2es import bulk_meta_line_for_index
from ..ocsf_field_mappings import EVTX_INDEX_MAPPING_VERSION
from ..path_context import extract_case_system_from_paths, extract_raw_case_system_from_paths
from .evtx_ocsf import compute_evtx_document_id, evtx_to_ocsf, extract_6011_hostname_change

logger = logging.getLogger(__name__)

EVTX_INTERCHANGE_JSONL = "jsonl"
EVTX_INTERCHANGE_OCSF_BULK = "ocsf-bulk"
_OCSF_BULK_PROBE_CACHE: dict[str, bool] = {}

# Read/write alias used by parsers and search UI.
INDEX_ALIAS = "evtx"
# Physical index with explicit mapping v2.
INDEX_PHYSICAL_V2 = "evtx-v2"
# Legacy physical index name before migration.
INDEX_LEGACY_V1 = "evtx"


def _sanitize_ocsf_for_index(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Remove legacy indexed raw payloads that cause ES dynamic-mapping conflicts.

    Also projects EventData into searchable flattened `event_data` for Hayabusa/Sigma
    queries (mapping v2.2). `unmapped.evtx_event_data` remains stored but not indexed.
    """
    unmapped = doc.get("unmapped")
    if isinstance(unmapped, dict):
        unmapped.pop("raw_evtx_event", None)
        event_data = unmapped.get("evtx_event_data")
        if isinstance(event_data, dict) and event_data and "event_data" not in doc:
            flat = _flatten_event_data_leaves(event_data)
            if flat:
                doc["event_data"] = flat
    return doc


def _flatten_event_data_leaves(event_data: Dict[str, Any], *, prefix: str = "") -> Dict[str, Any]:
    """Project nested EventData/UserData into leaf keys for ES `flattened` search.

    Nested dicts become dotted keys (e.g. UserData.LogFileCleared.SubjectLogonId)
    so hex logon ids and similar values are searchable — not buried in one JSON string.
    """
    flat: Dict[str, Any] = {}
    for key, value in event_data.items():
        if value is None:
            continue
        path = f"{prefix}.{key}" if prefix else str(key)
        if isinstance(value, dict):
            flat.update(_flatten_event_data_leaves(value, prefix=path))
        elif isinstance(value, list):
            flat[path] = json.dumps(value, default=str)
        else:
            flat[path] = value
    return flat


def _evtx_metadata_mapping() -> Dict[str, Any]:
    """Explicit metadata subfields for detection-critical queries."""
    return {
        "type": "object",
        "dynamic": False,
        "properties": {
            "version": {"type": "keyword"},
            "mapping_version": {"type": "keyword"},
            "event_code": {"type": "keyword"},
            "log_name": {"type": "keyword"},
            "log_source": {"type": "keyword"},
            "log_provider": {"type": "keyword"},
            "original_event_uid": {"type": "keyword"},
            "original_time": {"type": "date", "ignore_malformed": True},
            "correlation_uid": {"type": "keyword"},
            "log_format": {"type": "keyword"},
            "ingest_time": {"type": "date", "ignore_malformed": True},
            "sequence": {"type": "long"},
            "uid": {"type": "keyword"},
            "product": {
                "type": "object",
                "dynamic": False,
                "properties": {
                    "name": {"type": "keyword"},
                    "version": {"type": "keyword"},
                },
            },
            "profiles": {"type": "keyword"},
        },
    }


def _evtx_unmapped_mapping() -> Dict[str, Any]:
    """Explicit unmapped subfields; large blobs are stored but not indexed."""
    return {
        "type": "object",
        "dynamic": False,
        "properties": {
            "channel": {"type": "keyword"},
            "event_id": {"type": "integer"},
            "logon_type": {"type": "integer"},
            "is_rdp": {"type": "boolean"},
            "status_code": {"type": "keyword"},
            "time_status": {"type": "keyword"},
            "rdp_disconnect_reason": {"type": "integer"},
            "logon_id": {"type": "keyword"},
            "linked_logon_id": {"type": "keyword"},
            "cleared_log_channel": {"type": "keyword"},
            "ts_session_id": {"type": "keyword"},
            "group_names": {"type": "keyword"},
            "group_sids": {"type": "keyword"},
            "privilege_names": {"type": "keyword"},
            "evtx_system": {"type": "object", "enabled": False},
            "evtx_event_data": {"type": "object", "enabled": False},
            "raw_evtx_event": {"type": "object", "enabled": False},
            "message_number": {"type": "integer"},
            "message_total": {"type": "integer"},
            "script_block_id": {"type": "keyword"},
            "reassembled": {"type": "boolean"},
            "reassembly_status": {"type": "keyword"},
            "source_fragment_ids": {"type": "keyword"},
            "evtx_recovered": {"type": "boolean"},
        },
    }


def _text_keyword_field() -> Dict[str, Any]:
    return {
        "type": "text",
        "fields": {"keyword": {"type": "keyword", "ignore_above": 2048}},
    }


# Searchable EventData projection for Hayabusa/Sigma (added in mapping v2.2).
def _event_data_flattened_mapping() -> Dict[str, Any]:
    return {"type": "flattened"}


def clear_evtx_ocsf_bulk_probe_cache() -> None:
    _OCSF_BULK_PROBE_CACHE.clear()


def fe_evtx_supports_ocsf_bulk(bin_path: Path, *, timeout_s: float = 10.0) -> bool:
    """Return True when ``fe-evtx --help`` lists ``ocsf-bulk``."""
    key = str(bin_path.resolve())
    if key in _OCSF_BULK_PROBE_CACHE:
        return _OCSF_BULK_PROBE_CACHE[key]
    try:
        proc = subprocess.run(
            [str(bin_path), "--help"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    help_text = f"{proc.stdout or ''}{proc.stderr or ''}"
    supported = EVTX_INTERCHANGE_OCSF_BULK in help_text
    _OCSF_BULK_PROBE_CACHE[key] = supported
    return supported


def select_evtx_interchange(bin_path: Path) -> str:
    """Choose JSONL vs ocsf-bulk before parsing (kill switch / opt-in / probe)."""
    from processor.fe_env import fe_evtx_interchange, fe_evtx_use_ocsf_bulk

    if fe_evtx_interchange() == EVTX_INTERCHANGE_JSONL:
        return EVTX_INTERCHANGE_JSONL
    if not fe_evtx_use_ocsf_bulk():
        return EVTX_INTERCHANGE_JSONL
    if fe_evtx_supports_ocsf_bulk(bin_path):
        return EVTX_INTERCHANGE_OCSF_BULK
    logger.warning(
        "fe-evtx at %s does not list %s in --help; using JSONL interchange",
        bin_path,
        EVTX_INTERCHANGE_OCSF_BULK,
    )
    return EVTX_INTERCHANGE_JSONL


def _resolve_fe_evtx_path() -> Path:
    """Resolve the ``fe-evtx`` binary: explicit ``FE_EVTX_PATH`` override, then default paths."""
    env = os.environ.get("FE_EVTX_PATH", "").strip()
    if env:
        p = Path(env)
        if p.is_file():
            return p
        logger.warning("FE_EVTX_PATH set but not a file: %s", env)
    image_fe = Path("/usr/local/bin/fe-evtx")
    if image_fe.is_file():
        return image_fe
    which_fe = shutil.which("fe-evtx")
    if which_fe:
        return Path(which_fe)
    return Path(__file__).resolve().parent / "fe-evtx"


def _ingest_now_for_actions() -> datetime:
    """Wall-clock ingest time, or a fixed value when parity harness sets ``FE_EVTX_PARITY_INGEST_TIME``."""
    from processor.fe_env import fe_env

    raw = fe_env("FE_EVTX_PARITY_INGEST_TIME").strip()
    if raw:
        normalized = raw.replace("Z", "+00:00")
        return datetime.fromisoformat(normalized)
    return datetime.now(timezone.utc)


def _apply_index_timestamps(ocsf: Dict[str, Any], ingest_now: datetime) -> None:
    """Set @timestamp and ingest metadata without fabricating source event time."""
    meta = ocsf.setdefault("metadata", {})
    meta["ingest_time"] = ingest_now.isoformat()
    time_ms = ocsf.get("time")
    unmapped = ocsf.setdefault("unmapped", {})
    if time_ms is not None:
        try:
            dt = datetime.fromtimestamp(int(time_ms) / 1000.0, tz=timezone.utc)
            ocsf["@timestamp"] = dt.isoformat()
            return
        except (ValueError, TypeError, OSError):
            unmapped["time_status"] = "invalid"
    ocsf["@timestamp"] = ingest_now.isoformat()
    if unmapped.get("time_status") in (None, "ok"):
        unmapped["time_status"] = "missing"


def _iter_jsonl_lines(data: Union[str, TextIO, Iterator[str]]) -> Iterator[str]:
    """Yield JSONL lines from a string, file, or iterator without requiring a full list."""
    if isinstance(data, str):
        lines = data.splitlines()
    else:
        lines = data
    for line in lines:
        if line and line.strip():
            yield line


class EVTXParser(BaseParser):
    """EVTX-specific parser implementation."""

    INDEX_NAME = INDEX_ALIAS
    INDEX_PHYSICAL = INDEX_PHYSICAL_V2
    BULK_CHUNK_SIZE = 1000
    PROGRESS_LOG_EVERY = 50_000

    def __init__(self):
        super().__init__()

    def parse(self, input_file: Path, output_file: Path, progress=None) -> ParserResult:
        """Execute fe-evtx and stream events into Elasticsearch.

        Pipes dump stdout → OCSF → ES bulk chunks so a large EVTX Artifact does
        not materialize the full JSONL plus bulk-action list in RAM.
        """
        err_path = None
        proc = None
        try:
            if input_file.stat().st_size == 0:
                return ParserResult(
                    success=True,
                    output_file=None,
                    parsed_data={
                        "total_records": 0,
                        "failed_records": 0,
                        "total_time": "0:00:00",
                        "message": "EVTX file is empty (0 bytes)",
                    },
                )

            fe_evtx_path = _resolve_fe_evtx_path()
            if not fe_evtx_path.is_file():
                return ParserResult(
                    success=False,
                    error=(
                        "fe-evtx not found. Set FE_EVTX_PATH to a Linux ELF binary "
                        f"(Docker installs /usr/local/bin/fe-evtx). Tried: {fe_evtx_path}"
                    ),
                )
            try:
                os.chmod(fe_evtx_path, 0o755)
            except OSError:
                pass

            case_name, system_name = extract_case_system_from_paths(input_file, output_file)
            interchange = select_evtx_interchange(fe_evtx_path)

            cmd = [
                str(fe_evtx_path),
                "--no-confirm-overwrite",
                "--separate-json-attributes",
            ]
            if interchange == EVTX_INTERCHANGE_OCSF_BULK:
                cmd.extend(
                    [
                        "-o",
                        EVTX_INTERCHANGE_OCSF_BULK,
                        "--case",
                        case_name,
                        "--system",
                        system_name,
                    ]
                )
            else:
                cmd.extend(["-o", "jsonl"])
            # Auto-size parser threads to container CPU budget unless FE_PARSER_THREADS
            # is explicitly set.
            cmd.extend(["--threads", str(effective_parser_threads())])
            cmd.append(str(input_file))
            logger.info("Running %s (%s): %s", fe_evtx_path.name, interchange, " ".join(cmd))

            with tempfile.NamedTemporaryFile(
                suffix=".fe_evtx.err", mode="w", delete=False, encoding="utf-8"
            ) as err_file:
                err_path = err_file.name

            with open(err_path, "w", encoding="utf-8") as err_handle:
                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=err_handle,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                pid = getattr(proc, "pid", None)
                if isinstance(pid, int):
                    lower_subprocess_priority(pid)
                try:
                    if proc.stdout is None:
                        return ParserResult(
                            success=False,
                            error="fe-evtx stdout pipe missing",
                        )
                    from ..stage_timing import time_upstream

                    dump_stdout = time_upstream(proc.stdout, "dump")
                    if interchange == EVTX_INTERCHANGE_OCSF_BULK:
                        success, stats = self.process_ocsf_bulk_stream_to_elasticsearch(
                            dump_stdout,
                            case_name,
                            system_name,
                            progress=progress,
                        )
                    else:
                        success, stats = self.process_to_elasticsearch(
                            dump_stdout,
                            case_name,
                            system_name,
                            progress=progress,
                        )
                except Exception:
                    proc.kill()
                    raise
                finally:
                    if proc.stdout is not None:
                        proc.stdout.close()
                    if proc.poll() is None:
                        try:
                            proc.wait(timeout=30)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            proc.wait()

            stderr = ""
            try:
                stderr = Path(err_path).read_text(encoding="utf-8", errors="replace")
            except OSError:
                pass

            if proc.returncode not in (0, None):
                return ParserResult(
                    success=False,
                    error=f"fe-evtx failed: {stderr}",
                )

            if success and stats.get("hostname_6011_entries"):
                try:
                    from processor.hostname_history import merge_evtx_6011_into_hostname_history
                    from processor.models import System

                    raw_case, raw_folder = extract_raw_case_system_from_paths(
                        input_file, output_file
                    )
                    system = System.objects.filter(
                        organization__folder_path=raw_case,
                        folder_path=raw_folder,
                    ).first()
                    if system is None:
                        raise System.DoesNotExist(f"case={raw_case!r} folder_path={raw_folder!r}")
                    merge_evtx_6011_into_hostname_history(
                        system,
                        stats["hostname_6011_entries"],
                    )
                except System.DoesNotExist:
                    logger.warning(
                        "System not found for case folder=%s system folder=%s; skipping 6011 hostname merge",
                        case_name,
                        system_name,
                    )
                except Exception as e:
                    logger.warning("Failed to merge evtx 6011 into hostname_history: %s", e)

            return ParserResult(success=success, output_file=None, parsed_data=stats)

        except Exception as e:
            logger.error("Error in parse: %s", e, exc_info=True)
            return ParserResult(success=False, error=str(e))
        finally:
            if err_path:
                try:
                    os.unlink(err_path)
                except OSError:
                    pass

    def ensure_evtx_v2_index_and_alias(self) -> None:
        """Create evtx-v2 with v2 mapping and ensure alias `evtx` points to it for writes."""
        from ..es_index_settings import apply_default_index_settings
        from ..es_readiness_cache import is_es_ready_cached, mark_es_ready

        cache_key = f"{INDEX_PHYSICAL_V2}|{EVTX_INDEX_MAPPING_VERSION}"
        if is_es_ready_cached(self.es, "evtx_v2", cache_key):
            return
        mapping = self.get_index_mapping()
        apply_default_index_settings(INDEX_PHYSICAL_V2, mapping)
        if not self.es.indices.exists(index=INDEX_PHYSICAL_V2):
            self.es.indices.create(index=INDEX_PHYSICAL_V2, body=mapping)
            logger.info(
                "Created physical index '%s' (mapping %s)",
                INDEX_PHYSICAL_V2,
                EVTX_INDEX_MAPPING_VERSION,
            )

        alias_info = {}
        if self.es.indices.exists_alias(name=INDEX_ALIAS):
            alias_info = self.es.indices.get_alias(name=INDEX_ALIAS)

        if INDEX_PHYSICAL_V2 not in alias_info:
            actions = [{"add": {"index": INDEX_PHYSICAL_V2, "alias": INDEX_ALIAS}}]
            if INDEX_LEGACY_V1 in alias_info and INDEX_LEGACY_V1 != INDEX_PHYSICAL_V2:
                actions.insert(0, {"remove": {"index": INDEX_LEGACY_V1, "alias": INDEX_ALIAS}})
            self.es.indices.update_aliases(body={"actions": actions})
            logger.info("Alias '%s' now includes index '%s'", INDEX_ALIAS, INDEX_PHYSICAL_V2)

        self.ensure_evtx_v2_mapping_upgrade()
        mark_es_ready(self.es, "evtx_v2", cache_key)

    def ensure_evtx_v2_mapping_upgrade(self) -> None:
        """PUT additive mapping properties (v2.2+) without reindex when possible."""
        if not self.es.indices.exists(index=INDEX_PHYSICAL_V2):
            return
        props = self.get_index_mapping()["mappings"]["properties"]
        upgrade = {"properties": props}
        try:
            self.es.indices.put_mapping(index=INDEX_PHYSICAL_V2, body=upgrade)
            logger.info("Applied EVTX mapping upgrade %s", EVTX_INDEX_MAPPING_VERSION)
        except Exception as exc:
            logger.warning("EVTX mapping upgrade skipped: %s", exc)

    def _action_from_raw_event(
        self,
        raw_event: Dict[str, Any],
        case_name: str,
        system_name: str,
        ingest_now: datetime,
    ) -> Optional[Dict[str, Any]]:
        """Build one Elasticsearch bulk action from a fe-evtx JSON event."""
        ocsf = evtx_to_ocsf(raw_event)
        if not ocsf:
            return None
        ocsf = _sanitize_ocsf_for_index(ocsf)
        ocsf["case_name"] = case_name
        ocsf["system_name"] = system_name
        ocsf["type"] = "evtx"
        _apply_index_timestamps(ocsf, ingest_now)
        return {
            "_index": self.INDEX_NAME,
            "_id": compute_evtx_document_id(ocsf, case_name, system_name, raw_event),
            "_source": ocsf,
        }

    def _iter_actions_from_jsonl(
        self,
        data: Union[str, TextIO, Iterator[str]],
        case_name: str,
        system_name: str,
        hostname_6011_entries: List[Dict[str, Any]],
    ) -> Iterator[Dict[str, Any]]:
        """Yield bulk actions from EVTX JSONL without materializing the full set.

        When no EVTX stage recorder is installed (the production and default
        testbed path), this is the original loop. ``FE_EVTX_STAGES=1``
        installs a recorder that splits loads / map / blob.
        """
        from .stage_detail import get_evtx_stage_recorder

        recorder = get_evtx_stage_recorder()
        if recorder is None:
            yield from self._iter_actions_untimed(
                data, case_name, system_name, hostname_6011_entries
            )
            return
        yield from self._iter_actions_timed(
            data, case_name, system_name, hostname_6011_entries, recorder
        )

    def _extract_6011_from_source_dict(self, source: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        unmapped = source.get("unmapped")
        if not isinstance(unmapped, dict):
            return None
        ch = unmapped.get("channel")
        eid = unmapped.get("event_id")
        if not (isinstance(ch, str) and ch.strip().lower() == "system" and str(eid) == "6011"):
            return None
        raw_ev = source.get("evtx_raw")
        ev_6011 = extract_6011_hostname_change(raw_ev) if isinstance(raw_ev, dict) else None
        if ev_6011:
            return ev_6011
        ed = unmapped.get("evtx_event_data")
        data = ed.get("Data") if isinstance(ed, dict) else None
        if isinstance(data, (list, tuple)) and len(data) >= 2:
            old_name = (data[0] or "").strip()
            new_name = (data[1] or "").strip()
            if old_name:
                return {
                    "time_ms": source.get("time"),
                    "old_name": old_name,
                    "new_name": new_name,
                }
        return None

    def _iter_actions_from_ocsf_bulk(
        self,
        stream: Union[str, TextIO, Iterator[str]],
        hostname_6011_entries: List[Dict[str, Any]],
    ) -> Iterator[Dict[str, Any]]:
        """Yield bulk actions from ``fe-evtx -o ocsf-bulk`` stdout."""
        for line in _iter_jsonl_lines(stream):
            line = line.strip("\r")
            if not line or "\t" not in line:
                continue
            id_json, source_json = line.split("\t", 1)
            doc_id = json.loads(id_json)
            if not isinstance(doc_id, str):
                continue
            source = json.loads(source_json)
            if not isinstance(source, dict):
                continue
            ev_6011 = self._extract_6011_from_source_dict(source)
            if ev_6011:
                hostname_6011_entries.append(ev_6011)
            yield {
                "_index": self.INDEX_NAME,
                "_id": doc_id,
                "_source": source,
            }

    def _send_bulk_ndjson(
        self,
        body_lines: Sequence[str],
        *,
        max_retries: int = 3,
        request_timeout: int = 120,
    ) -> Dict[str, Any]:
        attempt = 0
        backoff = 2.0
        while True:
            try:
                return self.es.bulk(
                    body=list(body_lines),
                    request_timeout=request_timeout,
                    filter_path="errors,items.*.status,items.*.error",
                )
            except (EsConnectionError, ConnectionTimeout):
                if attempt >= max_retries:
                    raise
            except TransportError as exc:
                status = getattr(exc, "status_code", None)
                if status not in (429, 503) or attempt >= max_retries:
                    raise
            sleep(min(backoff, 600.0))
            backoff *= 2.0
            attempt += 1

    @staticmethod
    def _bulk_item_op(item: Any) -> Optional[Dict[str, Any]]:
        if not isinstance(item, dict) or not item:
            return None
        op = next(iter(item.values()), None)
        return op if isinstance(op, dict) else None

    @classmethod
    def _bulk_item_failed(cls, item: Any) -> bool:
        op = cls._bulk_item_op(item)
        if op is None or op.get("error"):
            return True
        status = op.get("status")
        return isinstance(status, int) and not (200 <= status < 300)

    @classmethod
    def _bulk_item_retryable(cls, item: Any) -> bool:
        op = cls._bulk_item_op(item)
        status = op.get("status") if op is not None else None
        return status in (429, 503)

    def _flush_ocsf_bulk_chunk(
        self,
        body_lines: Sequence[str],
        chunk_ids: Sequence[str],
        *,
        case_name: str,
        system_name: str,
        progress=None,
        max_retries: int = 3,
    ) -> tuple[int, int, int]:
        from ..stage_timing import time_block

        pending_ids = list(chunk_ids)
        pending_lines = list(body_lines)
        total_records = 0
        failed_records = 0
        seen = 0
        attempt = 0
        backoff = 2.0

        while pending_ids:
            with time_block("bulk"):
                response = self._send_bulk_ndjson(pending_lines)
            items = response.get("items") or []
            chunk_n = len(pending_ids)
            if not response.get("errors") and not items:
                total_records += chunk_n
                seen += chunk_n
                break
            if (
                not response.get("errors")
                and len(items) >= chunk_n
                and all(not self._bulk_item_failed(items[i]) for i in range(chunk_n))
            ):
                total_records += chunk_n
                seen += chunk_n
                break

            next_ids: List[str] = []
            next_lines: List[str] = []
            for idx, doc_id in enumerate(pending_ids):
                item = items[idx] if idx < len(items) else None
                if item is None:
                    failed_records += 1
                    seen += 1
                    if failed_records <= 20:
                        logger.error("missing EVTX bulk item for _id=%s", doc_id)
                    continue
                if not self._bulk_item_failed(item):
                    total_records += 1
                    seen += 1
                    continue
                if self._bulk_item_retryable(item) and attempt < max_retries:
                    next_ids.append(doc_id)
                    next_lines.append(pending_lines[2 * idx])
                    next_lines.append(pending_lines[2 * idx + 1])
                    continue
                failed_records += 1
                seen += 1
                if failed_records <= 20:
                    logger.error("Failed to index EVTX document: %s", item)

            if seen % self.PROGRESS_LOG_EVERY == 0 and seen:
                logger.info(
                    "EVTX indexing progress records=%s failed=%s case=%s system=%s",
                    total_records,
                    failed_records,
                    case_name,
                    system_name,
                )
                if progress:
                    progress(total_records)

            if not next_ids:
                break
            sleep(min(backoff, 600.0))
            backoff *= 2.0
            attempt += 1
            pending_ids = next_ids
            pending_lines = next_lines

        return total_records, failed_records, seen

    def process_ocsf_bulk_stream_to_elasticsearch(
        self,
        stream: Union[str, TextIO, Iterator[str]],
        case_name: str,
        system_name: str,
        progress=None,
    ) -> tuple[bool, Dict]:
        """Index ocsf-bulk lines via raw NDJSON ``client.bulk`` passthrough."""
        from ..stage_timing import time_block

        total_start_time = perf_counter()
        hostname_6011_entries: List[Dict[str, Any]] = []
        total_records = 0
        failed_records = 0
        seen = 0
        try:
            self.ensure_evtx_v2_index_and_alias()
            chunk_docs = bulk_chunk_size(self.BULK_CHUNK_SIZE)
            max_chunk_bytes = bulk_max_chunk_bytes()
            body_lines: List[str] = []
            chunk_ids: List[str] = []
            chunk_bytes = 0

            def flush_chunk() -> None:
                nonlocal body_lines, chunk_ids, chunk_bytes, total_records, failed_records, seen
                if not chunk_ids:
                    return
                ok_n, fail_n, seen_n = self._flush_ocsf_bulk_chunk(
                    body_lines,
                    chunk_ids,
                    case_name=case_name,
                    system_name=system_name,
                    progress=progress,
                )
                total_records += ok_n
                failed_records += fail_n
                seen += seen_n
                body_lines = []
                chunk_ids = []
                chunk_bytes = 0

            with time_block("map"):
                for line in _iter_jsonl_lines(stream):
                    line = line.strip("\r")
                    if not line or "\t" not in line:
                        continue
                    id_json, source_json = line.split("\t", 1)
                    doc_id = json.loads(id_json)
                    if not isinstance(doc_id, str):
                        continue
                    if "6011" in source_json and (
                        "System" in source_json or "system" in source_json
                    ):
                        try:
                            src_obj = json.loads(source_json)
                        except json.JSONDecodeError:
                            src_obj = None
                        if isinstance(src_obj, dict):
                            ev_6011 = self._extract_6011_from_source_dict(src_obj)
                            if ev_6011:
                                hostname_6011_entries.append(ev_6011)
                    meta = bulk_meta_line_for_index(self.INDEX_NAME, doc_id)
                    entry_bytes = len(meta) + len(source_json) + 2
                    if chunk_ids and (
                        len(chunk_ids) >= chunk_docs or chunk_bytes + entry_bytes > max_chunk_bytes
                    ):
                        flush_chunk()
                    body_lines.append(meta)
                    body_lines.append(source_json)
                    chunk_ids.append(doc_id)
                    chunk_bytes += entry_bytes

            flush_chunk()
            if progress and total_records:
                progress(total_records)
            self.create_aliases(case_name, system_name, index_name=self.INDEX_PHYSICAL)
            elapsed = perf_counter() - total_start_time
            stats = {
                "total_records": total_records,
                "failed_records": failed_records,
                "total_time": str(timedelta(seconds=elapsed)),
                "hostname_6011_entries": hostname_6011_entries,
                "evtx_interchange": EVTX_INTERCHANGE_OCSF_BULK,
                "bulk_transport": "raw_ndjson",
            }
            return failed_records == 0, stats
        except Exception as e:
            error_msg = (
                f"Error processing ocsf-bulk to Elasticsearch after "
                f"{timedelta(seconds=perf_counter() - total_start_time)}: {e}"
            )
            logger.error(error_msg, exc_info=True)
            return False, {"error": error_msg}

    def _iter_actions_untimed(
        self,
        data: Union[str, TextIO, Iterator[str]],
        case_name: str,
        system_name: str,
        hostname_6011_entries: List[Dict[str, Any]],
    ) -> Iterator[Dict[str, Any]]:
        from ..search_blob import attach_search_blob

        ingest_now = _ingest_now_for_actions()
        for line in _iter_jsonl_lines(data):
            try:
                raw_event = json.loads(line)
                ev_6011 = extract_6011_hostname_change(raw_event)
                if ev_6011:
                    hostname_6011_entries.append(ev_6011)
                action = self._action_from_raw_event(raw_event, case_name, system_name, ingest_now)
                if not action:
                    continue
                attach_search_blob(action["_source"])
                yield action
            except json.JSONDecodeError as e:
                logger.warning("Failed to parse EVTX event: %s", e)
                continue

    def _iter_actions_timed(
        self,
        data: Union[str, TextIO, Iterator[str]],
        case_name: str,
        system_name: str,
        hostname_6011_entries: List[Dict[str, Any]],
        recorder: Any,
    ) -> Iterator[Dict[str, Any]]:
        from ..search_blob import attach_search_blob

        ingest_now = _ingest_now_for_actions()
        for line in _iter_jsonl_lines(data):
            try:
                with recorder.measure("loads"):
                    raw_event = json.loads(line)
                with recorder.measure("map"):
                    ev_6011 = extract_6011_hostname_change(raw_event)
                    if ev_6011:
                        hostname_6011_entries.append(ev_6011)
                    action = self._action_from_raw_event(
                        raw_event, case_name, system_name, ingest_now
                    )
                if not action:
                    continue
                with recorder.measure("blob"):
                    attach_search_blob(action["_source"])
                yield action
            except json.JSONDecodeError as e:
                logger.warning("Failed to parse EVTX event: %s", e)
                continue

    def _index_action_stream(
        self,
        actions,
        case_name: str,
        system_name: str,
        progress=None,
    ) -> tuple[int, int]:
        """Bulk-index a generator of actions; never collect the full batch in RAM."""
        from ..stage_timing import time_block, time_upstream

        total_records = 0
        failed_records = 0
        seen = 0
        mapped = time_upstream(actions, "map")
        with time_block("bulk"):
            stream = helpers.streaming_bulk(
                self.es,
                mapped,
                chunk_size=bulk_chunk_size(self.BULK_CHUNK_SIZE),
                max_chunk_bytes=bulk_max_chunk_bytes(),
                request_timeout=120,
                max_retries=3,
                raise_on_error=False,
                yield_ok=True,
            )
            for ok, item in stream:
                seen += 1
                if ok:
                    total_records += 1
                else:
                    failed_records += 1
                    if failed_records <= 20:
                        logger.error("Failed to index EVTX document: %s", item)
                if seen % self.PROGRESS_LOG_EVERY == 0:
                    logger.info(
                        "EVTX indexing progress records=%s failed=%s case=%s system=%s",
                        total_records,
                        failed_records,
                        case_name,
                        system_name,
                    )
                    if progress:
                        progress(total_records)
        if progress and total_records:
            progress(total_records)
        if seen == 0:
            logger.info(
                "EVTX file contains no events, creating aliases for case '%s' and system '%s'",
                case_name,
                system_name,
            )
        return total_records, failed_records

    def process_to_elasticsearch(
        self,
        data: Union[str, TextIO, Iterator[str]],
        case_name: str,
        system_name: str,
        from_string: bool = False,
        progress=None,
    ) -> tuple[bool, Dict]:
        """Stream EVTX JSONL to Elasticsearch (chunked; does not keep all actions)."""
        total_start_time = perf_counter()
        hostname_6011_entries: List[Dict[str, Any]] = []
        try:
            self.ensure_evtx_v2_index_and_alias()
            total_records, failed_records = self._index_action_stream(
                self._iter_actions_from_jsonl(data, case_name, system_name, hostname_6011_entries),
                case_name,
                system_name,
                progress=progress,
            )
            self.create_aliases(case_name, system_name, index_name=self.INDEX_PHYSICAL)
            total_time = perf_counter() - total_start_time
            stats = {
                "total_records": total_records,
                "failed_records": failed_records,
                "total_time": str(timedelta(seconds=total_time)),
                "hostname_6011_entries": hostname_6011_entries,
            }
            return True, stats
        except Exception as e:
            error_msg = (
                f"Error processing to Elasticsearch after "
                f"{timedelta(seconds=perf_counter() - total_start_time)}: {e}"
            )
            logger.error(error_msg, exc_info=True)
            return False, {"error": error_msg}

    def create_aliases(
        self, case_name: str, system_name: str, index_name: Optional[str] = None
    ) -> None:
        """Create Elasticsearch aliases for case and system on the physical index."""
        physical = index_name or self.INDEX_PHYSICAL
        aliases = [
            {
                "add": {
                    "index": physical,
                    "alias": f"case_{case_name}",
                    "filter": {"term": {"case_name": case_name}},
                }
            },
            {
                "add": {
                    "index": physical,
                    "alias": f"system_{system_name}",
                    "filter": {"term": {"system_name": system_name}},
                }
            },
        ]
        self.es.indices.update_aliases(body={"actions": aliases})
        logger.info(
            "Created aliases for case '%s' and system '%s' on %s", case_name, system_name, physical
        )

    def get_index_mapping(self) -> Dict:
        """Return OCSF-friendly mapping v2 for EVTX records."""
        from ..search_blob import merge_search_blob_mapping

        mapping: Dict[str, Any] = {
            "settings": {
                "index.mapping.total_fields.limit": 10000,
                "index.mapping.depth.limit": 100,
            },
            "mappings": {
                "dynamic": False,
                "dynamic_templates": [
                    {
                        "error_fields": {
                            "match": "*Error*",
                            "mapping": {"type": "keyword"},
                        }
                    }
                ],
                "properties": {
                    "@timestamp": {"type": "date"},
                    "type": {"type": "keyword"},
                    "case_name": {"type": "keyword"},
                    "system_name": {"type": "keyword"},
                    # Analyst triage tags (m/s/g). Required under dynamic:false — otherwise
                    # search_update stores tags in _source (UI badge) but they are not
                    # indexed, so tag filters never match EVTX.
                    "tags": {"type": "keyword"},
                    "event_data": _event_data_flattened_mapping(),
                    "class_uid": {"type": "integer"},
                    "type_uid": {"type": "long"},
                    "activity_id": {"type": "integer"},
                    "category_uid": {"type": "integer"},
                    "severity_id": {"type": "integer"},
                    "disposition_id": {"type": "integer"},
                    "status_id": {"type": "integer"},
                    "status_code": {"type": "keyword"},
                    "time": {"type": "long"},
                    "logon_type_id": {"type": "integer"},
                    "message": {
                        "type": "text",
                        "fields": {"keyword": {"type": "keyword", "ignore_above": 2048}},
                    },
                    "actor": {
                        "properties": {
                            "user": {
                                "properties": {
                                    "name": {
                                        "type": "text",
                                        "fields": {
                                            "keyword": {"type": "keyword", "ignore_above": 2048}
                                        },
                                    },
                                    "domain": {"type": "keyword"},
                                    "uid": {"type": "keyword"},
                                    "type_id": {"type": "integer"},
                                    "type": {"type": "keyword"},
                                }
                            },
                            "session": {
                                "properties": {
                                    "uid": {"type": "keyword"},
                                }
                            },
                            "process": {
                                "properties": {
                                    "pid": {"type": "long"},
                                    "name": {"type": "keyword"},
                                    "cmd_line": _text_keyword_field(),
                                    "command_line": _text_keyword_field(),
                                    "file": {
                                        "properties": {
                                            "path": _text_keyword_field(),
                                        }
                                    },
                                    "parent_process": {
                                        "properties": {
                                            "pid": {"type": "long"},
                                            "name": {"type": "keyword"},
                                            "cmd_line": _text_keyword_field(),
                                            "command_line": _text_keyword_field(),
                                            "file": {
                                                "properties": {
                                                    "path": _text_keyword_field(),
                                                }
                                            },
                                        }
                                    },
                                }
                            },
                        }
                    },
                    "user": {
                        "properties": {
                            "name": {
                                "type": "text",
                                "fields": {"keyword": {"type": "keyword", "ignore_above": 2048}},
                            },
                            "domain": {"type": "keyword"},
                            "uid": {"type": "keyword"},
                            "type_id": {"type": "integer"},
                            "type": {"type": "keyword"},
                        }
                    },
                    "resources": {
                        "type": "nested",
                        "properties": {
                            "name": {"type": "keyword"},
                            "uid": {"type": "keyword"},
                            "type": {"type": "keyword"},
                            "desc": {"type": "text"},
                        },
                    },
                    "win_service": {
                        "properties": {
                            "name": {"type": "keyword"},
                            "cmd_line": {
                                "type": "text",
                                "fields": {"keyword": {"type": "keyword", "ignore_above": 2048}},
                            },
                        }
                    },
                    "src_endpoint": {
                        "properties": {
                            "ip": {"type": "ip", "ignore_malformed": True},
                            "name": {
                                "type": "text",
                                "fields": {"keyword": {"type": "keyword", "ignore_above": 2048}},
                            },
                            "hostname": {
                                "type": "text",
                                "fields": {"keyword": {"type": "keyword", "ignore_above": 2048}},
                            },
                            "port": {"type": "integer"},
                        }
                    },
                    "dst_endpoint": {
                        "properties": {
                            "ip": {"type": "ip", "ignore_malformed": True},
                            "name": {
                                "type": "text",
                                "fields": {"keyword": {"type": "keyword", "ignore_above": 2048}},
                            },
                            "hostname": {
                                "type": "text",
                                "fields": {"keyword": {"type": "keyword", "ignore_above": 2048}},
                            },
                            "port": {"type": "integer"},
                        }
                    },
                    "device": {
                        "properties": {
                            "name": {
                                "type": "text",
                                "fields": {"keyword": {"type": "keyword", "ignore_above": 2048}},
                            },
                            "hostname": {
                                "type": "text",
                                "fields": {"keyword": {"type": "keyword", "ignore_above": 2048}},
                            },
                            "domain": {"type": "keyword"},
                            "type_id": {"type": "integer"},
                            "type": {"type": "keyword"},
                            "os": {
                                "properties": {
                                    "type_id": {"type": "integer"},
                                    "type": {"type": "keyword"},
                                }
                            },
                        }
                    },
                    "script": {
                        "properties": {
                            # Full script text is searched as text. A keyword copy
                            # of a multi-kilobyte script blows up doc values.
                            "script_content": {"type": "text"},
                            "uid": {"type": "keyword"},
                        }
                    },
                    "process": {
                        "properties": {
                            "pid": {"type": "long"},
                            "name": {"type": "keyword"},
                            "cmd_line": _text_keyword_field(),
                            "command_line": _text_keyword_field(),
                            "file": {
                                "properties": {
                                    "path": _text_keyword_field(),
                                }
                            },
                            "parent_process": {
                                "properties": {
                                    "pid": {"type": "long"},
                                    "name": {"type": "keyword"},
                                    "cmd_line": _text_keyword_field(),
                                    "command_line": _text_keyword_field(),
                                    "file": {
                                        "properties": {
                                            "path": _text_keyword_field(),
                                        }
                                    },
                                }
                            },
                        }
                    },
                    "finding_info": {
                        "properties": {
                            "title": {"type": "keyword"},
                        }
                    },
                    "unmapped": _evtx_unmapped_mapping(),
                    "evtx_raw": {"type": "object", "enabled": False},
                    "metadata": _evtx_metadata_mapping(),
                },
            },
        }
        # dynamic:false — must declare search_blob or classic full-text search indexes nothing.
        return merge_search_blob_mapping(mapping)

    def prepare_actions(self, data: str, case_name: str, system_name: str) -> List[Dict]:
        """Prepare the actions for bulk indexing."""
        actions = []
        ingest_now = _ingest_now_for_actions()

        for line in data.splitlines():
            if not line.strip():
                continue

            raw_event = json.loads(line)
            ocsf = evtx_to_ocsf(raw_event)
            ocsf = _sanitize_ocsf_for_index(ocsf)
            ocsf["case_name"] = case_name
            ocsf["system_name"] = system_name
            ocsf["type"] = "evtx"
            _apply_index_timestamps(ocsf, ingest_now)
            doc_id = compute_evtx_document_id(ocsf, case_name, system_name, raw_event)
            ocsf.setdefault("metadata", {})["uid"] = doc_id

            actions.append(
                {
                    "_index": self.INDEX_NAME,
                    "_id": doc_id,
                    "_source": ocsf,
                }
            )

        from ..search_blob import finalize_bulk_actions

        finalize_bulk_actions(actions)
        return actions


def main():
    import argparse

    parser = argparse.ArgumentParser(description="EVTX Parser")
    parser.add_argument("input_file", help="Path to EVTX file")
    parser.add_argument("output_file", help="Path for output JSONL file")
    parser.add_argument("--case", help="Case name", default=None)
    parser.add_argument("--system", help="System name", default=None)

    args = parser.parse_args()

    evtx_parser = EVTXParser()
    result = evtx_parser.parse(Path(args.input_file), Path(args.output_file))
    print(result)


if __name__ == "__main__":
    main()
