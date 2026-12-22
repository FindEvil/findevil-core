#!/usr/bin/env python3
import logging
import os
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterator, List, Set, Tuple

from yarp import Registry, RegistryHelpers, RegistryRecover

from ..amcache import AmcacheCounters, YarpHiveAdapter, iter_amcache
from ..amcache.indexing import (
    AMCACHE_INDEX,
    amcache_document_id,
    amcache_required_mapping_fields,
    get_amcache_index_mapping,
)
from ..base_parser import BaseParser, ParserResult
from ..path_context import extract_case_system_from_paths
from ..shimcache import ShimCacheWireCounters, iter_shimcache_docs
from ..shimcache.indexing import (
    SHIMCACHE_INDEX,
    get_shimcache_index_mapping,
    shimcache_document_id,
    shimcache_required_mapping_fields,
)
from ..stream_index import BULK_CHUNK_SIZE, index_action_stream
from .firewall_rules import (
    firewall_enrichment_fields,
    is_firewall_rules_key,
    parse_firewall_rule_sz,
)
from .identity_extractors import IDENTITY_HIVE_TYPES, extract_identity_docs
from .registry_recovery import (
    REGISTRY_TRAVERSAL_ERRORS,
    is_registry_hive_file,
    open_hive_with_recovery,
    record_signature,
)

logger = logging.getLogger(__name__)

_LUCENE_KEYWORD_MAX_BYTES = 32766


def _truncate_keyword_utf8(value: str, max_bytes: int = 32700, suffix: str = "..truncated") -> str:
    """Truncate *value* by UTF-8 byte length so ES keyword indexing never overflows."""
    raw = value.encode("utf-8", errors="ignore")
    limit = min(max_bytes, _LUCENE_KEYWORD_MAX_BYTES)
    if len(raw) <= limit:
        return value
    suffix_bytes = suffix.encode("utf-8")
    budget = max(0, limit - len(suffix_bytes))
    prefix = raw[:budget].decode("utf-8", errors="ignore")
    return (
        f"{prefix}{suffix}" if budget > 0 else suffix_bytes[:limit].decode("utf-8", errors="ignore")
    )


class _TruncatedOrphanKey:
    """Minimal key stand-in for registry values discovered via truncated hive scan."""

    def path(self) -> str:
        return "(Truncated)"

    def last_written_timestamp(self) -> datetime:
        return datetime(1700, 1, 1)


class RegistryParser(BaseParser):
    """Registry parser implementation using YARP."""

    INDEX_NAME = "registry"

    def __init__(self):
        super().__init__()
        self.gretl: list[dict] = []
        self._recovered_from_logs = False
        self._truncated_scan = False
        self._hive_source = "primary"
        self._source_path = ""
        self._stream_records = False
        self._stream_chunk: list[dict] = []
        self._stream_signatures: list[tuple] = []
        self._stream_indexed = 0
        self._stream_failed = 0
        self._stream_case = ""
        self._stream_system = ""
        self._stream_hive_type = ""
        self._stream_index_ready = False

    def _apply_recovery_metadata(self, record: dict) -> None:
        record["is_deleted"] = bool(record.get("is_deleted", False))
        record["hive_source"] = self._hive_source
        record["recovered_from_logs"] = self._recovered_from_logs
        record["truncated_scan"] = self._truncated_scan
        if self._source_path:
            record["source_path"] = self._source_path

    def _maybe_enrich_firewall_rule(self, dict_record: dict) -> None:
        """Attach fw_* fields when this value is under FirewallRules."""
        try:
            if not is_firewall_rules_key(dict_record.get("key_path") or ""):
                return
            parsed = parse_firewall_rule_sz(
                dict_record.get("data") or "",
                value_name=dict_record.get("value_name") or "",
                key_path=dict_record.get("key_path") or "",
            )
            dict_record.update(firewall_enrichment_fields(parsed))
        except Exception:
            pass

    def print_value(self, value, key):
        """Process a registry value."""
        try:
            dict_record = {
                "key_path": key.path(),
                "type": "value",
                "value_name": value.name() or "",
                "value_type": value.type_str(),
                "data_size": value.data_size(),
                "is_deleted": False,
            }

            try:
                dict_record["@timestamp"] = key.last_written_timestamp().isoformat()
            except (ValueError, OverflowError):
                dict_record["@timestamp"] = "1700-01-01T00:00:00"

            try:
                data = value.data()
                if isinstance(data, bytes):
                    dict_record["data"] = RegistryHelpers.HexDump(data)
                elif isinstance(data, list):
                    dict_record["data"] = ",".join([str(d) for d in data])
                else:
                    dict_record["data"] = str(data)

                dict_record["data"] = _truncate_keyword_utf8(dict_record["data"])
            except Exception:
                dict_record["data"] = "Data not recovered"

            self._maybe_enrich_firewall_rule(dict_record)
            self._apply_recovery_metadata(dict_record)
            self._remember(dict_record)
        except Exception:
            pass

    def print_key(self, key):
        """Process a registry key."""
        dict_v = {
            "type": "key",
            "key_path": key.path() or "Root",
            "is_deleted": False,
        }

        classname = key.classname()
        if classname is not None:
            dict_v["class_name"] = classname

        try:
            dict_v["@timestamp"] = key.last_written_timestamp().isoformat()
        except (ValueError, OverflowError):
            dict_v["@timestamp"] = "1700-01-01T00:00:00"

        dict_v["access_bits"] = key.access_bits()

        key_flags = key.flags_str()
        if key_flags is not None:
            dict_v["flags"] = key_flags

        security = key.security()
        if security is not None:
            security_descriptor = security.descriptor()
            try:
                owner_sid = RegistryHelpers.ParseSecurityDescriptorRelative(
                    security_descriptor
                ).owner_sid
                dict_v["owner_sid"] = owner_sid
            except Exception:
                dict_v["owner_sid"] = "invalid"

        for value in key.values():
            self.print_value(value, key)

        try:
            for value in key.remnant_values():
                self.print_deleted_value(value, key)
        except (Registry.RegistryException, UnicodeDecodeError):
            pass

        self._apply_recovery_metadata(dict_v)
        self._remember(dict_v)

    def print_key_recursive(self, key):
        """Process a key and subkeys; skip corrupt branches instead of aborting the hive."""
        try:
            self.print_key(key)
        except REGISTRY_TRAVERSAL_ERRORS:
            return
        try:
            subkeys = key.subkeys()
        except REGISTRY_TRAVERSAL_ERRORS:
            return
        for subkey in subkeys:
            self.print_key_recursive(subkey)

    def _process_deleted_data(self, hive) -> None:
        """Recover deleted keys/values via YARP slack and unallocated cell scan."""
        try:
            scanner = RegistryRecover.Scanner(hive)
        except REGISTRY_TRAVERSAL_ERRORS as exc:
            logger.warning("Deleted-data scanner unavailable: %s", exc)
            return

        deleted_values = []
        try:
            for item in scanner.scan():
                if isinstance(item, Registry.RegistryKey):
                    self.print_deleted_key(item)
                elif isinstance(item, Registry.RegistryValue):
                    deleted_values.append(item)
        except REGISTRY_TRAVERSAL_ERRORS as exc:
            logger.warning("Deleted-data scan interrupted: %s", exc)

        for value in deleted_values:
            self.print_deleted_value(value)

    def _fallback_truncated_hive(self, hive, *, recovered: bool) -> None:
        """Linear cell scan when the hive tree is dirty, incomplete, or inconsistent."""
        self._truncated_scan = True
        if recovered:
            try:
                hive.rollback_changes()
            except REGISTRY_TRAVERSAL_ERRORS as exc:
                logger.warning("Could not roll back recovered hive before truncated scan: %s", exc)

        file_object = hive.registry_file.file_object
        truncated_hive = Registry.RegistryHiveTruncated(file_object)
        self.process_truncated_hive(truncated_hive)
        self._process_deleted_data(truncated_hive)

    def _process_open_hive(self, hive, *, is_truncated: bool, recovered: bool) -> None:
        """Extract keys/values using YARP's normal, truncated, and deleted recovery paths."""
        self._recovered_from_logs = recovered
        if is_truncated:
            self._truncated_scan = True
            self.process_truncated_hive(hive)
            self._process_deleted_data(hive)
            return

        walk_ok = False
        try:
            hive.walk_everywhere()
            walk_ok = True
        except REGISTRY_TRAVERSAL_ERRORS as exc:
            logger.warning(
                "Hive consistency walk failed (%s), using truncated cell scan",
                exc,
            )

        if walk_ok:
            try:
                self.print_key_recursive(hive.root_key())
                self._process_deleted_data(hive)
                return
            except REGISTRY_TRAVERSAL_ERRORS as exc:
                logger.warning(
                    "Allocated key walk failed (%s), using truncated cell scan",
                    exc,
                )

        self._fallback_truncated_hive(hive, recovered=recovered)

    def _relative_source_path(self, input_file: Path, raw_folder: str | None) -> str:
        if raw_folder:
            try:
                return os.path.relpath(str(input_file), raw_folder).replace("\\", "/")
            except ValueError:
                pass
        return input_file.name

    def _filter_supplemental_records(self, supplemental_signatures: Set[Tuple]) -> list[dict]:
        return [
            record
            for record in self.gretl
            if record_signature(record) not in supplemental_signatures
        ]

    def parse(
        self,
        input_file: Path,
        output_file: Path,
        *,
        hive_source: str | None = None,
        supplemental_signatures: Set[Tuple] | None = None,
        raw_folder: str | None = None,
    ) -> ParserResult:
        """Parse a registry hive file."""
        try:
            if not is_registry_hive_file(input_file):
                logger.warning("Skipping non-hive registry artifact: %s", input_file)
                return ParserResult(
                    success=True,
                    parsed_data={
                        "total_records": 0,
                        "successful_records": 0,
                        "failed_records": 0,
                    },
                )

            hive_type = self.determine_hive_type(input_file.name)
            case_name, system_name = extract_case_system_from_paths(input_file, output_file)

            self.gretl = []
            self._recovered_from_logs = False
            self._truncated_scan = False
            self._hive_source = hive_source or "primary"
            self._source_path = self._relative_source_path(input_file, raw_folder)
            self._stream_records = False
            self._stream_chunk = []
            self._stream_signatures = []
            self._stream_indexed = 0
            self._stream_failed = 0
            self._stream_index_ready = False
            self._stream_case = case_name
            self._stream_system = system_name
            self._stream_hive_type = hive_type

            identity_docs: list[dict] = []
            amcache_stats: Dict[str, Any] = {}
            shimcache_stats: Dict[str, Any] = {}
            with open_hive_with_recovery(input_file) as (hive, truncated, recovered):
                # Primary hives stream into Elasticsearch. Truncated hives and
                # supplemental RegBack merges still buffer so they can be filtered.
                self._stream_records = supplemental_signatures is None and not truncated
                # in_process model: hive open + key/value walk + record build are
                # Map (docs/testbed: read+map land in Map). Nested flushes still
                # attribute attach_search_blob/bulk via index_action_stream hooks.
                from ..stage_timing import time_block

                with time_block("map"):
                    self._process_open_hive(
                        hive,
                        is_truncated=truncated,
                        recovered=recovered,
                    )
                    if hive_type in IDENTITY_HIVE_TYPES:
                        try:
                            identity_docs = extract_identity_docs(
                                hive_type=hive_type,
                                case_name=case_name,
                                system_name=system_name,
                                hive=None if truncated else hive,
                                records=None if self._stream_records else self.gretl,
                                source_path=self._source_path,
                            )
                        except Exception as exc:
                            logger.warning(
                                "Identity enrichment failed for %s (%s): %s",
                                input_file,
                                hive_type,
                                exc,
                            )
                            identity_docs = []
                    if self._stream_records:
                        for doc in identity_docs:
                            self._apply_recovery_metadata(doc)
                            self._remember(doc)
                        self._flush_stream_chunk()

                if hive_type == "AMCACHE":
                    # Run on the already-open (log-replayed) hive; never on the
                    # truncated scan path. Failures must not fail the registry parse.
                    amcache_stats = self._index_amcache_from_hive(
                        hive,
                        case_name=case_name,
                        system_name=system_name,
                        truncated_scan=bool(self._truncated_scan),
                    )
                if hive_type == "SYSTEM":
                    # Same hook pattern as identity / Amcache: decode AppCompatCache
                    # for every ControlSet into the reserved shimcache index.
                    shimcache_stats = self._index_shimcache_from_hive(
                        hive,
                        case_name=case_name,
                        system_name=system_name,
                        truncated_scan=bool(self._truncated_scan),
                    )

            if self._stream_records:
                if not self._stream_signatures:
                    logger.warning(
                        "Hive opened but no keys/values recovered (%s); completing with 0 records",
                        input_file,
                    )
                    empty_data = {
                        "total_records": 0,
                        "successful_records": 0,
                        "failed_records": 0,
                        "record_signatures": [],
                        "hive_source": self._hive_source,
                        "recovered_from_logs": self._recovered_from_logs,
                        "truncated_scan": self._truncated_scan,
                        "empty_hive": True,
                    }
                    empty_data.update(amcache_stats)
                    empty_data.update(shimcache_stats)
                    return ParserResult(success=True, parsed_data=empty_data)
                self.create_aliases(case_name, system_name, self.INDEX_NAME)
                parsed = {
                    "total_records": self._stream_indexed,
                    "successful_records": self._stream_indexed,
                    "failed_records": self._stream_failed,
                    "record_signatures": self._stream_signatures,
                    "hive_source": self._hive_source,
                    "recovered_from_logs": self._recovered_from_logs,
                    "truncated_scan": self._truncated_scan,
                }
                parsed.update(amcache_stats)
                parsed.update(shimcache_stats)
                return ParserResult(
                    success=self._stream_failed == 0,
                    output_file=None,
                    parsed_data=parsed,
                )

            if supplemental_signatures is not None:
                self.gretl = self._filter_supplemental_records(supplemental_signatures)
                if self._hive_source in ("regback", "old"):
                    self._hive_source = f"{self._hive_source}_supplemental"

            if identity_docs:
                for doc in identity_docs:
                    self._apply_recovery_metadata(doc)
                self.gretl.extend(identity_docs)

            if not self.gretl:
                logger.warning(
                    "Hive opened but no keys/values recovered (%s); completing with 0 records",
                    input_file,
                )
                empty_data = {
                    "total_records": 0,
                    "successful_records": 0,
                    "failed_records": 0,
                    "record_signatures": [],
                    "hive_source": self._hive_source,
                    "recovered_from_logs": self._recovered_from_logs,
                    "truncated_scan": self._truncated_scan,
                    "empty_hive": True,
                }
                empty_data.update(amcache_stats)
                empty_data.update(shimcache_stats)
                return ParserResult(success=True, parsed_data=empty_data)

            for record in self.gretl:
                record["case_name"] = case_name
                record["system_name"] = system_name
                record["hive_type"] = hive_type

            self._ensure_registry_index_properties()
            success, stats = self.process_to_elasticsearch(
                self.gretl,
                case_name,
                system_name,
            )

            signatures = [record_signature(record) for record in self.gretl]
            stats.update(
                {
                    "total_records": len(self.gretl),
                    "successful_records": stats.get("total_records", 0),
                    "failed_records": stats.get("failed_records", 0),
                    "record_signatures": signatures,
                    "hive_source": self._hive_source,
                    "recovered_from_logs": self._recovered_from_logs,
                    "truncated_scan": self._truncated_scan,
                }
            )
            stats.update(amcache_stats)
            stats.update(shimcache_stats)

            return ParserResult(
                success=success,
                output_file=None,
                parsed_data=stats,
            )

        except Exception as e:
            logger.error(f"Error parsing registry hive: {e}", exc_info=True)
            return ParserResult(success=False, error=str(e))

    def determine_hive_type(self, filename: str) -> str:
        """Determine the type of registry hive from filename."""
        filename = filename.lower()
        if "ntuser.dat" in filename:
            return "NTUSER"
        if "sam" in filename:
            return "SAM"
        if "software" in filename:
            return "SOFTWARE"
        if "system" in filename:
            return "SYSTEM"
        if "security" in filename:
            return "SECURITY"
        if "amcache.hve" in filename:
            return "AMCACHE"
        return "UNKNOWN"

    def iter_actions(self, records, case_name: str, system_name: str):
        for record in records:
            yield {"_index": self.INDEX_NAME, "_source": record}

    def prepare_actions(self, records: List[Dict], case_name: str, system_name: str) -> List[Dict]:
        """Prepare the actions for bulk indexing."""
        return list(self.iter_actions(records, case_name, system_name))

    def process_to_elasticsearch(
        self, data, case_name: str, system_name: str, from_string: bool = False
    ):
        """Index a record iterable in chunks instead of one giant bulk list."""
        from datetime import timedelta
        from time import perf_counter

        started = perf_counter()
        try:
            self.create_index_if_not_exists(self.INDEX_NAME, self.get_index_mapping())
            total, failed = index_action_stream(
                self.es, self.iter_actions(data, case_name, system_name)
            )
            self.create_aliases(case_name, system_name, self.INDEX_NAME)
            elapsed = perf_counter() - started
            return True, {
                "total_records": total,
                "failed_records": failed,
                "total_time": str(timedelta(seconds=elapsed)),
            }
        except Exception as exc:
            logger.error("Registry Elasticsearch upload failed: %s", exc, exc_info=True)
            return False, {"error": str(exc)}

    def get_index_mapping(self):
        return {
            "mappings": {
                "properties": {
                    "@timestamp": {"type": "date"},
                    "system_name": {"type": "keyword"},
                    "case_name": {"type": "keyword"},
                    "type": {"type": "keyword"},
                    "key_path": {"type": "keyword"},
                    "value_name": {"type": "keyword"},
                    "value_type": {"type": "keyword"},
                    "data": {"type": "keyword", "ignore_above": 32766},
                    "hive_type": {"type": "keyword"},
                    "hive_source": {"type": "keyword"},
                    "source_path": {"type": "keyword"},
                    "recovered_from_logs": {"type": "boolean"},
                    "truncated_scan": {"type": "boolean"},
                    "is_deleted": {"type": "boolean"},
                    "class_name": {"type": "keyword"},
                    "access_bits": {"type": "integer"},
                    "flags": {"type": "keyword"},
                    "owner_sid": {"type": "keyword"},
                    "data_size": {"type": "integer"},
                    "tags": {"type": "keyword"},
                    "identity_doc_type": {"type": "keyword"},
                    "source": {"type": "keyword"},
                    "sid": {"type": "keyword"},
                    "username": {"type": "keyword"},
                    "profile_image_path": {"type": "keyword"},
                    "group_name": {"type": "keyword"},
                    "member_sids": {"type": "keyword"},
                    "member_names": {"type": "keyword"},
                    "host": {"type": "keyword"},
                    "username_hint": {"type": "keyword"},
                    "cert_hash": {"type": "keyword"},
                    "mru_index": {"type": "integer"},
                    "last_write": {"type": "date"},
                    "rid": {"type": "integer"},
                    "f_deny_ts_connections": {"type": "integer"},
                    "rdp_port": {"type": "integer"},
                    "fw_action": {"type": "keyword"},
                    "fw_active": {"type": "boolean"},
                    "fw_dir": {"type": "keyword"},
                    "fw_protocol": {"type": "keyword"},
                    "fw_profile": {"type": "keyword"},
                    "fw_app": {"type": "keyword"},
                    "fw_svc": {"type": "keyword"},
                    "fw_name": {"type": "keyword"},
                    "fw_lport": {"type": "keyword"},
                    "fw_rport": {"type": "keyword"},
                }
            }
        }

    def _ensure_registry_index_properties(self) -> None:
        """Add recovery + identity enrichment fields to existing registry indices."""
        if not self.es.indices.exists(index=self.INDEX_NAME):
            return
        try:
            self.es.indices.put_mapping(
                index=self.INDEX_NAME,
                body={
                    "properties": {
                        "hive_source": {"type": "keyword"},
                        "source_path": {"type": "keyword"},
                        "recovered_from_logs": {"type": "boolean"},
                        "truncated_scan": {"type": "boolean"},
                        "identity_doc_type": {"type": "keyword"},
                        "source": {"type": "keyword"},
                        "sid": {"type": "keyword"},
                        "username": {"type": "keyword"},
                        "profile_image_path": {"type": "keyword"},
                        "group_name": {"type": "keyword"},
                        "member_sids": {"type": "keyword"},
                        "member_names": {"type": "keyword"},
                        "host": {"type": "keyword"},
                        "username_hint": {"type": "keyword"},
                        "cert_hash": {"type": "keyword"},
                        "mru_index": {"type": "integer"},
                        "last_write": {"type": "date"},
                        "rid": {"type": "integer"},
                        "f_deny_ts_connections": {"type": "integer"},
                        "rdp_port": {"type": "integer"},
                        "fw_action": {"type": "keyword"},
                        "fw_active": {"type": "boolean"},
                        "fw_dir": {"type": "keyword"},
                        "fw_protocol": {"type": "keyword"},
                        "fw_profile": {"type": "keyword"},
                        "fw_app": {"type": "keyword"},
                        "fw_svc": {"type": "keyword"},
                        "fw_name": {"type": "keyword"},
                        "fw_lport": {"type": "keyword"},
                        "fw_rport": {"type": "keyword"},
                    }
                },
            )
        except Exception as exc:
            logger.warning("Could not update registry index mapping: %s", exc)

    def _ensure_amcache_index_properties(self) -> int:
        """put_mapping hunt-required Amcache fields when the index already exists (A3).

        Applies each hunt field separately so a type conflict on one field cannot
        abort the rest. Failures are logged and counted; they never fail the parse.
        Returns the number of mapping conflicts / put_mapping failures.
        """
        if not self.es.indices.exists(index=AMCACHE_INDEX):
            return 0
        conflicts = 0
        for field_name, body in amcache_required_mapping_fields().items():
            try:
                self.es.indices.put_mapping(index=AMCACHE_INDEX, body=body)
            except Exception as exc:
                conflicts += 1
                logger.warning(
                    "Could not update amcache index mapping for %s: %s",
                    field_name,
                    exc,
                )
        return conflicts

    def _ensure_shimcache_index_properties(self) -> int:
        """put_mapping hunt-required ShimCache fields when the index already exists.

        Applies each hunt field separately so a type conflict on one field cannot
        abort the rest. Failures are logged and counted; they never fail the parse.
        """
        if not self.es.indices.exists(index=SHIMCACHE_INDEX):
            return 0
        conflicts = 0
        for field_name, body in shimcache_required_mapping_fields().items():
            try:
                self.es.indices.put_mapping(index=SHIMCACHE_INDEX, body=body)
            except Exception as exc:
                conflicts += 1
                logger.warning(
                    "Could not update shimcache index mapping for %s: %s",
                    field_name,
                    exc,
                )
        return conflicts

    def _iter_amcache_actions(
        self,
        hive: Any,
        *,
        case_name: str,
        system_name: str,
        counters: AmcacheCounters,
    ) -> Iterator[Dict[str, Any]]:
        adapter = YarpHiveAdapter(hive)
        for doc in iter_amcache(
            adapter,
            case_name=case_name,
            system_name=system_name,
            source_path=self._source_path,
            hive_source=self._hive_source,
            recovered_from_logs=self._recovered_from_logs,
            counters=counters,
        ):
            yield {
                "_index": AMCACHE_INDEX,
                "_id": amcache_document_id(doc),
                "_source": doc,
            }

    def _iter_shimcache_actions(
        self,
        hive: Any,
        *,
        case_name: str,
        system_name: str,
        counters: ShimCacheWireCounters,
    ) -> Iterator[Dict[str, Any]]:
        for doc in iter_shimcache_docs(
            hive,
            case_name=case_name,
            system_name=system_name,
            source_path=self._source_path,
            hive_source=self._hive_source,
            recovered_from_logs=self._recovered_from_logs,
            counters=counters,
        ):
            yield {
                "_index": SHIMCACHE_INDEX,
                "_id": shimcache_document_id(doc),
                "_source": doc,
            }

    def _index_amcache_from_hive(
        self,
        hive: Any,
        *,
        case_name: str,
        system_name: str,
        truncated_scan: bool,
    ) -> Dict[str, Any]:
        """Decode Amcache into the ``amcache`` index. Never raises to the caller."""
        counters = AmcacheCounters()
        if truncated_scan:
            counters.amcache_skipped_truncated = 1
            return counters.as_dict()

        try:
            mapping_conflicts = self._ensure_amcache_index_properties()
            if mapping_conflicts:
                counters.amcache_errors += mapping_conflicts
            self.create_index_if_not_exists(AMCACHE_INDEX, get_amcache_index_mapping())
            index_action_stream(
                self.es,
                self._iter_amcache_actions(
                    hive,
                    case_name=case_name,
                    system_name=system_name,
                    counters=counters,
                ),
            )
            self.create_aliases(case_name, system_name, AMCACHE_INDEX)
            return counters.as_dict()
        except Exception as exc:
            logger.warning(
                "Amcache extraction failed for %s (registry parse continues): %s",
                self._source_path or case_name,
                exc,
                exc_info=True,
            )
            counters.amcache_errors += 1
            return counters.as_dict()

    def _index_shimcache_from_hive(
        self,
        hive: Any,
        *,
        case_name: str,
        system_name: str,
        truncated_scan: bool,
    ) -> Dict[str, Any]:
        """Decode AppCompatCache into the ``shimcache`` index. Never raises."""
        counters = ShimCacheWireCounters()
        if truncated_scan:
            counters.shimcache_skipped_truncated = 1
            return counters.as_dict()

        try:
            mapping_conflicts = self._ensure_shimcache_index_properties()
            if mapping_conflicts:
                counters.shimcache_errors += mapping_conflicts
            self.create_index_if_not_exists(SHIMCACHE_INDEX, get_shimcache_index_mapping())
            index_action_stream(
                self.es,
                self._iter_shimcache_actions(
                    hive,
                    case_name=case_name,
                    system_name=system_name,
                    counters=counters,
                ),
            )
            self.create_aliases(case_name, system_name, SHIMCACHE_INDEX)
            return counters.as_dict()
        except Exception as exc:
            logger.warning(
                "ShimCache extraction failed for %s (registry parse continues): %s",
                self._source_path or case_name,
                exc,
                exc_info=True,
            )
            counters.shimcache_errors += 1
            return counters.as_dict()

    def print_deleted_key(self, key):
        """Process a deleted registry key."""
        dict_v = {
            "type": "key",
            "key_path": key.path() or "Root",
            "is_deleted": True,
        }

        try:
            dict_v["@timestamp"] = key.last_written_timestamp().isoformat()
        except (ValueError, OverflowError):
            dict_v["@timestamp"] = "1700-01-01T00:00:00"

        self._apply_recovery_metadata(dict_v)
        self._remember(dict_v)

    def print_deleted_value(self, value, key=None):
        """Process a deleted registry value."""
        try:
            dict_record = {
                "key_path": key.path() if key else "(Orphaned)",
                "type": "value",
                "value_name": value.name() or "",
                "value_type": value.type_str(),
                "data_size": value.data_size(),
                "is_deleted": True,
            }

            try:
                dict_record["@timestamp"] = (
                    key.last_written_timestamp().isoformat() if key else "1700-01-01T00:00:00"
                )
            except (ValueError, OverflowError):
                dict_record["@timestamp"] = "1700-01-01T00:00:00"

            try:
                data = value.data()
                if isinstance(data, bytes):
                    dict_record["data"] = RegistryHelpers.HexDump(data)
                elif isinstance(data, list):
                    dict_record["data"] = ",".join([str(d) for d in data])
                else:
                    dict_record["data"] = str(data)

                dict_record["data"] = _truncate_keyword_utf8(dict_record["data"])
            except Exception:
                dict_record["data"] = "Data not recovered"

            self._maybe_enrich_firewall_rule(dict_record)
            self._apply_recovery_metadata(dict_record)
            self._remember(dict_record)
        except Exception:
            pass

    def _remember(self, record: dict) -> None:
        """Keep the record for a later bulk, or index it in a bounded chunk."""
        if self._stream_records:
            record["case_name"] = self._stream_case
            record["system_name"] = self._stream_system
            record["hive_type"] = self._stream_hive_type
            self._stream_signatures.append(record_signature(record))
            self._stream_chunk.append({"_index": self.INDEX_NAME, "_source": record})
            if len(self._stream_chunk) >= BULK_CHUNK_SIZE:
                self._flush_stream_chunk()
            return
        self.gretl.append(record)

    def _flush_stream_chunk(self) -> None:
        if not self._stream_chunk:
            return
        if not self._stream_index_ready:
            self._ensure_registry_index_properties()
            self.create_index_if_not_exists(self.INDEX_NAME, self.get_index_mapping())
            self._stream_index_ready = True
        chunk = self._stream_chunk
        self._stream_chunk = []
        ok_count, fail_count = index_action_stream(self.es, iter(chunk), chunk_size=len(chunk))
        self._stream_indexed += ok_count
        self._stream_failed += fail_count

    def process_truncated_hive(self, hive):
        """Process a truncated registry hive via linear scan."""
        orphan_key = _TruncatedOrphanKey()
        for item in hive.scan():
            try:
                if isinstance(item, Registry.RegistryKey):
                    self.print_key(item)
                elif isinstance(item, Registry.RegistryValue):
                    self.print_value(item, orphan_key)
            except (Registry.RegistryException, UnicodeDecodeError):
                pass


def main():
    import argparse

    parser = argparse.ArgumentParser(description="Registry Parser")
    parser.add_argument("input_file", help="Path to registry hive file")
    parser.add_argument("output_file", help="Path for output file")

    args = parser.parse_args()

    registry_parser = RegistryParser()
    result = registry_parser.parse(Path(args.input_file), Path(args.output_file))
    print(result)


if __name__ == "__main__":
    main()
