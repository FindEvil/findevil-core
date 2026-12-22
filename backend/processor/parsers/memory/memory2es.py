"""Memory image parser — process/network/module/suspicious into ``memory`` (#518–#520)."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path

from processor.memory.constants import MEMORY_PARSER_NAME
from processor.memory_engine.constants import MEMPROCFS_ENGINE_NAME, MEMPROCFS_ENGINE_VERSION
from processor.memory_engine.errors import MemoryEngineCrash, MemoryEngineError
from processor.memory_engine.runner import run_with_rlimit_subprocess
from processor.parsers.base_parser import BaseParser, ParserResult
from processor.parsers.document_id import ES_ID_MAX_BYTES, hashed_document_id
from processor.parsers.memory.module_ocsf import module_row_to_ocsf
from processor.parsers.memory.network_ocsf import network_row_to_ocsf
from processor.parsers.memory.process_ocsf import process_row_to_ocsf
from processor.parsers.memory.suspicious_ocsf import suspicious_row_to_ocsf
from processor.parsers.path_context import extract_case_system_from_paths

logger = logging.getLogger(__name__)

PARSER_NAME = MEMORY_PARSER_NAME


class MemoryParser(BaseParser):
    """MemProcFS-backed memory image analysis (all four v1 kinds)."""

    INDEX_NAME = "memory"

    def get_index_mapping(self) -> dict:
        keyword = {"type": "keyword"}
        text_kw = {"type": "text", "fields": {"keyword": keyword}}
        # keyword (not ES ip) so odd MemProcFS address strings still index.
        endpoint = {
            "properties": {
                "ip": keyword,
                "port": {"type": "integer"},
            }
        }
        return {
            "mappings": {
                "properties": {
                    "@timestamp": {"type": "date"},
                    "type": keyword,
                    "case_name": keyword,
                    "system_name": keyword,
                    "kind": keyword,
                    "capture_time_known": {"type": "boolean"},
                    "class_uid": {"type": "integer"},
                    "type_uid": {"type": "long"},
                    "activity_id": {"type": "integer"},
                    "category_uid": {"type": "integer"},
                    "severity_id": {"type": "integer"},
                    "time": {"type": "long"},
                    "process": {
                        "properties": {
                            "pid": {"type": "long"},
                            "name": text_kw,
                            "cmd_line": text_kw,
                            "command_line": text_kw,
                            "created_time": {"type": "long"},
                            "exit_time": {"type": "long"},
                            "file": {
                                "properties": {
                                    "path": text_kw,
                                }
                            },
                            "parent_process": {
                                "properties": {
                                    "pid": {"type": "long"},
                                }
                            },
                        }
                    },
                    "actor": {
                        "properties": {
                            "user": {
                                "properties": {
                                    "name": text_kw,
                                    "uid": keyword,
                                }
                            },
                            "process": {
                                "properties": {
                                    "pid": {"type": "long"},
                                }
                            },
                        }
                    },
                    "src_endpoint": endpoint,
                    "dst_endpoint": endpoint,
                    "connection_info": {
                        "properties": {
                            "protocol_name": keyword,
                            "protocol_num": {"type": "integer"},
                        }
                    },
                    "module": {
                        "properties": {
                            "name": text_kw,
                            "base_address": keyword,
                            "load_type_id": {"type": "integer"},
                            "file": {
                                "properties": {
                                    "path": text_kw,
                                    "size": {"type": "long"},
                                }
                            },
                        }
                    },
                    "finding_info": {
                        "properties": {
                            "uid": keyword,
                            "title": text_kw,
                            "desc": text_kw,
                            "analytic": {
                                "properties": {
                                    "name": keyword,
                                    "type": keyword,
                                }
                            },
                        }
                    },
                    "status_id": {"type": "integer"},
                    "device": {
                        "properties": {
                            "name": text_kw,
                            "type_id": {"type": "integer"},
                        }
                    },
                    "metadata": {"type": "object", "enabled": True},
                    "unmapped": {
                        "properties": {
                            "kind": keyword,
                            "state": keyword,
                            "state_code": {"type": "integer"},
                            "base": {"type": "long"},
                            "size": {"type": "long"},
                            "sign_type": keyword,
                            "virtual_address": keyword,
                            "virtual_address_int": {"type": "long"},
                            "detail": text_kw,
                            "processed_file_id": {"type": "long"},
                            "image_sha256": keyword,
                            "engine": keyword,
                            "engine_version": keyword,
                            "os_build": keyword,
                        }
                    },
                }
            }
        }

    def _document_id(self, doc: dict, case_name: str, system_name: str) -> str:
        unmapped = doc.get("unmapped") or {}
        kind = unmapped.get("kind") or doc.get("kind") or "process"
        image_sha256 = unmapped.get("image_sha256") or ""
        if kind == "network":
            src = doc.get("src_endpoint") or {}
            dst = doc.get("dst_endpoint") or {}
            conn = doc.get("connection_info") or {}
            process = doc.get("process") or {}
            return hashed_document_id(
                case_name,
                system_name,
                image_sha256,
                kind,
                process.get("pid"),
                conn.get("protocol_name") or "",
                src.get("ip") or "",
                src.get("port"),
                dst.get("ip") or "",
                dst.get("port"),
                unmapped.get("state") or "",
                doc.get("time"),
            )
        if kind == "module":
            process = doc.get("process") or {}
            module = doc.get("module") or {}
            file_obj = module.get("file") or {}
            return hashed_document_id(
                case_name,
                system_name,
                image_sha256,
                kind,
                process.get("pid"),
                file_obj.get("path") or module.get("name") or "",
                module.get("base_address") or unmapped.get("base") or "",
                file_obj.get("size") if file_obj.get("size") is not None else unmapped.get("size"),
            )
        if kind == "suspicious":
            process = doc.get("process") or {}
            finding = doc.get("finding_info") or {}
            analytic = finding.get("analytic") if isinstance(finding.get("analytic"), dict) else {}
            return hashed_document_id(
                case_name,
                system_name,
                image_sha256,
                kind,
                process.get("pid"),
                unmapped.get("sign_type") or analytic.get("name") or "",
                unmapped.get("virtual_address") or finding.get("uid") or "",
                finding.get("title") or "",
            )
        process = doc.get("process") or {}
        return hashed_document_id(
            case_name,
            system_name,
            image_sha256,
            kind,
            process.get("pid"),
            process.get("created_time"),
            process.get("cmd_line") or process.get("command_line") or "",
        )

    def prepare_actions(self, data: str, case_name: str, system_name: str) -> list[dict]:
        actions: list[dict] = []
        for line in data.splitlines():
            if not line.strip():
                continue
            record = json.loads(line)
            doc = dict(record)
            doc["type"] = self.INDEX_NAME
            doc["case_name"] = case_name
            doc["system_name"] = system_name
            time_ms = doc.get("time")
            if time_ms is not None:
                try:
                    ts_ms = int(time_ms)
                    dt = datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc)
                    doc["@timestamp"] = dt.isoformat()
                except (ValueError, TypeError, OSError):
                    doc.pop("@timestamp", None)
            device = doc.setdefault("device", {})
            if not device.get("name") or device.get("name") == "unknown":
                device["name"] = system_name or "unknown"
            doc_id = self._document_id(doc, case_name, system_name)
            if len(doc_id.encode("utf-8")) > ES_ID_MAX_BYTES:
                logger.error("Memory document id exceeds %s bytes", ES_ID_MAX_BYTES)
                continue
            actions.append({"_index": self.INDEX_NAME, "_id": doc_id, "_source": doc})
        return actions

    def parse(self, input_file: Path, output_file: Path, **kwargs) -> ParserResult:
        heartbeat = kwargs.get("heartbeat")
        use_subprocess = bool(kwargs.get("memory_subprocess", True))
        timeout_seconds = int(kwargs.get("memory_timeout_seconds", 4 * 60 * 60))
        memory_limit_kb = kwargs.get("memory_rlimit_kb")
        processed_file_id = kwargs.get("processed_file_id")
        try:
            processed_file_id = int(processed_file_id) if processed_file_id is not None else None
        except (TypeError, ValueError):
            processed_file_id = None

        try:
            if use_subprocess:
                parsed = run_with_rlimit_subprocess(
                    input_file,
                    memory_limit_kb=memory_limit_kb,
                    heartbeat=heartbeat,
                    timeout_seconds=timeout_seconds,
                )
            else:
                from processor.memory_engine.runner import analyze_memory_image

                parsed = analyze_memory_image(input_file, heartbeat=heartbeat)
        except MemoryEngineCrash as exc:
            logger.error("Memory engine crash: %s", exc)
            return ParserResult(
                success=False,
                error=str(exc),
                parsed_data={"memory_category": "crash", "retryable": True},
            )
        except MemoryEngineError as exc:
            logger.warning("Memory parse failed: %s", exc)
            return ParserResult(
                success=False, error=str(exc), parsed_data={"memory_category": exc.category}
            )
        except Exception as exc:
            logger.exception("Unexpected memory parse error")
            return ParserResult(success=False, error=str(exc))

        process_rows = list(parsed.get("process_rows") or [])
        network_rows = list(parsed.get("network_rows") or [])
        module_rows = list(parsed.get("module_rows") or [])
        suspicious_rows = list(parsed.get("suspicious_rows") or [])
        image_sha256 = str(parsed.get("image_sha256") or "")
        os_build = parsed.get("os_build")
        engine_name = str(parsed.get("engine") or MEMPROCFS_ENGINE_NAME)
        engine_version = str(parsed.get("engine_version") or MEMPROCFS_ENGINE_VERSION)
        os_build_s = str(os_build) if os_build is not None else None

        case_name, system_name = extract_case_system_from_paths(input_file, output_file)
        common = dict(
            case_name=case_name,
            system_name=system_name,
            processed_file_id=processed_file_id,
            image_sha256=image_sha256,
            os_build=os_build_s,
            engine_name=engine_name,
            engine_version=engine_version,
        )
        records = [
            *(process_row_to_ocsf(row, **common) for row in process_rows),
            *(network_row_to_ocsf(row, **common) for row in network_rows),
            *(module_row_to_ocsf(row, **common) for row in module_rows),
            *(suspicious_row_to_ocsf(row, **common) for row in suspicious_rows),
        ]
        if not records:
            return ParserResult(
                success=True,
                parsed_data={
                    "total_records": 0,
                    "failed_records": 0,
                    "memory_probe": {
                        "process_count": parsed.get("process_count", 0),
                        "network_count": parsed.get("network_count", len(network_rows)),
                        "module_count": parsed.get("module_count", len(module_rows)),
                        "suspicious_count": parsed.get("suspicious_count", len(suspicious_rows)),
                        "engine": engine_name,
                        "engine_version": engine_version,
                    },
                },
            )

        try:
            data = "\n".join(json.dumps(record, ensure_ascii=False) for record in records)
            success, es_stats = self.process_to_elasticsearch(
                data,
                case_name,
                system_name,
                from_string=True,
            )
        except Exception as exc:
            logger.error("Memory indexing failed: %s", exc, exc_info=True)
            return ParserResult(
                success=False,
                error=f"Memory Elasticsearch indexing failed: {exc}",
                parsed_data={"total_records": 0, "failed_records": 0},
            )

        merged = {
            "total_records": int((es_stats or {}).get("total_records", len(records))),
            "failed_records": int((es_stats or {}).get("failed_records", 0)),
            "memory_probe": {
                "process_count": parsed.get("process_count", len(process_rows)),
                "network_count": parsed.get("network_count", len(network_rows)),
                "module_count": parsed.get("module_count", len(module_rows)),
                "suspicious_count": parsed.get("suspicious_count", len(suspicious_rows)),
                "engine": engine_name,
                "engine_version": engine_version,
                "image_sha256": image_sha256,
                "os_build": os_build,
            },
        }
        if not success:
            reason = ""
            if isinstance(es_stats, dict):
                reason = str(es_stats.get("error") or "")
            return ParserResult(
                success=False,
                error=reason or "Memory Elasticsearch indexing failed",
                parsed_data=merged,
            )
        return ParserResult(success=True, output_file=None, parsed_data=merged)
