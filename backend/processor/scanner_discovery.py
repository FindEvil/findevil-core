"""Discover parseable forensic artifacts in an extracted evidence folder."""

from __future__ import annotations

import logging
import os
import re
import traceback

import yaml
from django.conf import settings

from .file_identification import identify_file
from .file_type_detector import parsers_for_discovery, route_file
from .ocsf_catalog import CATALOG_FILENAME

logger = logging.getLogger(__name__)

_SCANNER_NAME_PATTERN = re.compile(r"^[A-Za-z0-9_]+$")

# Parsers that may share a registry hive signature (both should still run).
_COMPATIBLE_MULTI_PARSERS = frozenset({"registry", "shellbags2es"})


def is_scanner_yaml_filename(filename: str) -> bool:
    """True for parser scanner YAML; excludes OCSF field catalogs."""
    return filename.endswith(".yaml") and filename != CATALOG_FILENAME


def find_scanner_configs() -> dict:
    """Load all scanner YAML configurations under processor/parsers."""
    parsers_dir = os.path.join(settings.BASE_DIR, "processor", "parsers")
    scanner_configs: dict = {}
    for root, _, files in os.walk(parsers_dir):
        for file in files:
            if not is_scanner_yaml_filename(file):
                continue
            yaml_path = os.path.join(root, file)
            scanner_name = file.replace(".yaml", "")
            try:
                with open(yaml_path, "r") as handle:
                    config = yaml.safe_load(handle)
                scanner_configs[scanner_name] = {"path": yaml_path, "config": config}
            except Exception as exc:
                logger.error("Error loading scanner config %s: %s", yaml_path, exc)
    return scanner_configs


def get_scanner_config(scanner_name: str) -> dict | None:
    """Return a known scanner YAML config, rejecting path traversal in scanner_name."""
    if not scanner_name or not _SCANNER_NAME_PATTERN.match(scanner_name):
        return None
    info = find_scanner_configs().get(scanner_name)
    if not info:
        return None
    return info.get("config")


def artifact_label_for_match(scanner_name: str, config: dict, rel_path: str, file_name: str) -> str:
    """Human-readable label aligned with EDR profile artifact names."""
    base_name = (config or {}).get("name") or scanner_name.replace(".yaml", "")
    if file_name and file_name.lower() not in base_name.lower():
        return f"{base_name} ({file_name})"
    return base_name


def _index_scanners_by_parser(scanner_configs: dict) -> dict[str, list[tuple[str, dict]]]:
    index: dict[str, list[tuple[str, dict]]] = {}
    for scanner_name, scanner_info in scanner_configs.items():
        config = scanner_info.get("config") or {}
        parser = config.get("parser")
        if not parser:
            continue
        index.setdefault(parser, []).append((scanner_name, scanner_info))
    return index


def _append_match(
    results: list[dict],
    seen_match_keys: set[tuple[str, str]],
    *,
    scanner_name: str,
    config: dict,
    rel_path: str,
    file_name: str,
    file_path: str,
    file_type: str,
    parser_info: dict,
    routing_decision: dict | None,
) -> None:
    match_key = (scanner_name, rel_path)
    if match_key in seen_match_keys:
        return
    seen_match_keys.add(match_key)
    results.append(
        {
            "label": artifact_label_for_match(scanner_name, config, rel_path, file_name),
            "remote_path": rel_path,
            "scanner": scanner_name,
            "file_type": file_type,
            "full_path": file_path,
            "parser_info": parser_info,
            "routing_decision": routing_decision,
        }
    )


def discover_scannable_artifacts(raw_folder: str) -> list[dict]:
    """
    Walk extracted evidence and return scanner matches (same logic as parse pipeline).

    Signature-based routing is primary: magic bytes select the parser even when the
    basename does not match the YAML name pattern. Filename remains a hint for ties
    (and for secondary parsers such as shellbags on NTUSER/UsrClass).

    Each item includes label, remote_path (relative to raw/), scanner, full_path,
    parser_info, and routing_decision.
    """
    if not raw_folder or not os.path.isdir(raw_folder):
        return []

    scanner_configs = find_scanner_configs()
    if not scanner_configs:
        return []

    parser_index = _index_scanners_by_parser(scanner_configs)
    results: list[dict] = []
    seen_match_keys: set[tuple[str, str]] = set()

    for root, _, files in os.walk(raw_folder):
        if "__MACOSX" in root:
            continue

        for file in files:
            if file == ".DS_Store" or file.startswith("._"):
                continue

            file_path = os.path.join(root, file)
            rel_path = os.path.relpath(file_path, raw_folder)
            try:
                file_size = os.path.getsize(file_path)
            except OSError:
                file_size = None
            decision = route_file(file_path, size_bytes=file_size)
            decision_dict = decision.to_dict()
            signature_parsers = set(parsers_for_discovery(decision))
            high_confidence_signature = (
                decision.method == "signature"
                and decision.chosen_parser is not None
                and decision.confidence >= 0.9
            )

            # Signature / routed parsers (covers renamed files with valid headers).
            for parser_name in signature_parsers:
                for scanner_name, scanner_info in parser_index.get(parser_name, []):
                    config = scanner_info.get("config") or {}
                    parser_info = {
                        "parser": config.get("parser"),
                        "parser_params": config.get("parser_params", ""),
                    }
                    if not parser_info["parser"]:
                        continue
                    per_parser_decision = dict(decision_dict)
                    per_parser_decision["chosen_parser"] = parser_name
                    if parser_name != decision.chosen_parser:
                        per_parser_decision["method"] = "name"
                        per_parser_decision["confidence"] = min(decision.confidence, 0.85)
                    _append_match(
                        results,
                        seen_match_keys,
                        scanner_name=scanner_name,
                        config=config,
                        rel_path=rel_path,
                        file_name=file,
                        file_path=file_path,
                        file_type=config.get("file_type") or scanner_name,
                        parser_info=parser_info,
                        routing_decision=per_parser_decision,
                    )

            # Legacy YAML name/hex/regex matches (backward compatible).
            yaml_matched = False
            for scanner_name, scanner_info in scanner_configs.items():
                try:
                    file_type, parser_info = identify_file(file_path, scanner_info["config"])
                    if not file_type or not parser_info:
                        continue

                    yaml_parser = parser_info.get("parser")
                    if yaml_parser:
                        from processor.memory.constants import MEMORY_PARSER_NAME
                        from processor.memory_routing import should_route_to_memory

                        if yaml_parser == MEMORY_PARSER_NAME:
                            route_ok, _detected = should_route_to_memory(
                                file_path,
                                size_bytes=file_size,
                            )
                            if not route_ok:
                                continue
                    if (
                        high_confidence_signature
                        and yaml_parser
                        and yaml_parser not in signature_parsers
                        and not (
                            decision.chosen_parser in _COMPATIBLE_MULTI_PARSERS
                            and yaml_parser in _COMPATIBLE_MULTI_PARSERS
                        )
                    ):
                        # Signature wins: drop incompatible name/extension matches.
                        decision_dict.setdefault("conflicts", []).append(
                            {
                                "parsers": [decision.chosen_parser, yaml_parser],
                                "reason": "yaml_match_suppressed_by_signature",
                                "winner": decision.chosen_parser,
                            }
                        )
                        continue

                    config = scanner_info["config"] or {}
                    routing = dict(decision_dict)
                    if yaml_parser and yaml_parser == decision.chosen_parser:
                        routing["method"] = decision.method
                    elif decision.method == "none":
                        routing = {
                            "chosen_parser": yaml_parser,
                            "method": "name",
                            "confidence": 0.65,
                            "detected_type": None,
                            "conflicts": [],
                            "name_hint_parsers": [],
                        }
                    _append_match(
                        results,
                        seen_match_keys,
                        scanner_name=scanner_name,
                        config=config,
                        rel_path=rel_path,
                        file_name=file,
                        file_path=file_path,
                        file_type=file_type,
                        parser_info=parser_info,
                        routing_decision=routing,
                    )
                    yaml_matched = True
                except Exception as exc:
                    logger.error(
                        "Error matching %s with scanner %s: %s",
                        file,
                        scanner_name,
                        exc,
                    )
                    logger.error(traceback.format_exc())

            # Recognized signature with no registered parser (e.g. OLE jump lists).
            if (
                not signature_parsers
                and not yaml_matched
                and decision.detected_type
                and decision.chosen_parser is None
            ):
                results.append(
                    {
                        "label": f"Unsupported ({decision.detected_type})",
                        "remote_path": rel_path,
                        "scanner": "unsupported",
                        "file_type": decision.detected_type,
                        "full_path": file_path,
                        "parser_info": None,
                        "routing_decision": decision_dict,
                        "unsupported": True,
                        "unsupported_reason": (
                            f"Detected {decision.detected_type} but no parser is registered"
                        ),
                    }
                )

    return results
